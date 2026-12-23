"""Adapters that run established tools already installed on the target and
normalise their output into Findings.

Nothing is installed on the target. If a tool is missing, the adapter emits a
NOT_TESTED coverage-gap finding instead of silently reporting nothing.
Parsers are pure functions so they can be tested against recorded output.
"""
from __future__ import annotations

import json
import re
import shlex

from . import connectivity
from .models import Asset, Finding, Severity, Status
from .redact import redact

LYNIS_CMD = "sudo -n /usr/local/libexec/infrashield/run-lynis"
OSCAP_CMD = "sudo -n /usr/local/libexec/infrashield/run-oscap"
OSCAP_INPUT = "cis_server_l1"   # profile, set from the dashboard
TRIVY_CMD = "sudo -n /usr/local/libexec/infrashield/run-trivy"
TRIVY_IMAGES_CMD = "sudo -n /usr/local/libexec/infrashield/run-trivy-images"
KUBE_BENCH_CMD = "sudo -n /usr/local/libexec/infrashield/run-kube-bench"
ADAPTER_TIMEOUT = {"oscap": 1800, "lynis": 600, "trivy": 900, "trivy-images": 2400, "kube-bench": 1800}
ADAPTER_MAX_OUTPUT = 60_000_000
KUBE_BENCH_INPUT: str | None = None   # "VERSION SHA_AMD64 SHA_ARM64" chosen in Settings -> Scan tools; None = pinned release

_TRIVY_SEV = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM,
              "LOW": Severity.LOW, "UNKNOWN": Severity.INFO}


def _gap(asset: Asset, tool: str, why: str) -> Finding:
    return Finding(asset_id=asset.id, rule_id=f"{tool.upper()}-AVAILABLE", status=Status.NOT_TESTED,
                   severity=Severity.INFO, title=f"{tool} coverage unavailable", component=tool,
                   actual=why, tool=tool)


def parse_lynis_report(text: str, asset: Asset) -> list[Finding]:
    """Parse Lynis report.dat style key=value output (warning[]=, suggestion[]=)."""
    version, index, done = "", None, 0
    out: list[Finding] = []
    for line in text.splitlines():
        key, sep, val = line.partition("=")
        if not sep:
            continue
        if key == "lynis_version":
            version = val.strip()
        elif key == "hardening_index" and val.strip().isdigit():
            index = int(val.strip())
        elif key == "lynis_tests_done" and val.strip().isdigit():
            done = int(val.strip())
        elif key in ("warning[]", "suggestion[]"):
            parts = val.split("|")
            test_id = parts[0].strip()
            if not test_id:
                continue
            desc = parts[1].strip() if len(parts) > 1 else test_id
            detail = parts[2].strip() if len(parts) > 2 and parts[2].strip() != "-" else ""
            warn = key == "warning[]"
            out.append(Finding(
                asset_id=asset.id, rule_id=f"LYNIS-{test_id}", status=Status.FAIL,
                severity=Severity.MEDIUM if warn else Severity.LOW,
                title=desc, component="lynis", actual="warning" if warn else "suggestion",
                evidence=redact(detail), tool="lynis",
            ))
    if index is not None:
        out.append(Finding(asset_id=asset.id, rule_id="LYNIS-INDEX", status=Status.NOT_APPLICABLE, severity=Severity.INFO,
                           title="Lynis hardening index", component="lynis", actual=f"{index}/100 ({done} tests)",
                           expected="higher is better", tool="lynis"))
    for f in out:
        f.tool = f"lynis {version}".strip()
    return out


_OSCAP_STATUS = {"pass": Status.PASS, "fixed": Status.PASS, "fail": Status.FAIL, "notapplicable": Status.NOT_APPLICABLE,
                 "notchecked": Status.NOT_TESTED, "informational": Status.NOT_TESTED, "error": Status.ERROR, "unknown": Status.ERROR}
_OSCAP_SEV = {"high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}


def _cis_key(ref: str) -> list[int]:
    return [int(x) if x.isdigit() else 0 for x in ref.split(".")]


def parse_oscap(text: str, asset: Asset) -> list[Finding]:
    """run-oscap output: OSCAP header, RULE lines (id, severity, CIS refs, title), then oscap's Title/Rule/Result blocks.

    One finding per evaluated rule: rule OSCAP-<rule name>, component 'CIS <first item>' (section number first), the CIS
    item numbers in `expected` ('cis:1.2.3,1.2.4'). Pass / fail / not applicable / not checked map to the usual statuses.
    """
    meta, rules, out = {}, {}, []
    rid = None
    for line in text.splitlines():
        p = line.split("\t")
        if p[0] == "OSCAP" and len(p) >= 5:
            meta = {"oscap": p[1], "ssg": p[2], "content": p[3], "profile": p[4]}
        elif p[0] == "RULE" and len(p) >= 5:
            refs = sorted({r for r in p[3].split(",") if re.fullmatch(r"\d+(\.\d+)*", r)}, key=_cis_key)
            rules[p[1]] = (p[2], refs, p[4])
        elif p[0] == "Rule" and len(p) > 1:
            rid = p[1].strip()
        elif p[0] == "Result" and len(p) > 1 and rid:
            res = p[1].strip()
            sev_name, refs, title = rules.get(rid, ("unknown", [], rid))
            st = _OSCAP_STATUS.get(res)
            if st is not None:
                short = rid.replace("xccdf_org.ssgproject.content_rule_", "")
                first = refs[0] if refs else ""
                out.append(Finding(
                    asset_id=asset.id, rule_id=f"OSCAP-{short}"[:120], status=st,
                    severity=_OSCAP_SEV.get(sev_name, Severity.INFO) if st == Status.FAIL else Severity.INFO,
                    title=redact(title)[:300], component=f"CIS {first}" if first else "CIS (no item number)",
                    actual=res, expected="cis:" + ",".join(refs), evidence=f"SCAP rule {short}",
                    tool=""))
            rid = None
    if not meta:
        raise ValueError("OpenSCAP printed no results header")
    tool = f"openscap {meta['oscap']} · ssg {meta['ssg']} {meta['content']} · {meta['profile']}"
    for f in out:
        f.tool = tool
    return out


def parse_trivy_lines(text: str, asset: Asset) -> list[Finding]:
    """Parse the compact template output of the run-trivy helper: one TAB-separated line per vulnerability.

    The same CVE in the same package version found in many places (e.g. several container layers) becomes one
    finding that says where it was first seen and in how many places.
    """
    found: dict[tuple, dict] = {}
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < 9 or parts[0] != "TRIVY" or not parts[1]:
            continue
        _, vid, pkg, ver, fixed, sev, target, url, title = parts[:9]
        key = (vid, pkg, ver)
        d = found.get(key)
        if d:
            d["places"] += 1
            continue
        found[key] = {"vid": vid, "pkg": pkg, "ver": ver, "fixed": fixed, "sev": sev, "target": target, "url": url,
                      "title": title, "places": 1}
    if not found and text.strip():
        raise ValueError("unrecognised Trivy output (expected the compact helper format)")
    out = []
    for d in found.values():
        where = d["target"] + (f" (+{d['places'] - 1} more places)" if d["places"] > 1 else "")
        out.append(Finding(
            asset_id=asset.id, rule_id=d["vid"], status=Status.FAIL,
            severity=_TRIVY_SEV.get(d["sev"].upper(), Severity.INFO),
            title=(d["title"] or d["vid"])[:200], component=f"{d['pkg']} {d['ver']}".strip(),
            actual=(f"fixed in {d['fixed']}" if d["fixed"] else "no fix available yet") + f" · found in {where}"[:300],
            expected="package at a non-vulnerable version", evidence=redact(d["url"]), tool="trivy",
        ))
    return out


def norm_image(ref: str) -> str:
    """Comparable image name: 'docker.io/library/nginx' and 'nginx:latest' are the same image."""
    ref = ref.strip()
    if "@" in ref:
        ref = ref.split("@", 1)[0]
    for pre in ("docker.io/library/", "docker.io/", "index.docker.io/library/", "index.docker.io/"):
        if ref.startswith(pre):
            ref = ref[len(pre):]
            break
    if ref.startswith("library/"):
        ref = ref[len("library/"):]
    last = ref.rsplit("/", 1)[-1]
    return ref if ":" in last else ref + ":latest"


def parse_trivy_images(text: str, asset: Asset) -> list[Finding]:
    """Output of run-trivy-images: IMAGE <ref> lines, each followed by that image's TRIVY lines.

    One finding per (image, CVE, package, version); component is 'image | package version' so a skip is per image.
    Every scanned image also gets a PASS marker so the UI knows it was covered; IMAGEFAIL becomes a coverage gap.
    """
    out: list[Finding] = []
    image, seen = "", set()
    for line in text.splitlines():
        parts = line.split("\t")
        if parts[0] == "IMAGE" and len(parts) >= 2:
            image = parts[1].strip()
            out.append(Finding(asset_id=asset.id, rule_id="IMAGE-SCANNED", status=Status.PASS, severity=Severity.INFO,
                               title="Container image scanned", component=image, tool="trivy-image"))
        elif parts[0] == "IMAGEFAIL" and len(parts) >= 2:
            if out and out[-1].rule_id == "IMAGE-SCANNED" and out[-1].component == parts[1].strip():
                out.pop()
            out.append(Finding(asset_id=asset.id, rule_id="IMAGE-SCAN-FAILED", status=Status.NOT_TESTED, severity=Severity.INFO,
                               title="Container image could not be scanned", component=parts[1].strip(),
                               actual="layers not on the node and not readable from the registry", tool="trivy-image"))
        elif parts[0] == "TRIVY" and len(parts) >= 9 and image:
            _, vid, pkg, ver, fixed, sev, target, url, title = parts[:9]
            key = (image, vid, pkg, ver)
            if key in seen or not vid:
                continue
            seen.add(key)
            out.append(Finding(
                asset_id=asset.id, rule_id=vid, status=Status.FAIL, severity=_TRIVY_SEV.get(sev.upper(), Severity.INFO),
                title=(title or vid)[:200], component=f"{image} | {pkg} {ver}".strip(),
                actual=(f"fixed in {fixed}" if fixed else "no fix available yet") + f" · {target}"[:200],
                expected="rebuild the image on a patched base / dependency", evidence=redact(url), tool="trivy-image",
            ))
    if not out and text.strip():
        raise ValueError("unrecognised output from run-trivy-images")
    return out


def parse_trivy(text: str, asset: Asset) -> list[Finding]:
    """Compact helper output, or a full JSON report from an older helper."""
    return parse_trivy_json(text, asset) if text.lstrip().startswith("{") else parse_trivy_lines(text, asset)


def parse_trivy_json(text: str, asset: Asset) -> list[Finding]:
    data = json.loads(text)
    out: list[Finding] = []
    seen = set()
    for res in data.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            key = (v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"))
            if key in seen or not key[0]:
                continue
            seen.add(key)
            fixed = v.get("FixedVersion") or ""
            out.append(Finding(
                asset_id=asset.id, rule_id=v["VulnerabilityID"], status=Status.FAIL,
                severity=_TRIVY_SEV.get(str(v.get("Severity", "")).upper(), Severity.INFO),
                title=(v.get("Title") or v["VulnerabilityID"])[:200],
                component=f"{v.get('PkgName', '?')} {v.get('InstalledVersion', '')}".strip(),
                actual=f"fixed in {fixed}" if fixed else "no fix available yet",
                expected="package at a non-vulnerable version",
                evidence=redact(v.get("PrimaryURL") or ""), tool="trivy",
            ))
    return out


async def _available(conn, tool: str) -> bool:
    r = await connectivity.run(conn, f"command -v {tool}")  # tool is a fixed literal
    return r.exit_status == 0 and bool(r.stdout.strip())


_KB_STATUS = {"PASS": Status.PASS, "FAIL": Status.FAIL, "WARN": Status.NOT_TESTED, "INFO": Status.NOT_APPLICABLE}


def parse_kube_bench(text: str, asset: Asset) -> list[Finding]:
    """kube-bench --json output, preceded by one 'KUBEBENCH<TAB>version<TAB>benchmark' line from the helper.

    One finding per check: rule KB-<check number>, component '<section id> <section name>' and the node role
    (master, node, etcd, controlplane, policies) in `expected`, so the CIS page can chart results per section.
    PASS/FAIL map directly; WARN (a manual check) becomes NOT_TESTED, INFO becomes NOT_APPLICABLE.
    """
    from . import cisadjust
    version, bench, engine = "", "", {}
    start = text.find("\n{") + 1 if not text.startswith("{") else 0
    for line in text[:start].splitlines():
        parts = line.split("\t")
        if parts[0] == "KUBEBENCH":
            version, bench = (parts + ["", ""])[1:3]
        elif parts[0] == "ENGINE" and len(parts) >= 3:
            engine[parts[1]] = redact(parts[2].strip())
    body = text[start:]
    start = body.find("{")
    if start < 0:
        raise ValueError("kube-bench printed no JSON")
    data = json.loads(body[start:])
    tool = f"kube-bench {version} {bench}".strip()
    out: list[Finding] = []
    for control in data.get("Controls") or []:
        role = control.get("node_type") or control.get("id") or ""
        bench = bench if bench and bench != "auto" else (control.get("version") or bench)
        for group in control.get("tests") or []:
            section = f"{group.get('section', '')} {group.get('desc', '')}".strip()
            for r in group.get("results") or []:
                st = _KB_STATUS.get(str(r.get("status", "")).upper(), Status.ERROR)
                scored = bool(r.get("scored"))
                sev = Severity.MEDIUM if st == Status.FAIL and scored else (Severity.LOW if st == Status.FAIL else Severity.INFO)
                actual = str(r.get("actual_value") or r.get("reason") or "").strip()
                f = Finding(
                    asset_id=asset.id, rule_id=f"KB-{r.get('test_number', '?')}", status=st, severity=sev,
                    title=str(r.get("test_desc", "")).strip()[:300], component=section[:200],
                    actual=redact(("manual check: " if st == Status.NOT_TESTED else "") + actual[:500]),
                    expected=role, evidence=redact(str(r.get("remediation") or "").strip()[:2000]),
                    tool=f"kube-bench {version} {bench}".strip(),
                )
                out.append(cisadjust.adjust(f, engine, str(r.get("status", "")).upper(), role) if engine else f)
    if not out:
        raise ValueError("kube-bench found no checks to run on this node")
    if engine:
        e = engine.get("dist", "")
        desc = (f"{cisadjust.ENGINES.get(e, e)} {engine.get('version', '')}".strip() + ", "
                + ("control plane" if engine.get("controlplane") == "yes" else "worker") + " node"
                + (f", datastore: {engine['datastore']}" if engine.get("datastore") else ""))
        out.append(Finding(asset_id=asset.id, rule_id="KB-ENGINE", status=Status.NOT_APPLICABLE, severity=Severity.INFO,
                           title="Kubernetes engine on this node", component="engine", actual=desc,
                           expected=json.dumps(engine), evidence=f"config: {engine.get('config', '')}; listening ports: {engine.get('ports', '')}",
                           tool=out[0].tool))
    return out


async def run_adapter(conn, asset: Asset, tool: str, input: str | None = None) -> list[Finding]:
    if tool == "oscap" and input is None:
        input = (OSCAP_INPUT or "cis_server_l1") + "\n"
    if tool == "kube-bench" and input is None:
        input = (KUBE_BENCH_INPUT or "") + "\n"
    if tool not in ADAPTERS:
        raise ValueError(f"unknown tool '{tool}'")
    try:
        # Trivy need not be installed: the helpers then use a temporary, checksum-verified copy and delete it after.
        cmd, parser = ADAPTERS[tool]
        r = await connectivity.run(conn, cmd, timeout=ADAPTER_TIMEOUT[tool], max_output=ADAPTER_MAX_OUTPUT, input=input)
        if tool == "oscap" and r.exit_status != 0 and asset.username != "infrashield" and \
                (_helper_missing(r.stderr) or "not found" in (r.stderr or "")):
            from .onboarding import OSCAP_SCRIPT
            r = await connectivity.run(conn, "sudo -n sh -c " + shlex.quote(OSCAP_SCRIPT), timeout=ADAPTER_TIMEOUT[tool],
                                       max_output=ADAPTER_MAX_OUTPUT, input=input)
        if tool == "oscap" and r.exit_status != 0:
            err = [l for l in (r.stderr or "").strip().splitlines() if l.startswith("ERROR")] or (r.stderr or "").strip().splitlines()
            return [_gap(asset, tool, (err[-1] if err else f"exit {r.exit_status}")[:300])]
        if tool == "lynis" and r.exit_status != 0 and asset.username != "infrashield":
            from .onboarding import LYNIS_SCRIPT                      # old helper or none: run the current one directly
            r = await connectivity.run(conn, "sudo -n sh -c " + shlex.quote(LYNIS_SCRIPT), timeout=ADAPTER_TIMEOUT[tool],
                                       max_output=ADAPTER_MAX_OUTPUT)
        if tool == "lynis" and r.exit_status != 0:
            err = (r.stderr or "").strip().splitlines()
            return [_gap(asset, tool, (err[-1] if err else f"exit {r.exit_status}")[:300] +
                         ("" if asset.username != "infrashield" else
                          " (refresh the server helpers: run the onboarding script's install again)"))]
        if tool == "kube-bench" and r.exit_status != 0 and _helper_missing(r.stderr):
            if asset.username == "infrashield":
                return [_gap(asset, tool, "the run-kube-bench helper is not on this server yet: refresh the server helpers "
                                          "(run the onboarding script's install again), then scan again")]
            from .onboarding import KUBE_BENCH_SCRIPT                 # an existing sudo account (e.g. rocky): run it directly
            r = await connectivity.run(conn, "sudo -n sh -c " + shlex.quote(KUBE_BENCH_SCRIPT), timeout=ADAPTER_TIMEOUT[tool],
                                       max_output=ADAPTER_MAX_OUTPUT, input=input)
        if tool == "trivy-images" and r.exit_status == 0 and not r.stdout.strip():
            return [_gap(asset, tool, "no container images found on this node")]
        if tool == "trivy" and r.exit_status == 0 and not r.stdout.strip():
            return [Finding(asset_id=asset.id, rule_id="TRIVY-SCAN", status=Status.PASS, severity=Severity.INFO,
                            title="Application vulnerability scan", component="trivy",
                            actual="no known CRITICAL/HIGH/MEDIUM vulnerabilities", tool="trivy")]
        if r.exit_status != 0 or not r.stdout.strip():
            lines = [ln.strip() for ln in (r.stderr or "").splitlines() if ln.strip()]
            key = [ln for ln in lines if "FATAL" in ln or "ERROR" in ln] or [ln for ln in lines if not ln.startswith("<") and "{" not in ln]
            why = (key[-1] if key else "")[:300]
            return [_gap(asset, tool, f"run failed (exit {r.exit_status})" + (f": {redact(why)}" if why else ""))]
        return parser(r.stdout, asset)
    except Exception as e:  # noqa: BLE001 - adapter failure must not abort the scan
        return [_gap(asset, tool, f"{type(e).__name__}: {e}")]


def _helper_missing(stderr: str) -> bool:
    e = (stderr or "").lower()
    return "command not found" in e or "password is required" in e or "not allowed" in e or "no such file" in e


ADAPTERS = {"oscap": (OSCAP_CMD, parse_oscap), "lynis": (LYNIS_CMD, parse_lynis_report), "trivy": (TRIVY_CMD, parse_trivy),
            "trivy-images": (TRIVY_IMAGES_CMD, parse_trivy_images), "kube-bench": (KUBE_BENCH_CMD, parse_kube_bench)}
