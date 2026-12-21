# InfraShield

Internal, agentless security assessment tool for Linux servers. It connects over SSH with a key (never a password), collects read-only facts, evaluates 124 rules, optionally runs Lynis and Trivy if they are already installed on the host, and writes a standalone HTML report.

> **Status: early build, not yet tested against a real server.** Parsers, rules and the SSH layer are covered by 54 automated tests (using recorded data and an in-process SSH server). The first run on a real Linux VM may need fixes. Hardening/remediation, Kubernetes and NGINX/HAProxy assessment, and the web UI are **not built yet**.

## Where things run

| Machine | What runs there |
|---|---|
| **Operator machine** (your laptop or a jump box) | The `infrashield` CLI, the SQLite database, the private SSH key, the reports. Everything except the one-time onboarding script. |
| **Each client server** (target) | Only `onboard.sh`, once, as root. After that InfraShield just logs in over SSH. No agent, no daemon, no open ports are added. |
| **Kubernetes cluster** (optional) | `kubectl apply -f infrashield-rbac.yaml` once. (Cluster scanning itself is not built yet.) |

## 1. Install (operator machine)

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
git clone git@github.com:rkumar00565/infrashield.git
cd infrashield
uv venv
uv pip install -e ".[dev]"
uv run pytest            # expect: 54 passed
uv run infrashield --help
```

All commands below are run from the repo directory as `uv run infrashield ...` (or activate `.venv` and drop `uv run`).

Data lives in `.infrashield/infrashield.db` (SQLite) by default. Override with `--db PATH` or the `INFRASHIELD_DB` environment variable. Put `--db` **after** the subcommand, e.g. `infrashield scan --db x.db`.

## 2. Create the InfraShield SSH key (operator machine, once)

```bash
uv run infrashield keygen
# private key: .infrashield/keys/id_ed25519   (mode 0600, never leaves this machine)
# public key:  .infrashield/keys/id_ed25519.pub
```

It refuses to overwrite an existing key. Back the private key up securely; anyone holding it can log in to onboarded servers (restrict logins by source IP with `--source` in the next step).

## 3. Onboard each client server

**3a. Generate the script (operator machine):**

```bash
uv run infrashield onboard script \
  --pubkey .infrashield/keys/id_ed25519.pub \
  --source 203.0.113.10 \
  --out onboard.sh
```

`--source` (optional but recommended) limits SSH logins with this key to your IPs/CIDRs (comma-separated). `--user` changes the account name (default `infrashield`).

**3b. Client reviews and runs it (on the target server, as root):**

```bash
sh onboard.sh install     # create account, key, helpers, sudo allowlist
sh onboard.sh revoke      # remove all access again
```

`install` does exactly this, and nothing else:
1. Creates user `infrashield` with a locked password (key login only).
2. Authorises your public key with port/X11/agent forwarding and PTY disabled (and `from=` if you gave `--source`).
3. Installs six fixed root-owned helpers in `/usr/local/libexec/infrashield/`: `sshd-config`, `empty-passwords`, `run-lynis`, `run-trivy`, `nginx-config` (`nginx -T`) and `haproxy-config` (prints `/etc/haproxy/haproxy.cfg` and `conf.d/*.cfg`).
4. Adds `/etc/sudoers.d/infrashield` allowing sudo for **only those six helpers, with no arguments**. It is checked with `visudo -cf` before installing.
5. Prints the server's SSH host key fingerprints. **Ask the client to send these to you** (use a channel other than the SSH connection itself).

It does not change `sshd_config`, open ports, or install scanners.

**3c. Kubernetes (optional):** `uv run infrashield onboard k8s --out infrashield-rbac.yaml`, then the cluster admin reviews and runs `kubectl apply -f infrashield-rbac.yaml`. It is read-only and excludes Secrets and `pods/exec`.

## 4. Import the inventory (operator machine)

Supported: YAML/JSON, CSV, and loosely structured TXT. (XLSX is not yet supported.)

`servers.yaml`:
```yaml
assets:
  - id: web-prod-01
    name: Production Web Server
    host: 10.10.10.11
    port: 22
    username: infrashield
    auth: key                 # key | cert | agent
    key_path: .infrashield/keys/id_ed25519
    environment: production
    groups: [web, production]
```
For `auth: cert` also set `cert_path`. For `auth: agent`, no key file is needed.

```bash
uv run infrashield inventory import --file servers.yaml
uv run infrashield inventory list
```

Rules of import:
- **Password authentication is rejected.** A record asking for it is refused with a message, and password columns/values are never stored.
- Hosts starting with `-` or containing spaces are rejected (blocks SSH option injection).
- Duplicate ids are skipped with a warning. Re-importing keeps already pinned host keys.
- Exit code 1 if any record was rejected.

CSV headers are mapped flexibly (`IP`, `Address`, `User`, `SSH Port`, `Auth`, `Group`, ...). TXT blocks look like:
```
Database Server
Host: db.internal.example
User: infrashield
SSH Port: 2222
Authentication: SSH Key
```

## 5. Pin host keys (operator machine, once per server)

InfraShield never auto-accepts a host key.

```bash
uv run infrashield trust web-prod-01 --fingerprint SHA256:AbC...   # fingerprint the client sent you
# or interactively: uv run infrashield trust web-prod-01
```

It fetches the key the server offers, compares it with the fingerprint you were given, and pins it only on a match. If a server's key later changes, connections fail until you re-verify and run `trust` again (a warning is shown).

## 6. Check connectivity

```bash
uv run infrashield inventory validate            # all assets
uv run infrashield inventory validate --group web
```
Exit code 0 if all connect, 2 otherwise. Unpinned hosts fail with "host key not pinned".

## 7. Scan

```bash
uv run infrashield scan --group production
uv run infrashield scan --group production --tools lynis,trivy
```

- Read-only; up to 10 hosts at a time; bounded timeouts.
- `--tools lynis,trivy` runs those tools **only if already installed** on the host (InfraShield never installs anything). Missing tools show as a "coverage unavailable" finding. Trivy needs its vulnerability database on the host (or an internal mirror).
- Exit codes: `0` clean, `1` failed checks found, `2` incomplete (unreachable host or check errors).
- Unreachable hosts and failed collections are recorded as unknown, never as compliant.

```bash
uv run infrashield findings --scan 1                 # FAIL findings, worst first
uv run infrashield findings --scan 1 --status ERROR  # or NOT_TESTED, PASS, ...
uv run infrashield rules                             # list all 124 rules
```

## 8. Report

```bash
uv run infrashield report --scan 1 --out report.html
```
One self-contained HTML file (works offline, dark-mode aware): executive summary, coverage, severity bars, priority findings, unreachable hosts, per-host details with redacted evidence, and scope/limitations. All scanner data is HTML-escaped. Not yet available: PDF, CSV, SARIF.

## 9. Compare two scans

```bash
uv run infrashield scans                                  # list scan ids
uv run infrashield compare --from 1 --to 2 [--json diff.json]
```
Shows what is **new**, **resolved**, **persistent**, **unknown** and where **coverage was lost**. A finding is only "resolved" with proof: a PASS in the second scan, or (for Lynis/Trivy findings) the same tool demonstrably ran and no longer reports it. Errors, untested rules, missing tools and unreachable hosts are reported as *unknown*, never as fixed. Only hosts reachable in both scans are compared; the rest are listed as "not compared". Exit codes: `0` nothing new, `1` new failures, `2` comparison incomplete (unknown or lost coverage, nothing new). Findings are matched on asset + rule + component, so a package upgrade that changes a CVE's package version shows as unknown for the old entry. Scans made before this feature don't record which tools ran, so adapter findings from them compare as unknown.

## Typical first run, end to end

```bash
uv run infrashield keygen
uv run infrashield onboard script --pubkey .infrashield/keys/id_ed25519.pub --source <your-ip> --out onboard.sh
# send onboard.sh to the client; they run: sh onboard.sh install, and send you the fingerprints
uv run infrashield inventory import --file servers.yaml
uv run infrashield trust web-prod-01 --fingerprint SHA256:...
uv run infrashield inventory validate
uv run infrashield scan --group production --tools lynis,trivy
uv run infrashield report --scan 1 --out report.html
```

## What it checks (124 rules)

SSH daemon settings and crypto, network sysctl hardening, exposed risky ports, kernel hardening, file permissions (shadow, sudoers, SSH host keys, cron, Docker socket), world-writable/unowned/unexpected-SUID files, account hygiene (UID 0, empty/duplicate/legacy entries, login.defs, PAM quality and lockout), services (time sync, auditd, firewall, logging, AppArmor/SELinux, auto-updates), mount options, pending security updates, reboot pending, and OS end-of-support.

**NGINX (12 rules) and HAProxy (11 rules)** run only on hosts where the service is detected (`nginx` / `haproxy` found on the host); on other hosts they show as not applicable and are hidden from the report's host tables and left out of the coverage percentage. NGINX checks read the effective config (`nginx -T`): version disclosure, deprecated TLS protocols, directory listing, HSTS and security headers, rate/connection limits, worker user, keep-alive, session tickets, config file permissions. HAProxy checks read `haproxy.cfg`: chroot, non-root user, minimum TLS version, unauthenticated or default-credential stats page, logging, timeouts, maxconn, HSTS, DH parameter size, file permissions, HTTP-to-HTTPS redirect. Limits: header rules look for the directive anywhere in the config and do not model NGINX `add_header` inheritance or per-frontend HAProxy scoping; HAProxy is read from the default path only; TLS cipher and certificate checks are left to testssl.sh (not integrated yet). Re-run `onboard script` and have clients re-run `onboard.sh install` to get the two new helpers; without them these rules report `ERROR`, not a pass.

Rule results: `PASS`, `FAIL`, `ERROR` (collection failed), `NOT_APPLICABLE`, `NOT_TESTED` (no evidence). Anything not `PASS` or `FAIL` is unknown, not compliant.

Rules live in `src/infrashield/policies/*.yml`. Most new rules need only YAML using the generic checks in `engine.py`. **YAML gotcha:** quote `"no"`/`"yes"` values (YAML reads bare `no` as false).

Known noise: IP forwarding and kubelet/etcd port rules fire on legitimate Kubernetes nodes; the SUID allowlist, `/tmp` mount and PAM rules can need tuning; the OS end-of-support table (PKG-010) is maintained by hand and ignores paid extended support. Review it quarterly.

## Security notes

- Passwordless only: no password is ever accepted, stored or logged.
- Evidence is redacted (keys, password-like values, hashes) before it is stored.
- Commands run on targets are fixed strings; nothing from the inventory is interpolated into them.
- Keep `.infrashield/` private (it is git-ignored): it holds the private key and scan data.
- Only assess systems you are authorised to assess. This is a configuration assessment, not a penetration test or compliance certification.

## Not built yet

Hardening/remediation engine, Kubernetes assessment, web dashboard, XLSX import, PDF/CSV/SARIF export, scheduling. See `InfraShield_Master_Architecture_and_Development_Plan.md` for the full design.

## Project layout

```
src/infrashield/
  cli.py            commands            inventory.py   import/parsing
  connectivity.py   SSH + host pinning  collectors.py  read-only fact commands
  engine.py         rule engine         policies/      YAML rules
  adapters.py       Lynis, Trivy        scan.py        scan runner
  report.py + templates/   HTML report  onboarding.py  client script + k8s RBAC
  store.py          SQLite              redact.py      secret redaction
  compare.py        scan comparison
tests/              54 tests
```
