"""kube-bench release lookup for the 'Check for updates' button (Scan tools page).

Runs on the dashboard machine: asks the GitHub API for the newest kube-bench release, reads its published
checksums, downloads the linux/amd64 archive once to verify that checksum and to list the CIS benchmarks it
contains. Servers then download the same official archive themselves and check it against these checksums.
"""
from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
import urllib.request

REPO = "aquasecurity/kube-bench"
API = f"https://api.github.com/repos/{REPO}/releases/latest"
_VER = re.compile(r"^v?(\d+\.\d+\.\d+)$")


def fetch(url: str, limit: int = 64_000_000) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "infrashield", "Accept": "application/octet-stream, application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:              # noqa: S310 - fixed https URLs only
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"download too large: {url}")
    return data


def latest_release(get=fetch, log=None) -> dict:
    say = (log.line if log else (lambda _m: None))
    rel = json.loads(get(API))
    m = _VER.match(str(rel.get("tag_name", "")))
    if not m:
        raise ValueError(f"unexpected kube-bench release tag {rel.get('tag_name')!r}")
    ver = m.group(1)
    base = f"https://github.com/{REPO}/releases/download/v{ver}/"
    sums = get(base + f"kube-bench_{ver}_checksums.txt").decode()
    sha = {}
    for arch in ("amd64", "arm64"):
        name = f"kube-bench_{ver}_linux_{arch}.tar.gz"
        hit = next((ln.split()[0] for ln in sums.splitlines() if ln.strip().endswith(name)), "")
        if not re.fullmatch(r"[0-9a-f]{64}", hit):
            raise ValueError(f"no checksum for {name} in the release")
        sha[arch] = hit
    say(f"kube-bench {ver} (published {str(rel.get('published_at', ''))[:10]}); verifying the linux/amd64 archive ...")
    blob = get(base + f"kube-bench_{ver}_linux_amd64.tar.gz")
    if hashlib.sha256(blob).hexdigest() != sha["amd64"]:
        raise ValueError("checksum mismatch for the downloaded kube-bench archive: not used")
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
        benches = sorted({n.split("/")[1] for n in tf.getnames() if n.startswith("cfg/") and n.count("/") >= 2})
    say(f"checksum OK; {len(benches)} CIS benchmark sets in this release")
    return {"version": ver, "sha256": sha, "benchmarks": benches, "published": str(rel.get("published_at", ""))[:10],
            "url": f"https://github.com/{REPO}/releases/tag/v{ver}"}
