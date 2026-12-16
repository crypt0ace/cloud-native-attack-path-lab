#!/usr/bin/env python3
"""Fetch only pinned, checksum-verified Jenkins plugins and scanner binaries."""
import base64
import hashlib
import json
from pathlib import Path
import tarfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / ".state/ci/downloads"


def fetch(url, destination, digest):
    if destination.exists() and hashlib.sha256(destination.read_bytes()).hexdigest() == digest:
        return
    request = urllib.request.Request(url, headers={"User-Agent": "cloud-native-local-lab"})
    with urllib.request.urlopen(request, timeout=180) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != digest:
        raise RuntimeError(f"Checksum mismatch: {destination.name}")
    destination.write_bytes(data)


def main():
    DEST.mkdir(parents=True, exist_ok=True)
    plugins = json.loads((ROOT / "infra/jenkins/plugins.lock.json").read_text())
    folder = DEST / "plugins"
    folder.mkdir(exist_ok=True)
    def plugin(item):
        name, data = item
        fetch(data["url"], folder / f"{name}.jpi", base64.b64decode(data["sha256"]).hex())
        print(f"Verified Jenkins plugin {name}:{data['version']}", flush=True)
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(plugin, plugins.items()))
    for name, repo, version, archive, checksum in [
        ("trivy", "aquasecurity/trivy", "v0.77.0", "trivy_0.77.0_Linux-64bit.tar.gz", "trivy_0.77.0_checksums.txt"),
        ("gitleaks", "gitleaks/gitleaks", "v8.30.1", "gitleaks_8.30.1_linux_x64.tar.gz", "gitleaks_8.30.1_checksums.txt"),
    ]:
        url = f"https://github.com/{repo}/releases/download/{version}/"
        sums = urllib.request.urlopen(url + checksum, timeout=60).read().decode()
        digest = next(line.split()[0] for line in sums.splitlines() if line.split()[-1].lstrip("*") == archive)
        fetch(url + archive, DEST / archive, digest)
        with tarfile.open(DEST / archive) as package:
            data = package.extractfile(name).read()
        (DEST / name).write_bytes(data)
        (DEST / name).chmod(0o755)
        (DEST / f"{name}.sha256").write_text(digest + "\n")
        print(f"Verified {name} {version}", flush=True)


if __name__ == "__main__":
    main()
