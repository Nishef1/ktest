#!/usr/bin/env python3
"""Verify the shipped Psiphon build provenance; optionally compile a pinned candidate.

This audit never modifies native-core manifests, packages an APK, or publishes a release.
Run with Go, Git and network access. --archive permits an already downloaded archive.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
FORK = "https://github.com/CluvexStudio/psiphon-tunnel-core.git"
BUILD_SCRIPT_PIN = "83aa73b9b982e7421e00117f5b0c5aceb5dda452"
CANDIDATE = "2956a96b56fe09b99e72a8eb4bed3e79d29e3543"
ABI = "arm64-v8a"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(*args, cwd=None, env=None):
    return subprocess.check_output(args, cwd=cwd, env=env, text=True).strip()


def build_info(path):
    info = run("go", "version", "-m", str(path))
    print(info)
    for line in info.splitlines():
        fields = line.strip().split(None, 1)
        if len(fields) == 2 and fields[0] == "build" and fields[1].startswith("vcs.revision="):
            return fields[1].split("=", 1)[1]
    raise RuntimeError("binary has no embedded VCS revision; its source cannot be confirmed")


def audit_archive(work, archive_override):
    manifest = json.loads((ROOT / "internal/aether/android-cores.json").read_text())
    abi = manifest["abis"][ABI]
    item = next(f for f in abi["files"] if f["name"] == "libpsiphon-tunnel-core.so")
    if archive_override:
        archive = archive_override.resolve()
    else:
        archive = work / "aether.tar.gz"
        repository = manifest.get("asset_repository", manifest["repository"])
        tag = manifest.get("asset_tag", manifest["version"])
        url = f"{repository}/releases/download/{tag}/{abi['archive']}"
        with urllib.request.urlopen(url, timeout=90) as response, archive.open("wb") as output:
            shutil.copyfileobj(response, output)
    if sha256(archive) != abi["sha256"]:
        raise RuntimeError("Aether archive hash does not match the Android lock")
    target = work / item["name"]
    with tarfile.open(archive, "r:gz") as bundle:
        suffix = "/" + item["source"]
        matches = [
            m for m in bundle.getmembers()
            if m.name == item["source"] or m.name.endswith(suffix)
        ]
        if len(matches) != 1 or not matches[0].isfile() or matches[0].size > 128 * 1024 * 1024:
            raise RuntimeError("unexpected Psiphon payload inventory")
        with bundle.extractfile(matches[0]) as source, target.open("wb") as output:
            shutil.copyfileobj(source, output)
    if sha256(target) != item["sha256"]:
        raise RuntimeError("Psiphon payload hash does not match the Android lock")
    revision = build_info(target)
    print(f"Locked artifact: {sha256(target)}")
    print(f"Observed source revision: {revision}")
    if revision != BUILD_SCRIPT_PIN:
        raise RuntimeError("shipped revision differs from Aether's build-script pin; review provenance before updating")
    print("Shipped binary provenance matches the Aether build-script pin.")


def compile_candidate(work):
    source = work / "candidate"
    subprocess.run(["git", "init", "-q", str(source)], check=True)
    subprocess.run(["git", "fetch", "--depth=1", FORK, CANDIDATE], cwd=source, check=True)
    subprocess.run(["git", "checkout", "--detach", "FETCH_HEAD"], cwd=source, check=True)
    if run("git", "rev-parse", "HEAD", cwd=source) != CANDIDATE:
        raise RuntimeError("candidate checkout is not the pinned commit")
    binary = work / "candidate-arm64"
    env = dict(os.environ, GOOS="linux", GOARCH="arm64", CGO_ENABLED="0", GOFLAGS="-mod=vendor")
    env.pop("GOARM", None)
    subprocess.run(
        ["go", "build", "-trimpath", "-ldflags", "-s -w", "-o", str(binary), "./ConsoleClient"],
        cwd=source, env=env, check=True,
    )
    if build_info(binary) != CANDIDATE:
        raise RuntimeError("candidate binary revision mismatch")
    print(f"Candidate ARM64 SHA-256: {sha256(binary)}")
    print("Candidate compiled; on-device chain compatibility remains a separate release gate.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--candidate", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ktest-psiphon-audit-") as directory:
        work = Path(directory)
        audit_archive(work, args.archive)
        if args.candidate:
            compile_candidate(work)


if __name__ == "__main__":
    main()
