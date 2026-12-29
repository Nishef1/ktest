#!/usr/bin/env python3
"""Prepare a reviewed Aether Android version bump without bypassing artifact pins.

Fetches *all* advertised Android ABIs and derives archive + per-executable
SHA-256 from the exact release. It never alters an existing installation,
APK, certificate, WARP identity or another core. Without --write, prints
a prospective lock only. Every change is reviewable as a normal git diff.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
LOCK = ROOT / "internal/aether/android-cores.json"
DESKTOP_LOCK = ROOT / "internal/aether/desktop-cores.json"
REPO = "https://github.com/patterniha/Aether"
ASSET_TO_ABI = {
    "arm64-v8a": "aether-android-arm64.tar.gz",
    "armeabi-v7a": "aether-android-armv7.tar.gz",
    "x86_64": "aether-android-x86_64.tar.gz",
}
DESKTOP_ASSETS = {
    "windows/amd64": "aether-windows-x86_64.zip",
    "linux/amd64": "aether-linux-x86_64.tar.gz",
    "linux/arm64": "aether-linux-arm64.tar.gz",
    "darwin/amd64": "aether-macos-x86_64.tar.gz",
    "darwin/arm64": "aether-macos-arm64.tar.gz",
}
MAX_ARCHIVE = 200 << 20
MAX_FILE = 100 << 20


def request(url):
    req = urllib.request.Request(url, headers={
        "User-Agent": "ktest-aether-pin-updater",
        "Accept": "application/vnd.github+json",
    })
    return urllib.request.urlopen(req, timeout=90)


def fetch_release(version):
    with request("https://api.github.com/repos/patterniha/Aether/releases/tags/" + version) as r:
        release = json.load(r)
    if release.get("tag_name") != version or release.get("draft") or release.get("prerelease"):
        raise ValueError("requested release tag missing or not a stable publication")
    assets = {item["name"]: item for item in release["assets"]}
    return assets


def get_archive(asset):
    # GitHub asset digests independently pin the staged release payload.
    digest = asset.get("digest", "")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("GitHub release asset lacks a validated SHA-256")
    with request(asset["browser_download_url"]) as r:
        with tempfile.SpooledTemporaryFile(max_size=MAX_ARCHIVE) as staging:
            total = 0
            while chunk := r.read(1 << 20):
                total += len(chunk)
                if total > MAX_ARCHIVE:
                    raise ValueError("archive exceeds size limit")
                staging.write(chunk)
            staging.seek(0)
            data = staging.read()
    archive_sha = hashlib.sha256(data).hexdigest()
    if archive_sha != digest.split(":", 1)[1]:
        raise ValueError("release asset SHA-256 differs from downloaded archive")
    return data, archive_sha


def check_binary_headers(data, abi):
    # Reuse exactly the same Android ELF validation as the APK packager.
    spec = importlib.util.spec_from_file_location(
        "ktest_native_prepare", ROOT / "android/scripts/prepare-native-cores.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.check_elf(data, abi)


def update_manifest(version, local_archives=None, source_commit=None):
    current = json.loads(LOCK.read_text(encoding="utf-8"))
    if current.get("repository") != REPO:
        raise ValueError("unexpected existing native source")
    assets = fetch_release(version) if local_archives is None else {}
    updated = json.loads(json.dumps(current))
    updated["version"] = version
    for key in ("asset_repository", "asset_tag", "source_commit"):
        updated.pop(key, None)
    if local_archives is not None:
        if not re.fullmatch(r"[0-9a-f]{40}", source_commit or ""):
            raise ValueError("local archives require the exact upstream source commit")
        updated["asset_repository"] = "https://github.com/Nishef1/ktest"
        updated["asset_tag"] = "aether-android-" + version + "-16k"
        updated["source_commit"] = source_commit
    for abi_name, asset_name in ASSET_TO_ABI.items():
        if abi_name not in updated["abis"] or (local_archives is None and asset_name not in assets):
            raise ValueError(f"missing stable ABI/asset: {abi_name} ({asset_name})")
        entry = updated["abis"][abi_name]
        if entry["archive"] != asset_name:
            raise ValueError(f"archive filename mismatch for {abi_name}")
        if local_archives is None:
            payload, sha = get_archive(assets[asset_name])
        else:
            path = local_archives / asset_name
            if not path.is_file() or not 0 < path.stat().st_size <= MAX_ARCHIVE:
                raise ValueError("missing or oversized rebuilt archive: " + asset_name)
            payload = path.read_bytes()
            sha = hashlib.sha256(payload).hexdigest()
            if entry["bits"] == 64:
                entry["min_load_alignment"] = 16384
        entry["sha256"] = sha
        expected = {item["source"]: item for item in entry["files"]}
        seen = set()
        with tempfile.TemporaryFile() as temp:
            temp.write(payload)
            temp.seek(0)
            with tarfile.open(fileobj=temp, mode="r:gz") as package:
                for member in package:
                    name = member.name.removeprefix("./")
                    if name not in expected:
                        continue
                    if name in seen or not member.isfile() or member.size > MAX_FILE:
                        raise ValueError("duplicate/non-regular/oversized Aether native member")
                    stream = package.extractfile(member)
                    if stream is None:
                        raise ValueError("unreadable Aether native member")
                    data = stream.read()
                    try:
                        check_binary_headers(data, entry)
                    except ValueError as exc:
                        raise ValueError(f"{abi_name}: {name}: {exc}") from exc
                    expected[name]["sha256"] = hashlib.sha256(data).hexdigest()
                    seen.add(name)
        if seen != set(expected):
            raise ValueError("incomplete Aether archive for " + abi_name)
        print(f"{abi_name}: verified archive {sha}; {len(seen)} executable hashes")
    return updated


def update_desktop_manifest(version):
    current = json.loads(DESKTOP_LOCK.read_text(encoding="utf-8"))
    if current.get("repository") != REPO or set(current.get("archives", {})) != set(DESKTOP_ASSETS):
        raise ValueError("unexpected desktop manifest platform inventory")
    assets = fetch_release(version)
    result = json.loads(json.dumps(current))
    result["version"] = version
    for platform, filename in DESKTOP_ASSETS.items():
        asset = assets.get(filename)
        if not asset:
            raise ValueError(f"missing desktop asset {filename}")
        asset_sha = asset.get("digest", "")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", asset_sha):
            raise ValueError("desktop asset missing source SHA-256 digest")
        entry = result["archives"][platform]
        if entry["file"] != filename:
            raise ValueError("desktop archive filename unexpectedly changed")
        entry["sha256"] = asset_sha.partition(":")[2]
    return result


def atomic_write(path, contents):
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as tmp:
        tmp.write(contents)
        tmp_name = tmp.name
    os.replace(tmp_name, path)


def version_tuple(version):
    return tuple(int(part) for part in version.lstrip("v").split("."))


def refuse_downgrade(version, android_only, desktop_only=False):
    """Never move a lock backwards (e.g. --version v2.5.0 would downgrade
    the desktop lock while upgrading Android)."""
    locks = []
    if not desktop_only:
        locks.append(("Android", LOCK))
    if not android_only:
        locks.append(("desktop", DESKTOP_LOCK))
    for label, path in locks:
        current = json.loads(path.read_text(encoding="utf-8")).get("version", "")
        if version_tuple(version) < version_tuple(current):
            raise ValueError(
                f"refusing to downgrade {label} lock {current} -> {version}; "
                "use --android-only or a version at least as new as both locks"
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--write", action="store_true", help="atomically publish the complete reviewed lock")
    parser.add_argument("--local-archives", type=Path)
    parser.add_argument("--source-commit")
    parser.add_argument("--android-only", action="store_true")
    parser.add_argument("--desktop-only", action="store_true",
                        help="update only the desktop lock (e.g. while Android "
                             "release assets fail 16 KB alignment)")
    args = parser.parse_args()
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", args.version):
        raise ValueError("expected an explicit stable semver tag")
    if args.local_archives and not args.android_only:
        raise ValueError("local rebuilds must be Android-only")
    if args.android_only and args.desktop_only:
        raise ValueError("--android-only and --desktop-only are mutually exclusive")
    refuse_downgrade(args.version, args.android_only, args.desktop_only)
    result = None
    if not args.desktop_only:
        updated = update_manifest(args.version, args.local_archives, args.source_commit)
        result = json.dumps(updated, indent=2) + "\n"
    desktop_text = None if args.android_only else json.dumps(update_desktop_manifest(args.version), indent=2) + "\n"
    if not args.write:
        if result is not None:
            print(result)
        if desktop_text is not None:
            print(desktop_text)
        print("Dry run: no files changed; pass --write only after reviewing provenance.")
        return
    # The version contract is enforced by Go tests. An interrupted update
    # produces a visible manifest diff but never replaces an installed core.
    if result is not None:
        atomic_write(LOCK, result)
    if desktop_text is not None:
        atomic_write(DESKTOP_LOCK, desktop_text)
    print("Wrote reviewed locks:", [str(p) for p in (LOCK, DESKTOP_LOCK) if p == LOCK and result or p == DESKTOP_LOCK and desktop_text])


if __name__ == "__main__":
    main()
