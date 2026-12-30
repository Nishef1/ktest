# Packaging the Lantern core

No workflow or script in this repository builds or downloads a Lantern core, so
released APKs and Windows bundles do not contain one. The app says so on the
Connect screen. This page lists what a binary must satisfy before it can be
added.

## Location

| Platform | File |
| --- | --- |
| Android | `android/app/src/main/jniLibs/arm64-v8a/liblantern.so` |
| Windows | `lantern.exe` in the directory passed as the library directory |

Android extracts it to `nativeLibraryDir` (`useLegacyPackaging = true`) and runs
it from there. Never copy it into writable app storage.

## Binary contract

- A position-independent **executable** for the ABI, not a shared library; only
  the name ends in `.so`.
- Every `PT_LOAD` segment aligned to at least 16384 bytes on arm64.
- Accepts `--data`, `--device-id`, `--locale`, `--timezone`, `--log-level`,
  `--socks host:port`, `--wait 95s`, and optionally
  `--country CC --fallback-auto`.
- `--fetch-only` writes `config.json` into `--data` and exits.
- Serves SOCKS5 on the `--socks` address once connected.
- Reports a failed country as a line starting `@nd COUNTRY` that contains
  `failed=`.

`internal/lantern/runner_test.go` exercises the process side of this contract
with a fake core.

## Adding it in CI

In `.github/workflows/android-build.yml` (not the Aether 16 KB workflow), before
the Gradle step:

1. Fetch or build the core from a source pinned by commit and SHA-256, with its
   license copied into `android/app/src/main/assets/third_party/lantern/`.
2. Check the ELF contract with `check_elf` from
   `android/scripts/prepare-native-cores.py` (machine 183, 64 bits, minimum load
   alignment 16384).
3. Place it at the path above and add `**/liblantern.so` to
   `jniLibs.keepDebugSymbols` in `android/app/build.gradle.kts`, so Gradle does
   not rewrite the pinned bytes.

Choosing the upstream source and license is an open decision.
