# Aether v2.5.x, Decoy222 Zero-Copy, Upload Stall Probe & Iran Routing Audit (2026-12-28)

## Scope & Context

Audit and updates targeting December 2026 Iran firewall conditions:

- MCI IPv4 whitelist, IP/SNI pairing, and upload packet-count throttling
- Irancell upload throttling and `masque-h2` Chrome fingerprint sensitivity
- Blocked `www.cloudflare.com` SNI on IPv4 `masque-h2`
- UDP ~15-packet drop on `masque-h3`

## Phase 1: Aether Core Lock & Options

### Findings in the Repository

- `internal/aether/desktop-cores.json` is already pinned to `patterniha/Aether v2.5.2` (distinct from `CluvexStudio/Aether v2.5.0`, which is the upstream reference release). We intentionally did **not** downgrade the desktop lock.
- `internal/aether/android-cores.json` remains on `v2.4.0` for standalone preparation; CI rebuilds `v2.5.2` from commit `3834cfa5d74a01fee14f8bbd1c301f1663073e30` with 16 KB ELF alignment (see `docs/UPSTREAM.md`).
- `internal/aether/native_options.go`, `cmd/ktest/menu_aether.go`, `AetherQuickEditor.kt`, and `AetherTlsPanel.kt` already expose `--handshake-via`, `--nat64`, `--opener`, and comma-separated multi-SNI `--masque-sni`.

### Changes Made

- **`internal/aether/transport_validation.go`** (+ unit tests in `transport_validation_test.go`):
  - `ParseHandshakeVia(spec)` supporting both two-letter country codes (`DE`, etc.) and `socks5://host:port` / `http://host:port` proxy URLs (matching upstream Aether v2.5.0 `--handshake-via <CC|url>`).
  - `ValidateHandshakeViaForProfile(p, spec)` enforcing `masque-h3` only (QUIC Connection Migration).
  - `ValidateNAT64ForProfile(p, spec)` enforcing `gool-h2` / `gool-h3` and allowed country codes (`NL`, `GB`, `FI`, `US`, `off`, `auto`).
  - `ParseMultiSNI(spec)` validating comma-separated multi-SNI lists (up to 12 domains).
- **`internal/tlsshape/options.go`**:
  - Replaced `DefaultSNI = "www.cloudflare.com"` with `"chatgpt.com"`.
  - Reordered `SNICandidates` to lead with whitelisted IPv4 defaults (`chatgpt.com`, `www.chess.com`, `cloudflareinsights.com`, `chess.com`, `static.cloudflareinsights.com`), keeping `www.cloudflare.com` in `DiagnosticSNIs` for diagnosis.
  - Added `DefaultIPv4MasqueH2Fingerprint = Firefox` and `PreferredFingerprint(method, ipv6)` so callers can avoid assuming Chrome works on Irancell IPv4 `masque-h2` while leaving IPv6 unconstrained.
- **`android/app/src/main/java/com/nishef/ktest/AetherTlsPanel.kt`**:
  - Updated the SNI field supporting example to `chatgpt.com,www.chess.com,cloudflareinsights.com`.

## Phase 2: Non-Root `MSG_ZEROCOPY` SNI Spoofing (`Decoy222` Strategy)

### Changes Made

- **`internal/packetdesync/zerocopy_common.go`**:
  - `ParseKernelVersion` and `KernelSupportsZeroCopy` gating on Linux/Android kernel >= 4.19.
  - `BuildDecoyClientHello(real, decoySNI)` constructing a valid TLS ClientHello with `decoySNI` (default `chatgpt.com`) and exact byte-for-byte length equality via TLS `padding` extension (`0x0015`) and `session_id` length adjustment for 1–3 byte remainders.
  - `ExtractClientHelloSNI` helper for verification.
  - `DialModeZeroCopy` (`zerocopy`), `DialModeOOB0` (`oob.0` for IPv6 blacklist firewalls), and `DefaultIrancellFFProfile()` (`tlshello-0-len` + `semi-python` + `unsafe`).
- **`internal/packetdesync/zerocopy_linux.go`** (`//go:build linux`):
  - `ZeroCopySupported()` reading `/proc/sys/kernel/osrelease`.
  - `SendZeroCopyDecoy(conn, real, cfg)` enabling `SO_ZEROCOPY`, setting short TTL (`IP_TTL` / `IPV6_UNICAST_HOPS`, default 5), sending decoy with `MSG_ZEROCOPY`, restoring original TTL immediately, sleeping `OverwriteDelay` (default 12 ms), overwriting the pinned buffer in-place with the real ClientHello, and asynchronously draining `MSG_ERRQUEUE` while keeping the buffer alive via `runtime.KeepAlive`.
  - `SendOOBSplit(conn, real)` helper for `oob.0`.
- **`internal/packetdesync/zerocopy_other.go`** (`//go:build !linux`):
  - Clean `ErrZeroCopyUnsupported` fallback stubs.
- **`internal/packetdesync/zerocopy_test.go`**:
  - Unit tests covering kernel version parsing/gating, exact-length decoy construction across all mod-4 remainders and session ID lengths (0, 16, 32), error paths, and defaults.

## Phase 3: Upload Stall Probe (Anti Packet-Count Throttling)

### Changes Made

- **`internal/egresscheck/upload_probe.go`**:
  - `ProbeUpload` streaming incompressible `crypto/rand` chunks (default 64 KiB) to `https://speed.cloudflare.com/__up` (configurable) with `QuickUploadProbeSize = 2 MiB` and `FullUploadProbeSize = 12 MiB` (opt-in diagnostic).
  - Tight per-chunk stall watchdog (`DefaultUploadStallTimeout = 3s`) classifying halted connections as `UploadStalled` well before total timeout.
  - `UploadHealthScore` helper mapping `healthy` (+100), `stalled` (-100), and `failed` (-25) for route scoring / diagnostics.
- **`internal/egresscheck/upload_probe_test.go`**:
  - `httptest.Server` tests for (a) healthy sustained upload, (b) mid-stream upload stall failing fast with `UploadStalled`, and (c) HTTP 500 error.

## Phase 4: Iran Routing / Split-Preset Hygiene

### Findings

- Zero references to unmaintained `Chocolate4U` geo repositories exist in the repository (`internal/splitpreset/update.go` uses `bootmortis/iran-hosted-domains` with SHA-256 verification, and `internal/xraycfg/` contains no hardcoded `Chocolate4U` URLs).
- External/manual Xray `geoip.dat` / `geosite.dat` updates should use the actively maintained fork `FDeghy/Iran-v2ray-rules` instead of `Chocolate4U`.

## Manual Verification Follow-Ups

- Android unit tests (`./gradlew testDebugUnitTest` in `android/`) require an environment with the Android SDK and Gradle cache.
- Standalone `internal/aether/android-cores.json` remains pinned to `v2.4.0` until durable 16 KB page-aligned rebuilt Android release assets for `v2.5.x` are published and verified with `android/scripts/update-aether-release.py`.
- Live validation on MCI and Irancell networks is recommended for `MSG_ZEROCOPY` decoy TTL/overwrite delay tuning and `ProbeUpload` thresholds.
