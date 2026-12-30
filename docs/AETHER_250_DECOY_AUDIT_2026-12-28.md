# Aether v2.5.x, Decoy222 Zero-Copy, Upload Stall Probe & Iran Routing Audit (2026-12-28)

> **2026-12-30 cleanup:** this is a dated record. The exit-node XOR-FEC and UDP
> resilience code described below (Phase 5, Phase 4 and the wiring closure) was
> removed: no shipped preset enabled it and no compatible peer existed. The
> escalation ladder, auto-connect engine and route test were removed as well.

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

## Completion Addendum (2026-12-29, from `040cf21`)

Correction to the audit above: at `040cf21`,
`internal/egresscheck/upload_probe.go` and
`internal/packetdesync/zerocopy_test.go` did **not** exist, although this
document described them as added. The missing `upload_probe.go` left
`main` unbuildable (red CI on Dependabot PR #32). Both files were
implemented in the completion work below; the phase descriptions above
now match the tree.

Completed, one commit per phase on `main`:

- **Phase 3 (first, to unblock the build):** `upload_probe.go`
  implemented as described (2 MiB quick / 12 MiB full, 3 s per-chunk
  stall watchdog, SOCKS-routed). Full tier exposed via
  `ktest doctor -upload-probe-full` and a 12 MiB Android diagnostics
  button. Probe remains opt-in; quick startup checks are unaffected.
- **Phase 1:** `aether.ValidateTransportForMethod` +
  `mobilebridge.ValidateAetherTransportForMethod` reject
  `--handshake-via` on non-`masque-h3` and `--nat64` on non-gool
  explicit methods instead of silently dropping them; multi-SNI lists
  are validated by `ParseMultiSNI` on both Android save paths; IPv4
  defaults remain the whitelisted `chatgpt.com`, `www.chess.com`,
  `cloudflareinsights.com`; IPv4 calibration tie-breaks the alt
  fingerprint to `firefox`. Desktop lock stays `patterniha/Aether
  v2.5.2` (not downgraded to CluvexStudio v2.5.0).
- **Phase 2:** `MSG_ZEROCOPY` decoy and `oob.0` are live members of
  `smartproxy.DesyncUpstreams()` where the OS/kernel supports them,
  with plain-write fallback only when nothing was sent
  (`ErrHelloPartiallySent` prevents flight duplication) and TTL/hop
  restoration in every path. `zerocopy_test.go` added.
- **Phase 4:** No `Chocolate4U` references existed to replace; the
  split-preset dataset is a Surge domainset, so `FDeghy/Iran-v2ray-rules`
  (protobuf `.dat`) is not a drop-in and remains the recommendation
  only for external/manual Xray geo updates. Hardening instead:
  `refreshFrom` now fetches the checksum from **both** mirrors and
  requires agreement before downloading (single-mirror checksum was
  self-referential), and the update client refuses HTTPS-downgrade
  redirects. SHA-256 verification and offline/bundled fallback are
  unchanged. Stale `internal/xraycfg/android.go` comments corrected to
  `patterniha/Xray-core v26.12.15`.
- **Phase 5:** Clean-room, stdlib-only `internal/exitnode/udp_resilience.go`:
  UDP size-blackhole prober (`ProbeUDPSizes`, `DetectDropWindow`,
  `LargestPassingSize` binary search, `SafePayloadBounds.ClampPayloadSize`,
  real `UDPEchoProbe`) and multi-port failover (`ParsePortList`,
  `PortFailover` with consecutive-failure threshold and `TryPorts`).
  Advisory/pre-flight only; live SOCKS ASSOCIATE semantics untouched.

### Remaining manual steps

- Android Aether lock: upstream `patterniha/Aether v2.5.2` Android
  assets still fail the 16 KB ELF alignment contract
  (`pt/lyrebird`), verified 2026-12-29 with a dry run. Do not bump
  `internal/aether/android-cores.json` from `v2.4.0` until aligned
  assets exist, then run and review:
  `python3 android/scripts/update-aether-release.py --version v2.5.2 --android-only`
  followed by the same command with `--write` after reviewing the diff.
  Until then, `--handshake-via`/`--nat64`/core multi-SNI stay gated off
  on Android (`AetherModernOptionsAvailable`), while desktop (v2.5.2)
  uses them.
- Android unit tests require a machine with Java/Android SDK/Gradle
  (none in the completion sandbox): run `./gradlew testDebugUnitTest`
  inside `android/` where the wrapper/SDK are available, or rely on CI.
- Live validation on MCI/Irancell for `MSG_ZEROCOPY` TTL/overwrite
  delay, upload-probe thresholds, and the UDP size-window prober
  against real exit nodes.

## Phase 2–4 Follow-Up Addendum (2026-12-29, from `aba3dc8`)

Audit of `eb85cff` and `aba3dc8` confirmed:
- Desktop Aether lock is on `patterniha/Aether v2.5.4`.
- Android CI workflows target `v2.5.4` (commit `84b2eb3c1a7d8f6135c5b1d40bb71baa0ecfaa6c`); `internal/aether/android-cores.json` was intentionally left untouched as requested until 16 KB CI assets are built.
- `internal/exitnode/udp_resilience.go` was already wired into `conn.go`, `mask.go`, and `server.go`.
- `internal/packetdesync/zerocopy_linux.go` / `dial.go` and `internal/smartproxy/desync.go` already wired `Decoy222` (`MSG_ZEROCOPY`) and `oob.0`.
- `internal/egresscheck/upload_probe.go` was already wired into `egress.go`, `cmd/ktest/doctor.go`, and `mobilebridge/upload_probe.go`.

New clean-room Go stdlib capabilities added on `main`:

### Phase 2: Auto-TTL Calibration & `tls_split` Escalation Ladder
- **`internal/packetdesync/autottl.go`** (+ `autottl_test.go`): probes decoy TTL `2..10`, picks the lowest working hop budget, falls back to `DefaultDecoyTTL` when none succeed, and caches results per network fingerprint with TTL expiry and explicit invalidation (`AutoTTLCache`, `ResolveZeroCopyTTL`).
- **`internal/smartproxy/escalation.go`** (+ `escalation_test.go`): adds exact SNI-midpoint `SplitTLSMidSNI` / `SendTLSSplit` (wired into `DesyncUpstreams()` in `internal/smartproxy/desync.go`) and `EscalationLadder` ordering `Direct → tls_split → oob.0 (IPv6) → MSG_ZEROCOPY Decoy → F&F → Aether`, demoting strategies that fail `upload_probe` (`UploadStalled` +100 penalty, `UploadFailed` +25 penalty, `UploadHealthy` clears penalty).

### Phase 3: Automated Firewall Classifier
- **`internal/pathdiag/firewall_profile.go`** (+ `firewall_profile_test.go`): concurrent, 5 s-bounded auto-classifier probing `IPv6Available`, `IPv4WhitelistActive` (`chatgpt.com` vs `www.cloudflare.com`), `UploadPacketThrottle` (512 KiB fast stall probe), and `UDP15PacketDrop`, mapping traits to a ranked `RecommendedPlan`.
- Wired into `cmd/ktest/doctor.go` and exported via `mobilebridge/firewall_profile.go` (`ClassifyFirewall()`) for Android Diagnostics / Auto-Connect.

### Phase 4: `exitnode` STUN Opener & Adaptive Clean-Room XOR-FEC
- **`internal/exitnode/stun_opener.go`** (+ `stun_opener_test.go`): RFC 8489 STUN Binding Request opener (magic cookie `0x2112A442`, ICE attributes, synthetic `MESSAGE-INTEGRITY`, CRC32 `FINGERPRINT` XOR `0x5354554e`) and optional fake QUIC v2 probe (`0x6b3343cf`), opt-in wired into `Mask.STUNOpener` / `noiseConn.WriteTo`. `internal/exitnode/server.go` silently drops incoming STUN-prefixed datagrams (`firstByte & 0xC0 == 0x00`, RFC 7983 demux).
- **`internal/exitnode/fec.go`** (+ `fec_test.go`, `fec_e2e_test.go`): zero-dependency block XOR parity FEC with `LossTracker`: 0% overhead below 2% loss, `K=8` for 2–8% loss, `K=4` above 8% loss, recovering single lost data packets per group without waiting for an RTT retransmission.

### Final Live Wiring Closure (from `f107746`)
- **`exitnode` XOR-FEC:** Opt-in `Mask.FEC` (`FECConfig` in `mask.go`, `"fec"` JSON) wired into `noiseConn.WriteTo` (`conn.go`) and `Server.associate` receive decoding (`server.go`), preserving raw wire compatibility when disabled. Covered by end-to-end test `TestExitNodeEndToEndSTUNResilienceAndFEC` (`fec_e2e_test.go`).
- **`AutoTTLCache` / `ResolveZeroCopyTTL`:** Wired into `helloStrategyConn.Write` (`internal/packetdesync/dial.go`, preserving `DecoyTTL == 0` auto mode via `ZeroCopyConfig.NetworkKey`) and `packetDesyncUpstreams()` (`internal/smartproxy/desync.go`).
- **`EscalationLadder`:** `DefaultEscalationLadder` and `SortUpstreamsByEscalation` wired into `DesyncUpstreams()` (`internal/smartproxy/desync.go`) so `UploadOutcomeStalled` penalties immediately reorder live strategies.
- **Android Firewall Classifier UI:** Added Noir-themed `FirewallClassifierTool` (`android/app/src/main/java/com/nishef/ktest/ui/tools/FirewallClassifierCard.kt`) calling `Mobilebridge.classifyFirewall()`, wired into `ToolsState`/`ToolsScreen` in `DiagnosticsTools.kt`.
