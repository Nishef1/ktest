# Resource and dependency acceptance checks — 2026-12-07

This is a pre-release checklist, not measured device results.

## Local regression checks

Run with the Go version in go.mod:

```sh
go mod verify
go test ./...
go test -race ./...
go vet ./...
go test ./internal/connectionsession -run TestRepeatedSessionStopClosesAcceptedSOCKSClients -count=5
go test ./mobilebridge -run 'TestAutomaticExit|TestAndroidByeDPIReadyStrategy' -count=3
go test ./internal/smartproxy -run 'TestUDP' -count=5
```

The security workflow runs pinned govulncheck with verbose output for Linux, Windows and Android arm64. A reachable finding blocks the scan; module-only findings are still reviewed. A separate native security review needs the exact shipped binaries and upstream lockfiles (Aether's Rust dependencies including the Quiche submodule, Xray, Psiphon, HEV, ByeDPI, Lyrebird). Dependabot does not cover opaque native binaries. Do not treat a clean Go scan as a clean APK.

## Device checks (same phone, same network, baseline vs candidate)

Record commit, Android version, carrier/Wi-Fi, transport and coverage. Use a quiet network and comparable screen/battery conditions. Do not reset shared device statistics unless the tester explicitly chooses to.

- Start disconnected, then connect; record PSS of app and owned native processes with adb shell dumpsys meminfo and adb shell ps -A. Include all relevant processes, not only Java heap.
- Leave connected and idle for 30–60 minutes, screen off, with no manual scan. Record PSS, battery stats and per-UID network bytes before/after (adb shell dumpsys batterystats; adb shell dumpsys netstats, subject to OS permissions). VPN accounting can include forwarded app traffic, so compare under identical workloads; do not present it as core-only traffic.
- Repeat for explicit MASQUE H2, H3, WireGuard and Balanced/Fast, on IPv4-only Wi-Fi and cellular where available. Check first real HTTPS/UDP use after idle and after Wi-Fi/cellular handover. Do not infer internet reachability from local SOCKS readiness.
- Run 20 connect/disconnect cycles, then check that no owned native child or listener remains and memory returns toward a stable baseline. Include cancel during startup and a failed native candidate.
- Compare medians and ranges, not single snapshots; keep battery and RAM numbers unreported until measured.

For Go leak diagnostics during test development use runtime/pprof's goroutineleak profile (Go 1.27) and ordinary goroutine/heap profiles; do not expose an HTTP profiling endpoint in production. The leak profile detects provably blocked goroutines, not every socket or native task leak.

## Deliberate non-changes

Retain protocol keepalives (H2 default 15 s, H3 20 s, WireGuard default 25 s on the reviewed path, TCP 60 s in Aether v2.4.0) until target-network tests establish safe values. KTest automatic exit discovery now waits for demand after failed rounds and core exit; idle external probes are skipped based on observed traffic. This does not turn off protocol maintenance traffic or guarantee zero idle bytes. Keep ready local strategies, existing Android GC tuning and existing route history; do not add a new scheduler, cache or buffer pool before measurement justifies it.

References: https://go.dev/doc/diagnostics ; https://go.dev/blog/goroutine-leak-profiles ; https://developer.android.com/develop/connectivity/minimize-effect-regular-updates ; https://developer.android.com/develop/connectivity/troubleshoot-network-issues ; https://github.com/patterniha/Aether/tree/v2.4.0 .
