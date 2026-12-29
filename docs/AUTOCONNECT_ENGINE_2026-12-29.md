# Closed-Loop Auto-Connect Engine (2026-12-29)

This addendum documents the closed-loop anti-censorship orchestration added on
`main` starting from `d9d2cb4` (commits for Phases 1–3).

## Decision Flow

```mermaid
flowchart TD
    A["Connect(networkKey)"] --> B{"Cached winner fresh?"}
    B -- Yes --> C["Dial cached winner + quick upload probe"]
    C -- Healthy --> W["Connected (fast path)"]
    C -- Stalled/Failed --> P["Penalize (+100 stall / +25 fail) in Store & EscalationLadder"]
    B -- No --> D["Classify firewall (cached 15m)"]
    P --> D
    D --> E["BuildCandidatePlan(FirewallProfile, PlanOptions)"]
    E --> F["Reorder by live EscalationLadder + Store penalties"]
    F --> G["Dial candidate + quick upload probe (3s stall watchdog)"]
    G -- Healthy --> S["Save winner to Store & clear EscalationLadder penalty"]
    S --> W
    G -- Stalled/Failed --> P2["Penalize & advance to next candidate"]
    P2 --> G
    W --> H["Watchdog monitors consecutive stalls/failures"]
    H -- Threshold hit --> R["Rotate away from degraded recipe"]
    R --> D
```

## Candidate Priority Matrix

| Detected Trait | Top Priority | Secondary | Fallbacks |
| --- | --- | --- | --- |
| **MCI IPv4 Whitelist** | `masque-h3` (STUN opener, ports `443, 8443, 4443, 8095, 4500, 1701, 500`, optional `--handshake-via DE`) | `masque-h2` rotating `chatgpt.com`, `www.chess.com`, `cloudflareinsights.com` (never `www.cloudflare.com` on IPv4) | `Decoy222` (live Auto-TTL on Linux/Android >= 4.19) / Windows `Zapret2`/`ByeDPI` → `gool-h2` (`NAT64=auto`) → `Psiphon` → `wstunnel` → `Fronting` |
| **IPv6 Available / Blacklist** | `masque-h2` (IPv6) → `wireguard` (IPv6) | `oob.0` (IPv6) → `tls_split` | `masque-h3` (STUN) → `masque-h2` (firefox) → fallbacks |
| **Irancell Upload Throttle** | `masque-h2` (`firefox`, whitelisted SNIs) | `wireguard` (v6/v4) → `F&F` (`tlshello-0-len` + `semi-python` + `unsafe`) | `masque-h3` (STUN) → `Decoy222` → `masque-h2` (chrome) → fallbacks |
| **UDP 15-Packet Drop** | `masque-h2` (TCP) promoted above UDP | `masque-h3` (strictly with `STUNOpener: true`) | `Decoy222` / `tls_split` → fallbacks |

## Live Call Sites

- **Phase 1 — Live Auto-TTL Prober (`internal/packetdesync/`):**
  - `autottl_probe.go` (`IsGenuineTLSServerHello`, `BuildProbeClientHello`, `ProbeTTLWithSender`, `CalibrateDecoyTTLBounded`)
  - `autottl_probe_linux.go` (`defaultLiveTTLProbe` using real `SendZeroCopyDecoy` on Linux/Android >= 4.19)
  - `autottl_probe_other.go` (clean no-op fallback on `!linux`)
  - `autottl.go` (`SetActiveNetworkKey`, `ActiveNetworkKey`, `ResolveZeroCopyTTL` auto-wires live prober when `probe == nil`)
  - Network fingerprint fed from `cmd/ktest/network_cache.go` (`networkSignature`) and `mobilebridge/route_calibration.go` (`SetRouteNetworkToken`)
- **Phase 2 — Closed-Loop Engine (`internal/autoconnect/`):**
  - `planner.go` (`BuildCandidatePlan`, `ClassifierCache`)
  - `cache.go` (`Store`, persistent per-network winner & penalty cache)
  - `engine.go` (`Engine.Connect`, `Engine.Rotate`, structured `Event` stream)
  - `watchdog.go` (`Watchdog.RecordFailure`, `Watchdog.HealIfNeeded`)
- **Phase 3 — Desktop, Bridge & Android UI:**
  - Desktop: `cmd/ktest/autoconnect_runner.go` (`runDesktopAutoPreflight`, `switchDesktopAutoRoute`), wired into `cmd/ktest/connect.go` (`-reprobe` flag + Balanced/Fast preflight)
  - Bridge: `mobilebridge/autoconnect.go` exporting `AutoConnectStatus() string`, `ReprobeRoute() (string, error)`, `ForceSwitchRoute() (string, error)`; store directory wired in `mobilebridge/automatic_exit.go`
  - Android Noir UI: `android/app/src/main/java/com/nishef/ktest/ui/connect/AutoConnectBadge.kt` calling `Mobilebridge.autoConnectStatus()` and `Mobilebridge.forceSwitchRoute()`, rendered cleanly from `ConnectScreen.kt` when active/connecting

## Gomobile Signature Audit

| Kotlin Call Site | Go Export Signature | Compatible |
| --- | --- | --- |
| `Mobilebridge.classifyFirewall()` | `func ClassifyFirewall() (string, error)` | Yes (`String`, throws) |
| `Mobilebridge.autoConnectStatus()` | `func AutoConnectStatus() string` | Yes (`String`) |
| `Mobilebridge.reprobeRoute()` | `func ReprobeRoute() (string, error)` | Yes (`String`, throws) |
| `Mobilebridge.forceSwitchRoute()` | `func ForceSwitchRoute() (string, error)` | Yes (`String`, throws) |
| `Mobilebridge.probeUploadHealth("", false)` | `func ProbeUploadHealth(socksAddr string, full bool) (string, error)` | Yes (`String`, throws) |
