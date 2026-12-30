# Firewall-aware Aether ordering (2026-12-29, revised 2026-12-30)

The first version of this page described a closed-loop `Engine`, `Watchdog`,
candidate planner and `-reprobe` flag. On Android the engine was fed a dialer and
upload probe that did nothing, and nothing on the desktop switched a live route,
so all of it was removed. This page describes only what runs.

## Live flow (`mobilebridge`)

1. `classifyForActiveNetwork` runs `pathdiag.ClassifyFirewall` (4 s budget) and
   caches the result per Android network token (`autoconnect.ClassifierCache`).
2. `orderProfilesForFirewall` reorders the Aether profiles with that result and
   this network's stall penalties. It skips `www.cloudflare.com` for IPv4
   `masque-h2` when an IPv4 whitelist is detected.
3. `native.go` connects the profiles, racing them in parallel where allowed
   (`native_race.go`), and records the profile that passed verification.
4. Automatic exits only (`automatic_exit.go`): `verifyExitUploadHealth` sends a
   512 KiB upload through the new exit. A transfer that moved bytes and then
   froze penalizes the profile for 24 h and moves to the next one. An explicit
   Aether connection does not run this probe.
5. `AutoConnectStatus()` reports stage, transport and firewall label to
   `AutoConnectBadge.kt`. There is no manual switch and no background watchdog.

## Packet-level call sites

- `internal/packetdesync/autottl*.go`: TTL calibration for zero-copy decoys on
  Linux/Android; other platforms have no live prober. The network key comes from
  `cmd/ktest/network_cache.go` and `SetRouteNetworkToken`
  (`mobilebridge/route_network.go`).
