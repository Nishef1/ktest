# Android gateway memory and conservative recovery — 2026-12-07

The v2.4.0 native MASQUE core shares its H2/H3 lastconn file. Sequential Android startup now snapshots its endpoint ring after end-to-end verification and restores matching, recent (24-hour) records by transport, IP family and direct/Fast/mask route. Records are scoped to the current network, core, TLS settings and identity digest. The native core must still validate a cached endpoint before reuse. No forced peer is supplied. Only public numeric addresses are retained, with eight entries per ring and fixed storage slots. Parallel automatic-exit workers are left unchanged.

A matching recent gateway snapshot permits the first sequential attempt to skip the extra credential preflight. If that attempt fails, later candidates still perform the original credential rejection checks. A cache miss or an unavailable family is not treated as an invalid credential.

The traffic-driven liveness check now covers Psiphon and Tor as well as Aether. On metered networks with Data Saver, or with Battery Saver enabled, the app limits automatic fault recovery to one attempt rather than two. User-started sessions and actual network handovers remain available. The local handover loop checks every second instead of four times per second. The ephemeral network token includes the boot count where available, preventing accidental reuse of a network handle after reboot; stable cross-reboot Wi-Fi recognition is deliberately not implemented.

Reference: https://developer.android.com/develop/connectivity/network-ops/data-saver and https://developer.android.com/develop/connectivity/network-ops/reading-network-state .

Remaining acceptance gates: device tests across H2/H3 and IPv4-only Wi-Fi, actual battery and byte measurements, and native candidate compatibility. No release or version change.
