# Android connection memory and power policy

- Reuse verified outer WARP route hints across Aether and Psiphon-WARP, with separate chain success and region scope. Only rank currently supported profiles, never execute saved commands. A verified chain is preferred over outer-only evidence.
- Filter explicitly IPv6-only outer carrier profiles when Android LinkProperties confirms no IPv6 default route. Unknown capability keeps both eligible. Tunneled destination IPv6 is a separate capability, and must not be inferred from the physical network.
- No periodic public-IP HTTPS requests. Initial exit validation and explicit refresh remain. Idle native liveness does not send network probes; a successful demand-driven probe does not repeat for the same traffic.
- Public IP before connection is explicitly requested rather than automatically retried on screen open or network handover.
- TLS calibration is user-triggered; cached measurements are reused. Warm reconnects skip initial ECH discovery, then restore independent ECH discovery on failure. Core-managed ECH remains in the fallback inventory.
- Remove Android background range updates, automatic CDN edge preflight and eager foreign exit warming. Stop the unused Fast helper as soon as a direct or independently owned native route wins. Packaged ranges, saved ranges, manual tools, and on-demand protected traffic remain. Slower first foreign request is an accepted tradeoff.
- No release/tag/version changes. Android's network handle is intentionally local/ephemeral; no SSID, BSSID or location permission was introduced. Native gateway ring remains owned by Aether; separate H2/H3 rings require further upstream integration.
- Android guidance: https://developer.android.com/develop/connectivity/network-ops/reading-network-state and https://developer.android.com/develop/connectivity/network-ops/network-access-optimization and https://developer.android.com/develop/connectivity/network-ops/data-saver .
- Real-device tests still required: IPv4-only Wi-Fi with WARP IPv6 exit, dual stack, SIM handover, repeated connections, screen off, idle and active traffic, cancellation, Data Saver and battery/byte measurements.
