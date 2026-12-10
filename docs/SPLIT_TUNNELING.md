# Split tunneling: contract and release acceptance

## Usage

- Android: Settings → Connection → Split tunneling. Choose all apps, exclude
  selected apps or include only selected apps. The domain/CIDR/LAN settings
  apply to the next VPN session. Proxy-only connections do not claim device
  coverage. Only launcher-visible packages are enumerated; shared Android UIDs
  cannot be independently split. A missing selected package may prevent a
  session from starting rather than silently expanding its coverage.
- Windows: Coverage → Split tunneling. Select exact executable paths, domains,
  CIDRs, LAN and optional strict DNS. The same settings are available through
  connect flags: `-bypass-apps`, `-bypass-domains`, `-bypass-cidrs`,
  `-no-bypass-lan`, `-strict-dns`. Use `-save` to persist CLI choices.
- Exact names and `*.example.org` (descendants only) are distinct. CIDR rules
  authorize addresses, not every name associated with them.
- The default route is still the selected profile. Fast/Balanced remain
  adaptive local-first; Serverless is ISP-IP anti-DPI, not a foreign exit.
- Domain/IP/LAN splitting in native Serverless is not supported yet. App
  splitting remains available. Do not replace its upstream FakeDNS/TUN policy
  with the generic policy without verifying equivalent functionality.

## Threat model

There is no kill switch. Disconnecting or losing the OS VPN interface can
restore the ordinary network. Direct rules deliberately expose those flows
and their DNS to the selected network. DNS interception protects captured
queries, not every OS path. Windows strict DNS is opt-in pending verification
of native bootstrap compatibility; without it, multihomed DNS is not
guaranteed. Explicit no-DoH mode retains the user's plaintext DNS choice.

Android's generic TUN path uses a bounded synthetic mapping for opted-in
names, shared by Xray and HEV. Unknown synthetic addresses are rejected.
Mappings are never reassigned across reconnects in a running process.
Restarting the app can discard mappings; short TTL reduces but cannot
eliminate stale DNS cache risks. HTTPS/SVCB/ECH are preserved; clients that
use their own encrypted DNS or address hints can miss the bypass and retain
the profile route. No claim of complete DNS identification is made.

## Device acceptance (not yet certified)

Use a controlled destination that logs connection source IP and DNS query
identity, two domains sharing the same real IP, and a UDP/QUIC echo service.
On each OS, capture the physical interface with Wireshark or equivalent, and
repeat on IPv4-only, IPv6-only, and dual-stack networks.

| Scenario | Expected |
| --- | --- |
| Selected application | Direct, only according to OS/process policy |
| Unselected app, Aether/Psiphon | Selected exit; no direct fallback |
| Exact domain and wildcard | Only authorized name or synthetic identity |
| Another domain on shared CDN IP | Original profile; no inferred IP bypass |
| TCP and UDP same association | Explicit destination only; other destination retains policy |
| DNS A/AAAA and HTTPS/SVCB | Correct family, no unintended physical DNS |
| Private DNS/DoH/ECH | No inferred direct decision on an ambiguous name |
| Reconnect / change network | Same saved session rules; no stale cross-name assignment |
| HEV fallback | Same generic Go policy |
| Disabled split | Existing profile behavior |
| Windows multihomed strict DNS | No unauthorized port 53 on physical interfaces; native bootstrap still works |
| Disconnect | Normal network restored; no persistent firewall |

Run `go test ./internal/smartproxy ./internal/systemtun ./internal/xraycfg`
and `go test -race ./internal/smartproxy` in addition to platform builds.
Unit tests and local socket tests do not replace device packet capture.

## Iran Direct and startup path

Iran Direct is off by default and uses the same offline rule list in both
clients: the .ir suffix plus selected non-.ir Iranian services. See
`internal/splitpreset/iran.go`. Sources for reviewing the starter list:
https://github.com/bootmortis/iran-hosted-domains and
https://www.ressis.net/essential-websites-during-internet-outages/ .
This is not a live hosting/geolocation database, nor a blanket Iran IP rule.
Do not automatically import shared CDN ranges. Serverless does not apply this
preset; its original upstream routing remains authoritative. Manual rules
remain separate and can be cleared independently.

Windows exposes the preset through Coverage → Split tunneling or
`-iran-direct` (with `-tun`). Android applies it on the next VPN session.

On Windows, exit-only modes skip the unrelated system/Google DNS diagnostic
that imported Xray profiles need. Native exit verification is unchanged.
On Android, the initial external-IP diagnostic now runs once after session
activation; TUN attachment and native readiness still gate coverage.
The UI stays limited until external-IP proof succeeds. Session generation
and the exit-check mutex prevent stale or duplicate proof updates.

## Full Iran Direct dataset

Default on for new Android/Windows VPN settings; explicit saved choices are preserved.
Bundled byte-for-byte upstream `surge_domainset_other.txt` and SHA-256 from
https://github.com/bootmortis/iran-hosted-domains/tree/646b6914b7b82ea4d52c112cb59d4ceb1f3ebbca (2026-10-23).
All 57,557 listed domains and their descendants plus the .ir suffix are direct.
This matches upstream's all/direct category, not its ads or proxy categories.
Both clients share the verified offline file; no country-IP inference or startup download.
Update Iran domains downloads the complete replacement and validates it before saving;
failed downloads retain previous rules. Changes apply on the next connection.
Updates are user initiated, not periodic background work. Serverless retains its own
upstream routing; proxy-only mode does not imply device coverage.
