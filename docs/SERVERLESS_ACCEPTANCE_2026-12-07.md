# Serverless / PattNG acceptance

Reference: PattNG v2.4.5-P80, Patterniha Xray v26.12.1, bundled Serverless v65.
The v68 profiles compared on 2026-12-07 were identical except for remarks.
Keep the existing exact profile pin rather than adding an update download.

## Automated gates

- Go tests, race detector, Kotlin/JNI build and archive SHA-256 verification.
- Windows CI validates 18 generated configurations with the pinned Xray
  parser: A/B/OOB x Both/IPv4/IPv6 x automatic/manual DNS.
- TUN tests verify that the adapter does not rewrite FakeDNS destinations.

## Device checks (not executed by CI)

Use the same device and network, identical DNS settings and time window.
Disconnect each app before starting the other. Restore any changed system
or browser DNS settings after comparison.

1. Compare PattNG with KTest using each A/B/OOB profile, Both and VPN.
2. Repeat with Proxy coverage in an app that supports SOCKS.
3. Check actual site access, not just the IP lookup. Record profile, native
   startup, TUN status, HTTPS results and optional public IP independently.
4. Repeat on IPv4-only Wi-Fi, dual-stack Wi-Fi and cellular. Test explicit
   IPv4/IPv6 selection. Single-family mode deliberately removes FakeDNS
   and redirect rewrites; complete upstream parity is not promised.
5. Check HTTPS endpoints, distinguishing TLS-verified HTTP refusal from
   a passed connectivity probe. Verify VPN coverage in an external app.
6. Disconnect and change networks. Inspect Xray, DNS and TUN errors separately.
   Do not record credentials or traffic payloads.

No new periodic probes or keepalives. No release authorized.
