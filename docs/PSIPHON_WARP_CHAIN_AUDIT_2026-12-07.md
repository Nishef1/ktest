# Android Psiphon/WARP chain audit — 2026-12-07

## Confirmed source defects

- The sequential chain launcher passed raw catalog profiles and discarded the representative TLS-shaped profile. The real chain inventory now receives the selected TLS options and cached measurement. TLS shaping and identity selection use the outer transport, not the public chain method.
- WireGuard chains were classified as MASQUE for identity lookup and scan budgets. They now require the WireGuard identity and retain the WireGuard scan budget.
- An optional Fast carrier could consume the only H2 attempt; direct H2, WireGuard and H3 must be independently eligible. The first pass uses bounded quick scans across transports before revisiting variants. A measured owned mask is not overwritten by the optional carrier.
- The outer startup deadline previously included enrollment, scan, WARP and an inner Psiphon phase of 180 seconds, while the chain budget allowed less time than its own stages. Enrollment is shared by outer identity per sequential session, and the tunnel attempt clock starts after enrollment. Session limits remain cancellable; Auto reserves time for independent CDN attempts instead of spending its entire ceiling on WARP.
- Android's startup status now reports which attempt is running; fixed, redacted Psiphon milestones are retained without logging raw INFO output.

Explicit psiphon-warp continues to require a verified foreign exit through the chain. It never silently returns a standalone Psiphon exit or an unverified WARP listener. The three existing geo-check providers remain independent; failure of a location provider is not proof of filtering, and no unverified exit is promoted.

## Core supply chain

KTest pins Aether v2.4.0 release archives and SHA-256 digests. Aether's build script pins CluvexStudio/psiphon-tunnel-core (shirokhorshid) at 83aa73b9b982e7421e00117f5b0c5aceb5dda452, but has a fallback to the branch head when checkout fails. The newer same-fork candidate 2956a96b56fe09b99e72a8eb4bed3e79d29e3543 primarily adds QUIC noise profiles; it is not evidence of a fix for the TCP-only Psiphon chain. The official upstream repository has later changes, but replacing the customized fork directly is not a demonstrated compatible upgrade.

The read-only audit workflow checks the locked archive and payload digests, extracts the actual Go build revision, and compiles the exact candidate for ARM64 without publishing anything or changing the lock. Do not replace production binaries until provenance, license notices, hashes, ABI requirements and real-device compatibility have been confirmed. Do not re-enable server tactics merely to try to improve connectivity: Aether v2.4.0 intentionally disables them for chained proxies following root-required BPF dial failures.

Sources:
- https://github.com/patterniha/Aether/blob/v2.4.0/psiphon-build.sh
- https://github.com/patterniha/Aether/blob/v2.4.0/aether/src/psiphon.rs
- https://github.com/patterniha/Aether/releases/tag/v2.4.0
- https://github.com/CluvexStudio/psiphon-tunnel-core/commit/2956a96b56fe09b99e72a8eb4bed3e79d29e3543

## No-release acceptance gates

Before release: Go tests and race tests, formatting, Android API/JNI compile, the core provenance audit, and live physical Android verification. Test explicit chain with a saved MASQUE key and a saved WireGuard key, cold enrollment, Fast on and off, TLS choices, Wi-Fi/mobile data, cancellation and reconnect, and foreign exit verification. Record which stage failed and the exact build revision; do not infer Iranian ISP behavior from source code alone.

The strict chain's ceiling is deliberately longer than the old four-minute global deadline; it is a maximum, not an expected wait. Early native failure and user cancellation still advance or stop the session. Profile state and production artifact locks are preserved.
