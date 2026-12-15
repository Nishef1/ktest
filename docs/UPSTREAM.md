# Verified upstream versions — updated 2026-11-23

Official release pages and pinned SHA-256 digests were checked before selection. The Windows portable ZIP and Android APK package selected verified third-party binaries; the repository tracks their manifests and provenance.

| Component | Version checked | Published | Use in ktest | Official source |
| --- | --- | --- | --- | --- |
| Aether desktop | **v2.5.1** | 2026-12-13 | Patterniha release archive SHA-256 pinned; native multi-SNI; CI and live acceptance required | https://github.com/patterniha/Aether/releases/tag/v2.5.1 |
| Aether Android (CI APK target) | **v2.5.1** | 2026-12-13 | Exact upstream commit rebuilt with 16 KB alignment; per-build archive and executable hashes are embedded before Go JNI and verified again in the APK. The checked-in standalone preparation lock remains v2.4.0 until durable rebuilt release assets are published. | https://github.com/patterniha/Aether/tree/8e95ace78b912605618f415367723e8ce71f9a99 |
| Xray-core (PattNG fork) | **v26.12.15** | 2026-12-14 | Official Windows and Android ARM64 release SHA-256 pinned from GitHub release metadata; Android ELF digest derived from verified ZIP before Go JNI build | https://github.com/patterniha/Xray-core/releases/tag/v26.12.15 |
| HEV | **2.21.0** | 2026-12-08 | PattNG P81 submodule revision `74a76b9`; lower idle memory, two-stage UDP timeout, TCP small-write fix and safer shutdown; official AAR SHA-256 pinned | https://github.com/heiher/hev-socks5-tunnel/releases/tag/2.21.0 |
| ByeDPI | **v0.17.3** | Pinned | Hash-pinned Android ARM/ARM64 local anti-DPI helper; candidate strategies are not proven for every ISP | https://github.com/hufrea/byedpi/releases/tag/v0.17.3 |
| PattNG app | **2.4.5-P81** | 2026-12-09 | Reference-only upstream app; app UI/config is not copied to KTest | https://github.com/patterniha/PattNG/releases/tag/2.4.5-P81 |
| Serverless-for-Iran | **v68** | 2026-12-07 | Pinned upstream commit `0dd80f9`; Windows and Android selectable A/B/OOB local route; direct ISP IP, not a foreign VPN exit | https://github.com/patterniha/Serverless-for-Iran |
| Go | **1.27.2** | 2026-10-08 | Minimum toolchain updated; security fixes include TLS/HTTP | https://go.dev/doc/devel/release |
| actions/checkout | **v7.0.1** | 2026-07-20 | CI on maintained `@v7` major | https://github.com/actions/checkout/releases |
| actions/setup-go | **v7.0.0** | 2026-07-16 | CI on maintained `@v7` major | https://github.com/actions/setup-go/releases |
| Zapret2 | **v1.0.5.2** | 2026-09-15 | Reference only; `nfqws2` profile-matching optimization | https://github.com/bol-van/zapret2/releases |
| SNI-Spoofing-Go | **v0.7.2** | 2026-06-01 | Reference only; active fake ClientHello approach | https://github.com/aleskxyz/SNI-Spoofing-Go/releases |

## Upstream reference check — 2026-12-15

PattNG [2.4.6-P83](https://github.com/patterniha/PattNG/releases/tag/2.4.6-P83) was published on December 14 and PattN [8.0.5-P49](https://github.com/patterniha/PattN/releases/tag/8.0.5-P49) on December 15. These are reference application releases, not evidence that the standalone native archives in KTest were updated. The CluvexStudio Aether [2.5.0](https://github.com/CluvexStudio/Aether/releases/tag/v2.5.0) release is distinct from the Patterniha 2.5.1 packaging target. Xray v26.12.15 release metadata and build/test runs were verified; KTest packaging and device acceptance remain required.

Manual transfer samples are bounded to 2 MiB combined upload and download payload per comparison, excluding HTTPS reachability checks and protocol overhead. No automatic 12 MB transfer test is planned. An unavailable measurement provider does not establish a failed tunnel, and successful small transfers do not establish sustained throughput.

## Integration gates

- Revalidate tags and changelogs before any future binary integration; verify official checksums/signatures and inspect elevated software before execution.
- SNI-Spoofing-Go is GPL-3.0: review licensing before copying/linking code.
- `ktest compare -connect 127.0.0.1:PORT` can compare a direct route against a separately reviewed and running TCP forwarder. This project neither injects packets nor elevates privileges.
- Github Actions `@v7` major tags will track compatible patch updates; they are not immutable SHA pins.
- Success in a local harness or green CI does not establish that any Iranian operator can reach an overseas target today, or that the app is fast/efficient on a physical phone.
- Current code snapshot and CI boundaries are tracked in [CURRENT_AUDIT_2026-10-21.md](CURRENT_AUDIT_2026-10-21.md).

- 2026-10-13: GitHub Actions `actions/upload-artifact@v7` selected; v7.0.2 released 2026-10-07. Binaries uploaded as ephemeral Actions artifacts (not a GitHub release): https://github.com/actions/upload-artifact/releases
