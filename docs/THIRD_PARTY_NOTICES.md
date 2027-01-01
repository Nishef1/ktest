# Third-party notices and offline-core provenance

The portable Windows package bundles unmodified third-party executables and one publicly distributed configuration, as separate files. No fork is created.

- **Xray-core v26.12.27** (patterniha/PattNG fork of XTLS), https://github.com/patterniha/Xray-core — MPL-2.0. Windows and Android release ZIPs are SHA-256 pinned; the Android executable hash is derived from the verified ZIP before Go JNI compilation. Full license is included in THIRD_PARTY/Xray-MPL-2.0.txt.
- **ByeDPI v0.17.3** (hufrea), https://github.com/hufrea/byedpi — MIT. The official Windows asset is SHA-256 pinned. Full license is included in THIRD_PARTY/ByeDPI-MIT.txt.

The ktest menu and scanner are an independent Go orchestration project. The package never rewrites OS proxy/DNS settings or promises that an arbitrary site will be reachable on an Iranian ISP. It trusts no certificate by itself: `ktest ca -install` creates a name-constrained local CA and asks Windows, with Windows' own confirmation, to trust it for the current user. Redistributors must preserve applicable licenses and attributions.

- **sing-box v1.14.12** (SagerNet), https://github.com/SagerNet/sing-box — GPL-3.0-or-later. The official Windows amd64 archive is SHA-256 pinned; the full license is included in THIRD_PARTY/sing-box-GPL-3.0.txt. Used only for opt-in system-wide Windows TUN.
- **Wintun v0.14.1** (WireGuard LLC), https://www.wintun.net/ — signed upstream prebuilt DLL with redistribution terms from the official archive (THIRD_PARTY/Wintun-LICENSE.txt); archive SHA-256 pinned. The developer prebuilt license differs from the Wintun source-code GPL-2.0 terms.

- **Aether v2.5.4 (desktop and CI Android APK target)** (patterniha release of the CluvexStudio Aether source lineage), https://github.com/patterniha/Aether/releases/tag/v2.5.4 and https://github.com/patterniha/Aether/releases/tag/v2.4.0 — AGPL-3.0. A Rust WARP core (MASQUE over HTTP/2 and HTTP/3) run as a separate, unmodified process only when the user enables the WARP exit. The official Windows v2.5.4 archive is SHA-256 pinned (623521d52c60d87ab06b9485d7ab9ac506c6b8c48e1c9420a958ce5b6715b5c2); Android retains its separately verified v2.4.0 archive and executable hashes. The license text is in THIRD_PARTY/Aether-AGPL-3.0.txt. The corresponding source is at the URLs above. Enabling it registers a free anonymous Cloudflare WARP identity; traffic that uses it leaves through Cloudflare.

- **psiphon-tunnel-core** (Psiphon Labs; bundled build from [CluvexStudio's fork](https://github.com/CluvexStudio/psiphon-tunnel-core), branch `shirokhorshid`, revision `83aa73b9b982e7421e00117f5b0c5aceb5dda452`, GPL-3.0) and **lyrebird** (Tor Project, https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird, BSD-style) are the unmodified helpers that ship in the `pt/` folder of the pinned Aether archive. They are extracted next to `aether.exe` only when the user enables the exit paths, and only Aether starts them. Psiphon's original upstream is https://github.com/Psiphon-Labs/psiphon-tunnel-core; no separate KTest Psiphon engine is used.

TUN may temporarily change system routes or DNS behavior. Windows requires Administrator approval; it is never silently enabled. An unexpected crash may require manual network adapter recovery.

- **Zapret2 winws2 v1.0.9** (bol-van), https://github.com/bol-van/zapret2 — MIT. The optional Windows-only packet engine, two Lua scripts, Cygwin runtime and WinDivert 2.2.2-A files are copied from the public `bol-van/zapret-win-bundle` repository at immutable revision `caf11b2d799325453e7eb9faa7217f771a268bfb`. The portable workflow verifies every file against its pinned Git blob ID and checks the Windows driver's Authenticode signature. Zapret2 and WinDivert license files are shipped as `THIRD_PARTY/Zapret2-MIT.txt` and `THIRD_PARTY/WinDivert-LICENSE.txt`. The executable is never automatically started: only `windscribe-test -zapret fake|split` can enable its IP:443-scoped interception, from an Administrator terminal after user opt-in. Cygwin runtime redistribution obligations also apply; the portable package includes `THIRD_PARTY/Cygwin-GPL-3.0.txt`. Keep the matching Cygwin Runtime source available under its upstream licensing terms (see https://cygwin.com/licensing.html); shipping only the DLL without meeting applicable source obligations is not sufficient. No driver is permanently installed by ktest.

## Android native preparation

Android uses the official HEV 2.21.0 AAR from
https://github.com/heiher/hev-socks5-tunnel/releases/tag/2.21.0
(sha256:1bbdf035cf1185bcff63a3c8396b4949cff8cf385023d3f4d16dff786902ad34),
matching PattNG P81's HEV submodule SHA 74a76b9eca60f34b72f333f8664d353a0c9adf20.
HEV is an unchanged MIT-licensed packet adapter and backup for Xray TUN;
the APK ships its license at assets/third_party/HEV-MIT.txt and displays
the version in open-source notices. It does not select destination routes.

Android uses the unmodified Android executables in the pinned patterniha Aether v2.4.0
release, not the Windows or generic Linux Aether binary. Archive and per-file
SHA-256 values are recorded in `internal/aether/android-cores.json`; the native
packaging script verifies both levels before copying any file into `jniLibs`.

Android also bundles the unmodified static ByeDPI v0.17.3 executables from
[the official upstream release](https://github.com/hufrea/byedpi/releases/tag/v0.17.3)
as `libciadpi.so`. Archive and executable SHA-256 values are pinned in
`internal/byedpi/android-cores.json`; the packager verifies architecture and ELF
load alignment, and the runtime checks the packaged executable hash before
starting it. These static binaries require no host Linux dynamic linker. The
upstream MIT license is included in the APK at `assets/third_party/ByeDPI-MIT.txt` and attributed
in the app's notices. The original source is
https://github.com/hufrea/byedpi/tree/v0.17.3; KTest does not modify it.

The x86_64 Psiphon executable's Go build metadata identifies the source revision
`83aa73b9b982e7421e00117f5b0c5aceb5dda452`, with `vcs.modified=false`; Aether's
pinned build script uses the CluvexStudio/psiphon-tunnel-core fork's
`shirokhorshid` branch at that commit. The same release builds Aether with Tor
support through Arti; Lyrebird is its pluggable-transport helper, not a second
standalone Tor engine. KTest uses these through Aether instead of acquiring or
implementing parallel Tor/Psiphon cores.
The x86_64 Lyrebird metadata identifies revision
`fc105a03c0e0acc2479301c361c012ffed359c43`, also unmodified. The corresponding
sources and license notices must be preserved in Android distribution just as
for the desktop executables. No Android APK/AAR has been produced or distributed
by this native-preparation step.

- Aether source and build scripts: https://github.com/patterniha/Aether/tree/v2.3.5
- Psiphon helper source: https://github.com/CluvexStudio/psiphon-tunnel-core/tree/83aa73b9b982e7421e00117f5b0c5aceb5dda452
- Lyrebird helper source: https://gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/lyrebird/-/tree/fc105a03c0e0acc2479301c361c012ffed359c43

## tailscale/wf

The Windows kill switch uses https://github.com/tailscale/wf, unmodified.

```text
Copyright (c) 2021 The Inet.af AUTHORS. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Tailscale Inc. nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
