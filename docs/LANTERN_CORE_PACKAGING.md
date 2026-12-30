# The Lantern core

Android builds contain `liblantern.so`, a position-independent executable built
from [`lantern-core/`](../lantern-core). It wraps
[Radiance](https://github.com/getlantern/radiance), the client library of the
Lantern project, at commit `7c7c116dcef325025021f3fe98e2c24aad7210a8`. Windows
bundles do not contain it.

## License and terms

Radiance is GPL-3.0, so `lantern-core/` is GPL-3.0 too and runs as a separate
process. The APK carries the license, the source location and the notices of all
dependencies in `assets/third_party/lantern/`.

[Lantern's terms](https://lantern.io/en/terms) allow personal, non-commercial
use of the service and give no right to its logo or trademarks. They neither
allow nor forbid other clients explicitly. KTest uses the name only to say which
network this is.

## What the program does

- `--data`, `--device-id`, `--locale`, `--timezone`, `--log-level`, `--socks
  host:port`, `--wait 95s`, and optionally `--country CC --fallback-auto`.
- Builds with the upstream `novpn` tag, so it opens a local proxy and no TUN.
- Sends no telemetry consent and turns off traffic sharing through the device.
- Opens the proxy port only after the tunnel starts, then prints `@nd READY`.
- On Android, gives sing-box a fixed description of the default network, because
  Android denies netlink to apps. The app itself restarts the core when the
  network changes.
- Prints `@nd COUNTRY requested=CC failed=no-server` when Lantern assigned no
  server in that country within five seconds.

## Exit country

The preferred country goes to Lantern through the client's own setting. On
2026-12-30 free users in Iran who asked for US or NL were still given only
German servers. With no preference, one answer also held NL, PL and SE. Treat
the choice as a preference.

KTest uses one device identifier per installation. An earlier design collected
servers with several identifiers and made-up locations; it was removed because
it loads a free service and gets around its server assignment.

## Building

`android/scripts/build-lantern-core.sh arm64-v8a` builds the program, checks its
ELF header and 16 KB alignment, and writes the notices. Both Android workflows
run it. The dependency versions are fixed by `lantern-core/go.sum`.

To update, change the commit with `go get
github.com/getlantern/radiance@<commit>` in `lantern-core/`, copy the `replace`
lines from the new Radiance `go.mod`, and update `SOURCE.txt` and this page.
