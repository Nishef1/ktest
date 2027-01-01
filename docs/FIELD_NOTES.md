# Field notes: what the filter did, and when

Dated measurements. The filter changes often, so read each entry as true for
its date and line, not as a property of the network. Add new entries at the top;
do not edit old ones.

## 2027-01-01, a fixed line: slow IPv4 TCP inside WARP

Measured through a live Aether 2.5.4 MASQUE HTTP/3 tunnel (exit via FRA).

| Destination inside the tunnel | TCP connect |
| --- | --- |
| Cloudflare, IPv4 or IPv6 | about 0.1 s |
| Google, YouTube, Instagram, Telegram, GitHub, Quad9 over IPv4 | 3-11 s, some time out |
| Google, YouTube, Instagram, Telegram over IPv6 | 0.08-0.2 s |
| QUIC to Google over IPv4 or IPv6 | about 0.085 s |

ktest gave a connection 5 seconds, so many IPv4 ones failed and video stopped
until a later attempt got through. Through a WARP exit ktest now asks for the
destination's IPv6 address first, and allows 15 seconds when it has only IPv4.
The same test through the new code: YouTube, Google and Instagram in about
0.2 s with no failures, GitHub (IPv4 only) in 5-11 s.

## 2027-01-01 00:30, MCI LTE: IPv4 cut on every address, IPv6 whole

No tunnel, a 512 KB range over HTTP/2, TLS record version 0x0304. Three hours
after the measurements below, `199.232.192.158` and `162.159.140.229` no longer
carried a download.

| | Result |
| --- | --- |
| IPv4, ten known addresses of Cloudflare and Fastly | all stopped at 15-71 KB, `speed.cloudflare.com` too |
| IPv4, 48 random Cloudflare samples | 0 whole, 18 cut, 29 did not answer |
| IPv6 `2a04:4e42::158`, `2a04:4e42:200::159` | `video.twimg.com` and `pbs.twimg.com` whole |
| IPv6 `2606:4700::6812:2030`, `2606:4700:10::ac42:e3`, `2606:4700:7::a29f:8ce5`, `2a06:98c1:3120::2` | whole, also three at once |
| `api.x.com` and `x.com` over Cloudflare IPv6 (three addresses) | `403`, although the same addresses serve `twimg` |
| `api.x.com` and `x.com` over IPv4 | answered; both replies are under 40 KB |

The app (662b11a, Fast, whole device, IPv4 + IPv6) had the banner and avatar of
an unvisited profile within 5 s and large photos loaded, but the posts took
about 40 s. Media has IPv6 to go to; the timeline does not.

Found from this: on a network that cuts everything, each connection started
another hunt over fresh random samples. Fixed in a50696f, not yet measured on
the phone.

## 2026-12-31 night, a fixed line in Iran: the cut depends on the name, too

Windows, no tunnel, TLS record version 0x0304 so the handshake gets through.
One address, different server names, stopping point of a 512 KB range:

| Address | `speed.cloudflare.com` | `video.twimg.com` / `pbs.twimg.com` |
| --- | --- | --- |
| `104.18.253.178`, `172.64.145.93`, `188.114.96.45` | whole | stopped at 100-200 KB |
| `162.159.140.229` | whole | whole |

So a probe that asks for an unfiltered name passes addresses that the apps are
then cut on. Every probe now asks for a `twimg` file, and only a connection
that needed a cutting method counts as passive proof.

- `162.159.140.229` is what DNS answers for `api.x.com`. 17 other addresses
  around it and in X's other range were cut. A hunt asks for that answer first.
- Random samples of Cloudflare's website ranges: 7 of 40 whole with
  `speed.cloudflare.com`, 0 of 48 with `twimg`. About half of all samples do
  not answer on 443 at all.

**Old build against new**, `ktest connect` as a local proxy, empty state, 16
HTTP/2 requests for Instagram, Discord and X at six at a time, 6 rounds, 3 runs
each, alternating:

| | 9ce0d25 | new |
| --- | --- | --- |
| First round | 30 of 48 | 42 of 48 |
| Rounds 2-6 | 213 of 240 | 236 of 240 |
| X and `twimg`, all rounds | 126 of 162 | 154 of 162 |
| Discord | 63 of 72 | 70 of 72 |
| Instagram | 54 of 54 | 54 of 54 |
| Median round after the first | 3.9 s | 1.3 s |

One new first round took 12.8 s (the others 3.9 and 4.1, old 4.8-5.3): media
went to addresses nothing had checked yet and was cut once.

**MCI, the same day**: 7 of 48 random Cloudflare samples were whole with
`speed.cloudflare.com` and 1 of 20 Fastly `twimg` addresses
(`199.232.192.158`). Whether those 7 carry a `twimg` download was not measured;
the phone left the debugger during that test.

## 2026-12-31 night, MCI LTE: the X app after the fix, and IPv6 over HTTP/2

**The app, whole device, Fast, IPv4 only** (the app reported "IPv4 only" and no
IPv6 route), with addresses saved from an earlier session: an unvisited profile
had its banner and avatar at 4 s and posts by 20 s, large photos loaded, and a
5 min 38 s video stood at 0:03, 0:28 and 0:54 at 6, 31 and 56 s. The session
counted 128 TCP attempts and 29 failures. Before the fix, on the same line, the
banner had not arrived after 90 s and video stayed at 0:00.

The first run on a network is slower: with IPv4 and IPv6, a profile showed
placeholders for 20 s and had its banner at 30 s.

**IPv6 has no cut today.** No tunnel, 512 KB over HTTP/2, 2 tries each:

| Addresses | Whole |
| --- | --- |
| Fastly `2a04:4e42::158` and `::159`, also under `:200::`, `:400::`, `:600::`, `:8e::` | 10 of 10 |
| Cloudflare `2606:4700::6812:2030`, `::6810:84e5`, `::6811:1`, `2606:4700:10::ac42:e3`, `::6814:1`, `2606:4700:7::a29f:8ce5`, `2606:4700:4400::ac40:9bd1`, `2a06:98c1:3120::2` | 8 of 8 |

`2400:cb00:2048::681c:1` and `2803:f800::1` did not connect. On IPv4 the same
test passed one of 72 Fastly addresses. This says nothing about which IPv6
addresses survive a restriction; that has to be measured during one.

## 2026-12-31 evening, MCI LTE: cuts, HTTP/2 and UDP on IPv4

Galaxy A34, no tunnel unless said, ClientHello split across two records.

**Socket tricks did not move a cut.** On `151.101.0.159`, `151.101.192.159`,
`146.75.0.158` and `151.101.64.158`: `TCP_WINDOW_CLAMP` 1024, 2048, 4096 and
2048 opened after 20 KB; `TCP_MAXSEG` 512, 800 and 512 with a clamp; TCP Fast
Open (no SYN data was ever accepted); five records with version `0301` or
`0303`; one byte, a pause, then the rest; HTTP/2. None made a download whole.

**The cut is per address, and higher for HTTP/2.** On `146.75.0.159`,
`146.75.48.159` and `151.101.0.158`, 2 MB came whole over HTTP/1.1 five times of
five and was cut five times of five over HTTP/2 at 250 to 285 KB. Sending
`WINDOW_UPDATE` every 4 KB, every 64 KB or never did not change it, and neither
did any of the tricks above. At 512 KB over HTTP/2, one of 72 Fastly addresses
was whole: `199.232.192.158`. Fastly addresses ending in anything but `.158` and
`.159` did not serve. A working one served `pbs`, `video` and `abs.twimg.com`.

**Cloudflare.** Of ten addresses, only `162.159.140.229` was whole; the eight
spare addresses built into the engine all cut at about 64 KB. DNS answers
`api.x.com` with `162.159.140.229` or `172.66.0.227`, and the second cuts. This
is why opening a profile hung.

**A cut often ends between TLS records**, where the engine did not look, so the
app kept reusing a dead HTTP/2 connection. TCP keepalive found such a connection
7 s after its last byte, and healthy ones survived 30 s idle.

**The engine, run on the phone against 16 X files** (thumbnails, scripts, 1 MB of
video, `api.x.com`): before, not finished after 140 s. With dead paths detected
and addresses checked over HTTP/2 before use: 10.4 s the first time on the
network, 2.3 s with no failures on the next run.

**UDP.** QUIC version negotiation answered: Meta `57.144.244.34` 9 of 9, Google
`172.217.23.14` 9 of 9, Cloudflare `x.com` and `discord.com` 3 of 18, WARP port
2408 and STUN to Cloudflare none. Binding the source port to 27015 changed
nothing. HTTP/3 downloaded 488 KB from `instagram.com` 3 of 3 behind a STUN or
ChannelData datagram, none bare or behind a single `00`.

## 2026-12-31, MCI LTE: IPv6 against IPv4, whole bodies

Galaxy A34, no tunnel, ClientHello split across two records, 4 downloads each.
`AAAA` came from DNS over HTTPS. "Anycast" is an address the name does not
publish.

| Destination | IPv6 whole | IPv4 whole |
| --- | --- | --- |
| `abs.twimg.com` 90 KB, anycast `2a04:4e42::159` | 4 | 0 |
| `discord.com` 160 KB, anycast `2606:4700::6812:2030` | 4 | 1 |
| `static.cdninstagram.com` 304 KB | 4 | 0 (no connection) |
| `www.instagram.com` 463 KB | 4 | 4 |
| `m.youtube.com` 358 KB, `i.ytimg.com` 63 KB | 4 | 4 |

`x.com`, `api.x.com`, `abs.twimg.com`, `pbs`, `video` and `discord.com` publish
no `AAAA`. `x.com` on a Cloudflare anycast address answered 403, so no address
is made up for Cloudflare. `googlevideo.com` and Instagram's photo hosts were
not measured.

QUIC over IPv6 did not work well enough to use, 4 tries each without and with
a STUN opener: `abs.twimg.com` 0 and 0, `instagram.com` 0 and 0, `discord.com`
0 and 2, `m.youtube.com` 0 and 4.

The engine now dials IPv6 first for port 443 outside Iran when the network has
an IPv6 route: the published `AAAA`, or for `twimg.com` the Fastly anycast
address. A cut address, three failures for a name, or twelve in a row anywhere
send it back to IPv4. Apps inside the VPN are unchanged.

## 2026-12-31, MCI LTE, measured on a Galaxy A34 with no tunnel

Every ClientHello was split across two records unless said otherwise. Without
splitting, all 8 Fastly addresses reset at the handshake.

**Fastly blocks are not alike, and photo and video addresses differ.** One 64 KB
photo from `.159`, 8 times each: `146.75.0`, `.48`, `.112` 8 of 8; `.124` and
`199.232.44` 7; `146.75.104`, `199.232.40`, `.168` 4; `146.75.52`, `.120` and
`151.101.0`, `.64`, `.128` 1; `146.75.116`, `151.101.192`, `199.232.196` 0.
The first 200 KB of a video from `.158`, 6 times each: only `151.101.0` served
any (6 of 6). The engine had offered only `151.101.x` after a cut.
`151.101.64.158` passed 64 KB and cut at 200 KB, so a server counts as proven
only after 256 KB.

**IPv6 did not cut.** The line has real IPv6. `2a04:4e42:{,200,400,600}::158`
and `::159` gave 48 of 48 with splitting and 0 of 48 without, and one 9.6 MB
video arrived whole. Not used by the engine yet.

**Ranges under 32 KB on separate connections did not cut.** `151.101.0.159` and
`151.101.192.159`: whole file 2 and 3 of 8, two ranges 8 of 8 each, 15 of 16
handshakes resumed. Not built.

**A decoy ClientHello helped small files only.** `MSG_ZEROCOPY`, decoy SNI
`www.google.com`, TTL 5, retransmitted as the split hello: 64 KB photo on
`151.101.0.159` and `.192.159` 8 of 8 each, against 2 and 1 for splitting alone.
200 KB from the same kind of address: 0 of 3 either way. The decoy alone, with
the whole hello retransmitted, got no answer at TTL 4 to 12 and a reset at 2
and 3. `ZeroCopySupported` reads `/proc/sys/kernel/osrelease`, which Android
apps may not read, so this strategy has never run on a phone.

**The carrier forges AAAA too:** `2001:4188:2:600:10:10:34:36` for twimg. It was
accepted as a real address and is now treated as forged.

## 2026-12-31, the same line: cut addresses and forged DNS

**A cut address is now skipped for every name for ten minutes.** The penalty is
for that one address: `146.75.52.158` cut 12 of 12 downloads while
`146.75.52.159` served 11 of 12, so a block penalty would drop good servers. Ten
videos (234 MB), six at a time, forced onto a cutting address, three runs each on
`146.75.52.158` and `146.75.120.158`:

| Whole on the first try, of 60 | Before | After |
| --- | --- | --- |
| Cold, first pass | 24 | 21 |
| Straight after, second pass | 48 | 55 |

Every video arrived within four tries in every run. The cold pass does not move:
six downloads are already running when the first cut is seen.

A first version also stopped counting cuts from an address already penalised.
With all four Fastly alternates penalised it never changed the splitting method
again, and one run fell to 1 of 10 within four tries. Cuts are counted as before.

**After one forged answer, encrypted DNS is asked first.** `.ir`, the bundled
Iranian domains and local names stay on the system resolver, and so does
everything under a filtering resolver the user chose. With plain `8.8.8.8` as
the system resolver: `x.com` came back forged, and instagram.com, medium.com,
discord.com and github.com then took 80 to 84 ms without asking it again. In
VPN mode apps' own queries were already answered over encrypted DNS.

**DoH connections were closed after 30 s of quiet.** To `8.8.8.8` over HTTP/2 a
new connection cost 300 to 340 ms and a reused one 80 to 87 ms, and after 45 s
it was 309 ms at a 30 s limit and 80 ms at five minutes. The limit is now five
minutes.

## 2026-12-31, the same line: without any core, from X media to ECH

Probes bound to the physical interface unless marked. "Whole" means the body
matched its declared length.

**X media over TCP.** Some server addresses cut a download at 50 to 200 KB, and
which ones changes by name. In VPN mode the engine saw the address, not the
name, and never swapped a cut one. With that fixed, forced onto bad addresses
(video `146.75.120.158`, abs `172.64.148.197`), six at a time, four tries:

| Files | Before | After |
| --- | --- | --- |
| 25 photos | 25 | 25 |
| 10 videos, 234 MB | 0 | 4 on the first try, 10 within four |
| 14 scripts | 13 | 14 |

**Splitting methods on addresses that cut**, four downloads each:

| Method | video `172.64.151.110` | video `104.16.25.14` | abs `172.64.148.197` |
| --- | --- | --- | --- |
| None, or TCP split only | handshake reset | handshake reset | handshake reset |
| TLS record split | 4 cut | 4 cut | 4 cut |
| TCP split and record split | 4 cut | 4 cut | 4 cut |
| Newer record version | 4 whole, 9.6 MB | 4 cut | 4 cut |

Combining the two splits changed nothing.

**ECH.** The HTTPS record of `cloudflare-ech.com` (also on
`cdn.discordapp.com`) gave a key, and the outer name was not blocked today. ECH
opened x.com, discord.com, cdn.discordapp.com and medium.com 3 of 3 with every
method. Record split and newer record version did the same without it, and on
the three cutting addresses ECH cut exactly as often. x.com, discord.com,
medium.com, pbs.twimg.com, youtube.com and instagram.com publish no key. Nothing
was added.

**QUIC.** A bare Initial got no answer 12 of 12 times (Google, Meta,
Cloudflare); behind a `00`, a STUN or a ChannelData-shaped datagram 4 of 4 each.
Twelve Fastly addresses in `151.101.0.0/16`, `146.75.0.0/16` and
`199.232.0.0/16` answered neither opener. Through the engine the first two such
addresses cost 4 s each, and the next ones in the same block were sent to TCP in
50 ms (quic-go; not timed in a browser).

**A wrong edge.** `104.16.124.96` answers other zones with 403, error 1034, over
QUIC and TCP, so it could win the race and hand the client an error page. It is
out; `162.159.135.232`, `104.18.32.47` and `172.64.41.4` served discord.com,
cdn.discordapp.com, x.com, medium.com and cdnjs.

**DNS.** Plain queries to `8.8.8.8` came back as `10.10.34.36` for 15 of 18
blocked names; no routable forged address was seen. The carrier resolvers did
not answer from this PC with its VPN up, so what they forge is unmeasured. The
engine still takes any routable answer from the system resolver first.

**Not measured.** No IPv6 on this line, and no mobile carrier. The scanners and
probes use TCP, TLS, HTTP and STUN echo, none needs ping.

In the app on an emulator, VPN mode, Fast, WARP off: Instagram, Facebook,
Discord and X over HTTP/3 returned 200, the app's own checks passed profile,
photo and video for X, YouTube and Instagram, Telegram and TikTok failed, and a
video on `146.75.120.158` came whole 9 of 10 times.

## 2026-12-31, the same line: QUIC to a blocked address, answered by another edge

The UDP block is by address, and it is not the whole provider. Behind an opener,
Cloudflare addresses such as `104.18.32.47` served the zones whose own address
was silent (discord.com, cdn.discordapp.com, x.com, medium.com), and Meta's
`57.144.0.0/14` served what `157.240.0.0/16` no longer did. The server name in
the QUIC handshake did not matter.

Meta edges are not interchangeable. The last octet picks the service:

| Last octet | Served | Answered 404 or a redirect |
| --- | --- | --- |
| `.34` | instagram.com, its photos and static files | Facebook, WhatsApp |
| `.128` | static.xx, scontent and video on fbcdn.net | |
| `.5` | scontent and video on fbcdn.net | static.xx, the Facebook pages |
| `.1` | facebook.com, static.xx, web.whatsapp.com | scontent and video (302) |

Fast now does this itself: a QUIC flow to a Cloudflare or Meta address that has
not answered in 250 ms is also sent to other edges that serve every name DNS
gave for that address, and the first long header wins. A client that added no
opener of its own, bound to the physical interface:

| Request | Address asked for | Without the engine | Through the engine |
| --- | --- | --- | --- |
| Instagram page | `157.240.0.174` | No answer | 200, 849 KB, 1.2 s |
| Instagram photo | `157.240.0.63` | No answer | 200, 0.5 s |
| Facebook script, photo, video | `157.240.0.6` | No answer | 200; 1.9 MB, 23 KB, 1.3 MB, each under 1 s |
| Facebook favicon | `157.240.0.35` | No answer | 200, 0.6 s |
| Discord avatar | `162.159.134.233` | No answer | 200, 0.4 s |
| x.com favicon | `172.66.0.227` | No answer | 200, 0.6 s |

In that table the names were given to the engine by the test. The app was then
checked on an emulator on the line, VPN mode, Fast with WARP off, names learned
from its own DNS: Instagram page, Facebook page, script, photo and video all
returned 200 over QUIC, and none of the five answered with the VPN off. Not
measured on a phone, nor on a mobile carrier.

Still without a path over QUIC: `abs.twimg.com` and the other Fastly names (no
working address found), and Cloudflare sites without HTTP/3 such as
chatgpt.com, which refuse the handshake so a browser falls back to TCP.

In Fast with WARP on, QUIC used to wait for WARP. It now goes direct until an
exit is verified.

## 2026-12-31, the same line: ways around the Telegram address block

| Attempt | Result |
| --- | --- |
| Telegram's published backup proxy (`apv3.stel.com`, fetched past the SNI block through the engine) | `194.221.250.50:443`, DC4 only: no TCP on the line, worked through a VPN |
| TCP relay (RFC 6062) on public TURN servers | None usable, on the line or through a VPN |
| Official Tor 16.0.4, no bridge | Connected; meek also connected, obfs4 and snowflake did not |
| The Android core's Tor (Aether 2.5.4), no bridge, emulator on the line | Ready in about 21 s; `req_DH_params` accepted for DC1 to DC5 and both media addresses |

In the app the core's Tor did not start at all: its file permission check
rejects Android's private directory. The launcher now skips that check on
Android. With Fast, WARP off and Tor on, all seven addresses accepted the key
exchange and `loc=IR` showed other sites still going direct.

## 2026-12-31, the same line: which Telegram addresses still answer

MTProto `req_pq_multi` on ports 443, 80 and 5222, bound to the physical
interface.

| Address | Result |
| --- | --- |
| `95.161.76.100` (DC2) | Answered on all three; 120 of 120 requests in a row, plain and obfuscated |
| `91.105.192.100` (CDN) | Answered on 443 and 80 |
| DC1, DC3, DC4, DC5 and the other DC2 addresses, media included | No TCP |
| `149.154.167.220` and `.99` (web front ends, WebSocket route) | No TCP |

The block is by address and MTProto carries no server name, so no ClientHello
method, SNI spoofing included, can reach the other data centres. An account or a
file that lives outside DC2 needs an exit. The line had no IPv6.

## 2026-12-30 about 23:00, the same line: keeping the QUIC opener

The opener is now kept per address and per site name (learned from DNS), hashed,
in the same history file as the TCP routes. On an instagram.com address that
needs STUN, the first connection of a fresh engine took 2.2 s; after a restart
with the saved history it took 0.7 s. The hint for a new address of a known
site is covered by a unit test, not measured on the line.

## 2026-12-30 close to midnight, the same line: full HTTP/3 downloads and media

Full downloads this time, not handshake replies, with sockets bound to the
physical interface.

### HTTP/3 behind one datagram

Without an opener no download started. With one, whole pages and ranges came
through: youtube.com 916 KB, instagram.com 489 KB, ytimg thumbnails, and 3 MB
ranges of a YouTube video (16 of 16, about 3.6 MB/s).

The opener that works depends on the address and changes over hours:

| Opener | Worked for | Failed for, in the same run |
| --- | --- | --- |
| STUN Binding Request | instagram.com, cdn.prod.website-files.com | youtube.com, google.com, yt3 |
| 32 bytes shaped as TURN ChannelData (`0x40 0x00`) | youtube.com, google.com, yt3 | instagram.com, cdn.prod.website-files.com |

Sending both openers on two sockets at once broke connections: servers route by
connection ID and answered "Peer address changed", and some answer the STUN
request itself. The engine therefore tries one path at a time, turns to the
other when nothing answers in 1.2 s and the client repeats its Initial, counts
only a long-header packet as an answer, and remembers the winner per address.
Through the engine: google.com 8 of 8, youtube.com 8 of 8, a thumbnail 5 to 8
of 8 across runs.

static.cdninstagram.com and abs.twimg.com never answered on QUIC; they load over
TCP.

### Media over TCP through the engine

Images and pages came through from YouTube (avatars and thumbnails), Instagram,
Facebook, X, WhatsApp, Discord, Iran International and BBC; YouTube video in
4 MB ranges (3 of 3). Not working: Telegram (address blocked), TikTok pages (cut
partway on some edges, HTTP 451 from TikTok on others), and BBC images failed
in one run and loaded in the next.

### A trap on the test PC

Windscribe was running with per-destination routes (67 `/32` entries: Google,
Cloudflare and X addresses among them), so an unbound socket, and everything the
Android emulator sends, left through the VPN for those addresses. UDP 443 did
not work through it. Only instagram.com, i.ytimg.com, iranintl.com and
googlevideo results from the emulator are results about this line.

## 2026-12-30 late night, the same line: DNS parser gaps, alerts, and DoH by address

Probes bound to the physical interface with a VPN running beside them. DNS cells
are repeated queries for blocked names; TLS cells count only full HTTP
downloads unless marked. Techniques in the DNS part follow CircumVolve (Zohaib
et al., CCS 2026); leaving out SNI follows Lange et al. (FOCI 2026).

### Plain DNS on port 53

| Query shape | Result | Which resolvers still answered it |
| --- | --- | --- |
| Nothing | Block page | none; ports 9953 (Quad9), 443 (OpenDNS) and 1253 (Yandex) were not hijacked at all |
| Reserved Z bit | 20 of 20 | 11 more resolvers tried also passed; NextDNS answered FORMERR |
| QNAME replaced by a forward compression pointer | 20 of 20 | 8.8.8.8, 94.140.14.15, NextDNS (16 of 20). Hijacked on 8.8.4.4 and 94.140.14.14 |
| First label literal, the rest by pointer | 20 of 20 | 8.8.8.8, 94.140.14.15 |
| ANCOUNT of 1 with no record | 18 of 20 | AdGuard, OpenDNS 5353, NextDNS. Google answered FORMERR |

TC, AA, AD, CD, opcode, extra authority or additional counts, two questions,
letter case and trailing bytes were all hijacked.

### Encrypted DNS

DoH sent to the resolver's address without SNI answered on Google, 1.0.0.1,
AdGuard and OpenDNS (1.1.1.1 answered some runs and refused the handshake in
others). The same resolvers with their name in SNI were reset. AdGuard DoT
without SNI also answered; port 853 did not connect to Google, Cloudflare or
Quad9.

### TLS over TCP

| First bytes of the connection | Result |
| --- | --- |
| Record version 0x0305, 0x0314 or 0x03ff | Full downloads, as with 0x0304. 0x0300 is reset |
| A `user_canceled` warning alert, then the ClientHello | Full downloads from YouTube, ytimg and google.com, in one segment or two. Google accepts it; Cloudflare and Meta abort |
| Change-cipher-spec appended after the ClientHello | Handshake passes, download stops at 24 to 130 KB |
| Other records appended or prepended | Refused by the server, or the same stall |
| SNI upper case, mixed case or with a trailing dot | Reset |

Instagram at its own address answered without SNI with a valid
`*.instagram.com` certificate and a full page.

## 2026-12-30 night, the same line: what lets a QUIC flow through

A probe sent real QUIC v1 Initials (with the site's name in the ClientHello)
from one socket and counted the server's replies, bound to the physical
interface. Six flows per row, five Initials each.

| First datagram of the flow | Flows answered |
| --- | --- |
| The QUIC Initial itself | 0 of 6, to every server tried |
| 64 random bytes | 6 of 6 |
| A fake QUIC v2 packet | 6 of 6 |
| One or two STUN Binding Requests | 6 of 6 |
| A STUN request sent after the first Initial | 0 of 6 |

The filter judges a UDP flow by its first datagram. STUN is not special: any
datagram that is not a QUIC v1 Initial passes, and it has to come first. In a
longer run of 30 Initials per flow, a flow either got every reply or none; no
cut after a number of packets was seen. Names were not filtered after the
opener (x.com, youtube.com and discord.com all answered on a Cloudflare
address). Some addresses stayed silent either way: the discord.com address
tried answered 0 of 6 and one youtube.com address 1 of 6, while a google.com
address answered for youtube.com. This measured handshake replies, not full
HTTP/3 downloads.

## 2026-12-30 evening, the same line: WARP through Aether

Each case ran the desktop core against the line with an existing WARP identity,
then fetched YouTube, Google, Instagram, Telegram, Discord, X and a YouTube
image through it and connected to a Telegram data centre. These replace the
WARP results below, which came from an older core.

| Case | Aether 2.4.0 | Aether 2.5.4 |
| --- | --- | --- |
| MASQUE H2, the core's own server names | Everything opened, up in 30 s (3 s through local anti-DPI) | Everything opened, up in 3 s |
| MASQUE H2 as `chess.com` or `chatgpt.com` | Failed, or connected and carried nothing | Connected, then "broken pipe" and no data |
| MASQUE H3, core default | Failed | Everything opened, up in 3 s |
| MASQUE H3 with `--opener stun` | Not available | Connected, then carried nothing |
| MASQUE H3 with `--handshake-via DE` | Not available | Exit reported DE, then carried nothing |
| WireGuard | Failed | Failed |

TikTok answered 451 through WARP. Every exit that worked was reported as `loc=IR`,
which is why refusing such an exit left Fast with none. Automatic discovery
reached a working exit in 5 s once it tried the core's defaults first; before
that it took 164 s. Each result is a single run.

## 2026-12-30, one Iranian fixed line (ParsOnline / Parsan Lin, AS16322)

How it was measured: a temporary harness on Windows with every socket bound to
the physical interface, because a VPN with split tunnelling was also running.
Real TLS handshakes with a Chrome ClientHello, then a full HTTP download of
pages and files from 30 KB to 900 KB. A handshake alone was not counted as
success. IPv6 was not available on this line and was not measured.

### TCP and TLS

| What was tried | Result |
| --- | --- |
| Nothing | Reset right after the ClientHello for x.com, youtube.com, ytimg.com, twimg.com, googlevideo.com |
| Split into TCP segments, pauses of 5 ms to 8 s | Reset every time: the filter reassembles and waits |
| Split the 5-byte record header | Reset |
| TTL-1 disorder at the SNI (in-process) | Reset |
| Cut into TLS records, pauses of 0 to 3 s | Handshake completes, then the download stops after 25 to 140 KB. Happens to google.com too, which is not blocked. x.com's 28 KB page fits under it |
| Many small delayed pieces | Timeout |
| ByeDPI `--oob 3+s`, `--disoob 3 --disorder 7`, TLS record plus OOB | Full downloads |
| ByeDPI `--fake -1 --ttl 8` | Almost every attempt |
| ByeDPI `--split`, `--disorder`, double split, `--auto` with tlsrec | Reset |
| Xray `fragment` with `packets: tlshello` (any interval) | Same stall as other record cuts; with a 5-10 ms interval x.com timed out |

The stall did not happen when the same record-cut connection went through a
VPN, so it is the path's doing, not the server's or the client's.

### Domain fronting (local CA, "MITM")

| Name shown on the wire | Reached | Result |
| --- | --- | --- |
| www.google.com | youtube.com, ytimg.com, youtubei.googleapis.com, googlevideo.com | Full downloads |
| pypi.org, www.python.org | abs.twimg.com | Full download |
| www.microsoft.com | instagram.com at its own address | Full page |
| ECH, outer name cloudflare-ech.com | x.com, api.x.com, twitter.com, t.co | Full downloads over HTTP/2 and HTTP/1.1. This name had been filtered since 2026-10-21 |
| none | discord.com | Full page over HTTP/2; over HTTP/1.1 the download stopped at 70-105 KB |
| www.cloudflare.com | x.com, discord.com, medium.com | 403: Cloudflare refuses the mismatch there |
| none | x.com | Once, early in the day, an address for x.com answered with a `*.x.com` certificate and served pages. An hour later both of its usual addresses refused the handshake, also through a VPN. Not used |

### By address and protocol

* Telegram: TCP did not connect to 11 of 13 data-centre addresses tried
  (149.154.0.0/16 and 91.108.0.0/16). `95.161.76.100` and `91.105.192.100`
  accepted TCP. No ClientHello method can help an address block.
* Telegram, 2026-12-30: `95.161.76.100` completes the MTProto key exchange for
  data centre 2, including its media connections, on ports 443, 80 and 5222.
  It refuses data centres 1, 3, 4 and 5. Balanced, Fast and SNI Spoof now dial
  the original data centre 2 address first and this one 400 ms later. Through
  Fast, `149.154.167.51`, `.151` and `.222` completed the exchange. File
  transfer in the Telegram app itself was not measured. Files kept in the other
  data centres still need an exit such as WARP or Psiphon.
* DNS: later the same day the system resolver path answered x.com with
  `10.10.34.36`, the filter's own address.
* UDP: DNS (8.8.8.8, 1.1.1.1), NTP, STUN and a QUIC version probe to port 443
  answered. No real QUIC v1 handshake completed to google, youtube,
  cloudflare, x.com or chatgpt.com (the client was not checked against an
  unfiltered path, because the VPN used as a control carried no QUIC either).
* WARP: MASQUE over HTTP/2 to `162.159.198.8:443` with SNI `chatgpt.com`
  connected and then broke repeatedly. The default SNI
  `consumer-masque.cloudflareclient.com` got no TLS answer. MASQUE over QUIC
  and WireGuard did not come up. `api.cloudflareclient.com` (registration) did
  not complete TLS.
* Psiphon: no established connection in several minutes.

### Other networks

Third-party reports from the same weeks disagree with this line, which is why
ktest measures instead of assuming. FilterNet's MCI audit (AS197207,
https://github.com/v7lthronyx1/filternet, `docs/MCI_FORENSIC_FINDINGS.md`)
reports TLS record splits getting a ServerHello where TCP splits were reset,
and downloads stalling after about 41 KB on some Fastly addresses. Its probes
judge the handshake, so they do not show whether a record-split download there
would finish.
