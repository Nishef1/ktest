// Package connectionpolicy owns the policy decisions and connection labels
// shared by the ktest terminal and Android UI. It does not start any engine.
package connectionpolicy

import (
	"time"

	"github.com/Nishef1/ktest/internal/smartproxy"
)

// Mode is the stable CLI mode identifier; Android must not invent new modes.
type Mode struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	Subtitle   string `json:"subtitle"`
	Available  bool   `json:"available"`
	Limitation string `json:"limitation,omitempty"`
	Details    string `json:"details,omitempty"`
}

// allModes is every CLI mode with its shared title, in terminal order.
func allModes() []Mode {
	return []Mode{
		{"balanced", "Balanced", "Local routes first; automatic Aether / Psiphon / Tor fallback", true,
			"Zapret2 is Windows-only.",
			"Local routes first; on-demand Aether, Psiphon and Tor fallback. Every site, AI included, takes whichever route works."},
		{"fast", "Fast", "Every local method, fronting and learned priors; native exits on demand", true,
			"No Psiphon, Tor or unidentified external SOCKS.",
			"Local Go, ByeDPI, Xray, Zapret and fronting routes with learned priors; Aether exits on demand, no Psiphon or Tor."},
		{"aether", "Aether", "Packaged MASQUE / WireGuard core", true,
			"Aether handles enrollment, scans and reconnect.",
			"Aether: search WARP MASQUE/WireGuard profiles only; tries direct Cloudflare API/edge, fragmented and anti-DPI registration paths for missing keys; every site uses any working WARP exit."},
		{"tor", "Aether to Tor", "Tor alone through Fast's local anti-DPI", true,
			"Requires a verified Tor circuit and foreign exit. First connection can take several minutes.",
			"Aether to Tor: Tor runs on its own (Tor inside WARP stalled at 15% in an Iranian test); no direct fallback for managed apps. Different Tor circuits can use different public IPs."},
		{"windscribe", "Windscribe", "Local-only anti-DPI bridge", false,
			"The desktop WStunnel, Xray and ByeDPI orchestration is not ported.",
			"OpenVPN TCP re-wrapped in Windscribe WStunnel (chosen SNI, optional own Cloudflare hostname) plus IP-preserving local anti-DPI (Xray TCP fragmentation, ByeDPI, TLS ClientHello desync). Psiphon, Aether, WARP, Tor, plain and remote exits OFF. Windscribe controls public VPN IP."},
		{"sni-spoof", "SNI Spoof", "Standalone TCP access · original ISP IP", true,
			"Requires compatible Android Xray and kernel. UDP/QUIC are not supported by this method.",
			"Local SNI helper only; no remote VPN exit, no Aether, Psiphon or Tor fallback. Uses the upstream default unless a custom helper hostname is supplied."},
		{"psiphon", "Aether to Psiphon", "Aether first, then Psiphon through it; CDN fronting as a fallback", true,
			"No WARP needed; CDN mode uses edges this network verified first. No external SOCKS substitution.",
			"Aether to Psiphon: Psiphon runs inside a verified WARP tunnel first (Aether first), then on its own with CDN fronting through Fast's local anti-DPI; verified foreign exit required, no Tor or direct fallback for managed apps. Android can pick the exit country."},
		{"windscribe-aether", "Windscribe through Aether", "WARP carrier for Windscribe", false,
			"Requires the genuine Aether carrier and Windscribe bridge; no Android port yet.",
			"WARP through Aether carries Windscribe OpenVPN TCP. Keep Aether running and exclude ktest/aether from Windscribe split tunneling. No direct, Psiphon or Tor fallback. Windscribe owns the final VPN exit."},
		{"lantern", "Lantern", "Multi-region Lantern proxy with country selection", true,
			"Requires the packaged Lantern core binary (liblantern.so / lantern.exe) for your platform.",
			"Lantern: standalone Radiance core with parallel multi-region server pool caching and optional exit country pinning."},
		{"mozilla", "Mozilla", "Mozilla VPN HTTPS CONNECT proxy (Firefox account)", true,
			"Requires a free Firefox account sign-in; monthly quota is enforced by Mozilla Guardian.",
			"Mozilla: pure Go SOCKS5 to TLS HTTP CONNECT relay with Firefox uTLS fingerprint, PKCE sign-in, Guardian ProxyPass auto-refresh, and live server list selection."},
	}
}

// AndroidModes is what the phone offers: the CLI modes that actually work
// there, with the terminal's names and order. Windscribe needs the desktop
// bridge and its own app's cooperation, so it is not listed at all rather
// than shown as a disabled card.
func AndroidModes() []Mode {
	byID := make(map[string]Mode)
	for _, m := range allModes() {
		byID[m.ID] = m
	}
	var out []Mode
	for _, id := range []string{"aether", "mozilla", "psiphon", "lantern", "sni-spoof", "balanced", "fast", "tor"} {
		out = append(out, byID[id])
	}
	return out
}

// Title and Details are shared by both clients; unknown modes never become made-up modes.
func Title(id string) string {
	for _, m := range allModes() {
		if m.ID == id {
			return m.Title
		}
	}
	return "Unknown"
}

func Details(id string) string {
	for _, m := range allModes() {
		if m.ID == id {
			return m.Details
		}
	}
	return ""
}

// Configure applies the exact CLI routing policies to a Go smart proxy.
// Transport launch, availability and Windscribe-specific validation are
// separate from this policy function.
func Configure(id string, cfg *smartproxy.Config) {
	switch id {
	case "balanced", "fast":
		cfg.MaxParallel = 6
		cfg.RecoverPinnedExit = true
		// A short head start: the learned or tested first choice usually
		// answers at once, and otherwise the next methods are already racing.
		if cfg.Stagger == 0 || cfg.Stagger > 200*time.Millisecond {
			cfg.Stagger = 200 * time.Millisecond
		}
		if id == "fast" {
			cfg.Stagger = 125 * time.Millisecond
		}
	case "sni-spoof":
		// A pinned loopback-only Xray, never a remote SOCKS substitute.
		cfg.LocalOnly = true
		cfg.RejectExits = true
	case "windscribe":
		cfg.PreferVerifiedExit = false
		cfg.RejectExits = true
		cfg.LocalOnly = true
	case "aether", "windscribe-aether":
		// Like PattNG: a working WARP carries every destination, wherever
		// its IP geolocates. No site is singled out; the user decides.
		// Windscribe through Aether has no direct path at all: its OpenVPN
		// rides the WARP carrier, which Windscribe then wraps.
		cfg.ExitRequired = func(string) bool { return true }
		cfg.FixedExit = id == "aether"
	case "psiphon", "tor", "lantern", "mozilla":
		cfg.ExitOnly = func(string) bool { return true }
		cfg.FixedExit = true
	}
}
