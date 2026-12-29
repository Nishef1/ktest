// Package autoconnect closes the operational anti-censorship loop: it
// classifies the active firewall, plans ranked candidates (never trusting
// static SIM/ISP names), validates sustained upload stability, caches winning
// recipes per network, and rotates automatically when a live path stalls.
package autoconnect

import (
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/packetdesync"
	"github.com/Nishef1/ktest/internal/pathdiag"
	"github.com/Nishef1/ktest/internal/smartproxy"
)

const (
	// DefaultClassifierCacheTTL keeps firewall classifications fresh without
	// re-probing on every quick reconnect.
	DefaultClassifierCacheTTL = 15 * time.Minute
)

// WhitelistedIPv4SNIs are field-tested safe SNIs for IPv4 masque-h2 (Dec 2026);
// blocked www.cloudflare.com is intentionally excluded on IPv4.
var WhitelistedIPv4SNIs = []string{
	"chatgpt.com",
	"www.chess.com",
	"cloudflareinsights.com",
	"chat.openai.com",
	"grok.com",
	"chess.com",
	"github.com",
	"speedtest.net",
	"npmjs.com",
	"sourceforge.net",
	"ilovepdf.com",
	"hcaptcha.com",
}

// MasqueEndpoints lists the known Cloudflare MASQUE endpoints probed for
// IPv4/IPv6 connectivity.
var MasqueEndpoints = []string{
	"162.159.198.2",
	"162.159.199.1",
	"2606:4700:103::1",
	"2606:4700:103::2",
}

// MasquePorts lists candidate MASQUE ports including alternate UDP ports.
var MasquePorts = []int{443, 8443, 4443, 8095, 4500, 1701, 500}

// CandidateRecipe describes one concrete connection strategy tried by the
// closed-loop Auto-Connect engine.
type CandidateRecipe struct {
	ID            string                        `json:"id"`
	Label         string                        `json:"label"`
	Kind          string                        `json:"kind"` // aether, desync, psiphon, windscribe, fronting
	Method        string                        `json:"method"`
	Endpoints     []string                      `json:"endpoints,omitempty"`
	Ports         []int                         `json:"ports,omitempty"`
	SNI           string                        `json:"sni,omitempty"`
	Fingerprint   string                        `json:"fingerprint,omitempty"`
	STUNOpener    bool                          `json:"stun_opener,omitempty"`
	HandshakeVia  string                        `json:"handshake_via,omitempty"`
	NAT64         string                        `json:"nat64,omitempty"`
	IPv6          bool                          `json:"ipv6,omitempty"`
	Reason        string                        `json:"reason"`
	EscalationKey smartproxy.EscalationStrategy `json:"escalation_key,omitempty"`
}

// PlanOptions controls platform capabilities and user policy when building the
// candidate list.
type PlanOptions struct {
	ForeignExit       bool
	ZeroCopyAvailable bool
	OOB0Available     bool
	Windows           bool
	HasRuntimeFlags   bool
}

func (o PlanOptions) resolved() PlanOptions {
	if !o.HasRuntimeFlags {
		o.ZeroCopyAvailable = packetdesync.ZeroCopySupported()
		o.OOB0Available = packetdesync.OOBSupported()
		o.Windows = runtime.GOOS == "windows"
	}
	return o
}

// BuildCandidatePlan maps detected firewall traits to an ordered list of
// CandidateRecipes without relying on static SIM/ISP names.
func BuildCandidatePlan(profile pathdiag.FirewallProfile, opts PlanOptions) []CandidateRecipe {
	opts = opts.resolved()
	handshakeVia := ""
	if opts.ForeignExit {
		handshakeVia = "DE"
	}

	h3STUN := CandidateRecipe{
		ID:            "aether:masque-h3:stun",
		Label:         "masque-h3 · STUN",
		Kind:          "aether",
		Method:        "masque-h3",
		Endpoints:     append([]string(nil), MasqueEndpoints...),
		Ports:         append([]int(nil), MasquePorts...),
		SNI:           WhitelistedIPv4SNIs[0],
		STUNOpener:    true,
		HandshakeVia:  handshakeVia,
		Reason:        "QUIC/UDP with RFC 8489 STUN opener bypasses SNI whitelist",
		EscalationKey: smartproxy.StrategyAetherTunnel,
	}

	h2WhitelistChrome := make([]CandidateRecipe, 0, len(WhitelistedIPv4SNIs))
	h2WhitelistFirefox := make([]CandidateRecipe, 0, len(WhitelistedIPv4SNIs))
	for _, sni := range WhitelistedIPv4SNIs {
		h2WhitelistChrome = append(h2WhitelistChrome, CandidateRecipe{
			ID:            "aether:masque-h2:chrome:" + sni,
			Label:         "masque-h2 · " + sni,
			Kind:          "aether",
			Method:        "masque-h2",
			Endpoints:     []string{"162.159.198.2", "162.159.199.1"},
			Ports:         []int{443, 8443, 4443},
			SNI:           sni,
			Fingerprint:   "chrome",
			Reason:        "whitelisted IPv4 SNI (excludes blocked www.cloudflare.com)",
			EscalationKey: smartproxy.StrategyAetherTunnel,
		})
		h2WhitelistFirefox = append(h2WhitelistFirefox, CandidateRecipe{
			ID:            "aether:masque-h2:firefox:" + sni,
			Label:         "masque-h2 · firefox · " + sni,
			Kind:          "aether",
			Method:        "masque-h2",
			Endpoints:     []string{"162.159.198.2", "162.159.199.1"},
			Ports:         []int{443, 8443, 4443},
			SNI:           sni,
			Fingerprint:   "firefox",
			Reason:        "non-Chrome fingerprint counters Irancell IPv4 throttling",
			EscalationKey: smartproxy.StrategyAetherTunnel,
		})
	}

	h2IPv6 := CandidateRecipe{
		ID:            "aether:masque-h2:ipv6",
		Label:         "masque-h2 · IPv6",
		Kind:          "aether",
		Method:        "masque-h2",
		Endpoints:     []string{"2606:4700:103::1", "2606:4700:103::2"},
		Ports:         []int{443, 8443},
		SNI:           WhitelistedIPv4SNIs[0],
		Fingerprint:   "chrome",
		IPv6:          true,
		Reason:        "IPv6 path is typically less restricted than IPv4",
		EscalationKey: smartproxy.StrategyAetherTunnel,
	}
	wgIPv6 := CandidateRecipe{
		ID:            "aether:wireguard:ipv6",
		Label:         "wireguard · IPv6",
		Kind:          "aether",
		Method:        "wireguard",
		Endpoints:     []string{"2606:4700:103::1", "2606:4700:103::2"},
		Ports:         append([]int(nil), MasquePorts...),
		IPv6:          true,
		Reason:        "IPv6 WireGuard avoids IPv4 SNI whitelist and upload caps",
		EscalationKey: smartproxy.StrategyAetherTunnel,
	}
	wgIPv4 := CandidateRecipe{
		ID:            "aether:wireguard:ipv4",
		Label:         "wireguard · IPv4",
		Kind:          "aether",
		Method:        "wireguard",
		Endpoints:     []string{"162.159.198.2", "162.159.199.1"},
		Ports:         append([]int(nil), MasquePorts...),
		Reason:        "WireGuard UDP encapsulation avoids TCP upload stall window",
		EscalationKey: smartproxy.StrategyAetherTunnel,
	}
	ffPreset := CandidateRecipe{
		ID:            "desync:ff",
		Label:         "F&F · tlshello-0-len",
		Kind:          "desync",
		Method:        "ff",
		Fingerprint:   "unsafe",
		Reason:        "Irancell F&F preset (tlshello-0-len + semi-python + unsafe)",
		EscalationKey: smartproxy.StrategyFF,
	}
	oobV6 := CandidateRecipe{
		ID:            "desync:oob.0:ipv6",
		Label:         "oob.0 · IPv6",
		Kind:          "desync",
		Method:        "oob.0",
		IPv6:          true,
		Reason:        "TCP urgent/OOB byte split targets IPv6 blacklist DPI",
		EscalationKey: smartproxy.StrategyOOB0,
	}
	tlsSplit := CandidateRecipe{
		ID:            "desync:tls_split",
		Label:         "tls_split · SNI midpoint",
		Kind:          "desync",
		Method:        "tls_split",
		Reason:        "lightweight client-side SNI midpoint split",
		EscalationKey: smartproxy.StrategyTLSSplit,
	}
	zeroCopy := CandidateRecipe{
		ID:            "desync:zerocopy",
		Label:         "Decoy222 · auto TTL",
		Kind:          "desync",
		Method:        "zerocopy",
		SNI:           WhitelistedIPv4SNIs[0],
		Reason:        "non-root MSG_ZEROCOPY decoy with live calibrated auto-TTL",
		EscalationKey: smartproxy.StrategyZeroCopy,
	}
	winDesync := CandidateRecipe{
		ID:            "desync:windows:zapret2-byedpi",
		Label:         "Zapret2 / ByeDPI",
		Kind:          "desync",
		Method:        "zapret2",
		Reason:        "Windows packet/socket desync fallback",
		EscalationKey: smartproxy.StrategyTLSSplit,
	}

	fallbacks := []CandidateRecipe{
		{
			ID:            "aether:gool-h2:auto",
			Label:         "gool-h2 · NAT64 auto",
			Kind:          "aether",
			Method:        "gool-h2",
			NAT64:         "auto",
			SNI:           WhitelistedIPv4SNIs[0],
			Reason:        "WireGuard-over-MASQUE fallback with NAT64",
			EscalationKey: smartproxy.StrategyAetherTunnel,
		},
		{
			ID:            "psiphon:auto",
			Label:         "Psiphon",
			Kind:          "psiphon",
			Method:        "psiphon",
			Reason:        "standalone obfuscated transport fallback",
			EscalationKey: smartproxy.StrategyAetherTunnel,
		},
		{
			ID:            "windscribe:wstunnel",
			Label:         "Windscribe wstunnel",
			Kind:          "windscribe",
			Method:        "wstunnel",
			Reason:        "WebSocket tunnel fallback",
			EscalationKey: smartproxy.StrategyAetherTunnel,
		},
		{
			ID:            "fronting:auto",
			Label:         "Domain fronting",
			Kind:          "fronting",
			Method:        "fronting",
			Reason:        "domain fronting fallback without ClientHello cutting",
			EscalationKey: smartproxy.StrategyAetherTunnel,
		},
	}

	localDesync := func() []CandidateRecipe {
		var list []CandidateRecipe
		if opts.ZeroCopyAvailable {
			list = append(list, zeroCopy)
		} else if opts.Windows {
			list = append(list, winDesync)
		}
		return list
	}

	var plan []CandidateRecipe
	switch {
	case profile.IPv4WhitelistActive:
		// MCI IPv4 whitelist / IP-SNI pairing.
		if profile.UDP15PacketDrop {
			// Promote TCP masque-h2 ahead of UDP when raw UDP drops after ~15 packets.
			plan = append(plan, h2WhitelistChrome...)
			plan = append(plan, h3STUN)
		} else {
			plan = append(plan, h3STUN)
			plan = append(plan, h2WhitelistChrome...)
		}
		plan = append(plan, localDesync()...)
		if profile.IPv6Available {
			plan = append(plan, h2IPv6, wgIPv6)
		}
		plan = append(plan, fallbacks...)

	case profile.UploadPacketThrottle:
		// Irancell upload-throttle firewall: non-Chrome fingerprint first.
		plan = append(plan, h2WhitelistFirefox...)
		if profile.IPv6Available {
			plan = append(plan, wgIPv6, h2IPv6)
		}
		plan = append(plan, wgIPv4, ffPreset)
		if profile.UDP15PacketDrop {
			// Keep STUN opener enabled on masque-h3 below TCP candidates.
			plan = append(plan, h3STUN)
		} else {
			plan = append(plan, h3STUN)
		}
		plan = append(plan, localDesync()...)
		plan = append(plan, h2WhitelistChrome...)
		plan = append(plan, fallbacks...)

	case profile.IPv6Available:
		// IPv6 available / blacklist firewall: promote IPv6 routes & oob.0.
		plan = append(plan, h2IPv6, wgIPv6)
		if opts.OOB0Available {
			plan = append(plan, oobV6)
		}
		plan = append(plan, tlsSplit)
		if profile.UDP15PacketDrop {
			plan = append(plan, h2WhitelistFirefox...)
			plan = append(plan, h3STUN)
		} else {
			plan = append(plan, h3STUN)
			plan = append(plan, h2WhitelistFirefox...)
		}
		plan = append(plan, localDesync()...)
		plan = append(plan, fallbacks...)

	default:
		if profile.UDP15PacketDrop {
			plan = append(plan, h2WhitelistFirefox...)
			plan = append(plan, h3STUN)
		} else {
			plan = append(plan, h3STUN)
			plan = append(plan, h2WhitelistFirefox...)
		}
		plan = append(plan, tlsSplit)
		plan = append(plan, localDesync()...)
		plan = append(plan, wgIPv4, ffPreset)
		plan = append(plan, fallbacks...)
	}

	// Deduplicate by ID preserving first occurrence order.
	seen := make(map[string]bool, len(plan))
	out := make([]CandidateRecipe, 0, len(plan))
	for _, r := range plan {
		if seen[r.ID] {
			continue
		}
		// Hard safety rule: never emit blocked www.cloudflare.com on IPv4 masque-h2.
		if !r.IPv6 && r.Method == "masque-h2" && strings.EqualFold(r.SNI, "www.cloudflare.com") {
			continue
		}
		seen[r.ID] = true
		out = append(out, r)
	}
	return out
}

// ClassifierCache memoizes FirewallProfile per network fingerprint with a
// short TTL (default 15m).
type ClassifierCache struct {
	mu      sync.Mutex
	maxAge  time.Duration
	now     func() time.Time
	entries map[string]cachedProfile
}

type cachedProfile struct {
	profile pathdiag.FirewallProfile
	at      time.Time
}

// NewClassifierCache creates an in-memory firewall profile cache.
func NewClassifierCache(maxAge time.Duration) *ClassifierCache {
	if maxAge <= 0 {
		maxAge = DefaultClassifierCacheTTL
	}
	return &ClassifierCache{
		maxAge:  maxAge,
		now:     time.Now,
		entries: make(map[string]cachedProfile),
	}
}

// Get returns a fresh cached profile for networkKey.
func (c *ClassifierCache) Get(networkKey string) (pathdiag.FirewallProfile, bool) {
	if c == nil || networkKey == "" {
		return pathdiag.FirewallProfile{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[networkKey]
	if !ok {
		return pathdiag.FirewallProfile{}, false
	}
	if age := c.now().Sub(e.at); age > c.maxAge || age < -time.Minute {
		delete(c.entries, networkKey)
		return pathdiag.FirewallProfile{}, false
	}
	return e.profile, true
}

// Set stores a firewall profile for networkKey.
func (c *ClassifierCache) Set(networkKey string, p pathdiag.FirewallProfile) {
	if c == nil || networkKey == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[networkKey] = cachedProfile{profile: p, at: c.now()}
}

// Invalidate clears networkKey (or all entries when empty).
func (c *ClassifierCache) Invalidate(networkKey string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if networkKey == "" {
		clear(c.entries)
		return
	}
	delete(c.entries, networkKey)
}

func reorderByPenalties(plan []CandidateRecipe, ladder *smartproxy.EscalationLadder, penalties map[string]int) []CandidateRecipe {
	out := append([]CandidateRecipe(nil), plan...)
	score := func(r CandidateRecipe) int {
		p := penalties[r.ID]
		if ladder != nil && r.EscalationKey != "" {
			p += ladder.Penalty(r.EscalationKey)
		}
		return p
	}
	sort.SliceStable(out, func(i, j int) bool {
		return score(out[i]) < score(out[j])
	})
	return out
}
