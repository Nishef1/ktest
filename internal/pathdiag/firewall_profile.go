package pathdiag

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/egresscheck"
)

// DefaultFirewallProbeTimeout bounds the entire auto-classifier pass so
// diagnostics and auto-connect remain fast and non-blocking.
const DefaultFirewallProbeTimeout = 5 * time.Second

// RecommendedMethod is one ranked mitigation suggested for the detected
// firewall profile.
type RecommendedMethod struct {
	Name        string `json:"name"`
	Transport   string `json:"transport"`
	Fingerprint string `json:"fingerprint,omitempty"`
	SNI         string `json:"sni,omitempty"`
	Reason      string `json:"reason"`
}

// FirewallProbeNote records the result of an individual classifier probe.
type FirewallProbeNote struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// FirewallProfile summarizes the active network's concrete censorship traits
// without relying on SIM/ISP branding.
type FirewallProfile struct {
	Label                string              `json:"label"`
	IPv6Available        bool                `json:"ipv6_available"`
	IPv4WhitelistActive  bool                `json:"ipv4_whitelist_active"`
	UploadPacketThrottle bool                `json:"upload_packet_throttle"`
	UDP15PacketDrop      bool                `json:"udp_15_packet_drop"`
	UDPFlowTested        bool                `json:"udp_flow_tested"`
	RecommendedPlan      []RecommendedMethod `json:"recommended_plan"`
	Probes               []FirewallProbeNote `json:"probes"`
	DurationMS           int64               `json:"duration_ms"`
}

// FirewallProber supplies the four fast signals consumed by ClassifyFirewall.
// Implementations must respect ctx cancellation.
type FirewallProber interface {
	ProbeIPv6(ctx context.Context) (ok bool, detail string)
	ProbeSNI(ctx context.Context, sni string) (ok bool, detail string)
	ProbeUploadThrottle(ctx context.Context) (throttled bool, detail string)
	ProbeUDP15Drop(ctx context.Context) (dropped, tested bool, detail string)
}

// ClassifyFirewall runs all probes concurrently within a bounded budget
// (default 5s), derives concrete firewall traits, and maps them to a ranked
// RecommendedPlan.
func ClassifyFirewall(parent context.Context, prober FirewallProber) FirewallProfile {
	if prober == nil {
		prober = DefaultFirewallProber{}
	}
	ctx, cancel := context.WithTimeout(parent, DefaultFirewallProbeTimeout)
	defer cancel()
	start := time.Now()

	var (
		wg             sync.WaitGroup
		v6OK           bool
		v6Detail       string
		whiteOK        bool
		whiteDetail    string
		blockedOK      bool
		blockedDetail  string
		throttle       bool
		throttleDetail string
		udpDrop        bool
		udpTested      bool
		udpDetail      string
	)
	wg.Add(5)
	go func() {
		defer wg.Done()
		v6OK, v6Detail = prober.ProbeIPv6(ctx)
	}()
	go func() {
		defer wg.Done()
		whiteOK, whiteDetail = prober.ProbeSNI(ctx, "chatgpt.com")
	}()
	go func() {
		defer wg.Done()
		blockedOK, blockedDetail = prober.ProbeSNI(ctx, "www.cloudflare.com")
	}()
	go func() {
		defer wg.Done()
		throttle, throttleDetail = prober.ProbeUploadThrottle(ctx)
	}()
	go func() {
		defer wg.Done()
		udpDrop, udpTested, udpDetail = prober.ProbeUDP15Drop(ctx)
	}()
	wg.Wait()

	profile := FirewallProfile{
		IPv6Available:        v6OK,
		IPv4WhitelistActive:  whiteOK && !blockedOK,
		UploadPacketThrottle: throttle,
		UDP15PacketDrop:      udpDrop,
		UDPFlowTested:        udpTested,
		Probes: []FirewallProbeNote{
			{Name: "ipv6", OK: v6OK, Detail: v6Detail},
			{Name: "sni_whitelist_chatgpt", OK: whiteOK, Detail: whiteDetail},
			{Name: "sni_default_cloudflare", OK: blockedOK, Detail: blockedDetail},
			{Name: "upload_throttle", OK: !throttle, Detail: throttleDetail},
			{Name: "udp_15_drop", OK: udpTested && !udpDrop, Detail: udpDetail},
		},
		DurationMS: time.Since(start).Milliseconds(),
	}
	profile.Label, profile.RecommendedPlan = BuildRecommendedPlan(profile)
	return profile
}

// BuildRecommendedPlan maps detected firewall traits to a human-readable
// profile label and ranked mitigation plan.
func BuildRecommendedPlan(p FirewallProfile) (string, []RecommendedMethod) {
	switch {
	case p.IPv4WhitelistActive:
		plan := []RecommendedMethod{
			{Name: "masque-h3 (STUN)", Transport: "masque-h3", SNI: "chatgpt.com", Reason: "QUIC/UDP with STUN opener bypasses SNI whitelist"},
			{Name: "Decoy222 (MSG_ZEROCOPY)", Transport: "zerocopy", SNI: "chatgpt.com", Reason: "short-TTL decoy SNI matches whitelisted IPv4 policy"},
			{Name: "masque-h2 + chatgpt.com", Transport: "masque-h2", Fingerprint: "firefox", SNI: "chatgpt.com", Reason: "whitelisted IPv4 SNI avoids blocked www.cloudflare.com"},
		}
		if p.UDP15PacketDrop {
			// When raw UDP drops after ~15 packets, promote TCP-based methods above raw QUIC.
			plan[0], plan[2] = plan[2], plan[0]
		}
		return "MCI-Whitelist-IPv4", plan
	case p.IPv6Available && p.UploadPacketThrottle:
		return "MCI-Blacklist-IPv6", []RecommendedMethod{
			{Name: "oob.0 (IPv6)", Transport: "oob.0", Reason: "TCP urgent/OOB byte splitting targets IPv6 blacklist DPI"},
			{Name: "WireGuard (IPv6)", Transport: "wireguard-v6", Reason: "IPv6 UDP tunnel avoids IPv4 packet-count throttling"},
			{Name: "masque-h2 (IPv6)", Transport: "masque-h2", Fingerprint: "chrome", Reason: "IPv6 masque-h2 remains unconstrained on many carriers"},
		}
	case p.UploadPacketThrottle:
		return "Irancell-Throttle", []RecommendedMethod{
			{Name: "F&F", Transport: "ff", Fingerprint: "unsafe", Reason: "tlshello-0-len + semi-python counters packet-count upload throttling"},
			{Name: "masque-h2 (firefox)", Transport: "masque-h2", Fingerprint: "firefox", SNI: "chatgpt.com", Reason: "avoids Chrome fingerprint sensitivity on Irancell IPv4"},
			{Name: "WireGuard", Transport: "wireguard", Reason: "UDP encapsulation avoids TCP upload stall window"},
		}
	case p.UDP15PacketDrop:
		return "UDP-15-Packet-Drop", []RecommendedMethod{
			{Name: "masque-h2 (firefox)", Transport: "masque-h2", Fingerprint: "firefox", SNI: "chatgpt.com", Reason: "TCP/H2 avoids UDP ~15-packet drop"},
			{Name: "tls_split", Transport: "tls_split", Reason: "SNI-midpoint TCP split without UDP dependency"},
			{Name: "masque-h3 (STUN)", Transport: "masque-h3", SNI: "chatgpt.com", Reason: "try STUN-prefixed UDP opener if available"},
		}
	case p.IPv6Available:
		return "DualStack-Open", []RecommendedMethod{
			{Name: "masque-h2 (IPv6)", Transport: "masque-h2", Fingerprint: "chrome", Reason: "IPv6 available with no whitelist/throttle detected"},
			{Name: "direct / tls_split", Transport: "tls_split", Reason: "lightweight client-side baseline"},
			{Name: "masque-h3", Transport: "masque-h3", SNI: "chatgpt.com", Reason: "low-latency QUIC transport"},
		}
	default:
		return "Open-Or-Unknown", []RecommendedMethod{
			{Name: "direct / tls_split", Transport: "tls_split", Reason: "baseline TCP path"},
			{Name: "masque-h2 (firefox)", Transport: "masque-h2", Fingerprint: "firefox", SNI: "chatgpt.com", Reason: "safe IPv4 fallback"},
			{Name: "masque-h3", Transport: "masque-h3", SNI: "chatgpt.com", Reason: "QUIC fallback"},
		}
	}
}

// DefaultFirewallProber executes lightweight, stdlib-only network probes.
// The zero value uses public STUN servers for the UDP flow probe.
type DefaultFirewallProber struct{ STUNServers []string }

func (DefaultFirewallProber) ProbeIPv6(ctx context.Context) (bool, string) {
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(ctx, "tcp6", "[2606:4700:4700::1111]:443")
	if err != nil {
		return false, err.Error()
	}
	_ = conn.Close()
	return true, "tcp6 reachable"
}

func (DefaultFirewallProber) ProbeSNI(ctx context.Context, sni string) (bool, string) {
	d := net.Dialer{Timeout: 2 * time.Second}
	conn, err := d.DialContext(ctx, "tcp4", "1.1.1.1:443")
	if err != nil {
		return false, err.Error()
	}
	defer conn.Close()
	tc := tls.Client(conn, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         sni,
		InsecureSkipVerify: true, // SNI reachability probe only; no data exchanged.
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		return false, err.Error()
	}
	_ = tc.Close()
	return true, "tls handshake ok"
}

func (DefaultFirewallProber) ProbeUploadThrottle(ctx context.Context) (bool, string) {
	res := egresscheck.ProbeUpload(ctx, egresscheck.UploadProbeConfig{
		TotalBytes:   512 << 10, // fast 512 KiB bounded check for auto-classifier
		StallTimeout: 2500 * time.Millisecond,
		TotalTimeout: 4 * time.Second,
	})
	return res.Status == egresscheck.UploadStalled, res.Detail
}

func (p DefaultFirewallProber) ProbeUDP15Drop(ctx context.Context) (bool, bool, string) {
	servers := p.STUNServers
	if len(servers) == 0 {
		servers = defaultSTUNServers
	}
	return probeUDPFlow(ctx, servers)
}
