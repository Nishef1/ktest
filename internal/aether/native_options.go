package aether

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// NormalizeRegion validates a Psiphon exit country (two letters, e.g. DE) and
// returns it in upper case. Empty means Psiphon's own choice.
func NormalizeRegion(code string) (string, error) {
	code = strings.ToUpper(strings.TrimSpace(code))
	if code == "" {
		return "", nil
	}
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return "", errors.New("Psiphon country must be a two-letter code such as DE")
	}
	return code, nil
}

// WithPsiphonRegion adds the exit country to a Psiphon profile; other profiles
// and profiles that already name a country are returned unchanged.
func WithPsiphonRegion(p Profile, region string) Profile {
	if region == "" || !(p.Psiphon() || p.ChainFlag() == "--psiphon") || p.Has("--psiphon-region") {
		return p
	}
	return Profile{Label: p.Label, Args: append(append([]string(nil), p.Args...), "--psiphon-region", region), MTU: p.MTU}
}

// StandaloneProfiles are the Psiphon or Tor profiles of a mode and method, in
// the order both the terminal and Android try them: through WARP first (Aether
// first, as in Oblivion), then on their own. In Psiphon mode Auto leaves out
// plain Psiphon, which does not connect from Iran.
func StandaloneProfiles(mode, method string) ([]Profile, error) {
	profiles, err := ParseProfiles(DefaultProfiles, "", "")
	if err != nil {
		return nil, err
	}
	if mode == "tor" {
		profiles = append(profiles, Profile{Label: "Tor-only", Args: []string{"--tor-only"}})
	}
	profiles = FilterMethodForMode(ProfilesForMode(profiles, mode), method, mode)
	if len(profiles) == 0 {
		return nil, errors.New("selected method is incompatible with this mode")
	}
	return profiles, nil
}

// ExposeChain makes a Psiphon or Tor chain profile (see Profile.ChainFlag)
// answer on the given port. Aether serves the WARP exit on --bind and the chain
// on --psiphon-bind or --tor-bind; KTest verifies and routes through the chain,
// so the WARP proxy moves to a spare loopback port. Other profiles are returned
// unchanged.
func ExposeChain(p Profile, args []string, port int) ([]string, error) {
	flag := p.ChainFlag()
	if flag == "" {
		return args, nil
	}
	spare, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	inner := spare.Addr().String()
	_ = spare.Close() // Aether binds its own socket
	bind := "--psiphon-bind"
	if flag == "--tor" {
		bind = "--tor-bind"
	}
	out := append([]string(nil), args...)
	replaced := false
	for i := 0; i+1 < len(out); i++ {
		if out[i] == "--bind" {
			out[i+1], replaced = inner, true
		}
	}
	if !replaced {
		return nil, fmt.Errorf("%s profile has no --bind to move", strings.TrimPrefix(flag, "--"))
	}
	return append(out, bind, fmt.Sprintf("127.0.0.1:%d", port)), nil
}

type TransportOptions struct {
	HandshakeVia string
	NAT64        string
	Opener       string
	GoolExitLoc  string
	Routes       RouteOptions
}

func ParseTransportOptions(handshakeVia, nat64, opener string) (TransportOptions, error) {
	o := TransportOptions{
		HandshakeVia: strings.ToUpper(strings.TrimSpace(handshakeVia)),
		NAT64:        strings.ToUpper(strings.TrimSpace(nat64)),
		Opener:       strings.ToLower(strings.TrimSpace(opener)),
	}
	if parsedHV, err := ParseHandshakeVia(handshakeVia); err != nil {
		return TransportOptions{}, errors.New("H3 handshake via must be off, a two-letter country code, or a socks5:// / http:// proxy URL")
	} else {
		o.HandshakeVia = parsedHV
	}
	switch o.NAT64 {
	case "", "AUTO":
		o.NAT64 = ""
	case "OFF":
		o.NAT64 = "off"
	default:
		var countries []string
		seen := map[string]bool{}
		for _, code := range strings.Split(o.NAT64, ",") {
			code = strings.TrimSpace(code)
			switch code {
			case "NL", "GB", "FI", "US":
			default:
				return TransportOptions{}, errors.New("Gool NAT64 must be auto, off, NL, GB, FI, US or a list of these countries")
			}
			if !seen[code] {
				countries = append(countries, code)
				seen[code] = true
			}
		}
		o.NAT64 = strings.Join(countries, ",")
	}
	switch o.Opener {
	case "", "auto":
		o.Opener = ""
	case "off", "stun", "quic-v2":
	default:
		return TransportOptions{}, errors.New("H3 opener must be auto, stun, quic-v2 or off")
	}
	return o, nil
}

func (o TransportOptions) Key() string {
	if o == (TransportOptions{}) {
		return ""
	}
	return "|" + o.HandshakeVia + "|" + o.NAT64 + "|" + o.Opener + "|" + o.GoolExitLoc + o.Routes.Key()
}

func (p Profile) HandshakeUsesPsiphon() bool {
	v := p.Value("--handshake-via")
	if strings.Contains(v, "://") {
		return false
	}
	code, err := NormalizeRegion(v)
	return err == nil && code != ""
}

func ParseTransportOptionsWithExit(handshakeVia, nat64, opener, goolExitLoc string) (TransportOptions, error) {
	o, err := ParseTransportOptions(handshakeVia, nat64, opener)
	if err != nil {
		return o, err
	}
	o.GoolExitLoc, err = NormalizeExitLocation(goolExitLoc)
	return o, err
}

func NormalizeExitLocation(spec string) (string, error) {
	spec = strings.ToUpper(strings.TrimSpace(spec))
	switch spec {
	case "", "AUTO", "ANY", "OFF":
		return "", nil
	}
	prefix := ""
	if strings.HasPrefix(spec, "!") {
		prefix, spec = "!", strings.TrimPrefix(spec, "!")
	}
	codes := strings.Split(spec, ",")
	if len(codes) > 32 {
		return "", errors.New("at most 32 exit countries")
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(codes))
	for _, code := range codes {
		code = strings.TrimSpace(code)
		if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
			return "", errors.New("exit location must be auto, country codes such as NL,GB, or an exclusion such as !IR")
		}
		if !seen[code] {
			out = append(out, code)
			seen[code] = true
		}
	}
	return prefix + strings.Join(out, ","), nil
}

type RouteOptions struct {
	AntiDPI        string `json:"anti_dpi,omitempty"`
	SNISpoofDomain string `json:"sni_spoof_domain,omitempty"`
	H3HelperRegion string `json:"h3_helper_region,omitempty"`
	MasqueCountry  string `json:"masque_country,omitempty"`
	WGCountry      string `json:"wg_country,omitempty"`
	MimCountry     string `json:"mim_country,omitempty"`
	WiWCountry     string `json:"wiw_country,omitempty"`
	ExitSeconds    string `json:"exit_seconds,omitempty"`
	MasquePeer     string `json:"masque_peer,omitempty"`
	WGPeer         string `json:"wg_peer,omitempty"`
	GoolPeer       string `json:"gool_peer,omitempty"`
	MimPeers       string `json:"mim_peers,omitempty"`
	WiWPeers       string `json:"wiw_peers,omitempty"`
	MasqueMTU      string `json:"masque_mtu,omitempty"`
	GoolMTU        string `json:"gool_mtu,omitempty"`
	MimMTU         string `json:"mim_mtu,omitempty"`
	ECHMode        string `json:"ech_mode,omitempty"`
	ECHDomain      string `json:"ech_domain,omitempty"`
	ECHDNS         string `json:"ech_dns,omitempty"`
	TLSVerify      string `json:"tls_verify,omitempty"`
	TLSGroups      string `json:"tls_groups,omitempty"`
	TLSKeyShares   string `json:"tls_key_shares,omitempty"`
	TLSSigAlgs     string `json:"tls_sigalgs,omitempty"`
	TLSCompress    string `json:"tls_compress,omitempty"`
	H2Upstream     string `json:"h2_upstream,omitempty"`
}

func (r RouteOptions) Key() string {
	if r == (RouteOptions{}) {
		return ""
	}
	raw, _ := json.Marshal(r)
	return "|" + string(raw)
}

func ParseRouteOptions(raw string) (RouteOptions, error) {
	var r RouteOptions
	if strings.TrimSpace(raw) == "" {
		return r, nil
	}
	if len(raw) > 4096 || !strings.HasPrefix(strings.TrimSpace(raw), "{") {
		return r, errors.New("invalid Aether route settings")
	}
	var fields map[string]string
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		return r, err
	}
	for key, value := range fields {
		var dest *string
		switch key {
		case "anti_dpi":
			dest = &r.AntiDPI
		case "sni_spoof_domain":
			dest = &r.SNISpoofDomain
		case "h3_helper_region":
			dest = &r.H3HelperRegion
		case "masque_country":
			dest = &r.MasqueCountry
		case "wg_country":
			dest = &r.WGCountry
		case "mim_country":
			dest = &r.MimCountry
		case "wiw_country":
			dest = &r.WiWCountry
		case "exit_seconds":
			dest = &r.ExitSeconds
		case "masque_peer":
			dest = &r.MasquePeer
		case "wg_peer":
			dest = &r.WGPeer
		case "gool_peer":
			dest = &r.GoolPeer
		case "mim_peers":
			dest = &r.MimPeers
		case "wiw_peers":
			dest = &r.WiWPeers
		case "masque_mtu":
			dest = &r.MasqueMTU
		case "gool_mtu":
			dest = &r.GoolMTU
		case "mim_mtu":
			dest = &r.MimMTU
		case "ech_mode":
			dest = &r.ECHMode
		case "ech_domain":
			dest = &r.ECHDomain
		case "ech_dns":
			dest = &r.ECHDNS
		case "tls_verify":
			dest = &r.TLSVerify
		case "tls_groups":
			dest = &r.TLSGroups
		case "tls_key_shares":
			dest = &r.TLSKeyShares
		case "tls_sigalgs":
			dest = &r.TLSSigAlgs
		case "tls_compress":
			dest = &r.TLSCompress
		case "h2_upstream":
			dest = &r.H2Upstream
		default:
			return r, fmt.Errorf("unknown Aether route setting %q", key)
		}
		value = strings.TrimSpace(value)
		if strings.EqualFold(value, "auto") {
			value = ""
		}
		var err error
		switch {
		case strings.HasSuffix(key, "_country"):
			value, err = NormalizeExitLocation(value)
		case key == "exit_seconds":
			if value != "" {
				seconds, e := strconv.Atoi(value)
				if e != nil || seconds < 60 || seconds > 86400 {
					return r, errors.New("exit recheck must be 60–86400 seconds or auto")
				}
				value = strconv.Itoa(seconds)
			}
		case strings.HasSuffix(key, "_mtu"):
			if value != "" {
				mtu, e := strconv.Atoi(value)
				if e != nil || mtu < 1280 || mtu > 1500 {
					return r, errors.New("MASQUE outer MTU must be 1280–1500 or auto")
				}
				value = strconv.Itoa(mtu)
			}
		case key == "h3_helper_region":
			if strings.EqualFold(value, "off") {
				value = ""
			}
			value, err = NormalizeRegion(value)
		case key == "anti_dpi":
			value = strings.ToLower(value)
			if value != "" && value != "off" && value != "manual" {
				err = errors.New("Aether anti-DPI must be auto, off or manual")
			}
		case key == "ech_mode":
			value = strings.ToLower(value)
			if value != "" && value != "on" && value != "off" {
				err = errors.New("ECH must be auto, on or off")
			}
		case key == "tls_verify":
			value = strings.ToLower(value)
			if value != "" && value != "on" {
				err = errors.New("TLS verification must be auto or on")
			}
		case key == "ech_domain" || key == "sni_spoof_domain":
			value = strings.ToLower(value)
			if value != "" && (!strings.Contains(value, ".") || len(value) > 253 || strings.ContainsAny(value, ":/ @?#")) {
				err = errors.New("domain must be a DNS hostname")
			}
			for _, label := range strings.Split(value, ".") {
				if value != "" && (label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-")) {
					err = errors.New("invalid DNS hostname")
				}
				for _, ch := range label {
					if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
						err = errors.New("invalid DNS hostname")
					}
				}
			}
		case key == "ech_dns", key == "h2_upstream":
			if value != "" {
				u, e := url.Parse(value)
				if e != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
					err = errors.New("invalid URL or embedded credentials")
				} else if key == "ech_dns" {
					if u.Scheme != "https" && u.Scheme != "udp" && u.Scheme != "tcp" {
						err = errors.New("ECH DNS requires https, udp or tcp URL")
					}
					if u.Scheme != "https" && (net.ParseIP(u.Hostname()) == nil || u.Path != "" || u.RawQuery != "") {
						err = errors.New("plain ECH DNS requires an IP address without path or query")
					}
				} else if (u.Scheme != "socks5" && u.Scheme != "http") || u.Port() == "" || u.Path != "" || u.RawQuery != "" {
					err = errors.New("H2 upstream requires socks5://host:port or http://host:port without credentials")
				}
				if err == nil && u.Port() != "" {
					port, e := strconv.Atoi(u.Port())
					if e != nil || port < 1 || port > 65535 {
						err = errors.New("invalid port")
					}
				}
			}
		case strings.HasPrefix(key, "tls_"):
			if len(value) > 512 {
				err = errors.New("TLS list too long")
			}
			for _, ch := range value {
				if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == ':' || ch == '_' || ch == '-') {
					err = errors.New("TLS list requires colon-separated algorithm names")
				}
			}
			if value != "" {
				for _, item := range strings.Split(value, ":") {
					if item == "" || key == "tls_compress" && item != "zlib" && item != "brotli" && item != "zstd" {
						err = errors.New("invalid TLS algorithm list")
					}
				}
			}
		default:
			value, err = normalizePeers(value, strings.HasSuffix(key, "_peers"))
		}
		if err != nil {
			return r, fmt.Errorf("%s: %w", key, err)
		}
		*dest = value
	}
	if (r.ECHDomain != "" || r.ECHDNS != "") && r.ECHMode != "on" {
		return r, errors.New("custom ECH domain or DNS requires ECH on")
	}
	return r, nil
}

func normalizePeers(value string, nested bool) (string, error) {
	if value == "" {
		return "", nil
	}
	parts := strings.Split(value, ",")
	if len(parts) > 2 || len(parts) > 1 && !nested {
		return "", errors.New("one peer or two nested peers required")
	}
	for i, part := range parts {
		addr, err := netip.ParseAddrPort(strings.TrimSpace(part))
		if err != nil || addr.Port() == 0 || !addr.Addr().IsGlobalUnicast() || addr.Addr().IsPrivate() || addr.Addr().Is4In6() || addr.Addr().Zone() != "" {
			return "", errors.New("peer requires a public IP:port; bracket IPv6")
		}
		parts[i] = addr.String()
	}
	return strings.Join(parts, ","), nil
}

func (r RouteOptions) ForTransport(transport string) (country, flag, peer string) {
	switch transport {
	case "masque-h2", "masque-h3":
		return r.MasqueCountry, "--peer", r.MasquePeer
	case "wireguard":
		return r.WGCountry, "--peer", r.WGPeer
	case "gool-h2", "gool-h3":
		return "", "--gool-peer", r.GoolPeer
	case "mim-h2", "mim-h3":
		return r.MimCountry, "--mim-peers", r.MimPeers
	case "wiw":
		return r.WiWCountry, "--wiw-peers", r.WiWPeers
	}
	return "", "", ""
}

func PeerMatchesFamily(p Profile, peer string) bool {
	first, _, _ := strings.Cut(peer, ",")
	addr, err := netip.ParseAddrPort(first)
	return err == nil && !(p.Has("-6") && addr.Addr().Is4() || p.Has("-4") && addr.Addr().Is6())
}

func (r RouteOptions) MTUForTransport(method string) string {
	switch method {
	case "masque-h2", "masque-h3":
		return r.MasqueMTU
	case "gool-h2", "gool-h3":
		return r.GoolMTU
	case "mim-h2", "mim-h3":
		return r.MimMTU
	}
	return ""
}

func (p Profile) RequestedMTU() string {
	mtu, err := strconv.Atoi(p.MTU)
	if err == nil && mtu >= 1280 && mtu <= 1500 {
		return strconv.Itoa(mtu)
	}
	return ""
}

func (r RouteOptions) CustomTLS() bool {
	return r.ECHMode == "on" || r.TLSVerify != "" || r.TLSGroups != "" || r.TLSKeyShares != "" || r.TLSSigAlgs != "" || r.TLSCompress != "" || r.H2Upstream != ""
}

func (r RouteOptions) ValidateSNI(sni string) error {
	if r.ECHMode == "on" && sni != "auto" {
		return errors.New("required ECH cannot be combined with manual MASQUE SNI; choose Auto SNI")
	}
	return nil
}

func (r RouteOptions) ValidateListeners(addresses ...string) error {
	if r.H2Upstream == "" {
		return nil
	}
	u, err := url.Parse(r.H2Upstream)
	if err != nil {
		return err
	}
	host := strings.ToLower(u.Hostname())
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil
	}
	for _, address := range addresses {
		_, port, err := net.SplitHostPort(address)
		if err == nil && port == u.Port() {
			return errors.New("H2 upstream cannot use KTest's own listener port")
		}
	}
	return nil
}

// ValidateTransportForProfile checks mode-specific transport constraints
// (--handshake-via only on masque-h3; --nat64 only on gool-h2/gool-h3).
func ValidateTransportForProfile(p Profile, o TransportOptions) error {
	if err := ValidateHandshakeViaForProfile(p, o.HandshakeVia); err != nil {
		return err
	}
	return ValidateNAT64ForProfile(p, o.NAT64)
}
