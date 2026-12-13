package aether

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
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
	return Profile{Label: p.Label, Args: append(append([]string(nil), p.Args...), "--psiphon-region", region)}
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
	if o.HandshakeVia == "" || o.HandshakeVia == "OFF" || o.HandshakeVia == "AUTO" {
		o.HandshakeVia = ""
	} else if _, err := NormalizeRegion(o.HandshakeVia); err != nil {
		return TransportOptions{}, errors.New("H3 handshake region must be off or a two-letter country code")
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
	MasqueCountry string `json:"masque_country,omitempty"`
	WGCountry     string `json:"wg_country,omitempty"`
	MimCountry    string `json:"mim_country,omitempty"`
	WiWCountry    string `json:"wiw_country,omitempty"`
	ExitSeconds   string `json:"exit_seconds,omitempty"`
	MasquePeer    string `json:"masque_peer,omitempty"`
	WGPeer        string `json:"wg_peer,omitempty"`
	GoolPeer      string `json:"gool_peer,omitempty"`
	MimPeers      string `json:"mim_peers,omitempty"`
	WiWPeers      string `json:"wiw_peers,omitempty"`
	MasqueMTU     string `json:"masque_mtu,omitempty"`
	GoolMTU       string `json:"gool_mtu,omitempty"`
	MimMTU        string `json:"mim_mtu,omitempty"`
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
		default:
			value, err = normalizePeers(value, strings.HasSuffix(key, "_peers"))
		}
		if err != nil {
			return r, fmt.Errorf("%s: %w", key, err)
		}
		*dest = value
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
	const marker = " · outer MTU "
	_, tail, ok := strings.Cut(p.Label, marker)
	if !ok {
		return ""
	}
	value := strings.Fields(tail)
	if len(value) != 0 {
		mtu, err := strconv.Atoi(value[0])
		if err == nil && mtu >= 1280 && mtu <= 1500 {
			return strconv.Itoa(mtu)
		}
	}
	return ""
}
