package aether

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// AllowedNAT64Countries lists the NAT64 exit country codes supported by Aether v2.5.0+.
var AllowedNAT64Countries = []string{"NL", "GB", "FI", "US"}

// ParseHandshakeVia validates an Aether v2.5.0+ --handshake-via value.
// Empty, "auto", or "off" disables handshake migration; otherwise it accepts
// either a two-letter Psiphon country code (e.g. "DE") or a socks5:// / http://
// proxy URL (host:port, no embedded credentials or fragment).
func ParseHandshakeVia(spec string) (string, error) {
	trimmed := strings.TrimSpace(spec)
	upper := strings.ToUpper(trimmed)
	if upper == "" || upper == "OFF" || upper == "AUTO" {
		return "", nil
	}
	if !strings.Contains(trimmed, "://") {
		return NormalizeRegion(trimmed)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Path != "" || u.RawQuery != "" {
		return "", errors.New("handshake-via proxy must be socks5://host:port or http://host:port without credentials")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "socks5" && scheme != "http" {
		return "", errors.New("handshake-via proxy scheme must be socks5 or http")
	}
	portStr := u.Port()
	if portStr == "" {
		return "", errors.New("handshake-via proxy URL must include an explicit port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", errors.New("handshake-via proxy port must be 1–65535")
	}
	return scheme + "://" + net.JoinHostPort(u.Hostname(), portStr), nil
}

// ValidateHandshakeViaForProfile ensures --handshake-via is only used with
// masque-h3 profiles (QUIC Connection Migration requires HTTP/3).
func ValidateHandshakeViaForProfile(p Profile, spec string) error {
	val, err := ParseHandshakeVia(spec)
	if err != nil {
		return err
	}
	if val == "" {
		return nil
	}
	if p.Transport() != "masque-h3" {
		return fmt.Errorf("--handshake-via is only supported with masque-h3 (got %s)", p.Transport())
	}
	return nil
}

// ValidateNAT64ForProfile ensures --nat64 is only used with gool profiles
// (gool-h2 / gool-h3) and only names supported NAT64 country codes or off/auto.
func ValidateNAT64ForProfile(p Profile, spec string) error {
	norm := strings.ToUpper(strings.TrimSpace(spec))
	if norm == "" || norm == "AUTO" {
		return nil
	}
	if t := p.Transport(); t != "gool-h2" && t != "gool-h3" {
		return fmt.Errorf("--nat64 is only supported with gool mode (got %s)", t)
	}
	if norm == "OFF" {
		return nil
	}
	allowed := map[string]bool{}
	for _, c := range AllowedNAT64Countries {
		allowed[c] = true
	}
	for _, part := range strings.Split(norm, ",") {
		code := strings.TrimSpace(part)
		if !allowed[code] {
			return fmt.Errorf("--nat64 country %q is unsupported; use NL, GB, FI, US, off or auto", code)
		}
	}
	return nil
}

// MaxMultiSNI is the core's cap on --masque-sni names (v2.5.0+).
const MaxMultiSNI = 12

// DefaultIPv4SNIs are the whitelisted IPv4 MASQUE SNI defaults, in
// preference order: the names the auto measurement tries first when the
// user has not chosen their own list.
var DefaultIPv4SNIs = []string{"chatgpt.com", "www.chess.com", "cloudflareinsights.com"}

// ParseMultiSNI validates a comma-separated list of domain names for Aether's
// multi-SNI --masque-sni flag (v2.5.0+).
func ParseMultiSNI(spec string) ([]string, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" || strings.EqualFold(trimmed, "auto") {
		return nil, nil
	}
	var out []string
	seen := map[string]bool{}
	for _, raw := range strings.Split(trimmed, ",") {
		name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if name == "" {
			continue
		}
		if len(name) > 253 || net.ParseIP(name) != nil || !strings.Contains(name, ".") {
			return nil, fmt.Errorf("invalid MASQUE SNI domain %q: not a server name (no IP addresses, schemes or ports)", raw)
		}
		for _, label := range strings.Split(name, ".") {
			if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return nil, fmt.Errorf("invalid MASQUE SNI domain %q: not a server name (no IP addresses, schemes or ports)", raw)
			}
			for _, ch := range label {
				if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
					return nil, fmt.Errorf("invalid MASQUE SNI domain %q: not a server name (no IP addresses, schemes or ports)", raw)
				}
			}
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("MASQUE SNI list is empty")
	}
	if len(out) > MaxMultiSNI {
		return nil, errors.New("MASQUE SNI accepts at most 12 domains")
	}
	return out, nil
}

// NormalizeMultiSNI is the persisted form of a multi-SNI choice: "auto"
// for empty/auto (the measured defaults, DefaultIPv4SNIs first), else the
// validated names joined by commas. It is idempotent, so a saved value
// reloads to itself.
func NormalizeMultiSNI(spec string) (string, error) {
	names, err := ParseMultiSNI(spec)
	if err != nil {
		return "", err
	}
	if len(names) == 0 {
		return "auto", nil
	}
	return strings.Join(names, ","), nil
}

// ValidateTransportForMethod checks transport options against an explicitly
// selected method. Auto/empty selects a racing profile set, where
// --handshake-via and --nat64 legitimately apply only to the masque-h3 and
// gool members respectively, so only the option values themselves are
// validated. An explicit incompatible method is rejected instead of the
// option being silently dropped at connect time.
func ValidateTransportForMethod(method string, o TransportOptions) error {
	if _, err := ParseHandshakeVia(o.HandshakeVia); err != nil {
		return err
	}
	method = strings.ToLower(strings.TrimSpace(method))
	var profile Profile
	switch method {
	case "", "auto":
		return ValidateNAT64ForProfile(Profile{Args: []string{"--gool", "--h3"}}, o.NAT64)
	case "masque-h3":
		profile = Profile{Args: []string{"--masque", "--h3"}}
	case "masque-h2":
		profile = Profile{Args: []string{"--masque", "--h2"}}
	case "gool-h3":
		profile = Profile{Args: []string{"--gool", "--h3"}}
	case "gool-h2":
		profile = Profile{Args: []string{"--gool", "--h2"}}
	case "mim-h3":
		profile = Profile{Args: []string{"--mim", "--h3"}}
	case "mim-h2":
		profile = Profile{Args: []string{"--mim", "--h2"}}
	case "wireguard":
		profile = Profile{Args: []string{"--wg"}}
	case "wiw":
		profile = Profile{Args: []string{"--wiw"}}
	default:
		return fmt.Errorf("unknown Aether method %q", method)
	}
	return ValidateTransportForProfile(profile, o)
}
