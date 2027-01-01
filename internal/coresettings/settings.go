package coresettings

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/Nishef1/ktest/internal/connectiondns"
	"github.com/Nishef1/ktest/internal/corelog"
)

const (
	ResolveNone    = "none"
	ResolveHosts   = "hosts"
	ResolveReplace = "replace"

	DefaultLANPort   = 10880
	DefaultDirectDNS = "localhost"
	DefaultLocalDNS  = "178.22.122.100"
)

type Settings struct {
	Sniffing         bool   `json:"sniffing"`
	RouteOnly        bool   `json:"route_only"`
	LogLevel         string `json:"log_level"`
	DomainResolution string `json:"domain_resolution"`
	TrustDevice      bool   `json:"trust_device"`
	LocalProxy       bool   `json:"local_proxy"`
	LAN              bool   `json:"lan"`
	LANPort          int    `json:"lan_port"`
	LANAuth          bool   `json:"lan_auth"`
	LANUser          string `json:"lan_user"`
	LANPassword      string `json:"lan_password"`
	UDP              bool   `json:"socks_udp"`
	DirectDNS        string `json:"direct_dns"`
	LocalDNS         bool   `json:"local_dns"`
	LocalDNSServer   string `json:"local_dns_server"`
	Hosts            string `json:"hosts"`
	Mux              bool   `json:"mux"`
	MuxConcurrency   int    `json:"mux_concurrency"`
	Fragment         bool   `json:"fragment"`
	FragmentPackets  string `json:"fragment_packets"`
	FragmentLength   string `json:"fragment_length"`
	FragmentInterval string `json:"fragment_interval"`
	AntiDPI          bool   `json:"anti_dpi"`
}

func Default() Settings {
	return Settings{
		Sniffing: true, LogLevel: "warning", DomainResolution: ResolveHosts,
		LocalProxy: true, LANPort: DefaultLANPort, UDP: true,
		DirectDNS: DefaultDirectDNS, LocalDNSServer: DefaultLocalDNS,
		MuxConcurrency: 8, FragmentPackets: "tlshello", FragmentLength: "50-100", FragmentInterval: "10-20",
	}
}

func Parse(raw string) (Settings, error) {
	s := Default()
	if strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			return Settings{}, errors.New("core settings are not valid")
		}
	}
	return s.normalized()
}

func (s Settings) normalized() (Settings, error) {
	if !corelog.ValidLevel(s.LogLevel) {
		return Settings{}, errors.New("unknown log level")
	}
	switch s.DomainResolution {
	case ResolveNone, ResolveHosts, ResolveReplace:
	default:
		return Settings{}, errors.New("unknown outbound domain resolution")
	}
	if s.LANPort < 1024 || s.LANPort > 65535 {
		return Settings{}, errors.New("the LAN sharing port must be between 1024 and 65535")
	}
	if s.LAN && s.LANAuth && (s.LANUser == "" || s.LANPassword == "") {
		return Settings{}, errors.New("enter a username and a password for LAN sharing, or stop requiring them")
	}
	if len(s.LANUser) > 255 || len(s.LANPassword) > 255 {
		return Settings{}, errors.New("the LAN sharing username and password can have at most 255 characters")
	}
	if s.MuxConcurrency < 1 || s.MuxConcurrency > 128 {
		return Settings{}, errors.New("multiplexing can use 1 to 128 streams per connection")
	}
	var err error
	if s.FragmentPackets != "tlshello" {
		if s.FragmentPackets, err = normalizeRange(s.FragmentPackets, 1, 100); err != nil {
			return Settings{}, fmt.Errorf("fragment packets: %w", err)
		}
	}
	if s.FragmentLength, err = normalizeRange(s.FragmentLength, 1, 1500); err != nil {
		return Settings{}, fmt.Errorf("fragment length: %w", err)
	}
	if s.FragmentInterval, err = normalizeRange(s.FragmentInterval, 0, 1000); err != nil {
		return Settings{}, fmt.Errorf("fragment interval: %w", err)
	}
	if s.DirectDNS, err = NormalizeDirectDNS(s.DirectDNS); err != nil {
		return Settings{}, fmt.Errorf("direct DNS: %w", err)
	}
	if s.LocalDNS {
		if s.LocalDNSServer, err = connectiondns.NormalizeServer(s.LocalDNSServer); err != nil {
			return Settings{}, fmt.Errorf("local DNS: %w", err)
		}
	}
	if _, err = ParseHosts(s.Hosts); err != nil {
		return Settings{}, err
	}
	return s, nil
}

func normalizeRange(raw string, low, high int) (string, error) {
	from, to, pair := strings.Cut(strings.ReplaceAll(raw, " ", ""), "-")
	if !pair {
		to = from
	}
	a, errA := strconv.Atoi(from)
	b, errB := strconv.Atoi(to)
	if errA != nil || errB != nil || a < low || b > high || a > b {
		return "", fmt.Errorf("use a number or a range between %d and %d, such as 10-20", low, high)
	}
	return strconv.Itoa(a) + "-" + strconv.Itoa(b), nil
}

func (s Settings) DirectServer() string {
	if s.LocalDNS {
		return s.LocalDNSServer
	}
	if s.DirectDNS == DefaultDirectDNS {
		return ""
	}
	return s.DirectDNS
}

func NormalizeDirectDNS(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, DefaultDirectDNS) || strings.EqualFold(raw, "system") {
		return DefaultDirectDNS, nil
	}
	return connectiondns.NormalizeRemote(raw)
}

func ParseHosts(raw string) (connectiondns.Hosts, error) {
	if len(raw) > 16384 {
		return nil, errors.New("DNS host mappings are too long")
	}
	hosts := connectiondns.Hosts{}
	for _, entry := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' || r == ';' }) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		name, address, ok := strings.Cut(entry, ":")
		name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if !ok || !validName(name) {
			return nil, fmt.Errorf("%q: write each mapping as domain:address", entry)
		}
		ip, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(address), "[]"))
		if err != nil || ip.Zone() != "" || ip.IsMulticast() {
			return nil, fmt.Errorf("%q: the address must be an IPv4 or IPv6 address", entry)
		}
		hosts[name] = append(hosts[name], ip.Unmap())
	}
	return hosts, nil
}

func validName(name string) bool {
	if name == "" || len(name) > 253 || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, ch := range label {
			if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' && ch != '_' {
				return false
			}
		}
	}
	parsed, err := url.Parse("https://" + name + "/")
	return err == nil && parsed.Hostname() == name
}
