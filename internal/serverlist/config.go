package serverlist

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

type Options struct {
	LogLevel         string
	Sniffing         bool
	RouteOnly        bool
	DNS              []string
	Addresses        map[string][]netip.Addr
	ReplaceAddress   bool
	Mux              bool
	MuxConcurrency   int
	Fragment         bool
	FragmentPackets  string
	FragmentLength   string
	FragmentInterval string
}

type document struct {
	Log       logSection  `json:"log"`
	DNS       *dnsSection `json:"dns,omitempty"`
	Inbounds  []inbound   `json:"inbounds"`
	Outbounds []outbound  `json:"outbounds"`
	Routing   routing     `json:"routing"`
}

type logSection struct {
	Level  string `json:"loglevel"`
	Access string `json:"access"`
}

type dnsSection struct {
	Hosts   map[string][]string `json:"hosts,omitempty"`
	Servers []string            `json:"servers,omitempty"`
}

type inbound struct {
	Tag      string       `json:"tag"`
	Listen   string       `json:"listen"`
	Port     int          `json:"port"`
	Protocol string       `json:"protocol"`
	Settings inboundSOCKS `json:"settings"`
	Sniffing *sniffing    `json:"sniffing,omitempty"`
}

type inboundSOCKS struct {
	Auth string `json:"auth"`
	UDP  bool   `json:"udp"`
}

type sniffing struct {
	Enabled      bool     `json:"enabled"`
	DestOverride []string `json:"destOverride"`
	RouteOnly    bool     `json:"routeOnly"`
}

type outbound struct {
	Tag      string           `json:"tag"`
	Protocol string           `json:"protocol"`
	Settings outboundSettings `json:"settings"`
	Stream   *stream          `json:"streamSettings,omitempty"`
	Mux      *mux             `json:"mux,omitempty"`
}

type mux struct {
	Enabled     bool   `json:"enabled"`
	Concurrency int    `json:"concurrency"`
	XUDP        int    `json:"xudpConcurrency,omitempty"`
	XUDP443     string `json:"xudpProxyUDP443,omitempty"`
}

type outboundSettings struct {
	VNext    []vnext   `json:"vnext,omitempty"`
	Servers  []account `json:"servers,omitempty"`
	Fragment *fragment `json:"fragment,omitempty"`
}

type fragment struct {
	Packets  string `json:"packets"`
	Length   string `json:"length"`
	Interval string `json:"interval"`
}

type vnext struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	Users   []user `json:"users"`
}

type user struct {
	ID         string `json:"id,omitempty"`
	Encryption string `json:"encryption,omitempty"`
	Flow       string `json:"flow,omitempty"`
	Security   string `json:"security,omitempty"`
	User       string `json:"user,omitempty"`
	Pass       string `json:"pass,omitempty"`
}

type account struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Method   string `json:"method,omitempty"`
	Password string `json:"password,omitempty"`
	Users    []user `json:"users,omitempty"`
}

type stream struct {
	Network     string       `json:"network"`
	Security    string       `json:"security"`
	TLS         *tlsSection  `json:"tlsSettings,omitempty"`
	Reality     *reality     `json:"realitySettings,omitempty"`
	TCP         *tcpSection  `json:"tcpSettings,omitempty"`
	WS          *wsSection   `json:"wsSettings,omitempty"`
	HTTPUpgrade *wsSection   `json:"httpupgradeSettings,omitempty"`
	GRPC        *grpcSection `json:"grpcSettings,omitempty"`
	XHTTP       *xhttp       `json:"xhttpSettings,omitempty"`
	KCP         *kcpSection  `json:"kcpSettings,omitempty"`
	Sockopt     *sockopt     `json:"sockopt,omitempty"`
}

type sockopt struct {
	DomainStrategy string `json:"domainStrategy,omitempty"`
	DialerProxy    string `json:"dialerProxy,omitempty"`
}

type tlsSection struct {
	ServerName  string   `json:"serverName,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`
	ALPN        []string `json:"alpn,omitempty"`
}

type reality struct {
	ServerName  string `json:"serverName"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"publicKey"`
	ShortID     string `json:"shortId"`
	SpiderX     string `json:"spiderX,omitempty"`
	MLDSA       string `json:"mldsa65Verify,omitempty"`
}

type tcpSection struct {
	Header tcpHeader `json:"header"`
}

type tcpHeader struct {
	Type    string       `json:"type"`
	Request *httpRequest `json:"request,omitempty"`
}

type httpRequest struct {
	Path    []string            `json:"path"`
	Headers map[string][]string `json:"headers,omitempty"`
}

type wsSection struct {
	Path string `json:"path,omitempty"`
	Host string `json:"host,omitempty"`
}

type grpcSection struct {
	ServiceName string `json:"serviceName"`
	Authority   string `json:"authority,omitempty"`
	Multi       bool   `json:"multiMode,omitempty"`
}

type xhttp struct {
	Path  string          `json:"path,omitempty"`
	Host  string          `json:"host,omitempty"`
	Mode  string          `json:"mode,omitempty"`
	Extra json.RawMessage `json:"extra,omitempty"`
}

type kcpSection struct {
	Header *tcpHeader `json:"header,omitempty"`
	Seed   string     `json:"seed,omitempty"`
}

type routing struct {
	DomainStrategy string `json:"domainStrategy"`
	Rules          []rule `json:"rules"`
}

type rule struct {
	Type     string   `json:"type"`
	Inbound  []string `json:"inboundTag"`
	Outbound string   `json:"outboundTag"`
}

const fragmentTag = "fragment"

func Config(servers []Server, ports []int, o Options) ([]byte, error) {
	if len(servers) == 0 || len(servers) != len(ports) {
		return nil, errors.New("each server needs one local port")
	}
	root := document{
		Log:     logSection{Level: first(o.LogLevel, "warning"), Access: "none"},
		DNS:     &dnsSection{Hosts: map[string][]string{}, Servers: o.DNS},
		Routing: routing{DomainStrategy: "AsIs"},
	}
	for i, server := range servers {
		if ports[i] < 1 || ports[i] > 65535 {
			return nil, errors.New("invalid local port")
		}
		in, out := "in-"+strconv.Itoa(i), "out-"+strconv.Itoa(i)
		entrance := inbound{Tag: in, Listen: "127.0.0.1", Port: ports[i], Protocol: "socks", Settings: inboundSOCKS{Auth: "noauth", UDP: true}}
		if o.Sniffing {
			entrance.Sniffing = &sniffing{Enabled: true, DestOverride: []string{"http", "tls", "quic"}, RouteOnly: o.RouteOnly}
		}
		root.Inbounds = append(root.Inbounds, entrance)
		root.Outbounds = append(root.Outbounds, server.outbound(out, o))
		root.Routing.Rules = append(root.Routing.Rules, rule{Type: "field", Inbound: []string{in}, Outbound: out})
		if addresses := o.Addresses[server.Address]; !o.ReplaceAddress {
			for _, address := range addresses {
				root.DNS.Hosts[server.Address] = append(root.DNS.Hosts[server.Address], address.String())
			}
		}
	}
	if len(root.DNS.Hosts) == 0 && len(root.DNS.Servers) == 0 {
		root.DNS = nil
	}
	if o.Fragment {
		root.Outbounds = append(root.Outbounds, outbound{Tag: fragmentTag, Protocol: "freedom", Settings: outboundSettings{
			Fragment: &fragment{Packets: o.FragmentPackets, Length: o.FragmentLength, Interval: o.FragmentInterval},
		}, Stream: &stream{Network: "tcp", Security: "none", Sockopt: &sockopt{DomainStrategy: "UseIP"}}})
	}
	return json.Marshal(root)
}

func (s Server) serverName() string {
	if name := first(s.SNI, s.Host); name != "" {
		name, _, _ = strings.Cut(name, ",")
		return name
	}
	if net.ParseIP(s.Address) != nil {
		return ""
	}
	return s.Address
}

func (s Server) outbound(tag string, o Options) outbound {
	address := s.Address
	if found := o.Addresses[s.Address]; o.ReplaceAddress && len(found) > 0 {
		address = found[0].String()
	}
	out := outbound{Tag: tag, Protocol: s.Protocol}
	switch s.Protocol {
	case "vless":
		out.Settings.VNext = []vnext{{Address: address, Port: s.Port, Users: []user{{ID: s.Secret, Encryption: s.Encryption, Flow: s.Flow}}}}
	case "vmess":
		out.Settings.VNext = []vnext{{Address: address, Port: s.Port, Users: []user{{ID: s.Secret, Security: s.Method}}}}
	case "socks":
		entry := account{Address: address, Port: s.Port}
		if s.User != "" {
			entry.Users = []user{{User: s.User, Pass: s.Secret}}
		}
		out.Settings.Servers = []account{entry}
	default:
		out.Settings.Servers = []account{{Address: address, Port: s.Port, Method: s.Method, Password: s.Secret}}
	}
	st := &stream{Network: s.Network, Security: s.Security, Sockopt: &sockopt{DomainStrategy: "UseIP"}}
	if o.Fragment && s.Network != "kcp" && s.Security != "none" {
		st.Sockopt = &sockopt{DialerProxy: fragmentTag}
	}
	switch s.Security {
	case "tls":
		st.TLS = &tlsSection{ServerName: s.serverName(), Fingerprint: first(s.Fingerprint, "chrome"), ALPN: s.ALPN}
	case "reality":
		st.Reality = &reality{ServerName: s.serverName(), Fingerprint: first(s.Fingerprint, "chrome"), PublicKey: s.PublicKey,
			ShortID: s.ShortID, SpiderX: s.SpiderX, MLDSA: s.MLDSA}
	}
	switch s.Network {
	case "tcp":
		if s.HeaderType == "http" {
			request := &httpRequest{Path: []string{first(s.Path, "/")}}
			if hosts := splitList(s.Host); len(hosts) > 0 {
				request.Headers = map[string][]string{"Host": hosts}
			}
			st.TCP = &tcpSection{Header: tcpHeader{Type: "http", Request: request}}
		}
	case "ws":
		st.WS = &wsSection{Path: s.Path, Host: s.Host}
	case "httpupgrade":
		st.HTTPUpgrade = &wsSection{Path: s.Path, Host: s.Host}
	case "grpc":
		st.GRPC = &grpcSection{ServiceName: s.Path, Authority: s.Host, Multi: s.Mode == "multi"}
	case "xhttp":
		st.XHTTP = &xhttp{Path: s.Path, Host: s.Host, Mode: s.Mode, Extra: s.Extra}
	case "kcp":
		st.KCP = &kcpSection{Seed: s.Path}
		if s.HeaderType != "" && s.HeaderType != "none" {
			st.KCP.Header = &tcpHeader{Type: s.HeaderType}
		}
	}
	if s.Protocol != "socks" {
		out.Stream = st
	} else {
		out.Stream = &stream{Network: "tcp", Security: "none", Sockopt: &sockopt{DomainStrategy: "UseIP"}}
	}
	if o.Mux && s.Flow == "" && s.Network != "xhttp" && s.Network != "grpc" && s.Protocol != "socks" {
		out.Mux = &mux{Enabled: true, Concurrency: o.MuxConcurrency, XUDP: 8, XUDP443: "reject"}
	}
	return out
}
