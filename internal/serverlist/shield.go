package serverlist

import "net"

const (
	ShieldHello = "hello"
	ShieldSplit = "split"
	ShieldNoise = "noise"

	splitTag = "split"
	noiseTag = "noise"
)

type noise struct {
	Type   string `json:"type"`
	Packet string `json:"packet"`
	Delay  string `json:"delay"`
}

func (s Server) CDNTransport() bool {
	if s.Security != "tls" && s.Security != "none" {
		return false
	}
	return s.Network == "ws" || s.Network == "httpupgrade" || s.Network == "grpc" || s.Network == "xhttp"
}

func (s Server) Shield() string {
	switch {
	case s.Protocol == "ikev2" || s.Protocol == "wireguard" && net.ParseIP(s.Address).IsLoopback():
		return ""
	case s.Protocol == "wireguard" || s.Network == "kcp":
		return ShieldNoise
	case s.Network == "xhttp" && len(s.ALPN) == 1 && s.ALPN[0] == "h3":
		return ShieldNoise
	case s.Security == "tls" || s.Security == "reality":
		return ShieldHello
	}
	return ShieldSplit
}

func shieldOutbound(kind string) outbound {
	out := outbound{Tag: splitTag, Protocol: "freedom", Stream: &stream{Network: "tcp", Security: "none", Sockopt: &sockopt{DomainStrategy: "UseIP"}}}
	switch kind {
	case ShieldNoise:
		out.Tag = noiseTag
		out.Settings.Noises = []noise{{Type: "rand", Packet: "40-120", Delay: "5-15"}, {Type: "rand", Packet: "40-120", Delay: "5-15"}}
	case ShieldHello:
		out.Tag = ShieldHello
		out.Settings.Fragment = &fragment{Packets: "1-1", Length: "40-80", Interval: "5-12"}
	default:
		out.Settings.Fragment = &fragment{Packets: "1-2", Length: "20-60", Interval: "4-10"}
	}
	return out
}
