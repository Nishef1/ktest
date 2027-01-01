package serverlist

import (
	"crypto/rand"
	"encoding/base64"
	"net"
)

const (
	ShieldHello = "hello"
	ShieldSplit = "split"
	ShieldNoise = "noise"

	splitTag = "split"
	noiseTag = "noise"
)

func stunBinding() string {
	packet := []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	_, _ = rand.Read(packet[8:])
	return base64.StdEncoding.EncodeToString(packet)
}

type Technique string

const (
	TechniqueDefault  Technique = ""
	TechniqueRecords  Technique = "records"
	TechniqueSegments Technique = "segments"
	TechniqueSTUN     Technique = "stun"
	TechniqueRotate   Technique = "rotate"
	TechniquePlain    Technique = "plain"
)

func (s Server) Techniques(shield bool) []Technique {
	if s.Protocol == "wireguard" {
		return []Technique{TechniqueSTUN, TechniqueRotate, TechniquePlain}
	}
	if !shield {
		return nil
	}
	switch s.Shield() {
	case ShieldHello:
		return []Technique{TechniqueRecords, TechniqueSegments, TechniquePlain}
	case ShieldSplit:
		return []Technique{TechniqueSegments, TechniquePlain}
	case ShieldNoise:
		return []Technique{TechniqueSTUN, TechniquePlain}
	}
	return nil
}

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

func shieldOutbound(kind string, technique Technique) outbound {
	out := outbound{Tag: splitTag, Protocol: "freedom", Stream: &stream{Network: "tcp", Security: "none", Sockopt: &sockopt{DomainStrategy: "UseIP"}}}
	switch kind {
	case ShieldNoise:
		out.Tag = noiseTag
		out.Settings.Noises = []noise{{Type: "base64", Packet: stunBinding(), Delay: "5-15"}}
	case ShieldHello:
		out.Tag = ShieldHello
		out.Settings.Fragment = &fragment{Packets: "1-1", Length: "40-80", Interval: "5-12"}
		if technique == TechniqueRecords {
			out.Tag = ShieldHello + "-records"
			out.Settings.Fragment = &fragment{Packets: "tlshello", Length: "20-40", Interval: "1-2"}
		}
	default:
		out.Settings.Fragment = &fragment{Packets: "1-2", Length: "20-60", Interval: "4-10"}
	}
	return out
}
