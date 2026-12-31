package smartproxy

import (
	"encoding/binary"
	"net/netip"
	"time"
)

const (
	quicGiveUp        = 3 * time.Second
	quicSilentTTL     = 10 * time.Minute
	quicSilentMax     = 512
	quicCIDMax        = 20
	quicNoSuchVersion = 0x1a2a3a4a
	quicBlockBits     = 16
	quicBlockAfter    = 2
	quicDeadAfter     = 4
	quicProbeEvery    = 30 * time.Second
)

func versionNegotiation(initial []byte) []byte {
	if len(initial) < 7 || initial[0]&0x80 == 0 || binary.BigEndian.Uint32(initial[1:5]) != 1 {
		return nil
	}
	d := int(initial[5])
	if d > quicCIDMax || len(initial) < 7+d {
		return nil
	}
	s := int(initial[6+d])
	if s > quicCIDMax || len(initial) < 7+d+s {
		return nil
	}
	reply := append([]byte{0xc0, 0, 0, 0, 0, byte(s)}, initial[7+d:7+d+s]...)
	reply = append(append(reply, byte(d)), initial[6:6+d]...)
	return binary.BigEndian.AppendUint32(reply, quicNoSuchVersion)
}

func quicBlock(destination string) (netip.Prefix, bool) {
	ip, err := netip.ParseAddr(destination)
	if err != nil {
		return netip.Prefix{}, false
	}
	ip = ip.Unmap()
	if !ip.Is4() || isCloudflare(ip) || isMeta(ip) {
		return netip.Prefix{}, false
	}
	block, err := ip.Prefix(quicBlockBits)
	return block, err == nil
}

func (p *Proxy) silenceQUIC(destination string, routed bool, now time.Time) {
	p.mu.Lock()
	if p.quicSilent == nil || len(p.quicSilent) >= quicSilentMax {
		p.quicSilent = map[string]time.Time{}
	}
	_, repeated := p.quicSilent[destination]
	p.quicSilent[destination] = now.Add(quicSilentTTL)
	tripped := false
	if routed && !repeated {
		p.quicDead++
		if tripped = p.quicDead == quicDeadAfter; tripped {
			p.quicProbe = now.Add(quicProbeEvery)
		}
	}
	p.mu.Unlock()
	if tripped {
		p.logf("QUIC is not answering on this network; new connections are sent to TCP")
	}
}

type QUICCounts struct {
	Direct    int `json:"quic_direct"`
	OtherEdge int `json:"quic_other_edge"`
	SentToTCP int `json:"quic_to_tcp"`
}

func (p *Proxy) QUICSummary() QUICCounts {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.quicCounts
}

func (p *Proxy) quicRefused(destination string, routed bool, now time.Time) bool {
	refused := p.quicHopeless(destination, routed, now)
	if refused {
		p.mu.Lock()
		p.quicCounts.SentToTCP++
		p.mu.Unlock()
	}
	return refused
}

func (p *Proxy) quicHopeless(destination string, routed bool, now time.Time) bool {
	proven := !p.quicKnown(destination).Updated.IsZero()
	p.mu.Lock()
	defer p.mu.Unlock()
	if until, ok := p.quicSilent[destination]; ok {
		if now.Before(until) {
			return true
		}
		delete(p.quicSilent, destination)
		return false
	}
	if block, ok := quicBlock(destination); ok && !p.quicAnswered[block] {
		silent := 0
		for other, until := range p.quicSilent {
			if ip, err := netip.ParseAddr(other); err == nil && now.Before(until) && block.Contains(ip.Unmap()) {
				silent++
			}
		}
		if silent >= quicBlockAfter {
			return true
		}
	}
	if proven || p.quicDead < quicDeadAfter {
		return false
	}
	if routed && !now.Before(p.quicProbe) {
		p.quicProbe = now.Add(quicProbeEvery)
		return false
	}
	return true
}

func (p *Proxy) quicHeardLocked(destination string) {
	delete(p.quicSilent, destination)
	p.quicDead = 0
	if block, ok := quicBlock(destination); ok {
		if p.quicAnswered == nil || len(p.quicAnswered) >= quicSilentMax {
			p.quicAnswered = map[netip.Prefix]bool{}
		}
		p.quicAnswered[block] = true
	}
}
