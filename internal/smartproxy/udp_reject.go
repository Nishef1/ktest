package smartproxy

import (
	"encoding/binary"
	"time"
)

const (
	quicGiveUp        = 3 * time.Second
	quicSilentTTL     = 10 * time.Minute
	quicSilentMax     = 512
	quicCIDMax        = 20
	quicNoSuchVersion = 0x1a2a3a4a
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

func (p *Proxy) silenceQUIC(destination string, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.quicSilent == nil || len(p.quicSilent) >= quicSilentMax {
		p.quicSilent = map[string]time.Time{}
	}
	p.quicSilent[destination] = now.Add(quicSilentTTL)
}

func (p *Proxy) quicSilenced(destination string, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	until, ok := p.quicSilent[destination]
	if ok && !now.Before(until) {
		delete(p.quicSilent, destination)
		return false
	}
	return ok
}
