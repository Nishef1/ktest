package pathmtu

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"
)

const (
	Ceiling       = 1500
	Floor         = 576
	TunnelMinimum = 1280

	step          = 4
	http3Datagram = 1350

	stunHeader  = 20
	stunMagic   = 0x2112A442
	attrHeader  = 4
	attrPadding = 0x8022
	attrLimit   = 760
)

var ErrTooLarge = errors.New("packet is larger than the local link allows")

type Family struct {
	Name     string
	Network  string
	Overhead int
	Servers  []string
}

type Result struct {
	Family    string `json:"family"`
	MTU       int    `json:"mtu"`
	Server    string `json:"server,omitempty"`
	Reachable bool   `json:"reachable"`
	Stable    bool   `json:"stable"`
}

type Advice struct {
	Tunnel    int  `json:"tunnel_mtu"`
	HTTP3Fits bool `json:"http3_fits"`
}

type Sender func(ctx context.Context, network, server string, payload int) (bool, error)

func Families() []Family {
	return []Family{
		{Name: "IPv4", Network: "udp4", Overhead: 28, Servers: []string{"162.159.207.0:3478", "74.125.250.129:19302"}},
		{Name: "IPv6", Network: "udp6", Overhead: 48, Servers: []string{"[2606:4700:49::]:3478", "[2001:4860:4864:5:8000::1]:19302"}},
	}
}

func Measure(ctx context.Context, families []Family, send Sender) []Result {
	results := make([]Result, len(families))
	var group sync.WaitGroup
	for i, family := range families {
		group.Go(func() { results[i] = measureFamily(ctx, family, send) })
	}
	group.Wait()
	return results
}

func measureFamily(ctx context.Context, family Family, send Sender) Result {
	found := make([]Result, len(family.Servers))
	var group sync.WaitGroup
	for i, server := range family.Servers {
		group.Go(func() { found[i] = measureServer(ctx, family, server, send) })
	}
	group.Wait()
	best := Result{Family: family.Name}
	for _, r := range found {
		if r.Reachable && (!best.Reachable || (r.Stable && !best.Stable) || (r.Stable == best.Stable && r.MTU > best.MTU)) {
			best = r
		}
	}
	return best
}

func measureServer(ctx context.Context, family Family, server string, send Sender) Result {
	r := Result{Family: family.Name, Server: server}
	try := func(mtu int) bool {
		ok, err := send(ctx, family.Network, server, mtu-family.Overhead)
		return ok && err == nil
	}
	if !try(Floor) {
		return r
	}
	r.Reachable = true
	low, high := Floor, Ceiling+step
	for next := Ceiling; ctx.Err() == nil; {
		if try(next) {
			low = next
		} else {
			high = next
		}
		if high-low <= step {
			break
		}
		if low < TunnelMinimum && high > TunnelMinimum {
			next = TunnelMinimum
		} else {
			next = low + (high-low)/(2*step)*step
		}
	}
	r.MTU = low
	r.Stable = ctx.Err() == nil && try(low)
	return r
}

func Recommend(results []Result) Advice {
	tunnel := 0
	http3 := true
	for _, r := range results {
		if !r.Reachable || !r.Stable {
			continue
		}
		headers, datagram := 100, http3Datagram+28
		if r.Family == "IPv6" {
			headers, datagram = 120, http3Datagram+48
		}
		value := max(TunnelMinimum, r.MTU-headers)
		if tunnel == 0 || value < tunnel {
			tunnel = value
		}
		http3 = http3 && r.MTU >= datagram
	}
	return Advice{Tunnel: tunnel, HTTP3Fits: tunnel > 0 && http3}
}

func Send(ctx context.Context, network, server string, payload int) (bool, error) {
	request, err := stunRequest(payload)
	if err != nil {
		return false, err
	}
	dialer := net.Dialer{Control: dontFragment}
	conn, err := dialer.DialContext(ctx, network, server)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	reply := make([]byte, 1500)
	for _, wait := range []time.Duration{350 * time.Millisecond, 550 * time.Millisecond, 800 * time.Millisecond} {
		if _, err := conn.Write(request); err != nil {
			if tooLarge(err) {
				return false, ErrTooLarge
			}
			return false, err
		}
		if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
			return false, err
		}
		for {
			n, err := conn.Read(reply)
			if err != nil {
				if tooLarge(err) {
					return false, ErrTooLarge
				}
				break
			}
			if stunAnswers(request, reply[:n]) {
				return true, nil
			}
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
	}
	return false, nil
}

func stunRequest(size int) ([]byte, error) {
	if size < stunHeader+attrHeader || size%step != 0 {
		return nil, errors.New("invalid STUN probe size")
	}
	packet := make([]byte, size)
	binary.BigEndian.PutUint16(packet[0:], 1)
	binary.BigEndian.PutUint16(packet[2:], uint16(size-stunHeader))
	binary.BigEndian.PutUint32(packet[4:], stunMagic)
	if _, err := rand.Read(packet[8:stunHeader]); err != nil {
		return nil, err
	}
	for at := stunHeader; at < size; {
		length := min(attrLimit, size-at-attrHeader)
		binary.BigEndian.PutUint16(packet[at:], attrPadding)
		binary.BigEndian.PutUint16(packet[at+2:], uint16(length))
		at += attrHeader + length
	}
	return packet, nil
}

func stunAnswers(request, reply []byte) bool {
	return len(reply) >= stunHeader && reply[0] == 1 && (reply[1] == 1 || reply[1] == 0x11) && bytes.Equal(request[4:stunHeader], reply[4:stunHeader])
}
