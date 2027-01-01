package wgrelay

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	flowBudget   = 16
	drainTime    = time.Second
	maxFlows     = 64
	packetSize   = 4096
	readFailures = 16
)

var listener net.ListenConfig

type flow struct {
	conn     *net.UDPConn
	received atomic.Int64
}

type Relay struct {
	local  *net.UDPConn
	server netip.AddrPort
	stun   bool
	rotate bool
	client atomic.Pointer[netip.AddrPort]
	mu     sync.Mutex
	flows  []*flow
	closed bool
}

func Start(server netip.AddrPort, stun, rotate bool) (*Relay, error) {
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	_ = local.SetReadBuffer(1 << 21)
	r := &Relay{local: local, server: netip.AddrPortFrom(server.Addr().Unmap(), server.Port()), stun: stun, rotate: rotate}
	go r.forward()
	return r, nil
}

func (r *Relay) Port() int { return r.local.LocalAddr().(*net.UDPAddr).Port }

func (r *Relay) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	_ = r.local.Close()
	for _, f := range r.flows {
		_ = f.conn.Close()
	}
	r.flows = nil
}

func (r *Relay) forward() {
	var current *flow
	sent := 0
	packet := make([]byte, packetSize)
	for {
		n, from, err := r.local.ReadFromUDPAddrPort(packet)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}
		r.client.Store(&from)
		if current == nil || r.rotate && sent+int(current.received.Load()) >= flowBudget {
			if next, err := r.open(); err == nil {
				current, sent = next, 0
			}
		}
		if current == nil {
			continue
		}
		if _, err := current.conn.WriteToUDPAddrPort(packet[:n], r.server); errors.Is(err, net.ErrClosed) {
			current = nil
		}
		sent++
	}
}

func (r *Relay) open() (*flow, error) {
	network := "udp4"
	if r.server.Addr().Is6() {
		network = "udp6"
	}
	opened, err := listener.ListenPacket(context.Background(), network, ":0")
	if err != nil {
		return nil, err
	}
	conn, ok := opened.(*net.UDPConn)
	if !ok {
		_ = opened.Close()
		return nil, errors.New("not a UDP socket")
	}
	_ = conn.SetReadBuffer(1 << 18)
	if r.stun {
		if _, err := conn.WriteToUDPAddrPort(bindingRequest(), r.server); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	if count := len(r.flows); count > 0 {
		_ = r.flows[count-1].conn.SetReadDeadline(time.Now().Add(drainTime))
	}
	if len(r.flows) >= maxFlows {
		_ = r.flows[0].conn.Close()
		r.flows = slices.Delete(r.flows, 0, 1)
	}
	f := &flow{conn: conn}
	r.flows = append(r.flows, f)
	go r.back(f)
	return f, nil
}

func (r *Relay) back(f *flow) {
	defer r.drop(f)
	packet := make([]byte, packetSize)
	for failures := 0; failures < readFailures; {
		n, from, err := f.conn.ReadFromUDPAddrPort(packet)
		if err != nil {
			var timeout net.Error
			if errors.Is(err, net.ErrClosed) || errors.As(err, &timeout) && timeout.Timeout() {
				return
			}
			failures++
			continue
		}
		failures = 0
		if from.Port() != r.server.Port() || from.Addr().Unmap() != r.server.Addr() {
			continue
		}
		f.received.Add(1)
		if client := r.client.Load(); client != nil {
			_, _ = r.local.WriteToUDPAddrPort(packet[:n], *client)
		}
	}
}

func (r *Relay) drop(f *flow) {
	_ = f.conn.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	if at := slices.Index(r.flows, f); at >= 0 {
		r.flows = slices.Delete(r.flows, at, at+1)
	}
}

func bindingRequest() []byte {
	packet := []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	_, _ = rand.Read(packet[8:])
	return packet
}
