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

	"github.com/Nishef1/ktest/internal/awg"
)

const (
	FlowBudget   = 24
	CutFloor     = 20
	SilentSends  = 3
	SilentAfter  = 900 * time.Millisecond
	SilentWindow = 8 * time.Second
	SwitchPause  = 8 * time.Millisecond
	LargePacket  = 400

	drainTime    = 2 * time.Second
	maxFlows     = 64
	packetSize   = 4096
	readFailures = 16
)

var listener net.ListenConfig

type flow struct {
	conn     *net.UDPConn
	received atomic.Int64
}

type Options struct {
	STUN   bool
	Rotate bool
	Cut    func()
	Shape  *awg.Codec
}

type Relay struct {
	local   *net.UDPConn
	server  netip.AddrPort
	options Options
	client  atomic.Pointer[netip.AddrPort]
	mu      sync.Mutex
	flows   []*flow
	closed  bool
}

func Start(server netip.AddrPort, options Options) (*Relay, error) {
	local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	_ = local.SetReadBuffer(1 << 21)
	r := &Relay{local: local, server: netip.AddrPortFrom(server.Addr().Unmap(), server.Port()), options: options}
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

type outgoing struct {
	flow           *flow
	sent, quiet    int
	bytes, answers int64
	since          time.Time
}

func (o *outgoing) silenced() bool {
	answers := o.flow.received.Load()
	if answers != o.answers {
		o.answers, o.quiet = answers, 0
	}
	if answers == 0 || o.sent+int(answers) < CutFloor {
		return false
	}
	if o.quiet == 0 || time.Since(o.since) >= SilentWindow {
		o.quiet, o.since = 0, time.Now()
	}
	o.quiet++
	return o.quiet > SilentSends && time.Since(o.since) >= SilentAfter
}

func (o *outgoing) spent() bool { return o.sent+int(o.flow.received.Load()) >= FlowBudget }

func (r *Relay) forward() {
	var current outgoing
	rotating := r.options.Rotate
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
		found := current.flow != nil && !rotating && r.options.Cut != nil && current.silenced()
		if found {
			rotating = true
			go r.options.Cut()
		}
		if current.flow == nil || found || rotating && current.spent() {
			if next, err := r.open(current.flow); err == nil {
				if current.sent > 0 && current.bytes/int64(current.sent) > LargePacket {
					time.Sleep(SwitchPause)
				}
				current = outgoing{flow: next}
			}
		}
		if current.flow == nil {
			continue
		}
		if err := r.send(current.flow, packet[:n]); errors.Is(err, net.ErrClosed) {
			current = outgoing{}
			continue
		}
		current.sent++
		current.bytes += int64(n)
	}
}

func (r *Relay) send(f *flow, packet []byte) error {
	if r.options.Shape != nil {
		if len(packet) > 0 && packet[0] == 1 {
			for _, extra := range r.options.Shape.Preamble() {
				if _, err := f.conn.WriteToUDPAddrPort(extra, r.server); err != nil {
					return err
				}
			}
		}
		packet = r.options.Shape.Outbound(packet)
	}
	_, err := f.conn.WriteToUDPAddrPort(packet, r.server)
	return err
}

func (r *Relay) open(previous *flow) (*flow, error) {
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
	if r.options.STUN {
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
	if previous != nil {
		_ = previous.conn.SetReadDeadline(time.Now().Add(drainTime))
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
		out := packet[:n]
		if r.options.Shape != nil {
			shaped, ok := r.options.Shape.Inbound(out)
			if !ok {
				continue
			}
			out = shaped
		}
		f.received.Add(1)
		if client := r.client.Load(); client != nil {
			_, _ = r.local.WriteToUDPAddrPort(out, *client)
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
