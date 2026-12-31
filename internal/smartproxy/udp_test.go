package smartproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func packetProxy(t *testing.T, cfg Config) (*Proxy, string, context.CancelFunc) {
	t.Helper()
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = p.Serve(ctx, l) }()
	return p, l.Addr().String(), cancel
}

func associate(t *testing.T, address string) *udpExit {
	t.Helper()
	e, err := dialUDPExit(context.Background(), &upstreamState{Upstream: Upstream{Addr: address}}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.close)
	return e
}

func receiveUDP(t *testing.T, e *udpExit, want []byte) {
	t.Helper()
	_ = e.socket.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 65535)
	n, err := e.socket.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("UDP response = %x, want %x", buf[:n], want)
	}
}

func TestSOCKSUDPDNSAndTCPDNSUseEncryptedExchange(t *testing.T) {
	var exchanges atomic.Int32
	query := []byte("complete wire DNS fixture")
	response := []byte("encrypted DNS response")
	_, address, cancel := packetProxy(t, Config{
		Upstreams: PlainUpstreams(),
		ExchangeDNS: func(ctx context.Context, message []byte) ([]byte, error) {
			exchanges.Add(1)
			if !bytes.Equal(message, query) {
				return nil, errors.New("query changed")
			}
			return response, nil
		},
	})
	e := associate(t, address)
	for _, host := range []string{"1.1.1.1", "2606:4700:4700::1111", "dns.example"} {
		packet, _ := udpPacket(host, "53", query)
		if _, err := e.socket.Write(packet); err != nil {
			t.Fatal(err)
		}
		want, _ := udpPacket(host, "53", response)
		receiveUDP(t, e, want)
	}
	conn, err := DialVia(context.Background(), address, "1.1.1.1", "53", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	frame := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	_, _ = conn.Write(append(frame, query...))
	want := append(binary.BigEndian.AppendUint16(nil, uint16(len(response))), response...)
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("TCP DNS = %x, %v", got, err)
	}
	if exchanges.Load() != 4 {
		t.Fatalf("not all DNS traffic used the exchange: %d", exchanges.Load())
	}
	cancel()
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("session cancellation left TCP DNS open")
	}
}

func TestUDPDoesNotFallBackToDirectOrUnverifiedExit(t *testing.T) {
	for _, upstream := range []Upstream{{Name: "direct"}, {Name: "unverified", Addr: "127.0.0.1:9", Exit: true}} {
		t.Run(upstream.Name, func(t *testing.T) {
			p, _, _ := packetProxy(t, Config{Upstreams: []Upstream{upstream}})
			if _, err := p.openUDPExit(context.Background(), "chatgpt.com", "443"); err == nil {
				t.Fatal("unsafe UDP path accepted")
			}
		})
	}
}

func TestUDPForeignRelayPreservesIPv6AndStopsWhenExitRemoved(t *testing.T) {
	// A real local SOCKS5 server echoes datagrams through its encrypted DNS
	// exchange, standing in for the separately verified native exit transport.
	_, upstream, _ := packetProxy(t, Config{Upstreams: PlainUpstreams(),
		ExchangeDNS: func(_ context.Context, b []byte) ([]byte, error) { return b, nil },
	})
	p, address, _ := packetProxy(t, Config{Upstreams: []Upstream{
		{Name: "verified", Addr: upstream, Exit: true, AIEligible: true},
	}})
	e := associate(t, address)
	packet, _ := udpPacket("2606:4700:4700::1111", "53", []byte("IPv6 UDP payload"))
	_, before := p.Traffic()
	_, _ = e.socket.Write(packet)
	receiveUDP(t, e, packet)
	sent := before + int64(len("IPv6 UDP payload"))
	_, up := p.Traffic()
	for end := time.Now().Add(time.Second); up != sent && time.Now().Before(end); _, up = p.Traffic() {
		time.Sleep(time.Millisecond)
	}
	if up != sent {
		t.Fatalf("UDP upload = %d, want %d", up, sent)
	}
	if LastCoreUpstream(upstream).IsZero() || LastCoreDownstream(upstream).IsZero() {
		t.Fatal("UDP traffic did not update native core liveness")
	}
	p.Remove("verified")
	_, _ = e.socket.Write(packet)
	_ = e.socket.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	if _, err := e.socket.Read(make([]byte, 2048)); err == nil {
		t.Fatal("removed exit still carried UDP")
	}
	if _, up := p.Traffic(); up != sent {
		t.Fatalf("an unsent datagram was counted as upload: %d, want %d", up, sent)
	}
}

func TestUDPAssociationRecoversAfterUpstreamRemoval(t *testing.T) {
	_, first, stopFirst := packetProxy(t, Config{Upstreams: PlainUpstreams(),
		ExchangeDNS: func(_ context.Context, b []byte) ([]byte, error) { return b, nil },
	})
	_, second, _ := packetProxy(t, Config{Upstreams: PlainUpstreams(),
		ExchangeDNS: func(_ context.Context, b []byte) ([]byte, error) { return b, nil },
	})
	p, address, _ := packetProxy(t, Config{
		RecoverPinnedExit: true,
		Upstreams:         []Upstream{{Name: "first", Addr: first, Exit: true, AIEligible: true}},
	})
	e := associate(t, address)
	packet, _ := udpPacket("1.1.1.1", "53", []byte("first"))
	_, _ = e.socket.Write(packet)
	receiveUDP(t, e, packet)
	stopFirst()
	p.Remove("first")
	if err := p.Add(Upstream{Name: "second", Addr: second, Exit: true, AIEligible: true}); err != nil {
		t.Fatal(err)
	}
	packet, _ = udpPacket("1.1.1.1", "53", []byte("second"))
	_, _ = e.socket.Write(packet)
	receiveUDP(t, e, packet)
}

func TestUDPAssociationClosesWithTCPControl(t *testing.T) {
	started := make(chan struct{}, 1)
	finished := make(chan struct{}, 1)
	_, address, _ := packetProxy(t, Config{Upstreams: PlainUpstreams(),
		ExchangeDNS: func(ctx context.Context, _ []byte) ([]byte, error) {
			started <- struct{}{}
			<-ctx.Done()
			finished <- struct{}{}
			return nil, ctx.Err()
		},
	})
	e := associate(t, address)
	packet, _ := udpPacket("1.1.1.1", "53", []byte("query"))
	_, _ = e.socket.Write(packet)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("query never started")
	}
	_ = e.control.Close()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("closing TCP did not cancel outstanding DNS")
	}
	select {
	case <-e.done:
	case <-time.After(time.Second):
		t.Fatal("UDP exit control reader did not terminate")
	}
	if _, err := e.socket.Write(packet); err == nil {
		t.Fatal("UDP relay socket remained open after control closed")
	}
	e.receiveDone = make(chan struct{})
	closed := make(chan struct{})
	go func() {
		e.close()
		close(closed)
	}()
	select {
	case <-closed:
		close(e.receiveDone)
		t.Fatal("UDP exit close did not wait for its receiver")
	case <-time.After(20 * time.Millisecond):
	}
	close(e.receiveDone)
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("UDP exit close did not finish after its receiver")
	}
}

func TestUDPRejectsFragmentedAndMalformedDatagrams(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "2001:db8::1", "example.com"} {
		packet, err := udpPacket(host, "443", []byte("hello"))
		if err != nil {
			t.Fatal(err)
		}
		got, port, payload, err := parseUDPPacket(packet)
		if err != nil || got != host || port != "443" || string(payload) != "hello" {
			t.Fatalf("UDP round trip changed: %s %s %q %v", got, port, payload, err)
		}
	}
	valid, _ := udpPacket("example.com", "443", []byte("hello"))
	for n := 0; n < len(valid)-5; n++ {
		if _, _, _, err := parseUDPPacket(valid[:n]); err == nil {
			t.Fatalf("accepted truncated datagram %x", valid[:n])
		}
	}
	valid[2] = 1
	if _, _, _, err := parseUDPPacket(valid); err == nil {
		t.Fatal("accepted UDP fragments without reassembly")
	}
}

func TestBalancedUDPUsesOnlyTheVerifiedExit(t *testing.T) {
	p, err := New(Config{
		ExitOnly: func(host string) bool { return host == "private.example" },
		Upstreams: []Upstream{
			{Name: "local", LocalBypass: true, Addr: "127.0.0.1:9999"},
			{Name: "foreign", Addr: "127.0.0.1:9998", Exit: true, AIEligible: true},
			{Name: "unverified", Addr: "127.0.0.1:9997", Exit: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	udp := p.udpCandidates("public.example")
	if len(udp) != 1 || udp[0].Name != "foreign" {
		t.Fatalf("UDP did not use the only verified exit: %+v", udp)
	}
	p.aiPinned = "missing"
	if got := p.udpCandidates("public.example"); len(got) != 0 {
		t.Fatalf("UDP fell back from missing pinned exit: %+v", got)
	}
}

func TestAetherUDPRidesWorkingCarrierEndToEnd(t *testing.T) {
	_, upstream, _ := packetProxy(t, Config{Upstreams: PlainUpstreams(),
		ExchangeDNS: func(_ context.Context, b []byte) ([]byte, error) { return b, nil },
	})
	_, address, _ := packetProxy(t, Config{
		Upstreams:     []Upstream{{Name: "carrier", Addr: upstream, Exit: true}},
		ExitOnly:      func(host string) bool { return host == "chatgpt.com" },
		ExitRequired:  func(string) bool { return true },
		VerifyCarrier: func(context.Context, Upstream) error { return nil },
	})
	e := associate(t, address)
	ordinary, _ := udpPacket("www.youtube.com", "53", []byte("QUIC-like payload"))
	_, _ = e.socket.Write(ordinary)
	receiveUDP(t, e, ordinary)

	protected := associate(t, address)
	packet, _ := udpPacket("chatgpt.com", "53", []byte("AI payload"))
	_, _ = protected.socket.Write(packet)
	_ = protected.socket.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := protected.socket.Read(make([]byte, 2048)); err == nil {
		t.Fatal("protected UDP rode an Iran-located carrier")
	}
}

func TestNativeLocalProfileDelegatesUDPWithoutForeignExit(t *testing.T) {
	_, upstream, _ := packetProxy(t, Config{
		Upstreams:   PlainUpstreams(),
		ExchangeDNS: func(_ context.Context, b []byte) ([]byte, error) { return b, nil },
	})
	p, address, _ := packetProxy(t, Config{
		Upstreams:          []Upstream{{Name: "pinned-xray", Addr: upstream, LocalBypass: true}},
		LocalOnly:          true,
		RejectExits:        true,
		NativeLocalProfile: true,
	})
	if len(p.udpCandidates("example.com")) != 1 {
		t.Fatal("native profile did not receive non-DNS UDP")
	}
	e := associate(t, address)
	packet, _ := udpPacket("1.1.1.1", "53", []byte("native DNS payload"))
	_, _ = e.socket.Write(packet)
	receiveUDP(t, e, packet)
	if p.HasVerifiedExit() {
		t.Fatal("local native profile was incorrectly classified as a foreign exit")
	}
	if err := p.Add(Upstream{Name: "other", Addr: upstream, LocalBypass: true}); err == nil {
		t.Fatal("pinned route accepted a second upstream")
	}
}

func TestNativeLocalProfileCannotDelegateToUntrustedRoute(t *testing.T) {
	for _, u := range []Upstream{
		{Name: "plain"},
		{Name: "external", Addr: "192.0.2.1:1080", LocalBypass: true},
		{Name: "exit", Addr: "127.0.0.1:1080", Exit: true, LocalBypass: true},
	} {
		if _, err := New(Config{Upstreams: []Upstream{u}, LocalOnly: true,
			RejectExits: true, NativeLocalProfile: true}); err == nil {
			t.Fatalf("unsafe native profile route accepted: %s", u.Name)
		}
	}
}

func TestNativeLocalProfilePreservesOriginalTCPDestination(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	type destination struct{ host, port string }
	seen := make(chan destination, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, host, port, err := socksCommand(conn)
		if err != nil {
			return
		}
		seen <- destination{host, port}
		_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		// Server-first data must reach the application without an extra
		// ClientHello inspection or race.
		_, _ = conn.Write([]byte("native"))
	}()
	_, address, _ := packetProxy(t, Config{
		Upstreams:          []Upstream{{Name: "pinned-xray", Addr: listener.Addr().String(), LocalBypass: true}},
		LocalOnly:          true,
		RejectExits:        true,
		NativeLocalProfile: true,
	})
	conn, err := DialVia(context.Background(), address, "198.18.0.2", "443", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 6)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "native" {
		t.Fatalf("native server-first stream failed: %q %v", buf, err)
	}
	select {
	case got := <-seen:
		if got.host != "198.18.0.2" || got.port != "443" {
			t.Fatalf("native destination changed: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("native SOCKS server did not observe the original destination")
	}
}

func TestFastUDPRidesExitThatLooksDomestic(t *testing.T) {
	p, err := New(Config{Upstreams: []Upstream{
		{Name: "local", LocalBypass: true, Addr: "127.0.0.1:9999"},
		{Name: "warp", Addr: "127.0.0.1:9998", Exit: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"scontent.cdninstagram.com", "57.144.230.34"} {
		got := p.udpCandidates(host)
		if len(got) != 1 || got[0].Name != "warp" {
			t.Fatalf("%s: UDP candidates %+v, want the working exit", host, got)
		}
	}
}
