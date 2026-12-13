package smartproxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/Nishef1/ktest/internal/splitpreset"
)

func TestSplitPolicyDoesNotInferSharedIPOrReuseUnknownFake(t *testing.T) {
	p, err := NewSplitPolicy("example.ir,*.example.ir", "203.0.113.8/32", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"example.ir", "a.example.ir", "203.0.113.8"} {
		if _, _, direct, _ := p.target(host); !direct {
			t.Fatal("missed explicit rule", host)
		}
	}
	for _, host := range []string{"notexample.ir", "example.ir.evil", "203.0.113.9", "10.10.34.2"} {
		if _, _, direct, _ := p.target(host); direct {
			t.Fatal("unexpected direct route", host)
		}
	}
	for _, v6 := range []bool{false, true} {
		ip, err := p.fake("a.example.ir", v6)
		if err != nil {
			t.Fatal(err)
		}
		same, _ := p.fake("a.example.ir", v6)
		if ip != same {
			t.Fatal("unstable session DNS mapping")
		}
		name, _, direct, reject := p.target(ip.String())
		if name != "a.example.ir" || !direct || reject {
			t.Fatal("mapping not restored")
		}
		fresh, _ := NewSplitPolicy("other.ir", "", false)
		other, err := fresh.fake("other.ir", v6)
		if err != nil || other == ip {
			t.Fatal("cross-session identity collision", err)
		}
		if _, _, direct, reject := fresh.target(ip.String()); direct || !reject {
			t.Fatal("stale synthetic destination reused")
		}
	}
	for i := 0; i < 4097; i++ {
		name := fmt.Sprintf("long-session-%d.example.ir", i)
		ip, err := p.fake(name, i%2 == 0)
		if err != nil {
			t.Fatalf("premature session capacity at %d: %v", i, err)
		}
		if got, _, direct, reject := p.target(ip.String()); got != name || !direct || reject {
			t.Fatalf("incorrect long-session identity: %s %s", ip, got)
		}
	}
	for _, v6 := range []bool{false, true} {
		ip, err := p.fake("a.example.ir", v6)
		if err != nil {
			t.Fatal(err)
		}
		if got, _, direct, reject := p.target(ip.String()); got != "a.example.ir" || !direct || reject {
			t.Fatal("existing identity lost after exceeding old session capacity")
		}
	}
	if _, err := NewSplitPolicy("", "0.0.0.0/0", false); err == nil {
		t.Fatal("default route accepted")
	}
}

func TestSplitDNSOnlySynthesizesExplicitNames(t *testing.T) {
	p, err := NewSplitPolicy("example.ir", "", false)
	if err != nil {
		t.Fatal(err)
	}
	query := func(name string) []byte {
		q := make([]byte, 12)
		q[5] = 1
		q = append(q, byte(len(name)))
		q = append(q, name...)
		return append(q, 2, 'i', 'r', 0, 0, 1, 0, 1)
	}
	fallback := 0
	ex := p.exchange(func(_ context.Context, q []byte) ([]byte, error) {
		fallback++
		return q, nil
	})
	got, err := ex(context.Background(), query("example"))
	if err != nil || binary.BigEndian.Uint16(got[6:8]) != 1 || !splitFake(netip.AddrFrom4([4]byte(got[len(got)-4:]))) {
		t.Fatal("expected synthetic A answer", err)
	}
	if _, err := ex(context.Background(), query("other")); err != nil || fallback != 1 {
		t.Fatal("ordinary DNS did not retain its existing path")
	}
	nonAddress := query("example")
	binary.BigEndian.PutUint16(nonAddress[len(nonAddress)-4:], 65)
	ambiguous := append(make([]byte, 12), 10)
	ambiguous[5] = 1
	ambiguous = append(ambiguous, "example.ir"...)
	ambiguous = append(ambiguous, 0, 0, 1, 0, 1)
	for _, q := range [][]byte{nonAddress, ambiguous} {
		if got, err := ex(context.Background(), q); err != nil || string(got) != string(q) {
			t.Fatal("non-address or ambiguous DNS name did not retain the original path", err)
		}
	}
	if fallback != 3 {
		t.Fatalf("unexpected fallback count: %d", fallback)
	}
	splitIdentities.Lock()
	previous := splitIdentities.used
	splitIdentities.used = make(map[netip.Addr]bool, 32768)
	for i := 0; i < 32768; i++ {
		splitIdentities.used[netip.AddrFrom4([4]byte{198, 19, byte(i >> 8), byte(i)})] = true
	}
	splitIdentities.Unlock()
	defer func() {
		splitIdentities.Lock()
		splitIdentities.used = previous
		splitIdentities.Unlock()
	}()
	full, err := NewSplitPolicy("*.capacity-test.invalid", "", false)
	if err != nil {
		t.Fatal(err)
	}
	q := append(make([]byte, 12), 1, 'a', 13)
	q[5] = 1
	q = append(q, "capacity-test"...)
	q = append(q, 7)
	q = append(q, "invalid"...)
	q = append(q, 0, 0, 1, 0, 1)
	response, err := full.exchange(nil)(context.Background(), q)
	if err != nil || len(response) != len(q) || response[3]&15 != 2 || binary.BigEndian.Uint16(response[6:8]) != 0 {
		t.Fatalf("exhausted FakeIP did not return SERVFAIL: %x %v", response, err)
	}
}

func TestSplitDirectTCPUDPAndUnknownDestinationIsolation(t *testing.T) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	var ip net.IP
	for _, addr := range addrs {
		candidate, _, err := net.ParseCIDR(addr.String())
		if err == nil && candidate.To4() != nil && candidate.IsGlobalUnicast() {
			ip = candidate
			break
		}
	}
	if ip == nil {
		t.Skip("no locally assigned non-loopback IPv4 address")
	}
	host := ip.String()
	tcp, err := net.Listen("tcp4", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		conn, err := tcp.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err == nil {
			_, _ = conn.Write(buf)
		}
	}()
	go func() {
		buf := make([]byte, 256)
		_ = udp.SetReadDeadline(time.Now().Add(4 * time.Second))
		n, peer, err := udp.ReadFromUDP(buf)
		if err == nil {
			_, _ = udp.WriteToUDP(buf[:n], peer)
		}
	}()
	policy, err := NewSplitPolicy("direct.example", host+"/32", false)
	if err != nil {
		t.Fatal(err)
	}
	_, address, _ := packetProxy(t, Config{
		Split:       policy,
		ExitOnly:    func(string) bool { return true },
		ExchangeDNS: func(_ context.Context, q []byte) ([]byte, error) { return q, nil },
	})
	_, tcpPort, _ := net.SplitHostPort(tcp.Addr().String())
	conn, err := DialVia(context.Background(), address, host, tcpPort, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ping" {
		t.Fatal("explicit TCP route did not relay", err)
	}
	e := associate(t, address)
	_, udpPort, _ := net.SplitHostPort(udp.LocalAddr().String())
	packet, _ := udpPacket(host, udpPort, []byte("direct"))
	if _, err := e.socket.Write(packet); err != nil {
		t.Fatal(err)
	}
	receiveUDP(t, e, packet)
	unknown := "198.19.0.0"
	if _, _, _, reject := policy.target(unknown); !reject {
		t.Fatal("test synthetic destination unexpectedly allocated")
	}
	packet, _ = udpPacket(unknown, udpPort, []byte("protected"))
	_, _ = e.socket.Write(packet)
	_ = e.socket.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if _, err := e.socket.Read(make([]byte, 256)); err == nil {
		t.Fatal("unknown destination escaped via existing direct association")
	}
	if c, err := DialVia(context.Background(), address, unknown, tcpPort, time.Second); err == nil {
		_ = c.Close()
		t.Fatal("unknown synthetic TCP destination accepted")
	}
}

func TestIranTLDMatchesOnlyLabelBoundary(t *testing.T) {
	p, err := NewSplitPolicy("*.ir", "", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bank.ir", "www.bank.ir"} {
		if !p.matchesName(name) {
			t.Fatal("missing Iranian domain", name)
		}
	}
	for _, name := range []string{"ir", "notir", "bank.ir.example", "bankira.com"} {
		if p.matchesName(name) {
			t.Fatal("overbroad match", name)
		}
	}
}

func TestFullIranPresetReachesAndroidRouting(t *testing.T) {
	p, err := NewSplitPolicy(splitpreset.Marker, "", false)
	if err != nil || p == nil {
		t.Fatal("Iran policy not loaded", err)
	}
	names := splitpreset.IranSet().Names()
	if len(names) == 0 {
		t.Fatal("incomplete dataset", len(names))
	}
	for _, name := range names {
		for _, host := range []string{name, "www." + name} {
			if _, _, direct, reject := p.target(host); !direct || reject {
				t.Fatal("missing Android route", host)
			}
		}
	}
	for _, host := range []string{"google.com", "torob.com.example", "203.0.113.10"} {
		if _, _, direct, _ := p.target(host); direct {
			t.Fatal("unintended direct route", host)
		}
	}
}

func TestSplitBlockBeforeDirect(t *testing.T) {
	p, err := NewSplitPolicyWithBlock("*.example.org", "192.0.2.0/24", true, "blocked.example.org", "192.0.2.10/32")
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"blocked.example.org", "192.0.2.10"} {
		if _, _, direct, reject := p.target(host); direct || !reject {
			t.Fatalf("block lost priority: %s", host)
		}
	}
	if _, _, direct, reject := p.target("allowed.example.org"); !direct || reject {
		t.Fatal("direct rule lost")
	}
	if _, err := NewSplitPolicyWithBlock("same.example.org", "", false, "same.example.org", ""); err == nil {
		t.Fatal("duplicate mode accepted")
	}
}
