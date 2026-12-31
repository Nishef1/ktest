package smartproxy

import (
	"bytes"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func initialWith(dcid, scid []byte) []byte {
	out := []byte{0xc3, 0, 0, 0, 1, byte(len(dcid))}
	out = append(append(out, dcid...), byte(len(scid)))
	out = append(out, scid...)
	return append(out, make([]byte, quicInitialMinimum-len(out))...)
}

func TestTheRefusalEchoesTheConnectionIDs(t *testing.T) {
	dcid, scid := []byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte{9, 10, 11}
	want := []byte{0xc0, 0, 0, 0, 0, 3, 9, 10, 11, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0x1a, 0x2a, 0x3a, 0x4a}
	if got := versionNegotiation(initialWith(dcid, scid)); !bytes.Equal(got, want) {
		t.Fatalf("got %x", got)
	}
	for _, bad := range [][]byte{nil, {0x40, 0, 0, 0, 1, 0, 0}, {0xc0, 0, 0, 0, 2, 0, 0}, {0xc0, 0, 0, 0, 1, 30, 0}, {0xc0, 0, 0, 0, 1, 8, 1}} {
		if got := versionNegotiation(bad); got != nil {
			t.Fatalf("%x was answered with %x", bad, got)
		}
	}
}

func TestOnlyAnUnansweredRetriedFlowSilencesAnAddress(t *testing.T) {
	cases := []struct {
		name            string
		turned, replied bool
		want            int32
	}{
		{"silent after a retry", true, false, 1},
		{"client gave up first", false, false, 0},
		{"answered", true, true, 0},
	}
	for _, c := range cases {
		flow := newDirectFlow([][]byte{{1}, {2}}, 0)
		if c.turned {
			flow.advance()
		}
		flow.answered = c.replied
		var silenced atomic.Int32
		flow.watch(10*time.Millisecond, func() { silenced.Add(1) })
		time.Sleep(60 * time.Millisecond)
		if silenced.Load() != c.want {
			t.Errorf("%s: silenced %d times", c.name, silenced.Load())
		}
	}
}

func TestASilentAddressIsRefusedUntilItExpires(t *testing.T) {
	p := &Proxy{}
	now := time.Now()
	p.silenceQUIC("151.101.0.159", false, now)
	if !p.quicRefused("151.101.0.159", false, now.Add(time.Minute)) || p.quicRefused("151.101.64.159", false, now) {
		t.Fatal("the wrong address was refused")
	}
	if p.quicRefused("151.101.0.159", false, now.Add(quicSilentTTL)) {
		t.Fatal("the refusal did not expire")
	}
	p.silenceQUIC("151.101.0.159", false, now)
	p.historyChanged = make(chan struct{}, 1)
	p.rememberQUIC("151.101.0.159", 0, "")
	if p.quicRefused("151.101.0.159", false, now) {
		t.Fatal("a late answer did not lift the refusal")
	}
}

type closing struct {
	net.Conn
	closed chan string
	name   string
	once   sync.Once
}

func (c *closing) Close() error {
	c.once.Do(func() { c.closed <- c.name })
	return c.Conn.Close()
}

func TestLosingEdgesAreClosedAndAResetDoesNotWin(t *testing.T) {
	servers := map[string]edgeServer{
		"blocked": newEdgeServer(t, nil),
		"reset":   newEdgeServer(t, nil),
		"open":    newEdgeServer(t, []byte{0xc0, 1}),
	}
	closed := make(chan string, 8)
	dial := func(address string) (net.Conn, error) {
		conn, err := dialEdges(servers)(address)
		return &closing{Conn: conn, closed: closed, name: address}, err
	}
	fan, err := dialFan([]string{"blocked", "reset", "open"}, dial)
	if err != nil {
		t.Fatal(err)
	}
	defer fan.Close()
	if fan.claim(fan.members[0], []byte{0x40, 1, 2}) {
		t.Fatal("a short header packet decided the flow")
	}
	_ = fan.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := fan.Write([]byte{0xc0}); err != nil {
		t.Fatal(err)
	}
	if _, err := fan.Read(make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	var losers []string
	for range 2 {
		select {
		case name := <-closed:
			losers = append(losers, name)
		case <-time.After(time.Second):
			t.Fatalf("only %v was closed", losers)
		}
	}
	slices.Sort(losers)
	if !slices.Equal(losers, []string{"blocked", "reset"}) {
		t.Fatalf("closed %v", losers)
	}
}

func TestEdgesAreTriedInSmallWaves(t *testing.T) {
	addresses := []string{"0", "1", "2", "3", "4", "5", "6"}
	servers := map[string]edgeServer{}
	for _, a := range addresses {
		servers[a] = newEdgeServer(t, nil)
	}
	var dialed atomic.Int32
	fan, err := dialFan(addresses, func(address string) (net.Conn, error) {
		dialed.Add(1)
		return dialEdges(servers)(address)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer fan.Close()
	for _, want := range []int32{1, 4, 7} {
		if got := dialed.Load(); got != want {
			t.Fatalf("%d edges were open, want %d", got, want)
		}
		if want == 1 {
			time.Sleep(rehomeHeadStart + rehomeHeadStart/2)
		} else {
			time.Sleep(rehomeHeadStart)
		}
	}
}

func TestASecondSilentAddressClosesAnUnroutableBlock(t *testing.T) {
	p := &Proxy{}
	now := time.Now()
	p.silenceQUIC("151.101.0.159", false, now)
	if p.quicRefused("151.101.128.159", false, now) {
		t.Fatal("one silent address closed its block")
	}
	p.silenceQUIC("151.101.64.159", false, now)
	if !p.quicRefused("151.101.128.159", false, now) {
		t.Fatal("two silent addresses did not close their block")
	}
	if p.quicRefused("146.75.52.159", false, now) || p.quicRefused("151.101.128.159", false, now.Add(quicSilentTTL)) {
		t.Fatal("the refusal reached another block or outlived its time")
	}
	p.silenceQUIC("104.18.1.1", true, now)
	p.silenceQUIC("104.18.2.2", true, now)
	if p.quicRefused("104.18.3.3", true, now) {
		t.Fatal("a provider with other edges was refused by block")
	}
}

func TestAnAnsweringBlockStaysOpen(t *testing.T) {
	p := &Proxy{}
	now := time.Now()
	p.quicHeardLocked("151.101.200.1")
	p.silenceQUIC("151.101.0.159", false, now)
	p.silenceQUIC("151.101.64.159", false, now)
	if p.quicRefused("151.101.128.159", false, now) {
		t.Fatal("a block that has answered was refused")
	}
}

func TestSilenceFromOneProviderLeavesTheOthersOpen(t *testing.T) {
	p := &Proxy{}
	now := time.Now()
	for i, destination := range []string{"104.18.1.1", "104.18.2.2", "104.18.3.3", "104.18.4.4"} {
		if p.quicRefused("104.18.9.9", true, now) {
			t.Fatalf("refused after %d silent destinations", i)
		}
		p.silenceQUIC(destination, true, now)
	}
	if !p.quicRefused("104.18.9.9", true, now) {
		t.Fatal("a silent provider still waited for QUIC")
	}
	for _, open := range []string{"57.144.244.34", "172.217.23.14"} {
		if p.quicRefused(open, true, now) {
			t.Fatalf("%s was refused for another provider's silence", open)
		}
	}
	later := now.Add(quicProbeEvery)
	if p.quicRefused("104.18.9.9", true, later) {
		t.Fatal("no probe was let through")
	}
	if !p.quicRefused("104.18.8.8", true, later) {
		t.Fatal("more than one probe was let through")
	}
	p.quicHeardLocked("104.18.9.9")
	if p.quicRefused("104.18.8.8", true, later) {
		t.Fatal("an answer did not reopen QUIC")
	}
}

func TestANetworkThatNeverAnswersQUICIsSentToTCP(t *testing.T) {
	p := &Proxy{}
	now := time.Now()
	for _, destination := range []string{"104.18.1.1", "104.18.2.2", "104.18.3.3", "104.18.4.4", "57.144.1.34", "57.144.2.34", "57.144.3.34", "57.144.4.34"} {
		p.silenceQUIC(destination, true, now)
	}
	if !p.quicRefused("8.8.8.8", false, now) || !p.quicRefused("172.217.23.14", false, now) {
		t.Fatal("a silent network still waited for QUIC")
	}
}

func TestTheCountsShowWhereQUICWent(t *testing.T) {
	p := &Proxy{historyChanged: make(chan struct{}, 1)}
	p.rememberQUIC("104.18.1.1", 0, "")
	p.rememberQUIC("104.18.2.2", 0, "104.18.32.47")
	p.silenceQUIC("151.101.0.159", false, time.Now())
	if !p.quicRefused("151.101.0.159", false, time.Now()) || p.quicRefused("104.18.1.1", true, time.Now()) {
		t.Fatal("wrong refusal")
	}
	if got := p.QUICSummary(); got != (QUICCounts{Direct: 1, OtherEdge: 1, SentToTCP: 1}) {
		t.Fatalf("got %+v", got)
	}
}
