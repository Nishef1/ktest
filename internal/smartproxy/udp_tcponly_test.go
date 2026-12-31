package smartproxy

import "testing"

func TestATCPOnlyExitLeavesQUICDirect(t *testing.T) {
	p, err := New(Config{DirectQUIC: true, Upstreams: PlainUpstreams()})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Add(Upstream{Name: "Exit: Tor-only", Addr: "127.0.0.1:1", Exit: true, AIEligible: true, TCPOnly: true}); err != nil {
		t.Fatal(err)
	}
	if got := p.udpCandidates("157.240.0.174"); len(got) != 0 {
		t.Fatalf("a TCP-only exit was offered UDP: %d routes", len(got))
	}
	if !p.directQUICAllowed("157.240.0.174") {
		t.Fatal("a TCP-only exit turned direct QUIC off")
	}
}
