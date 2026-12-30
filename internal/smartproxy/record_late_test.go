package smartproxy

import "testing"

// A record-cut ClientHello can finish its handshake and then stall, so it only
// runs when nothing else answers, and a learned network prior never brings it
// forward.
func TestTLSRecordCutsAreLastResorts(t *testing.T) {
	p, err := New(Config{Upstreams: append(PlainUpstreams(), DesyncUpstreams()...)})
	if err != nil {
		t.Fatal(err)
	}
	records := 0
	for _, u := range p.ups {
		if u.family == FamilyTLSRec {
			records++
		}
		if u.Late != (u.family == FamilyTLSRec) {
			t.Errorf("%s (%s): late = %v", u.Name, u.family, u.Late)
		}
	}
	if records == 0 {
		t.Fatal("no TLS record cut among the built-in paths")
	}
	p.priors[KindReset] = &familyPrior{sites: priorMinWins, wins: map[string]int{FamilyTLSRec: priorMinWins}, losses: map[string]int{}}
	if family := p.priorFamily("example.com", "443", KindReset); family != "" {
		t.Fatalf("network prior brings %q forward", family)
	}
}
