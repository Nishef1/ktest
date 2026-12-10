package smartproxy

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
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
}
