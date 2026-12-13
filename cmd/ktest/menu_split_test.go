package main

import "testing"

func TestSplitProfileRoundTrip(t *testing.T) {
	o := connectOptions{
		bypassDomains:    "*.example.org",
		bypassCIDRs:      "192.0.2.0/24",
		disableLANBypass: true,
		strictDNS:        true,
		iranDirect:       true,
	}
	p := snapshotSplit(o)
	got, err := p.apply(connectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if snapshotSplit(got) != p {
		t.Fatalf("profile round trip failed: %+v", got)
	}
}
