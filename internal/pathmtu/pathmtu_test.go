package pathmtu

import (
	"context"
	"encoding/binary"
	"testing"
)

func TestMeasureFindsTheLargestPacket(t *testing.T) {
	for _, limit := range []int{576, 900, 1280, 1300, 1400, 1436, 1480, 1492, 1500} {
		send := func(_ context.Context, network, _ string, payload int) (bool, error) {
			overhead := 28
			if network == "udp6" {
				overhead = 48
			}
			return payload+overhead <= limit, nil
		}
		for _, r := range Measure(context.Background(), Families(), send) {
			if !r.Reachable || !r.Stable || r.MTU != limit {
				t.Fatalf("limit %d: %+v", limit, r)
			}
		}
	}
}

func TestMeasurePrefersTheServerWithTheWiderPath(t *testing.T) {
	families := []Family{{Name: "IPv4", Network: "udp4", Overhead: 28, Servers: []string{"narrow", "silent", "wide"}}}
	send := func(_ context.Context, _, server string, payload int) (bool, error) {
		limit := map[string]int{"narrow": 1400, "wide": 1480}[server]
		return payload+28 <= limit, nil
	}
	if r := Measure(context.Background(), families, send)[0]; r.MTU != 1480 || r.Server != "wide" {
		t.Fatalf("%+v", r)
	}
}

func TestMeasureSilentFamily(t *testing.T) {
	send := func(context.Context, string, string, int) (bool, error) { return false, nil }
	results := Measure(context.Background(), Families(), send)
	for _, r := range results {
		if r.Reachable || r.MTU != 0 {
			t.Fatalf("%+v", r)
		}
	}
	if advice := Recommend(results); advice.Tunnel != 0 || advice.HTTP3Fits {
		t.Fatalf("%+v", advice)
	}
}

func TestRecommend(t *testing.T) {
	for _, tc := range []struct {
		v4, v6, tunnel int
		http3          bool
	}{{1500, 0, 1400, true}, {1500, 1500, 1380, true}, {1436, 0, 1336, true}, {1376, 0, 1280, false}, {1500, 1280, 1280, false}} {
		results := []Result{{Family: "IPv4", MTU: tc.v4, Reachable: true, Stable: true},
			{Family: "IPv6", MTU: tc.v6, Reachable: tc.v6 > 0, Stable: tc.v6 > 0}}
		if got := Recommend(results); got.Tunnel != tc.tunnel || got.HTTP3Fits != tc.http3 {
			t.Fatalf("%+v: %+v", tc, got)
		}
	}
}

func TestSTUNRequestIsWellFormed(t *testing.T) {
	for _, size := range []int{528, 548, 784, 1232, 1252, 1408, 1472} {
		packet, err := stunRequest(size)
		if err != nil || len(packet) != size || int(binary.BigEndian.Uint16(packet[2:])) != size-stunHeader {
			t.Fatalf("size %d: %v", size, err)
		}
		at := stunHeader
		for at < size {
			at += attrHeader + int(binary.BigEndian.Uint16(packet[at+2:]))
		}
		if at != size {
			t.Fatalf("size %d: attributes end at %d", size, at)
		}
	}
	if _, err := stunRequest(1001); err == nil {
		t.Fatal("unaligned size accepted")
	}
}
