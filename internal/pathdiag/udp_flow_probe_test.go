package pathdiag

import (
	"context"
	"net"
	"testing"
	"time"
)

// stunResponder answers the first limit requests (all when limit < 0).
func stunResponder(t *testing.T, limit int) string {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 1500)
		for seen := 0; ; seen++ {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if limit >= 0 && seen >= limit || n < 20 {
				continue
			}
			buf[0], buf[1] = 0x01, 0x01 // Binding Success Response
			_, _ = conn.WriteTo(buf[:n], addr)
		}
	}()
	return conn.LocalAddr().String()
}

func TestUDPFlowProbeSeparatesCutOffHealthyAndSilent(t *testing.T) {
	for _, tc := range []struct {
		name            string
		limit           int
		dropped, tested bool
	}{
		{"healthy", -1, false, true},
		{"cut after 12 packets", 12, true, true},
		{"silent", 0, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			dropped, tested, detail := probeUDPFlow(ctx, []string{stunResponder(t, tc.limit)})
			if dropped != tc.dropped || tested != tc.tested {
				t.Fatalf("dropped=%v tested=%v (%s)", dropped, tested, detail)
			}
		})
	}
}

func TestUDPFlowProbeDoesNotBlameTheNetworkWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if dropped, tested, detail := probeUDPFlow(ctx, []string{stunResponder(t, -1)}); dropped || tested {
		t.Fatalf("truncated series produced a verdict: dropped=%v tested=%v (%s)", dropped, tested, detail)
	}
}
