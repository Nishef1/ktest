package packetdesync

import (
	"context"
	"net"
	"testing"
	"time"
)

func mockTLSServerHello() []byte {
	// Minimal TLS 1.2 ServerHello record (type=0x16, ver=0x0303, hsType=0x02).
	return []byte{0x16, 0x03, 0x03, 0x00, 0x08, 0x02, 0x00, 0x00, 0x04, 0x03, 0x03, 0x00, 0x00}
}

func TestIsGenuineTLSServerHello(t *testing.T) {
	if !IsGenuineTLSServerHello(mockTLSServerHello()) {
		t.Fatal("expected valid TLS ServerHello")
	}
	cases := [][]byte{
		nil,
		{},
		[]byte("HTTP/1.1 403 Forbidden"),
		{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28, 0x00, 0x00}, // TLS fatal alert
		{0x16, 0x03, 0x03, 0x00, 0x08, 0x01, 0x00, 0x00, 0x04}, // ClientHello, not ServerHello
	}
	for i, c := range cases {
		if IsGenuineTLSServerHello(c) {
			t.Fatalf("case %d unexpectedly accepted: %x", i, c)
		}
	}
}

func TestProbeTTLWithSenderConvergesAvoidingTooLowAndTooHigh(t *testing.T) {
	// Simulate an ISP path where:
	//   TTL 2..3 -> expires before DPI -> RST / block alert
	//   TTL 4..6 -> reaches DPI & expires before server -> genuine ServerHello
	//   TTL 7..10 -> reaches server with wrong decoy SNI -> TLS fatal alert
	dialMock := func(ctx context.Context, _, _ string) (net.Conn, error) {
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			buf := make([]byte, 512)
			n, err := s.Read(buf)
			if err != nil || n < 2 {
				return
			}
			// First byte encodes simulated TTL from sendMock.
			ttl := int(buf[0])
			switch {
			case ttl < 4:
				// DPI didn't see decoy -> reset / HTTP block page.
				_, _ = s.Write([]byte("HTTP/1.1 403 Blocked"))
			case ttl <= 6:
				// Sweet spot: decoy hit DPI and expired before server.
				_, _ = s.Write(mockTLSServerHello())
			default:
				// Too high: decoy reached server -> TLS alert.
				_, _ = s.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70, 0x00, 0x00})
			}
		}()
		return c, nil
	}
	sendMock := func(conn net.Conn, _ []byte, zcfg ZeroCopyConfig) error {
		_, err := conn.Write([]byte{byte(zcfg.DecoyTTL), 0x01})
		return err
	}

	probe := func(ctx context.Context, ttl int) (bool, error) {
		return ProbeTTLWithSender(ctx, LiveTTLProbeConfig{
			Target:          "mock:443",
			RealSNI:         "chatgpt.com",
			DecoySNI:        "www.chess.com",
			PerProbeTimeout: 500 * time.Millisecond,
		}, ttl, dialMock, sendMock)
	}

	forget := func() {
		DefaultAutoTTLCache.mu.Lock()
		defer DefaultAutoTTLCache.mu.Unlock()
		delete(DefaultAutoTTLCache.entries, "mock-net-1")
		delete(DefaultAutoTTLCache.entries, "mock-net-2")
	}
	forget()
	t.Cleanup(forget)

	res, err := CalibrateDecoyTTLBounded(context.Background(), 3*time.Second, probe)
	if err != nil {
		t.Fatalf("CalibrateDecoyTTLBounded error: %v", err)
	}
	if !res.Found || res.TTL != 4 {
		t.Fatalf("got found=%v ttl=%d, want found=true ttl=4", res.Found, res.TTL)
	}

	// Verify ResolveZeroCopyTTL caches per network fingerprint and invalidates on change.
	SetActiveNetworkKey("mock-net-1")
	t.Cleanup(func() { SetActiveNetworkKey("") })

	cfg1 := ResolveZeroCopyTTL(context.Background(), ZeroCopyConfig{}, "", probe)
	if cfg1.DecoyTTL != 4 {
		t.Fatalf("expected calibrated TTL 4, got %d", cfg1.DecoyTTL)
	}
	calls := 0
	cfg1Cached := ResolveZeroCopyTTL(context.Background(), ZeroCopyConfig{}, "", func(_ context.Context, _ int) (bool, error) {
		calls++
		return true, nil
	})
	if cfg1Cached.DecoyTTL != 4 || calls != 0 {
		t.Fatalf("expected cache hit with 0 probes, got ttl=%d calls=%d", cfg1Cached.DecoyTTL, calls)
	}

	// Different network key must NOT reuse mock-net-1's TTL.
	cfg2 := ResolveZeroCopyTTL(context.Background(), ZeroCopyConfig{}, "mock-net-2", func(_ context.Context, ttl int) (bool, error) {
		return ttl == 6, nil
	})
	if cfg2.DecoyTTL != 6 {
		t.Fatalf("expected independent TTL 6 on mock-net-2, got %d", cfg2.DecoyTTL)
	}
}
