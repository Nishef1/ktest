package exitnode

import (
	"context"
	"errors"
	"testing"
)

// dropWindowProbe simulates a firewall that silently drops datagrams whose
// size falls in [lo, hi].
func dropWindowProbe(lo, hi int) UDPProbeFunc {
	return func(_ context.Context, size int, _ []byte) (bool, error) {
		return size < lo || size > hi, nil
	}
}

func TestProbeUDPSizesDetectsDropWindow(t *testing.T) {
	sizes := []int{64, 512, 1000, 1200, 1300, 1400, 1500, 2000, 4000}
	results, err := ProbeUDPSizes(context.Background(), dropWindowProbe(1200, 1400), sizes, 2)
	if err != nil {
		t.Fatal(err)
	}
	bounds := DetectDropWindow(results)
	if !bounds.HasDropWindow() || bounds.DropWindowLo != 1200 || bounds.DropWindowHi != 1400 {
		t.Fatalf("bounds = %+v", bounds)
	}
	if bounds.MaxBelowWindow != 1000 || bounds.MinAboveWindow != 1500 {
		t.Fatalf("safe bounds = %+v", bounds)
	}
	if bounds.SizeAllowed(1300) || !bounds.SizeAllowed(1000) || !bounds.SizeAllowed(1500) {
		t.Fatal("SizeAllowed misclassifies window sizes")
	}
	if got := bounds.ClampPayloadSize(1300); got != 1000 {
		t.Fatalf("ClampPayloadSize(1300) = %d, want 1000", got)
	}
	if got := bounds.ClampPayloadSize(512); got != 512 {
		t.Fatalf("ClampPayloadSize(512) = %d, want 512", got)
	}
}

func TestDetectDropWindowRejectsDeadPeerAndMTUCeiling(t *testing.T) {
	ctx := context.Background()
	sizes := []int{64, 512, 1200, 2000}
	dead, err := ProbeUDPSizes(ctx, func(context.Context, int, []byte) (bool, error) { return false, nil }, sizes, 1)
	if err != nil {
		t.Fatal(err)
	}
	if b := DetectDropWindow(dead); b.HasDropWindow() {
		t.Fatalf("dead peer misread as drop window: %+v", b)
	}
	ceiling, err := ProbeUDPSizes(ctx, dropWindowProbe(1200, 65507), sizes, 1)
	if err != nil {
		t.Fatal(err)
	}
	b := DetectDropWindow(ceiling)
	if b.HasDropWindow() || b.MaxBelowWindow != 512 {
		t.Fatalf("MTU ceiling misread: %+v", b)
	}
}

func TestLargestPassingSizeBinarySearch(t *testing.T) {
	probe := dropWindowProbe(1401, 65507) // passes up to 1400
	got, err := LargestPassingSize(context.Background(), probe, 64, 9000, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got != 1400 {
		t.Fatalf("LargestPassingSize = %d, want 1400", got)
	}
	none, err := LargestPassingSize(context.Background(), dropWindowProbe(1, 65507), 64, 9000, 1)
	if err != nil {
		t.Fatal(err)
	}
	if none != 63 {
		t.Fatalf("all-fail search = %d, want 63", none)
	}
	if _, err := LargestPassingSize(context.Background(), probe, 9000, 64, 1); err == nil {
		t.Fatal("expected range error")
	}
}

func TestProbeUDPSizesValidation(t *testing.T) {
	ctx := context.Background()
	if _, err := ProbeUDPSizes(ctx, nil, []int{64}, 1); err == nil {
		t.Fatal("expected nil probe error")
	}
	if _, err := ProbeUDPSizes(ctx, dropWindowProbe(0, 0), []int{0}, 1); err == nil {
		t.Fatal("expected size range error")
	}
	if _, err := ProbeUDPSizes(ctx, dropWindowProbe(0, 0), []int{70000}, 1); err == nil {
		t.Fatal("expected size range error")
	}
	boom := errors.New("boom")
	if _, err := ProbeUDPSizes(ctx, func(context.Context, int, []byte) (bool, error) {
		return false, boom
	}, []int{64}, 1); !errors.Is(err, boom) {
		t.Fatalf("probe error not propagated: %v", err)
	}
}

func TestParsePortList(t *testing.T) {
	ports, err := ParsePortList("443, 8443,8000-8002,443")
	if err != nil {
		t.Fatal(err)
	}
	want := []int{443, 8443, 8000, 8001, 8002}
	if len(ports) != len(want) {
		t.Fatalf("ports = %v, want %v", ports, want)
	}
	for i := range want {
		if ports[i] != want[i] {
			t.Fatalf("ports = %v, want %v", ports, want)
		}
	}
	for _, bad := range []string{"", "0", "65536", "abc", "9000-8000", "1-100"} {
		if _, err := ParsePortList(bad); err == nil {
			t.Errorf("ParsePortList(%q) expected error", bad)
		}
	}
}

func TestPortFailoverAdvancesAfterConsecutiveFailures(t *testing.T) {
	f, err := NewPortFailover([]int{443, 8443, 53}, 3)
	if err != nil {
		t.Fatal(err)
	}
	if f.Current() != 443 {
		t.Fatalf("current = %d", f.Current())
	}
	if f.RecordFailure() || f.RecordFailure() {
		t.Fatal("failover before threshold")
	}
	f.RecordSuccess() // resets the streak
	if f.Failures() != 0 {
		t.Fatal("success did not reset failures")
	}
	f.RecordFailure()
	f.RecordFailure()
	if !f.RecordFailure() || f.Current() != 8443 {
		t.Fatalf("no failover at threshold, current=%d", f.Current())
	}
	// Wrap around the candidate list.
	for i := 0; i < 6; i++ {
		f.RecordFailure()
	}
	if f.Current() != 443 {
		t.Fatalf("expected wrap to 443, got %d", f.Current())
	}
	if _, err := NewPortFailover(nil, 3); err == nil {
		t.Fatal("expected empty ports error")
	}
	if _, err := NewPortFailover([]int{70000}, 3); err == nil {
		t.Fatal("expected port range error")
	}
}

func TestPortFailoverTryPorts(t *testing.T) {
	f, err := NewPortFailover([]int{443, 8443, 53}, 3)
	if err != nil {
		t.Fatal(err)
	}
	var tried []int
	port, err := f.TryPorts(context.Background(), func(_ context.Context, p int) error {
		tried = append(tried, p)
		if p == 53 {
			return nil
		}
		return errors.New("timeout")
	})
	if err != nil || port != 53 {
		t.Fatalf("TryPorts = %d, %v", port, err)
	}
	if len(tried) != 3 || tried[0] != 443 || tried[1] != 8443 || tried[2] != 53 {
		t.Fatalf("tried = %v", tried)
	}
	if f.Current() != 53 {
		t.Fatalf("current after success = %d", f.Current())
	}
	if _, err := f.TryPorts(context.Background(), func(context.Context, int) error {
		return errors.New("timeout")
	}); err == nil {
		t.Fatal("expected joined error when all ports fail")
	}
}
