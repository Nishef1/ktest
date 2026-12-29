package exitnode

import (
	"bytes"
	"fmt"
	"testing"
)

func TestAdaptiveFECGroupSize(t *testing.T) {
	if got := AdaptiveFECGroupSize(0.00); got != 0 {
		t.Fatalf("0%% loss -> K=%d, want 0", got)
	}
	if got := AdaptiveFECGroupSize(0.019); got != 0 {
		t.Fatalf("1.9%% loss -> K=%d, want 0", got)
	}
	if got := AdaptiveFECGroupSize(0.02); got != 8 {
		t.Fatalf("2%% loss -> K=%d, want 8", got)
	}
	if got := AdaptiveFECGroupSize(0.05); got != 8 {
		t.Fatalf("5%% loss -> K=%d, want 8", got)
	}
	if got := AdaptiveFECGroupSize(0.08); got != 8 {
		t.Fatalf("8%% loss -> K=%d, want 8", got)
	}
	if got := AdaptiveFECGroupSize(0.081); got != 4 {
		t.Fatalf("8.1%% loss -> K=%d, want 4", got)
	}
	if got := AdaptiveFECGroupSize(0.20); got != 4 {
		t.Fatalf("20%% loss -> K=%d, want 4", got)
	}
}

func TestFECEncoderDecoderZeroOverheadBelow2Percent(t *testing.T) {
	enc := NewFECEncoder()
	dec := NewFECDecoder()
	enc.SetLossRate(0.01)

	for i := 0; i < 16; i++ {
		msg := []byte(fmt.Sprintf("pkt-%d", i))
		out, err := enc.Encode(msg)
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}
		if len(out) != 1 {
			t.Fatalf("expected 0%% parity overhead at 1%% loss, got %d packets", len(out))
		}
		got, recovered, err := dec.Receive(out[0])
		if err != nil || recovered || len(got) != 1 || !bytes.Equal(got[0], msg) {
			t.Fatalf("Receive mismatch: got=%q recovered=%v err=%v", got, recovered, err)
		}
	}
}

func TestFECRecoveryAcrossLossModes(t *testing.T) {
	cases := []struct {
		name     string
		lossRate float64
		wantK    int
		dropIdx  int
	}{
		{name: "5% loss (K=8)", lossRate: 0.05, wantK: 8, dropIdx: 3},
		{name: "12% loss (K=4)", lossRate: 0.12, wantK: 4, dropIdx: 1},
		{name: "20% loss (K=4)", lossRate: 0.20, wantK: 4, dropIdx: 3},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enc := NewFECEncoder()
			dec := NewFECDecoder()
			enc.SetLossRate(tc.lossRate)
			if enc.GroupSize() != tc.wantK {
				t.Fatalf("GroupSize=%d, want %d", enc.GroupSize(), tc.wantK)
			}

			originals := make([][]byte, tc.wantK)
			var wire [][]byte
			for i := 0; i < tc.wantK; i++ {
				// Vary lengths to confirm length-prefixed XOR recovery handles heterogeneous sizes.
				originals[i] = bytes.Repeat([]byte{byte('a' + i)}, 10+i*7)
				pkts, err := enc.Encode(originals[i])
				if err != nil {
					t.Fatalf("Encode %d: %v", i, err)
				}
				for j, p := range pkts {
					if i == tc.dropIdx && j == 0 {
						continue // simulate packet loss
					}
					wire = append(wire, p)
				}
			}

			var received [][]byte
			didRecover := false
			for _, p := range wire {
				got, rec, err := dec.Receive(p)
				if err != nil {
					t.Fatalf("Receive: %v", err)
				}
				if rec {
					didRecover = true
				}
				received = append(received, got...)
			}
			if !didRecover {
				t.Fatal("expected single lost packet to be recovered via XOR parity")
			}
			if len(received) != tc.wantK {
				t.Fatalf("got %d payloads, want %d", len(received), tc.wantK)
			}
			foundDropped := false
			for _, r := range received {
				if bytes.Equal(r, originals[tc.dropIdx]) {
					foundDropped = true
				}
			}
			if !foundDropped {
				t.Fatalf("recovered set missing dropped packet %d", tc.dropIdx)
			}
		})
	}
}

func TestLossTrackerRollingWindow(t *testing.T) {
	var tr LossTracker
	for i := 0; i < 64; i++ {
		tr.Record(i%10 == 0) // ~10% loss
	}
	rate := tr.LossRate()
	if rate < 0.09 || rate > 0.12 {
		t.Fatalf("unexpected loss rate %.3f", rate)
	}
	if got := AdaptiveFECGroupSize(rate); got != 4 {
		t.Fatalf("expected K=4 for %.1f%% loss, got %d", rate*100, got)
	}
}
