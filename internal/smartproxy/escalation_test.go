package smartproxy

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

func testClientHello(sni string) []byte {
	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // legacy_version
	body.Write(make([]byte, 32))   // random
	body.WriteByte(0)              // session_id len
	body.Write([]byte{0x00, 0x02, 0x13, 0x01})
	body.Write([]byte{0x01, 0x00}) // compression

	listLen := 1 + 2 + len(sni)
	extLen := 4 + 2 + listLen
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], uint16(extLen))
	body.Write(u16[:])
	body.Write([]byte{0x00, 0x00})
	binary.BigEndian.PutUint16(u16[:], uint16(2+listLen))
	body.Write(u16[:])
	binary.BigEndian.PutUint16(u16[:], uint16(listLen))
	body.Write(u16[:])
	body.WriteByte(0x00)
	binary.BigEndian.PutUint16(u16[:], uint16(len(sni)))
	body.Write(u16[:])
	body.WriteString(sni)

	hsLen := body.Len()
	rec := make([]byte, 0, 5+4+hsLen)
	rec = append(rec, 0x16, 0x03, 0x01, 0, 0)
	binary.BigEndian.PutUint16(rec[3:5], uint16(4+hsLen))
	rec = append(rec, 0x01, byte(hsLen>>16), byte(hsLen>>8), byte(hsLen))
	return append(rec, body.Bytes()...)
}

func TestSplitTLSMidSNIAndSend(t *testing.T) {
	hello := testClientHello("chatgpt.com")
	mid, ok := SplitTLSMidSNI(hello)
	if !ok {
		t.Fatal("expected SNI midpoint")
	}
	start, end, ok := sniRange(hello)
	if !ok {
		t.Fatal("expected SNI range")
	}
	if mid <= start || mid >= end {
		t.Fatalf("midpoint %d not strictly inside [%d, %d]", mid, start, end)
	}
	if mid != start+(end-start)/2 {
		t.Fatalf("midpoint %d != exact center %d", mid, start+(end-start)/2)
	}

	c1, c2 := net.Pipe()
	defer c2.Close()
	errCh := make(chan error, 1)
	go func() {
		errCh <- SendTLSSplit(c1, hello, false)
		_ = c1.Close()
	}()
	var got []byte
	buf := make([]byte, 1024)
	for {
		n, err := c2.Read(buf)
		if n > 0 {
			got = append(got, buf[:n]...)
		}
		if err != nil {
			break
		}
	}
	if err := <-errCh; err != nil {
		t.Fatalf("SendTLSSplit error: %v", err)
	}
	if !bytes.Equal(got, hello) {
		t.Fatalf("reassembled ClientHello mismatch: got %d want %d", len(got), len(hello))
	}
}

func TestEscalationLadderOrdersAndPenalizesStalls(t *testing.T) {
	ladder := NewEscalationLadder()
	steps := ladder.Ordered(EscalationTraits{
		IPv6:              true,
		ZeroCopyAvailable: true,
		OOB0Available:     true,
	})
	if len(steps) != 6 {
		t.Fatalf("expected 6 steps, got %d", len(steps))
	}
	if steps[0].Strategy != StrategyDirect || steps[1].Strategy != StrategyTLSSplit ||
		steps[2].Strategy != StrategyOOB0 || steps[3].Strategy != StrategyZeroCopy ||
		steps[4].Strategy != StrategyFF || steps[5].Strategy != StrategyAetherTunnel {
		t.Fatalf("unexpected default order: %+v", steps)
	}

	// Penalize direct and tls_split due to upload stalls.
	ladder.RecordUploadProbe(StrategyDirect, UploadOutcomeStalled)
	ladder.RecordUploadProbe(StrategyTLSSplit, UploadOutcomeStalled)
	after := ladder.Ordered(EscalationTraits{
		IPv6:              true,
		ZeroCopyAvailable: true,
		OOB0Available:     true,
	})
	if after[0].Strategy != StrategyOOB0 {
		t.Fatalf("expected oob.0 promoted after direct/tls_split stalls, got %+v", after)
	}
	if after[len(after)-1].Strategy != StrategyTLSSplit {
		t.Fatalf("expected stalled tls_split demoted to end, got %+v", after)
	}

	// Healthy probe clears the penalty.
	ladder.RecordUploadProbe(StrategyDirect, UploadOutcomeHealthy)
	if ladder.Penalty(StrategyDirect) != 0 {
		t.Fatalf("expected direct penalty cleared, got %d", ladder.Penalty(StrategyDirect))
	}
}

func TestDesyncUpstreamsRespectDefaultEscalationLadder(t *testing.T) {
	t.Cleanup(func() {
		DefaultEscalationLadder.RecordUploadProbe(StrategyTLSSplit, UploadOutcomeHealthy)
		DefaultEscalationLadder.RecordUploadProbe(StrategyOOB0, UploadOutcomeHealthy)
	})
	base := []Upstream{
		{Name: "tls", Family: FamilyTLSRec},
		{Name: "oob", Family: FamilyOOB},
	}
	DefaultEscalationLadder.RecordUploadProbe(StrategyTLSSplit, UploadOutcomeStalled)
	got := SortUpstreamsByEscalation(base)
	if got[0].Name != "oob" || got[1].Name != "tls" {
		t.Fatalf("expected stalled tls_split demoted behind oob, got %+v", got)
	}
	DefaultEscalationLadder.RecordUploadProbe(StrategyTLSSplit, UploadOutcomeHealthy)
	restored := SortUpstreamsByEscalation(base)
	if restored[0].Name != "tls" {
		t.Fatalf("expected original order restored after healthy probe, got %+v", restored)
	}
}
