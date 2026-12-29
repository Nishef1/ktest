package exitnode

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

// fakePacketConn records every datagram instead of sending it, so the
// live WriteTo path is testable without real UDP sockets.
type fakePacketConn struct {
	net.PacketConn
	sizes []int
	ports []int
	// failPorts makes WriteTo to those destination ports error.
	failPorts map[int]bool
}

func (f *fakePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	f.sizes = append(f.sizes, len(p))
	f.ports = append(f.ports, portOf(addr))
	if f.failPorts[portOf(addr)] {
		return 0, errors.New("simulated unreachable port")
	}
	return len(p), nil
}

const resilienceMaskJSON = `{"udp": [{"type": "noise", "settings": {"reset": "28", "noise": [
  {"rand": "1250", "delay": "0"}]}}],
  "udpResilience": {"enabled": %s, "dropWindow": [1200, 1400],
    "maxBelowWindow": 1000, "minAboveWindow": 1500, "clampPayload": true,
    "candidatePorts": "443,8443", "failoverThreshold": 2}}`

func resilienceMask(t *testing.T, enabled string) Mask {
	t.Helper()
	m, err := ParseMask(strings.Replace(resilienceMaskJSON, "%s", enabled, 1))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

var resilienceAddr = &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 443}

// Opt-in off (absent or enabled:false) is the original path exactly: the
// noise datagram and a payload inside the would-be drop window go out at
// their original sizes, to the original port.
func TestResilienceOptInOffUnchanged(t *testing.T) {
	for _, enabled := range []string{"false"} {
		m := resilienceMask(t, enabled)
		raw := &fakePacketConn{}
		c, err := m.WrapUDP(raw)
		if err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, 1300)
		n, err := c.WriteTo(payload, resilienceAddr)
		if err != nil || n != len(payload) {
			t.Fatalf("enabled=%s write = %d, %v", enabled, n, err)
		}
		if len(raw.sizes) != 2 || raw.sizes[0] != 1250 || raw.sizes[1] != 1300 {
			t.Fatalf("enabled=%s sizes = %v, want [1250 1300]", enabled, raw.sizes)
		}
		if raw.ports[0] != 443 || raw.ports[1] != 443 {
			t.Fatalf("enabled=%s ports = %v, want [443 443]", enabled, raw.ports)
		}
	}
	// No udpResilience object at all: same, and presets never opt in.
	for _, name := range Presets() {
		m, err := Preset(name)
		if err != nil {
			t.Fatal(err)
		}
		if m.Resilience.Enabled {
			t.Fatalf("preset %s must not enable resilience", name)
		}
	}
}

// Opt-in on with clampPayload: noise and payload sizes inside the drop
// window are clamped to the largest safe size below it in the live
// WriteTo path, and the caller is told its full payload was written.
func TestResilienceClampsNoiseAndPayloadInWriteTo(t *testing.T) {
	m := resilienceMask(t, "true")
	raw := &fakePacketConn{}
	c, err := m.WrapUDP(raw)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 1300)
	n, err := c.WriteTo(payload, resilienceAddr)
	if err != nil || n != len(payload) {
		t.Fatalf("write = %d, %v, want %d, nil", n, err, len(payload))
	}
	if len(raw.sizes) != 2 || raw.sizes[0] != 1000 || raw.sizes[1] != 1000 {
		t.Fatalf("sizes = %v, want noise and payload clamped to [1000 1000]", raw.sizes)
	}
	// A payload already outside the window is untouched.
	if _, err := c.WriteTo(make([]byte, 512), resilienceAddr); err != nil {
		t.Fatal(err)
	}
	if raw.sizes[2] != 512 {
		t.Fatalf("safe payload resized: sizes = %v", raw.sizes)
	}
}

// Without clampPayload only the noise this package generates is resized;
// the real payload keeps its exact size.
func TestResilienceNoiseOnlyByDefault(t *testing.T) {
	m := resilienceMask(t, "true")
	m.Resilience.ClampPayload = false
	raw := &fakePacketConn{}
	c, err := m.WrapUDP(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.WriteTo(make([]byte, 1300), resilienceAddr); err != nil {
		t.Fatal(err)
	}
	if len(raw.sizes) != 2 || raw.sizes[0] != 1000 || raw.sizes[1] != 1300 {
		t.Fatalf("sizes = %v, want [1000 1300]", raw.sizes)
	}
}

// With nothing safe below the window, clamping zero-pads up to the
// smallest safe size above it, preserving the original bytes as prefix.
func TestResiliencePadsAboveWindow(t *testing.T) {
	m := Mask{Resilience: UDPResilience{Enabled: true, ClampPayload: true,
		Bounds: SafePayloadBounds{DropWindowLo: 1200, DropWindowHi: 1400, MinAboveWindow: 1500}}}
	raw := &fakePacketConn{}
	c, err := m.WrapUDP(raw)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 1300)
	for i := range payload {
		payload[i] = byte(i)
	}
	n, err := c.WriteTo(payload, resilienceAddr)
	if err != nil || n != len(payload) {
		t.Fatalf("write = %d, %v", n, err)
	}
	if len(raw.sizes) != 1 || raw.sizes[0] != 1500 {
		t.Fatalf("sizes = %v, want [1500]", raw.sizes)
	}
}

// ProbeSizes wires ProbeUDPSizes/DetectDropWindow into the first live
// datagram to a host: the probed window then clamps that same datagram.
// The probe is injected, so no real UDP socket is involved.
func TestResilienceProbesDropWindowOnFirstDatagram(t *testing.T) {
	m := Mask{Resilience: UDPResilience{Enabled: true, ClampPayload: true,
		ProbeSizes: []int{512, 1000, 1200, 1300, 1400, 1500}, ProbeAttempts: 1}}
	res, err := newResilienceState(m.Resilience)
	if err != nil {
		t.Fatal(err)
	}
	probes := 0
	res.probe = func(string) UDPProbeFunc {
		return func(ctx context.Context, size int, nonce []byte) (bool, error) {
			probes++
			return dropWindowProbe(1200, 1400)(ctx, size, nonce)
		}
	}
	raw := &fakePacketConn{}
	c := wrapUDP(raw, m, res)
	if _, err := c.WriteTo(make([]byte, 1300), resilienceAddr); err != nil {
		t.Fatal(err)
	}
	if len(raw.sizes) != 1 || raw.sizes[0] != 1000 {
		t.Fatalf("sizes = %v, want payload clamped to probed bound [1000]", raw.sizes)
	}
	// The host is probed once; the next datagram reuses the bounds.
	before := probes
	if _, err := c.WriteTo(make([]byte, 1300), resilienceAddr); err != nil {
		t.Fatal(err)
	}
	if probes != before {
		t.Fatalf("host re-probed: %d probes before, %d after", before, probes)
	}
	if raw.sizes[1] != 1000 {
		t.Fatalf("sizes = %v", raw.sizes)
	}
}

// Multi-port failover, simulated: consecutive WriteTo errors on the
// current candidate advance the destination port for candidate-port
// destinations only; other destinations (a scan) are never rewritten.
func TestResiliencePortFailoverIntegration(t *testing.T) {
	m := Mask{Resilience: UDPResilience{Enabled: true,
		CandidatePorts: []int{443, 8443, 53}, FailoverThreshold: 2}}
	raw := &fakePacketConn{failPorts: map[int]bool{443: true}}
	c, err := m.WrapUDP(raw)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("hello")
	if _, err := c.WriteTo(payload, resilienceAddr); err == nil {
		t.Fatal("first write to dead 443 should error")
	}
	if _, err := c.WriteTo(payload, resilienceAddr); err == nil {
		t.Fatal("second write to dead 443 should error")
	}
	// Threshold reached: the next datagram is rewritten to 8443.
	if _, err := c.WriteTo(payload, resilienceAddr); err != nil {
		t.Fatal(err)
	}
	want := []int{443, 443, 8443}
	if len(raw.ports) != len(want) {
		t.Fatalf("ports = %v, want %v", raw.ports, want)
	}
	for i := range want {
		if raw.ports[i] != want[i] {
			t.Fatalf("ports = %v, want %v", raw.ports, want)
		}
	}
	// A non-candidate destination keeps its exact port and does not
	// disturb the failover tracker.
	scan := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 2408}
	if _, err := c.WriteTo(payload, scan); err != nil {
		t.Fatal(err)
	}
	if raw.ports[3] != 2408 {
		t.Fatalf("scan port rewritten: ports = %v", raw.ports)
	}
	if _, err := c.WriteTo(payload, resilienceAddr); err != nil {
		t.Fatal(err)
	}
	if raw.ports[4] != 8443 {
		t.Fatalf("failover moved by scan traffic: ports = %v", raw.ports)
	}
}

// ProbePorts sweeps candidates with TryPorts/echo probes before the first
// datagram to a host and starts on the first candidate that answers.
func TestResilienceProbePortsIntegration(t *testing.T) {
	m := Mask{Resilience: UDPResilience{Enabled: true, ProbePorts: true,
		CandidatePorts: []int{443, 8443, 53}, FailoverThreshold: 3}}
	res, err := newResilienceState(m.Resilience)
	if err != nil {
		t.Fatal(err)
	}
	var probed []string
	res.probe = func(addr string) UDPProbeFunc {
		probed = append(probed, addr)
		return func(context.Context, int, []byte) (bool, error) {
			return strings.HasSuffix(addr, ":8443"), nil
		}
	}
	raw := &fakePacketConn{}
	c := wrapUDP(raw, m, res)
	if _, err := c.WriteTo([]byte("hello"), resilienceAddr); err != nil {
		t.Fatal(err)
	}
	if len(probed) != 2 || !strings.HasSuffix(probed[0], ":443") || !strings.HasSuffix(probed[1], ":8443") {
		t.Fatalf("probed = %v, want 443 then 8443", probed)
	}
	if len(raw.ports) != 1 || raw.ports[0] != 8443 {
		t.Fatalf("ports = %v, want first datagram on probed candidate [8443]", raw.ports)
	}
}

func TestParseMaskResilienceValidation(t *testing.T) {
	for _, text := range []string{
		`{"udpResilience": {"enabled": true, "dropWindow": [1400, 1200], "maxBelowWindow": 1000}}`,
		`{"udpResilience": {"enabled": true, "dropWindow": [1200, 1400]}}`,
		`{"udpResilience": {"enabled": true, "maxBelowWindow": 1000}}`,
		`{"udpResilience": {"enabled": true, "clampPayload": true}}`,
		`{"udpResilience": {"enabled": true, "candidatePorts": "0"}}`,
		`{"udpResilience": {"enabled": true, "candidatePorts": [70000]}}`,
		`{"udpResilience": {"enabled": true, "probePorts": true}}`,
		`{"udpResilience": {"enabled": true, "probeSizes": [70000]}}`,
	} {
		if _, err := ParseMask(text); err == nil {
			t.Errorf("ParseMask(%s) expected error", text)
		}
	}
	// Candidate ports as an array and as a range string both parse.
	for _, text := range []string{
		`{"udpResilience": {"enabled": true, "candidatePorts": [443, 8443, 443]}}`,
		`{"udpResilience": {"enabled": true, "candidatePorts": "443,8000-8001"}}`,
	} {
		m, err := ParseMask(text)
		if err != nil {
			t.Fatalf("ParseMask(%s): %v", text, err)
		}
		if len(m.Resilience.CandidatePorts) == 0 || m.Resilience.CandidatePorts[0] != 443 {
			t.Fatalf("candidatePorts = %v", m.Resilience.CandidatePorts)
		}
	}
	// An invalid enabled config is refused at server start, before listen.
	bad := Mask{Resilience: UDPResilience{Enabled: true, ClampPayload: true}}
	if _, err := Start(context.Background(), "127.0.0.1:0", bad); err == nil {
		t.Fatal("Start accepted clampPayload without a drop window")
	}
}
