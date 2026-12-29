package smartproxy

import (
	"net"
	"sort"
	"sync"

	"github.com/Nishef1/ktest/internal/packetdesync"
)

// UploadOutcome mirrors egresscheck.UploadStatus string values without
// introducing an import cycle (egresscheck imports smartproxy).
type UploadOutcome string

const (
	UploadOutcomeHealthy UploadOutcome = "healthy"
	UploadOutcomeStalled UploadOutcome = "stalled"
	UploadOutcomeFailed  UploadOutcome = "failed"
)

// SplitTLSMidSNI returns the byte offset exactly at the midpoint of the
// server_name extension hostname inside a single-record TLS ClientHello.
// It returns (0, false) when no SNI hostname of length >= 2 is present.
func SplitTLSMidSNI(f []byte) (int, bool) {
	start, end, ok := sniRange(f)
	if !ok || end-start < 2 {
		return 0, false
	}
	return start + (end-start)/2, true
}

// SendTLSSplit sends a TLS ClientHello split across the midpoint of the SNI
// hostname. When withRecordSplit is true, the ClientHello is first split into
// two valid TLS handshake records at the midpoint and then sent as separate
// TCP segments.
func SendTLSSplit(c net.Conn, f []byte, withRecordSplit bool) error {
	mid, ok := SplitTLSMidSNI(f)
	if !ok {
		_, err := c.Write(f)
		return err
	}
	if withRecordSplit {
		recs, err := splitRecords(f, []int{mid})
		if err != nil {
			_, werr := c.Write(f)
			return werr
		}
		return writeSegments(c, recs)
	}
	return writeSegments(c, [][]byte{f[:mid], f[mid:]})
}

// EscalationStrategy identifies one ordered step in smartproxy's DPI escalation ladder.
type EscalationStrategy string

const (
	StrategyDirect       EscalationStrategy = "direct"
	StrategyTLSSplit     EscalationStrategy = "tls_split"
	StrategyOOB0         EscalationStrategy = "oob.0"
	StrategyZeroCopy     EscalationStrategy = "zerocopy"
	StrategyFF           EscalationStrategy = "ff"
	StrategyAetherTunnel EscalationStrategy = "aether"
)

// EscalationTraits describes the active IP family and detected firewall hints
// used to order the escalation ladder.
type EscalationTraits struct {
	IPv6                bool
	IPv4WhitelistActive bool
	UploadThrottle      bool
	ZeroCopyAvailable   bool
	OOB0Available       bool
}

// EscalationStep is one ranked strategy entry produced by EscalationLadder.
type EscalationStep struct {
	Strategy EscalationStrategy `json:"strategy"`
	Score    int                `json:"score"`
	Penalty  int                `json:"penalty"`
	Reason   string             `json:"reason"`
}

// EscalationLadder orders anti-DPI strategies based on IP family, firewall
// traits, and fast upload stall probe outcomes rather than handshake/ping alone.
type EscalationLadder struct {
	mu      sync.Mutex
	penalty map[EscalationStrategy]int
}

// NewEscalationLadder creates an escalation ladder with zero initial penalties.
func NewEscalationLadder() *EscalationLadder {
	return &EscalationLadder{penalty: make(map[EscalationStrategy]int)}
}

// RecordUploadProbe adjusts the score penalty for strategy from an upload stall
// probe result. Healthy uploads clear prior penalty; stalled uploads incur a
// heavy penalty (mirroring egresscheck.UploadHealthScore) so handshake-only
// illusions are demoted.
func (l *EscalationLadder) RecordUploadProbe(strategy EscalationStrategy, status UploadOutcome) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch status {
	case UploadOutcomeHealthy:
		delete(l.penalty, strategy)
	case UploadOutcomeStalled:
		l.penalty[strategy] += 100
	case UploadOutcomeFailed:
		l.penalty[strategy] += 25
	}
}

// Penalty returns the accumulated upload/failure penalty for strategy.
func (l *EscalationLadder) Penalty(strategy EscalationStrategy) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.penalty[strategy]
}

// Ordered returns the active escalation ladder from lowest effective cost
// (tried first) to highest fallback cost.
func (l *EscalationLadder) Ordered(traits EscalationTraits) []EscalationStep {
	candidates := []EscalationStep{
		{Strategy: StrategyDirect, Score: 10, Reason: "baseline uncut path"},
		{Strategy: StrategyTLSSplit, Score: 20, Reason: "SNI-midpoint TLS split"},
	}
	if traits.IPv6 && traits.OOB0Available {
		candidates = append(candidates, EscalationStep{
			Strategy: StrategyOOB0, Score: 30, Reason: "IPv6 TCP urgent/OOB split",
		})
	}
	if traits.ZeroCopyAvailable {
		score := 40
		if traits.IPv4WhitelistActive {
			score = 25
		}
		candidates = append(candidates, EscalationStep{
			Strategy: StrategyZeroCopy, Score: score, Reason: "non-root MSG_ZEROCOPY decoy SNI",
		})
	}
	ffScore := 50
	if traits.UploadThrottle {
		ffScore = 28
	}
	candidates = append(candidates,
		EscalationStep{Strategy: StrategyFF, Score: ffScore, Reason: "F&F shaping preset (tlshello-0-len + semi-python)"},
		EscalationStep{Strategy: StrategyAetherTunnel, Score: 60, Reason: "Aether tunnel fallback"},
	)

	l.mu.Lock()
	for i := range candidates {
		candidates[i].Penalty = l.penalty[candidates[i].Strategy]
		candidates[i].Score += candidates[i].Penalty
	}
	l.mu.Unlock()

	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].Score < candidates[j].Score
	})
	return candidates
}

// DefaultEscalationTraits builds runtime traits from the current OS/kernel.
func DefaultEscalationTraits(ipv6 bool) EscalationTraits {
	return EscalationTraits{
		IPv6:              ipv6,
		ZeroCopyAvailable: packetdesync.ZeroCopySupported(),
		OOB0Available:     packetdesync.OOBSupported(),
	}
}

// DefaultEscalationLadder is the process-wide escalation ladder shared by
// DesyncUpstreams so upload stall penalties immediately demote affected paths.
var DefaultEscalationLadder = NewEscalationLadder()

func strategyForUpstream(u Upstream) EscalationStrategy {
	switch u.Family {
	case FamilyFake:
		return StrategyZeroCopy
	case FamilyOOB:
		return StrategyOOB0
	case FamilyPlain:
		return StrategyDirect
	default:
		return StrategyTLSSplit
	}
}

// SortUpstreamsByEscalation stably reorders upstreams by DefaultEscalationLadder
// penalties (leaving the original order untouched when penalties are zero).
func SortUpstreamsByEscalation(upstreams []Upstream) []Upstream {
	out := append([]Upstream(nil), upstreams...)
	sort.SliceStable(out, func(i, j int) bool {
		return DefaultEscalationLadder.Penalty(strategyForUpstream(out[i])) <
			DefaultEscalationLadder.Penalty(strategyForUpstream(out[j]))
	})
	return out
}
