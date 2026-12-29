package mobilebridge

import (
	"bytes"
	"regexp"
	"strings"
	"sync"

	"github.com/Nishef1/ktest/internal/aether"
)

// stageLog keeps the last few warnings of the native core, with addresses and
// identifiers removed, so a failed start can say which stage broke (WARP API,
// gateway scan, Psiphon) without exposing raw core output.
type stageLog struct {
	mu            sync.Mutex
	partial       []byte
	lines         []string
	scanFailed    bool
	readyNotified bool
	readySignal   chan struct{}
	failedSignal  chan struct{}
}

var (
	logPrefix = regexp.MustCompile(`^\[[^\]]*?\s(TRACE|DEBUG|INFO|WARN|ERROR)\s+[^\]]*\]\s*`)
	logUUID   = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	logIPv6   = regexp.MustCompile(`(?i)\[?\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}\b\]?(?::\d+)?`)
	logIPv4   = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b`)
	logSecret = regexp.MustCompile(`(?i)(token|key|secret|password|device)[=:]\s*\S+`)
)

const stageLogLines = 8

var (
	nativeLogMu sync.Mutex
	nativeLog   *stageLog
)

func newStageLog() *stageLog {
	l := &stageLog{readySignal: make(chan struct{}, 1), failedSignal: make(chan struct{}, 1)}
	nativeLogMu.Lock()
	nativeLog = l
	nativeLogMu.Unlock()
	return l
}

func (l *stageLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.partial = append(l.partial, p...)
	for {
		i := bytes.IndexByte(l.partial, '\n')
		if i < 0 {
			break
		}
		l.add(string(l.partial[:i]))
		l.partial = l.partial[i+1:]
	}
	if len(l.partial) > 8192 {
		l.partial = nil
	}
	return len(p), nil
}

func (l *stageLog) add(raw string) {
	if (aether.MASQUEScanFailed(raw) || aether.WireGuardScanFailed(raw)) && !l.scanFailed {
		l.scanFailed = true
		select {
		case l.failedSignal <- struct{}{}:
		default:
		}
	}
	m := logPrefix.FindStringSubmatch(raw)
	if m == nil {
		return
	}
	// Whitelist only constant progress messages. Never retain arbitrary INFO
	// output, which can include device identifiers and raw configuration.
	if m[1] == "INFO" {
		message := raw[len(m[0]):]
		if strings.Contains(message, "psiphon is ready;") && !l.readyNotified {
			l.readyNotified = true
			select {
			case l.readySignal <- struct{}{}:
			default:
			}
		}
		for _, stage := range []struct{ marker, label string }{
			{"psiphon is waiting for the tunnel", "Psiphon: waiting for WARP"},
			{"starting psiphon through the tunnel", "Psiphon: WARP answered, starting inner core"},
			{"starting psiphon from", "Psiphon: starting packaged executable"},
			{"psiphon reached a server", "Psiphon: server reached"},
			{"psiphon is ready;", "Psiphon: inner listener ready; verifying exit"},
		} {
			if strings.Contains(message, stage.marker) {
				l.appendLine(stage.label)
				return
			}
		}
		return
	}
	if m[1] != "WARN" && m[1] != "ERROR" {
		return
	}
	line := strings.TrimSpace(raw[len(m[0]):])
	line = strings.TrimSpace(strings.TrimLeft(line, "[]!+-* "))
	line = logSecret.ReplaceAllString(line, "$1=<hidden>")
	line = logUUID.ReplaceAllString(line, "<id>")
	line = logIPv4.ReplaceAllString(line, "<ip>")
	line = logIPv6.ReplaceAllString(line, "<ip>")
	if len(line) > 220 {
		line = line[:220] + "…"
	}
	l.appendLine(line)
}

// appendLine requires l.mu, held by Write.
func (l *stageLog) appendLine(line string) {
	if line == "" || (len(l.lines) > 0 && l.lines[len(l.lines)-1] == line) {
		return
	}
	l.lines = append(l.lines, line)
	if len(l.lines) > stageLogLines {
		l.lines = l.lines[len(l.lines)-stageLogLines:]
	}
}

func (l *stageLog) failedScan() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.scanFailed
}

func (l *stageLog) last() string {
	if l == nil {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.lines) == 0 {
		return ""
	}
	return l.lines[len(l.lines)-1]
}

// NativeLog returns redacted warnings and allowlisted milestones of the last native core
// (Aether, Psiphon or Tor), newest last, one per line.
func NativeLog() string {
	nativeLogMu.Lock()
	l := nativeLog
	nativeLogMu.Unlock()
	if l == nil {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}
