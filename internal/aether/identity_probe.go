package aether

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type IdentityVerdict int

const (
	IdentityUnknown IdentityVerdict = iota
	IdentityAccepted
	IdentityRejected
	IdentityGatewayRefused
)

var ProbeGateways = []string{"162.159.198.8:443", "162.159.198.76:443", "162.159.198.23:443", "162.159.198.189:443"}

const rejectQuorum = 2

var rememberedGateway = regexp.MustCompile(`"?(\d{1,3}(?:\.\d{1,3}){3}:\d{1,5})"?`)

func probePeers(masquePath string) []string {
	var peers []string
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] && !strings.HasPrefix(p, "162.159.197.") {
			seen[p] = true
			peers = append(peers, p)
		}
	}
	if raw, err := os.ReadFile(filepath.Join(filepath.Dir(masquePath), "masque-lastconn.toml")); err == nil && len(raw) < 64<<10 {
		for _, m := range rememberedGateway.FindAllStringSubmatch(string(raw), 8) {
			add(m[1])
		}
	}
	for _, p := range ProbeGateways {
		add(p)
	}
	if len(peers) > 6 {
		peers = peers[:6]
	}
	return peers
}

var (
	probeAccepted       = regexp.MustCompile(`connect-ip status: 2\d\d|tunnel validated`)
	probeRejected       = regexp.MustCompile(`connect-ip status: 40[13]([^0-9]|$)|ALERT_ACCESS_DENIED|ALERT_CERTIFICATE_UNKNOWN|ALERT_BAD_CERTIFICATE|ALERT_CERTIFICATE_REVOKED|ALERT_CERTIFICATE_EXPIRED`)
	probeGatewayRefused = regexp.MustCompile(`connect-ip status: [45]\d\d`)
	probeTLS            = regexp.MustCompile(`\[h2\] tls established`)
)

func ClassifyIdentityLine(line string, tlsSeen bool) (verdict IdentityVerdict, tls bool) {
	tls = tlsSeen || probeTLS.MatchString(line)
	switch {
	case probeAccepted.MatchString(line):
		return IdentityAccepted, tls
	case tls && probeRejected.MatchString(line):
		return IdentityRejected, tls
	case tls && probeGatewayRefused.MatchString(line):
		return IdentityGatewayRefused, tls
	}
	return IdentityUnknown, tls
}

func ProbeMasqueIdentity(ctx context.Context, binary, masquePath string) (IdentityVerdict, error) {
	dir, err := os.MkdirTemp(filepath.Dir(masquePath), ".identity-")
	if err != nil {
		return IdentityUnknown, err
	}
	defer os.RemoveAll(dir)
	key, err := os.ReadFile(masquePath)
	if err != nil {
		return IdentityUnknown, err
	}
	copyPath := filepath.Join(dir, "masque.toml")
	if err := os.WriteFile(copyPath, key, 0o600); err != nil {
		return IdentityUnknown, err
	}
	rejected, silent := 0, 0
	for _, peer := range probePeers(masquePath) {
		verdict, tls, err := probeOnce(ctx, binary, dir, copyPath, peer)
		if err != nil {
			return IdentityUnknown, err
		}
		switch verdict {
		case IdentityAccepted:
			return IdentityAccepted, nil
		case IdentityRejected:
			if rejected++; rejected >= rejectQuorum {
				return IdentityRejected, nil
			}
		}
		if !tls {
			if silent++; silent >= 2 {
				return IdentityUnknown, nil
			}
		}
	}
	return IdentityUnknown, nil
}

const (
	probePeerTimeout = 20 * time.Second
	probeTLSDeadline = 8 * time.Second
)

func probeOnce(parent context.Context, binary, dir, masquePath, peer string) (IdentityVerdict, bool, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return IdentityUnknown, false, err
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	ctx, cancel := context.WithTimeout(parent, probePeerTimeout)
	defer cancel()
	r, w := io.Pipe()
	args := []string{"--masque", "--h2", "-4", "--peer", peer, "--startup-secs", "15",
		"--bind", "127.0.0.1:" + strconv.Itoa(port), "--config", filepath.Join(dir, "run.toml"),
		"--masque-config", masquePath, "--wg-config", filepath.Join(dir, "wg.toml"), "--log-level", "info"}
	done := make(chan error, 1)
	// Use the same managed environment as carrier startup. An inherited
	// RUST_LOG=warn hides the INFO-level acceptance/TLS markers below and
	// otherwise makes a working tunnel look inconclusive until timeout.
	go func() { done <- Run(ctx, binary, args, w); w.Close() }()
	verdict, tls := IdentityUnknown, false
	var tlsSeen atomic.Bool
	silent := time.AfterFunc(probeTLSDeadline, func() {
		if !tlsSeen.Load() {
			cancel()
		}
	})
	defer silent.Stop()
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		verdict, tls = ClassifyIdentityLine(scanner.Text(), tls)
		tlsSeen.Store(tls)
		if verdict != IdentityUnknown {
			break
		}
	}
	cancel()
	go io.Copy(io.Discard, r)
	<-done
	if parent.Err() != nil {
		return IdentityUnknown, tls, parent.Err()
	}
	return verdict, tls, nil
}

func SetAsideRejectedIdentity(path string) (string, error) {
	backup := fmt.Sprintf("%s.rejected-%s", path, time.Now().Format("20060102-150405"))
	return backup, os.Rename(path, backup)
}
