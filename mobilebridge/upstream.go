package mobilebridge

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Nishef1/ktest/internal/edges"
	"github.com/Nishef1/ktest/internal/egresscheck"
)

type observedExit struct {
	Address string
	IP      string
	Region  string
}

// verifyLocalUpstream checks the existing CLI -exit-socks route using the
// exact same Go TLS-protected foreign-exit probe as the desktop CLI.
func verifyLocalUpstream(parent context.Context, address string) (observedExit, error) {
	return checkLocalUpstream(parent, address, egresscheck.ProbeForeignExit)
}

func verifyLocalCarrier(parent context.Context, address string) (observedExit, error) {
	return checkLocalUpstream(parent, address, egresscheck.ProbeExitLocation)
}

const regionWait = 2500 * time.Millisecond

func verifyOwnServer(parent context.Context, address string) (observedExit, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	type located struct {
		exit observedExit
		err  error
	}
	region, opened := make(chan located, 1), make(chan error, 1)
	go func() {
		exit, err := verifyLocalCarrier(ctx, address)
		region <- located{exit, err}
	}()
	go func() {
		_, _, err := probeHTTPSThroughSOCKS(ctx, address, realVerifyURL, nil)
		opened <- err
	}()
	var patience <-chan time.Time
	works := false
	var last error
	for waiting := 2; waiting > 0; {
		select {
		case found := <-region:
			if found.err == nil {
				return found.exit, nil
			}
			last, waiting = found.err, waiting-1
		case err := <-opened:
			waiting--
			if err != nil {
				last = err
				continue
			}
			works, patience = true, time.After(regionWait)
		case <-patience:
			waiting = 0
		}
	}
	if works {
		return observedExit{Address: address}, nil
	}
	return observedExit{}, last
}

func foreignRegion(checked observedExit) bool {
	_, _, err := egresscheck.ParseForeignTrace("ip=" + checked.IP + "\nloc=" + checked.Region)
	return err == nil
}

func checkLocalUpstream(parent context.Context, address string, probe func(context.Context, string) (string, string, error)) (observedExit, error) {
	host, portText, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		return observedExit{}, errors.New("SOCKS address must be host:port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return observedExit{}, errors.New("invalid SOCKS port")
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return observedExit{}, errors.New("only a loopback SOCKS server is allowed")
	}
	address = net.JoinHostPort(host, portText)
	outIP, country, err := probe(parent, address)
	if err != nil {
		return observedExit{}, err
	}
	return observedExit{Address: address, IP: outIP, Region: country}, nil
}

// TestFront calls the existing Go edges diagnostic rather than creating an
// independent Android CDN-fronting transport.
func TestFront(rawURL, sni, host, edgeIP string) (string, error) {
	edgeIP = strings.TrimSpace(edgeIP)
	if net.ParseIP(edgeIP) == nil {
		return "", errors.New("a single numeric edge IP is required")
	}
	return TestFronts(rawURL, sni, host, edgeIP, 1, false)
}

// TestFronts exposes the original bounded 1..12-candidate, 1..3-round edge
// comparison and optional controlled-origin proof to Android.
func TestFronts(rawURL, sni, host, edgeIPs string, rounds int, proof bool) (string, error) {
	ips := strings.FieldsFunc(edgeIPs, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
	plan := edges.Plan{
		URL: rawURL, SNI: sni, Host: host,
		IPs: ips, Rounds: rounds,
		Timeout: 7 * time.Second, Proof: proof,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	report, err := edges.Run(ctx, plan, nil)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(report)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}
