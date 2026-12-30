package mobilebridge

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"time"

	"github.com/Nishef1/ktest/internal/quickcheck"
)

type routeCheck struct {
	Verified  int                        `json:"verified"`
	Reachable int                        `json:"reachable"`
	Attempted int                        `json:"attempted"`
	Targets   []quickcheck.Result        `json:"targets"`
	Note      string                     `json:"note"`
	Media     []quickcheck.MediaPlatform `json:"media"`
}

func CheckRoute() (string, error) {
	proxyMu.Lock()
	if activeProxy == nil {
		proxyMu.Unlock()
		return "", errors.New("local proxy is not running")
	}
	session := activeProxy
	addr := session.socks.Addr().String()
	var probeTLS *tls.Config
	fronting := activeProxy.fronter != nil
	if fronting {
		probeTLS = routeProbeTLS(activeProxy.fronter.Upstream(), activeProxy.frontDir)
	}
	proxyMu.Unlock()
	_, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return "", err
	}
	parent := session.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, 31*time.Second)
	defer cancel()
	media := make(chan []quickcheck.MediaPlatform, 1)
	go func() { media <- quickcheck.RunMedia(ctx, port, 30*time.Second, probeTLS) }()
	results := quickcheck.RunSites(ctx, port, 30*time.Second, probeTLS)
	platforms := <-media
	proxyMu.Lock()
	sameSession := activeProxy == session
	proxyMu.Unlock()
	if !sameSession {
		return "", errors.New("connection changed during route check")
	}
	check := routeCheck{
		Targets: results,
		Media:   platforms,
		Note:    "Only listed HTTPS targets were checked through the SOCKS5 listener. This does not verify a VPN, exit country, or traffic from other apps.",
	}
	if fronting {
		check.Note += " This internal check trusts this session's local fronting CA; other Android apps may reject it."
	}
	for _, result := range results {
		if !result.Skipped {
			check.Attempted++
		}
		if result.Success {
			check.Verified++
		}
		if result.Reachable {
			check.Reachable++
		}
	}
	b, err := json.Marshal(check)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
