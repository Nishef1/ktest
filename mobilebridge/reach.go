package mobilebridge

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"net"
	"slices"
	"sync/atomic"
	"time"
)

var fastExitOff, fastTorOn, wholeDevice atomic.Bool

func SetWholeDevice(enabled bool) { wholeDevice.Store(enabled) }

func SetFastExit(enabled bool) { fastExitOff.Store(!enabled) }

func SetFastTor(enabled bool) { fastTorOn.Store(enabled) }

var (
	reachForeign  = []string{"www.google.com:443", "www.microsoft.com:443", "www.apple.com:443", "www.bing.com:443"}
	reachDomestic = []string{"www.digikala.com:443", "www.aparat.com:443", "www.shaparak.ir:443"}
)

const (
	reachTimeout = 5 * time.Second
	reachAnswer  = "93.184.215.14"
	reachZone    = ".93-184-215-14.sslip.io"
)

func NetworkReach() string {
	ctx, cancel := context.WithTimeout(context.Background(), reachTimeout)
	defer cancel()
	var verified tls.Dialer
	var plain net.Dialer
	return networkReach(ctx, reachWith(verified.DialContext), reachWith(plain.DialContext), net.DefaultResolver.LookupHost)
}

func reachWith(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string) error {
	return func(ctx context.Context, address string) error {
		conn, err := dial(ctx, "tcp", address)
		if err != nil {
			return err
		}
		return conn.Close()
	}
}

func networkReach(ctx context.Context, dialAbroad, dialHome func(context.Context, string) error,
	lookup func(context.Context, string) ([]string, error)) string {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	reachable := func(dial func(context.Context, string) error, addresses []string) <-chan bool {
		results := make(chan bool, len(addresses))
		for _, address := range addresses {
			go func() { results <- dial(ctx, address) == nil }()
		}
		found := make(chan bool, 1)
		go func() {
			for range addresses {
				if <-results {
					found <- true
					return
				}
			}
			found <- false
		}()
		return found
	}
	foreign, domestic := reachable(dialAbroad, reachForeign), reachable(dialHome, reachDomestic)
	abroad := make(chan bool, 1)
	go func() { abroad <- dnsReachesAbroad(ctx, lookup) }()
	if <-foreign {
		return "open"
	}
	if !<-domestic {
		return "offline"
	}
	if <-abroad {
		return "national-dns"
	}
	return "national"
}

func dnsReachesAbroad(ctx context.Context, lookup func(context.Context, string) ([]string, error)) bool {
	var label [8]byte
	if _, err := rand.Read(label[:]); err != nil {
		return false
	}
	answers, err := lookup(ctx, "r"+hex.EncodeToString(label[:])+reachZone)
	return err == nil && slices.Contains(answers, reachAnswer)
}
