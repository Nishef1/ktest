package mobilebridge

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/connectiondns"
	"github.com/Nishef1/ktest/internal/smartproxy"
	"github.com/Nishef1/ktest/internal/splitpreset"
	"github.com/Nishef1/ktest/internal/tlsshape"
)

// ConfigureConnection validates the whole next-session snapshot before
// publishing any field, using the existing offline admission lock. A rejected
// value cannot leave a half-applied combination of DNS, TLS and listener ports.
var pendingSplitDomains, pendingSplitCIDRs string
var pendingBlockedDomains, pendingBlockedCIDRs string
var pendingSplitLAN bool // protected by proxyStartMu

// ValidateSplitRouting is a pure settings check; it does not mutate the core.
// IranDirectDomains expands the same offline preset used on Windows.
func IranDirectDomains(domains string, enabled bool) string {
	return splitpreset.IranDomains(domains, enabled)
}

func LoadIranRules(dir string) error { return splitpreset.LoadIranCache(dir) }

func IranRulesCheckSummary(dir string) string { return splitpreset.CheckSummary(dir) }

// StartIranRulesAuto binds the updater to the native session context. It does
// not hold proxyStartMu while doing network I/O, or modify live split policy.
func StartIranRulesAuto(dir string) {
	proxyMu.Lock()
	defer proxyMu.Unlock()
	s := activeProxy
	if s == nil || !s.split || s.mode == "serverless" || s.socks == nil {
		return
	}
	go splitpreset.AutoRefresh(s.ctx, dir, s.socks.Addr().String())
}

func UpdateIranRules(dir string) (string, error) {
	if !proxyStartMu.TryLock() {
		return "", errors.New("finish startup before updating Iran rules")
	}
	defer proxyStartMu.Unlock()
	if routeWorkActive() || cdnScanRunning() {
		return "", errors.New("disconnect before updating Iran rules")
	}
	return splitpreset.RefreshIran(dir)
}

func ValidateSplitRouting(domains, cidrs string, lan bool) error {
	_, err := smartproxy.NewSplitPolicy(domains, cidrs, lan)
	return err
}

func ConfigureConnection(family, dns, fingerprint, sni, fragment, region string, viaAether bool, socks, http int) error {
	return ConfigureConnectionSplit(family, dns, fingerprint, sni, fragment, region, viaAether, socks, http, "", "", false)
}

func ConfigureConnectionSplit(family, dns, fingerprint, sni, fragment, region string, viaAether bool, socks, http int, domains, cidrs string, lan bool) error {
	return ConfigureConnectionSplitAdvanced(family, dns, fingerprint, sni, fragment, region, viaAether, socks, http, domains, cidrs, lan, "", "", "")
}

func ConfigureConnectionSplitAdvanced(family, dns, fingerprint, sni, fragment, region string, viaAether bool, socks, http int, domains, cidrs string, lan bool, handshakeVia, nat64, opener string) error {
	return ConfigureConnectionSplitLocation(family, dns, fingerprint, sni, fragment, region, viaAether, socks, http, domains, cidrs, lan, handshakeVia, nat64, opener, "")
}

func ConfigureConnectionSplitLocation(family, dns, fingerprint, sni, fragment, region string, viaAether bool, socks, http int, domains, cidrs string, lan bool, handshakeVia, nat64, opener, goolExitLoc string) error {
	return ConfigureConnectionRouteOptions(family, dns, fingerprint, sni, fragment, region, viaAether, socks, http, domains, cidrs, lan, handshakeVia, nat64, opener, goolExitLoc, "")
}

func ValidateSplitBlock(domains, cidrs string, lan bool, blockedDomains, blockedCIDRs string) error {
	_, err := smartproxy.NewSplitPolicyWithBlock(domains, cidrs, lan, blockedDomains, blockedCIDRs)
	return err
}

func ConfigureConnectionRouteOptions(family, dns, fingerprint, sni, fragment, region string, viaAether bool, socks, http int, domains, cidrs string, lan bool, handshakeVia, nat64, opener, goolExitLoc, routeOptions string) error {
	return ConfigureConnectionRouting(family, dns, fingerprint, sni, fragment, region, viaAether, socks, http, domains, cidrs, lan, handshakeVia, nat64, opener, goolExitLoc, routeOptions, "", "")
}

func ConfigureConnectionRouting(family, dns, fingerprint, sni, fragment, region string, viaAether bool, socks, http int, domains, cidrs string, lan bool, handshakeVia, nat64, opener, goolExitLoc, routeOptions, blockedDomains, blockedCIDRs string) error {
	if _, err := smartproxy.NewSplitPolicyWithBlock(domains, cidrs, lan, blockedDomains, blockedCIDRs); err != nil {
		return err
	}
	if family == "" || !smartproxy.ValidDestinationFamily(family) {
		return errors.New("invalid destination family")
	}
	dns = strings.TrimSpace(dns)
	if dns != "" {
		normalized, err := connectiondns.NormalizeServer(dns)
		if err != nil {
			return fmt.Errorf("invalid DNS: %w", err)
		}
		dns = normalized
	}
	tlsOptions, err := tlsshape.ParseOptions(fingerprint, sni, fragment)
	if err != nil {
		return fmt.Errorf("invalid TLS settings: %w", err)
	}
	tlsOptions.Transport, err = aether.ParseTransportOptionsWithExit(handshakeVia, nat64, opener, goolExitLoc)
	if err != nil {
		return err
	}
	tlsOptions.Transport.Routes, err = aether.ParseRouteOptions(routeOptions)
	if err == nil {
		err = tlsOptions.Transport.Routes.ValidateSNI(tlsOptions.SNI)
	}
	if err == nil {
		err = tlsOptions.Transport.Routes.ValidateListeners(fmt.Sprintf("127.0.0.1:%d", socks), fmt.Sprintf("127.0.0.1:%d", http))
	}
	if err != nil {
		return err
	}
	region, err = aether.NormalizeRegion(region)
	if err != nil {
		return fmt.Errorf("invalid Psiphon region: %w", err)
	}
	if err := validListenerPorts(socks, http); err != nil {
		return err
	}
	if !proxyStartMu.TryLock() {
		return errors.New("finish startup before applying connection settings")
	}
	defer proxyStartMu.Unlock()
	if routeWorkActive() || cdnScanRunning() {
		return errors.New("finish active connection or offline operations before applying settings")
	}
	destinationFamilyMu.Lock()
	dnsOverrideMu.Lock()
	aetherTLSMu.Lock()
	nativeSettingsMu.Lock()
	listenerPortMu.Lock()
	destinationFamily = family
	dnsOverride = dns
	aetherTLSOpts = tlsOptions
	psiphonRegion = region
	viaAetherFirst = viaAether
	listenerSOCKS, listenerHTTP = socks, http
	pendingSplitDomains, pendingSplitCIDRs, pendingSplitLAN = domains, cidrs, lan
	pendingBlockedDomains, pendingBlockedCIDRs = blockedDomains, blockedCIDRs
	listenerPortMu.Unlock()
	nativeSettingsMu.Unlock()
	aetherTLSMu.Unlock()
	dnsOverrideMu.Unlock()
	destinationFamilyMu.Unlock()
	return nil
}
