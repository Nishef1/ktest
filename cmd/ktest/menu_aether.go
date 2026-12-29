package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Nishef1/ktest/internal/aether"
	"github.com/Nishef1/ktest/internal/tlsshape"
)

var aetherMethodChoices = func() []struct{ name, value string } {
	var choices []struct{ name, value string }
	for _, method := range aether.Methods() {
		choices = append(choices, struct{ name, value string }{method.Title, method.ID})
	}
	return choices
}()

func printSavedAether(ctx context.Context, u *term, o connectOptions) {
	opts, err := aetherTLSOptions(o)
	if err != nil {
		u.Line(toneWarn, "%v", err)
		return
	}
	shape := tlsShape{opts: opts}
	if r, ok := tlsshape.Cached(tlsCalibrationFile(), networkSignature(ctx), opts); ok {
		shape.result = &r
	}
	profiles, err := loadAetherProfiles(o.base, "cached", "cached", ModeAether, shape)
	if err != nil {
		u.Line(toneWarn, "%v", err)
		return
	}
	profiles = filterAetherMethodForMode(profiles, o.aetherMethod, ModeAether)
	printNetworkRecommendations(u, networkSignature(ctx), coreFingerprint(o.base), profiles)
}

func (t *terminal) chooseAetherMethod(in *input) bool {
	message := ""
	for {
		t.ui.menuViewHeight(32)
		t.ui.Heading("Aether method", "Choice is saved. Only compatible methods are used in each connection mode.")
		if message != "" {
			t.ui.Line(toneWarn, "%s", message)
			message = ""
		}
		for i, c := range aetherMethodChoices {
			selected := ""
			if t.options.aetherMethod == c.value || (t.options.aetherMethod == "" && i == 0) {
				selected = "Selected"
			}
			t.ui.menuOption(strconv.Itoa(i+1), c.name, selected)
		}
		t.ui.menuOption("0", "Back", backHint)
		t.ui.Printf("\n  Method > ")
		answer, ok := in.read()
		if !ok {
			return false
		}
		if answer == "" || isBackChoice(answer) {
			return true
		}
		n, err := strconv.Atoi(answer)
		if err != nil || n < 1 || n > len(aetherMethodChoices) {
			message = fmt.Sprintf("Select 1-%d, or 0", len(aetherMethodChoices))
			continue
		}
		t.options.aetherMethod = aetherMethodChoices[n-1].value
		t.rememberConnect("aether-method", t.options.aetherMethod)
		return true
	}
}

func (t *terminal) aetherMenu(base string, in *input) bool {
	message := ""
	for {
		t.ui.menuView()
		t.ui.Heading("Aether", "Choose automatically from measured routes, or force a transport.")
		if message != "" {
			t.ui.Line(toneWarn, "%s", message)
			message = ""
		}
		method := t.options.aetherMethod
		if method == "" {
			method = "auto"
		}
		t.ui.menuOption("1", "Connect", method)
		t.ui.menuOption("2", "Choose method", "")
		t.ui.menuOption("3", "Compare this network", "3 min · low data")
		t.ui.menuOption("4", "Saved recommendations", "")
		t.ui.menuOption("5", "Aether connection settings", t.tlsChoiceSummary())
		if strings.HasPrefix(method, "gool-") {
			t.ui.Note("Requested Gool country: %s (change in connection settings)", autoIfEmpty(t.options.aetherGoolExitLoc))
		} else if method == "auto" && autoIfEmpty(t.options.aetherGoolExitLoc) != "auto" {
			t.ui.Note("Gool country policy does not restrict other Auto transports.")
		}
		t.ui.menuOption("0", "Back", backHint)
		t.ui.Printf("\n  Aether > ")
		answer, ok := in.read()
		if !ok {
			return false
		}
		if isBackChoice(answer) {
			return true
		}
		switch answer {
		case "", "1":
			if !t.connectFromMenu(base, in, ModeAether) {
				return false
			}
		case "2":
			if !t.chooseAetherMethod(in) {
				return false
			}
		case "3", "4":
			t.ui.leaveMenu()
			if !t.tool(in, func(ctx context.Context) {
				if answer == "3" {
					runAetherDiagnosis(ctx, t.ui, base, false, 3*time.Minute)
				} else {
					printSavedAether(ctx, t.ui, t.options)
				}
			}) {
				return false
			}
		case "5":
			if !t.aetherTLSMenu(in) {
				return false
			}
		default:
			message = "Select 1-5, or 0"
		}
	}
}

// savedAetherValue is the persisted spelling of a normalized transport
// option whose empty form means a named default ("off" / "auto").
func savedAetherValue(v, empty string) string {
	if v == "" {
		return empty
	}
	return v
}

func autoIfEmpty(v string) string {
	if strings.TrimSpace(v) == "" {
		return tlsshape.Auto
	}
	return v
}

func (t *terminal) tlsChoiceSummary() string {
	o := t.options
	if country, _ := aether.NormalizeExitLocation(o.aetherGoolExitLoc); country != "" {
		return "Gool exit " + country
	}
	if r, err := aether.ParseRouteOptions(o.aetherRouteOptions); err == nil && r != (aether.RouteOptions{}) {
		return "custom transport policies"
	}
	handshake := autoIfEmpty(o.aetherHandshakeVia)
	if handshake == "auto" {
		handshake = "off"
	}
	if autoIfEmpty(o.aetherFingerprint) == "auto" && autoIfEmpty(o.masqueSNI) == "auto" && autoIfEmpty(o.aetherFragment) == "auto" &&
		handshake == "off" && autoIfEmpty(o.aetherNAT64) == "auto" && autoIfEmpty(o.aetherOpener) == "auto" {
		return "auto"
	}
	summary := autoIfEmpty(o.aetherFingerprint) + " · " + autoIfEmpty(o.masqueSNI) + " · " + autoIfEmpty(o.aetherFragment)
	if handshake != "off" {
		summary += " · handshake " + handshake
	}
	if autoIfEmpty(o.aetherNAT64) != "auto" {
		summary += " · NAT64 " + o.aetherNAT64
	}
	if autoIfEmpty(o.aetherOpener) != "auto" {
		summary += " · opener " + o.aetherOpener
	}
	return summary
}

// aetherTLSMenu sets F&F (fingerprint, fragment) and the MASQUE server name.
// Auto, the default, is measured per network; a fixed value is used as given.
func (t *terminal) aetherTLSMenu(in *input) bool {
	message := ""
	for {
		t.ui.menuViewHeight(32)
		t.ui.Heading("Aether connection settings", "TLS, Gool country and H3 options · next connection")
		if message != "" {
			t.ui.Line(toneWarn, "%s", message)
			message = ""
		}
		t.ui.menuOption("1", "Fingerprint", autoIfEmpty(t.options.aetherFingerprint))
		t.ui.menuOption("2", "MASQUE SNI", autoIfEmpty(t.options.masqueSNI))
		t.ui.menuOption("3", "Fragment", autoIfEmpty(t.options.aetherFragment))
		t.ui.menuOption("4", "Measure this network now", "about 30s · a few KB")
		t.ui.menuOption("5", "All back to auto", "")
		t.ui.menuOption("6", "H3 handshake via", autoIfEmpty(t.options.aetherHandshakeVia))
		t.ui.menuOption("7", "Gool NAT64", autoIfEmpty(t.options.aetherNAT64))
		t.ui.menuOption("8", "H3 opener", autoIfEmpty(t.options.aetherOpener))
		t.ui.menuOption("9", "Gool exit country", autoIfEmpty(t.options.aetherGoolExitLoc))
		t.ui.menuOption("10", "Advanced transport policies", "Country · endpoint · MTU · TLS · upstream")
		t.ui.menuOption("0", "Back", backHint)
		t.ui.Printf("\n")
		t.ui.Note("Gool: select H2 or H3 to require a country; NAT64 Auto is recommended.")
		t.ui.Note("SNI: auto (whitelisted IPv4 names first: %s), one name, or up to %d names separated by commas. Fragment: off, or size/delay in bytes/ms such as 8-16/2-10.",
			strings.Join(aether.DefaultIPv4SNIs, ", "), aether.MaxMultiSNI)
		t.ui.Printf("\n  F&F > ")
		answer, ok := in.read()
		if !ok {
			return false
		}
		if answer == "" || isBackChoice(answer) {
			return true
		}
		var flagName, prompt, current string
		switch answer {
		case "1":
			flagName, current = "aether-fingerprint", t.options.aetherFingerprint
			prompt = "auto / none / chrome / firefox / semi-python / go"
		case "2":
			flagName, current = "masque-sni", t.options.masqueSNI
			prompt = fmt.Sprintf("auto / name / name1,name2,... (up to %d)", aether.MaxMultiSNI)
		case "3":
			flagName, current = "aether-fragment", t.options.aetherFragment
			prompt = "auto / off / size/delay"
		case "4":
			opts, err := aetherTLSOptions(t.options)
			if err != nil {
				message = err.Error()
				continue
			}
			t.ui.leaveMenu()
			if !t.tool(in, func(ctx context.Context) { runTLSCalibration(ctx, t.ui, opts) }) {
				return false
			}
			continue
		case "5":
			t.options.aetherFingerprint, t.options.masqueSNI, t.options.aetherFragment = "auto", "auto", "auto"
			t.options.aetherHandshakeVia, t.options.aetherNAT64, t.options.aetherOpener = "off", "auto", "auto"
			t.options.aetherGoolExitLoc = "auto"
			t.options.aetherRouteOptions = ""
			t.rememberConnect("aether-route-options", "")
			t.rememberConnect("aether-handshake-via", "off")
			for _, name := range []string{"aether-fingerprint", "masque-sni", "aether-fragment", "aether-nat64", "aether-opener", "aether-gool-exit-loc"} {
				t.rememberConnect(name, "auto")
			}
			continue
		case "6":
			flagName, current = "aether-handshake-via", t.options.aetherHandshakeVia
			prompt = "off / country code / proxy URL (H3 IPv4 only)"
		case "7":
			flagName, current = "aether-nat64", t.options.aetherNAT64
			prompt = "auto / off / NL / GB / FI / US"
		case "8":
			flagName, current = "aether-opener", t.options.aetherOpener
			prompt = "auto / stun / quic-v2 / off"
		case "10":
			if !t.aetherRouteMenu(in) {
				return false
			}
			continue
		case "9":
			flagName, current = "aether-gool-exit-loc", t.options.aetherGoolExitLoc
			prompt = "auto / NL,GB,FI,US / other country codes / !IR (Gool only)"
		default:
			message = "Select 1-10, or 0"
			continue
		}
		t.ui.Printf("  %s (Enter = %s; 0 = back) > ", prompt, autoIfEmpty(current))
		value, ok := in.read()
		if !ok {
			return false
		}
		if value == "" || isBackChoice(value) {
			continue
		}
		next := t.options
		switch flagName {
		case "aether-fingerprint":
			next.aetherFingerprint = value
		case "masque-sni":
			next.masqueSNI = value
		case "aether-handshake-via":
			next.aetherHandshakeVia = value
		case "aether-nat64":
			next.aetherNAT64 = value
		case "aether-opener":
			next.aetherOpener = value
		case "aether-gool-exit-loc":
			next.aetherGoolExitLoc = value
		default:
			next.aetherFragment = value
		}
		if flagName == "masque-sni" {
			// Multi-SNI parity with the core: at most MaxMultiSNI names,
			// normalized exactly as persisted.
			normalized, err := aether.NormalizeMultiSNI(value)
			if err != nil {
				message = err.Error()
				continue
			}
			next.masqueSNI = normalized
		}
		opts, err := aetherTLSOptions(next)
		if err != nil {
			message = err.Error()
			continue
		}
		// Keep the in-memory options identical to the persisted values:
		// a raw entry ("de", "nl, gb", "auto" for handshake) must not
		// display or re-validate differently from what a restart loads.
		next.aetherFingerprint, next.masqueSNI, next.aetherFragment = opts.Fingerprint, opts.SNI, opts.Fragment
		next.aetherHandshakeVia = savedAetherValue(opts.Transport.HandshakeVia, "off")
		next.aetherNAT64 = savedAetherValue(opts.Transport.NAT64, "auto")
		next.aetherOpener = savedAetherValue(opts.Transport.Opener, "auto")
		next.aetherGoolExitLoc = savedAetherValue(opts.Transport.GoolExitLoc, "auto")
		t.options = next
		saved := map[string]string{"aether-fingerprint": next.aetherFingerprint, "masque-sni": next.masqueSNI, "aether-fragment": next.aetherFragment,
			"aether-handshake-via": next.aetherHandshakeVia, "aether-nat64": next.aetherNAT64, "aether-opener": next.aetherOpener,
			"aether-gool-exit-loc": next.aetherGoolExitLoc}[flagName]
		if t.rememberConnect(flagName, saved) {
			t.notice, t.noticeTone = "Saved: "+flagName+" "+saved+" · applies on next connect", toneInfo
		}
	}
}

func (t *terminal) aetherRouteMenu(in *input) bool {
	type field struct{ key, label, hint string }
	groups := []struct {
		title  string
		fields []field
	}{
		{"Aether anti-DPI", []field{{"anti_dpi", "Connection shaping", "auto/off/manual"}, {"h3_helper_region", "Optional H3 helper country", "off or DE"}}},
		{"Exit country", []field{{"masque_country", "MASQUE", "NL,GB or !IR"}, {"wg_country", "WireGuard", "NL,GB or !IR"}, {"mim_country", "MiM", "NL,GB or !IR"}, {"wiw_country", "WARP-in-WARP", "NL,GB or !IR"}, {"exit_seconds", "Recheck seconds", "60–86400"}}},
		{"Endpoint", []field{{"masque_peer", "MASQUE peer", "IP:port"}, {"wg_peer", "WireGuard peer", "IP:port"}, {"gool_peer", "Gool inner peer", "IP:port"}, {"mim_peers", "MiM peers", "outer[,inner] IP:port"}, {"wiw_peers", "WARP-in-WARP peers", "outer[,inner] IP:port"}}},
		{"Outer MTU (Aether 2.5+)", []field{{"masque_mtu", "MASQUE", "1280–1500"}, {"gool_mtu", "Gool", "1280–1500"}, {"mim_mtu", "MiM", "1280–1500"}}},
		{"TLS / ECH", []field{{"ech_mode", "ECH", "on/off/auto"}, {"ech_domain", "ECH domain", "DNS hostname"}, {"ech_dns", "ECH DNS", "https:// URL"}, {"tls_verify", "TLS verification", "on/auto"}, {"tls_groups", "TLS groups", "X25519:P-256"}, {"tls_key_shares", "TLS key shares", "colon-separated names"}, {"tls_sigalgs", "TLS signature algorithms", "colon-separated names"}, {"tls_compress", "Certificate compression", "zlib:brotli:zstd"}}},
		{"H2 upstream", []field{{"h2_upstream", "Proxy URL", "socks5://host:port or http://host:port"}}},
	}
	group := -1
	message := ""
	for {
		values := map[string]string{}
		if t.options.aetherRouteOptions != "" {
			if err := json.Unmarshal([]byte(t.options.aetherRouteOptions), &values); err != nil {
				t.ui.Note("%v", err)
				return true
			}
		}
		t.ui.menuViewHeight(29)
		if group < 0 {
			t.ui.Heading("Advanced transport policies", "Saved values apply to the next compatible connection.")
			for i, item := range groups {
				count := 0
				for _, f := range item.fields {
					if values[f.key] != "" {
						count++
					}
				}
				t.ui.menuOption(strconv.Itoa(i+1), item.title, strconv.Itoa(count)+" custom")
			}
		} else {
			t.ui.Heading(groups[group].title, "Auto uses upstream defaults.")
			for i, f := range groups[group].fields {
				t.ui.menuOption(strconv.Itoa(i+1), f.label, autoIfEmpty(values[f.key]))
			}
		}
		t.ui.menuOption("0", "Back", backHint)
		if message != "" {
			t.ui.Note("%s", message)
		}
		t.ui.Printf("  Select > ")
		choice, ok := in.read()
		if !ok {
			return false
		}
		if choice == "" || isBackChoice(choice) {
			if group < 0 {
				return true
			}
			group, message = -1, ""
			continue
		}
		i, err := strconv.Atoi(choice)
		if err != nil || i < 1 {
			continue
		}
		if group < 0 {
			if i <= len(groups) {
				group, message = i-1, ""
			}
			continue
		}
		if i > len(groups[group].fields) {
			continue
		}
		f := groups[group].fields[i-1]
		t.ui.Printf("  %s (%s; auto clears; Enter keeps current) > ", f.label, f.hint)
		value, ok := in.read()
		if !ok {
			return false
		}
		if value == "" || isBackChoice(value) {
			continue
		}
		values[f.key] = value
		if f.key == "ech_mode" && !strings.EqualFold(value, "on") {
			delete(values, "ech_domain")
			delete(values, "ech_dns")
		}
		raw, _ := json.Marshal(values)
		normalized, err := aether.ParseRouteOptions(string(raw))
		if err == nil {
			err = normalized.ValidateSNI(autoIfEmpty(t.options.masqueSNI))
		}
		if err == nil {
			err = normalized.ValidateListeners(t.options.listen, t.options.httpListen)
		}
		if err != nil {
			message = err.Error()
			continue
		}
		raw, _ = json.Marshal(normalized)
		t.options.aetherRouteOptions = string(raw)
		t.rememberConnect("aether-route-options", string(raw))
		message = "Saved for the next compatible connection."
	}
}
