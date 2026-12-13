package main

import (
	"context"
	"encoding/json"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Nishef1/ktest/internal/splitpreset"
	"github.com/Nishef1/ktest/internal/systemtun"
)

func (t *terminal) chooseSplitRouting(in *input) bool {
	if runtime.GOOS != "windows" {
		t.notice, t.noticeTone = "Split routing requires Windows TUN", toneWarn
		return true
	}
	_ = splitpreset.LoadIranCache(t.options.base)
	for {
		t.ui.menuView()
		t.ui.Heading("split tunneling", "Saved rules apply only to KTest Whole PC coverage.")
		t.ui.menuOption("1", "Choose applications", strconv.Itoa(len(splitBypass(t.options.bypassApps)))+" selected · Windows file picker")
		t.ui.menuOption("2", "Executable paths", t.options.bypassApps)
		t.ui.menuOption("3", "Domains", t.options.bypassDomains)
		t.ui.menuOption("4", "IP/CIDR", t.options.bypassCIDRs)
		t.ui.menuOption("5", "Toggle LAN bypass", strconv.FormatBool(!t.options.disableLANBypass))
		t.ui.menuOption("6", "Toggle strict DNS", strconv.FormatBool(t.options.strictDNS))
		t.ui.menuOption("7", "Iran direct", strconv.FormatBool(t.options.iranDirect)+" · "+splitpreset.CheckSummary(t.options.base))
		t.ui.menuOption("8", "Update Iran domains", "Auto daily while connected · check now")
		t.ui.menuOption("9", "Routing profiles", strconv.Itoa(len(t.settings.SplitProfiles))+" saved")
		t.ui.menuOption("10", "Tunnel / Block rules and default", "Advanced routing")
		t.ui.menuOption("0", "Back", backHint)
		t.ui.Note("Use exact names or *.example.org for descendants. Strict DNS may affect native bootstrap; no persistent kill switch.")
		t.ui.Printf("\n  Select > ")
		choice, ok := in.read()
		if !ok {
			return false
		}
		if choice == "" || isBackChoice(choice) {
			return true
		}
		candidate := t.options
		switch choice {
		case "1":
			paths, err := pickSplitExecutables()
			if err != nil {
				t.notice, t.noticeTone = "App picker failed: "+err.Error(), toneWarn
				return true
			}
			if paths == nil {
				continue // canceled, preserve existing rules
			}
			candidate.bypassApps = strings.Join(paths, ",")
		case "2", "3", "4":
			t.ui.Printf("  Comma-separated values; '-' clears; Enter keeps current > ")
			value, ok := in.read()
			if !ok {
				return false
			}
			if value == "" {
				continue
			}
			if value == "-" {
				value = ""
			}
			switch choice {
			case "2":
				candidate.bypassApps = value
			case "3":
				candidate.bypassDomains = strings.ToLower(value)
			case "4":
				candidate.bypassCIDRs = value
			}
		case "5":
			candidate.disableLANBypass = !candidate.disableLANBypass
		case "6":
			candidate.strictDNS = !candidate.strictDNS
		case "7":
			candidate.iranDirect = !candidate.iranDirect
		case "10":
			if !t.splitRulesMenu(in) {
				return false
			}
			continue
		case "9":
			if !t.splitProfilesMenu(in) {
				return false
			}
			continue
		case "8":
			summary, err := splitpreset.RefreshIran(t.options.base)
			if err != nil {
				t.notice, t.noticeTone = err.Error(), toneWarn
			} else {
				t.notice, t.noticeTone = "Iran rules: "+summary, toneInfo
			}
			return true
		default:
			continue
		}
		if err := systemtun.ValidateBypass(splitBypass(candidate.bypassApps), splitBypass(candidate.bypassDomains), splitBypass(candidate.bypassCIDRs)); err != nil {
			t.notice, t.noticeTone = err.Error(), toneWarn
			return true
		}
		routing, err := systemtun.ParseRoutingRules(candidate.splitRouting)
		if err == nil {
			err = routing.Validate(splitBypass(candidate.bypassApps), splitBypass(candidate.bypassDomains), splitBypass(candidate.bypassCIDRs))
		}
		if err != nil {
			t.notice, t.noticeTone = err.Error(), toneWarn
			return true
		}
		t.saveSplitOptions(candidate)
	}
}

// Only the fixed picker script is executed. Selected paths are returned as
// data and validated by the same parser as CLI rules, never interpolated.
func pickSplitExecutables() ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	const script = `Add-Type -AssemblyName System.Windows.Forms; [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Filter = 'Executable (*.exe)|*.exe'; $d.Multiselect = $true; $d.CheckFileExists = $true; if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $d.FileNames }; $d.Dispose()`
	out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-STA", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, line := range strings.Split(string(out), "\n") {
		if path := strings.TrimSpace(line); path != "" {
			paths = append(paths, path)
		}
	}
	if err := systemtun.ValidateBypass(paths, nil, nil); err != nil {
		return nil, err
	}
	for _, path := range paths {
		if strings.Contains(path, ",") {
			return nil, &splitPathError{}
		}
	}
	return paths, nil
}

type splitPathError struct{}

func (*splitPathError) Error() string { return "executable paths containing commas are not supported" }

func (t *terminal) saveSplitOptions(candidate connectOptions) {
	t.options = candidate
	if t.settings.Connect == nil {
		t.settings.Connect = map[string]string{}
	}
	for k, v := range map[string]string{
		"bypass-apps": candidate.bypassApps, "bypass-domains": candidate.bypassDomains,
		"bypass-cidrs": candidate.bypassCIDRs, "no-bypass-lan": strconv.FormatBool(candidate.disableLANBypass),
		"strict-dns": strconv.FormatBool(candidate.strictDNS), "iran-direct": strconv.FormatBool(candidate.iranDirect),
		"split-routing": candidate.splitRouting,
	} {
		t.settings.Connect[k] = v
	}
	if t.savePreferences() {
		t.notice, t.noticeTone = "Saved split routing for the next TUN connection", toneInfo
	}
}

type splitProfile struct {
	Apps       string `json:"apps"`
	Domains    string `json:"domains"`
	CIDRs      string `json:"cidrs"`
	DisableLAN bool   `json:"disable_lan"`
	StrictDNS  bool   `json:"strict_dns"`
	IranDirect bool   `json:"iran_direct"`
	Routing    string `json:"routing,omitempty"`
}

func snapshotSplit(o connectOptions) splitProfile {
	return splitProfile{o.bypassApps, o.bypassDomains, o.bypassCIDRs, o.disableLANBypass, o.strictDNS, o.iranDirect, o.splitRouting}
}

func (p splitProfile) apply(o connectOptions) (connectOptions, error) {
	if err := systemtun.ValidateBypass(splitBypass(p.Apps), splitBypass(p.Domains), splitBypass(p.CIDRs)); err != nil {
		return o, err
	}
	rules, err := systemtun.ParseRoutingRules(p.Routing)
	if err != nil {
		return o, err
	}
	if err := rules.Validate(splitBypass(p.Apps), splitBypass(p.Domains), splitBypass(p.CIDRs)); err != nil {
		return o, err
	}
	o.splitRouting = p.Routing
	o.bypassApps, o.bypassDomains, o.bypassCIDRs = p.Apps, p.Domains, p.CIDRs
	o.disableLANBypass, o.strictDNS, o.iranDirect = p.DisableLAN, p.StrictDNS, p.IranDirect
	return o, nil
}

func (t *terminal) splitProfilesMenu(in *input) bool {
	for {
		t.ui.menuView()
		t.ui.Heading("Routing profiles", "Named snapshots of split rules. Load applies to the next connection.")
		names := make([]string, 0, len(t.settings.SplitProfiles))
		for name := range t.settings.SplitProfiles {
			names = append(names, name)
		}
		sort.Strings(names)
		t.ui.Note("Saved: %s", strings.Join(names, ", "))
		t.ui.menuOption("1", "Save current rules as profile", "New name")
		t.ui.menuOption("2", "Load profile", "")
		t.ui.menuOption("3", "Delete profile", "")
		t.ui.menuOption("0", "Back", backHint)
		t.ui.Printf("\n  Select > ")
		action, ok := in.read()
		if !ok {
			return false
		}
		if action == "" || isBackChoice(action) {
			return true
		}
		if action != "1" && action != "2" && action != "3" {
			continue
		}
		t.ui.Printf("  Profile name > ")
		name, ok := in.read()
		if !ok {
			return false
		}
		name = strings.TrimSpace(name)
		if name == "" || len([]rune(name)) > 40 || strings.ContainsAny(name, "\r\n,") {
			continue
		}
		existing := ""
		for _, n := range names {
			if strings.EqualFold(n, name) {
				existing = n
				break
			}
		}
		switch action {
		case "1":
			if existing != "" || len(names) >= 32 {
				t.ui.Note("Choose a new name; at most 32 profiles.")
				continue
			}
			if t.settings.SplitProfiles == nil {
				t.settings.SplitProfiles = map[string]splitProfile{}
			}
			t.settings.SplitProfiles[name] = snapshotSplit(t.options)
			if !t.savePreferences() {
				delete(t.settings.SplitProfiles, name)
			}
		case "2":
			p, found := t.settings.SplitProfiles[existing]
			if !found {
				continue
			}
			candidate, err := p.apply(t.options)
			if err != nil {
				t.ui.Note("%s", err.Error())
				continue
			}
			t.saveSplitOptions(candidate)
			return true
		case "3":
			p, found := t.settings.SplitProfiles[existing]
			if !found {
				continue
			}
			delete(t.settings.SplitProfiles, existing)
			if !t.savePreferences() {
				t.settings.SplitProfiles[existing] = p
			}
		}
	}
}

func (t *terminal) splitRulesMenu(in *input) bool {
	for {
		r, err := systemtun.ParseRoutingRules(t.options.splitRouting)
		if err != nil {
			t.notice, t.noticeTone = err.Error(), toneWarn
			return true
		}
		t.ui.menuView()
		t.ui.Heading("Routing policy", "Block takes precedence; Tunnel uses the selected KTest connection policy.")
		fields := []*[]string{&r.Tunnel.Apps, &r.Tunnel.Domains, &r.Tunnel.CIDRs, &r.Block.Apps, &r.Block.Domains, &r.Block.CIDRs}
		titles := []string{"Tunnel apps", "Tunnel domains", "Tunnel CIDRs", "Block apps", "Block domains", "Block CIDRs"}
		for i, field := range fields {
			t.ui.menuOption(strconv.Itoa(i+1), titles[i], strings.Join(*field, ","))
		}
		defaultRoute := r.Default
		if defaultRoute == "" {
			defaultRoute = "tunnel"
		}
		t.ui.menuOption("7", "Default outbound", defaultRoute)
		t.ui.menuOption("8", "Choose Tunnel applications", "Windows file picker")
		t.ui.menuOption("9", "Choose Block applications", "Windows file picker")
		t.ui.menuOption("0", "Back", backHint)
		t.ui.Printf("  Select > ")
		answer, ok := in.read()
		if !ok {
			return false
		}
		if answer == "" || isBackChoice(answer) {
			return true
		}
		n, err := strconv.Atoi(answer)
		if err != nil || n < 1 || n > 9 {
			continue
		}
		if n == 8 || n == 9 {
			selected, err := pickSplitExecutables()
			if err != nil {
				t.notice, t.noticeTone = err.Error(), toneWarn
				return true
			}
			if selected == nil {
				continue
			}
			if n == 8 {
				r.Tunnel.Apps = selected
			} else {
				r.Block.Apps = selected
			}
		} else if n == 7 {
			t.ui.Note("1 Tunnel (default) · 2 Direct (ordinary IP) · 3 Block (while TUN runs)")
			t.ui.Printf("  Default > ")
			value, ok := in.read()
			if !ok {
				return false
			}
			switch value {
			case "1":
				r.Default = ""
			case "2":
				r.Default = "direct"
			case "3":
				r.Default = "block"
			default:
				continue
			}
		} else {
			t.ui.Printf("  Comma-separated targets; '-' clears; Enter keeps current > ")
			value, ok := in.read()
			if !ok {
				return false
			}
			if value == "" {
				continue
			}
			if value == "-" {
				value = ""
			}
			*fields[n-1] = splitBypass(value)
		}
		if err := r.Validate(splitBypass(t.options.bypassApps), splitBypass(t.options.bypassDomains), splitBypass(t.options.bypassCIDRs)); err != nil {
			t.notice, t.noticeTone = err.Error(), toneWarn
			return true
		}
		raw, _ := json.Marshal(r)
		next := t.options
		next.splitRouting = string(raw)
		if r.Default == "" && len(r.Tunnel.Apps)+len(r.Tunnel.Domains)+len(r.Tunnel.CIDRs)+len(r.Block.Apps)+len(r.Block.Domains)+len(r.Block.CIDRs) == 0 {
			next.splitRouting = ""
		}
		t.saveSplitOptions(next)
	}
}
