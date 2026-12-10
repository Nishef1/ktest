package main

import (
	"context"
	"os/exec"
	"runtime"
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
		t.ui.menuOption("7", "Iran direct", strconv.FormatBool(t.options.iranDirect)+" · "+splitpreset.IranSet().Summary())
		t.ui.menuOption("8", "Update Iran domains", "Fetch full verified list for the next connection")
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
		t.options = candidate
		if t.settings.Connect == nil {
			t.settings.Connect = map[string]string{}
		}
		for k, v := range map[string]string{
			"bypass-apps": candidate.bypassApps, "bypass-domains": candidate.bypassDomains,
			"bypass-cidrs": candidate.bypassCIDRs, "no-bypass-lan": strconv.FormatBool(candidate.disableLANBypass),
			"strict-dns": strconv.FormatBool(candidate.strictDNS), "iran-direct": strconv.FormatBool(candidate.iranDirect),
		} {
			t.settings.Connect[k] = v
		}
		if t.savePreferences() {
			t.notice, t.noticeTone = "Saved split routing for the next TUN connection", toneInfo
		}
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
