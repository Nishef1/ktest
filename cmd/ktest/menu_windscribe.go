package main

import (
	"context"
	"strconv"
	"time"
)

func (t *terminal) windscribeMenu(base string, in *input) bool {
	message := ""
	for {
		t.ui.menuView()
		t.ui.Heading("Windscribe", "Windscribe owns the VPN account, authentication, final exit and system coverage.")
		if message != "" {
			t.ui.Line(toneWarn, "%s", message)
			message = ""
		}
		t.ui.menuOption("1", "Automatic (recommended)", "Anti-DPI first; WARP when the line cuts it")
		t.ui.menuOption("2", "Through Aether", "WARP carries Windscribe from the start")
		t.ui.menuOption("3", "Zapret2", "Packet tricks; experimental")
		guard := "Off"
		if t.options.killSwitch {
			guard = "On: other apps stay offline if the VPN drops"
		}
		t.ui.menuOption("4", "Kill switch", guard)
		t.ui.menuOption("5", "Tests", "Check routes and the VPN")
		t.ui.menuOption("6", "Aether method", autoIfEmpty(t.options.aetherMethod))
		t.ui.menuOption("7", "Servers and configs", "Locations and config files")
		t.ui.menuOption("8", "WireGuard in the Windscribe app", "Open it here; no config or account needed")
		t.ui.menuOption("0", "Back", backHint)
		t.ui.Printf("\n  Windscribe > ")
		answer, ok := in.read()
		if !ok {
			return false
		}
		if isBackChoice(answer) {
			return true
		}
		switch answer {
		case "1", "2":
			mode := ModeWindscribe
			if answer == "2" {
				mode = ModeWindscribeAether
			}
			previous, fallback := t.options.ws.zapret, t.options.windscribeWARP
			t.options.windscribeWARP = true
			t.options.ws.zapret = ""
			alive := t.connectFromMenu(base, in, mode)
			t.options.ws.zapret, t.options.windscribeWARP = previous, fallback
			if !alive {
				return false
			}
		case "3":
			if !t.windscribeZapretMenu(base, in) {
				return false
			}
		case "4":
			t.options.killSwitch = !t.options.killSwitch
			t.rememberConnect("kill-switch", strconv.FormatBool(t.options.killSwitch))
		case "5":
			if !t.windscribeToolsMenu(base, in) {
				return false
			}
		case "6":
			if !t.chooseAetherMethod(in) {
				return false
			}
		case "7":
			if !t.windscribeServersMenu(base, in) {
				return false
			}
		case "8":
			t.ui.leaveMenu()
			if !t.tool(in, func(ctx context.Context) {
				if err := unblockWireGuard(ctx, base, t.ui); err != nil {
					t.ui.Line(toneFail, "%v", err)
				}
			}) {
				return false
			}
		default:
			message = "Select 1-8, or 0"
		}
	}
}

func (t *terminal) windscribeToolsMenu(base string, in *input) bool {
	message := ""
	for {
		t.ui.menuViewHeight(34)
		t.ui.Heading("Windscribe tests", "Transport readiness, VPN authentication and actual data are separate checks.")
		if message != "" {
			t.ui.Line(toneWarn, "%s", message)
			message = ""
		}
		for _, row := range []struct{ key, name, detail string }{
			{"1", "Prerequisites / CLI / firewall", "Read-only"},
			{"2", "Compare WStunnel entries and SNIs", "TLS + WebSocket 101"},
			{"3", "Compare Stealth entries and SNIs", "TLS only"},
			{"4", "Compare both transports", "Fixed Windscribe node"},
			{"5", "Compare Aether carrier methods", "3 min · neutral requests"},
			{"6", "Verify connected VPN data", "System HTTPS + optional app-reported VPN IP"},
			{"7", "Zapret2 manual A/B comparison", "Fixed entry/SNI; transport test only"},
		} {
			t.ui.menuOption(row.key, row.name, row.detail)
		}
		t.ui.menuOption("0", "Back", backHint)
		t.ui.Printf("\n  Windscribe test > ")
		answer, ok := in.read()
		if !ok {
			return false
		}
		if isBackChoice(answer) {
			return true
		}
		alive := true
		switch answer {
		case "7":
			alive = t.windscribeZapretTestMenu(base, in)
		case "2", "3", "4":
			transport := map[string]string{"2": "wstunnel", "3": "stealth", "4": "both"}[answer]
			t.settings.Tools.WindscribeTransport = transport
			t.savePreferences()
			alive = t.windscribeTestMenu(base, in)
		case "6":
			t.ui.Printf("  VPN IP shown in Windscribe app (Enter = measure only; 0 = back) > ")
			expected, ok := in.read()
			if !ok {
				return false
			}
			if isBackChoice(expected) {
				continue
			}
			args := []string{"-base", base, "-verify-vpn"}
			if expected != "" {
				args = append(args, "-expected-vpn-ip", expected)
			}
			t.ui.leaveMenu()
			alive = t.tool(in, func(ctx context.Context) {
				runWindscribeTestContext(ctx, args, t.ui)
			})
		case "1", "5":
			t.ui.leaveMenu()
			alive = t.tool(in, func(ctx context.Context) {
				if answer == "1" {
					runDoctorMode(ctx, t.ui, base, false, ModeWindscribe)
				} else {
					runAetherDiagnosis(ctx, t.ui, base, false, 3*time.Minute)
				}
			})
		default:
			message = "Select 1-7, or 0"
		}
		if !alive {
			return false
		}
	}
}
