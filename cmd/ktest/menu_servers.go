package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Nishef1/ktest/mobilebridge"
)

const serversHelp = `ktest servers: your own servers

  ktest servers                       list them, best ping first after a test
  ktest servers add LINK [LINK ...]   links, a WireGuard file, or a subscription address
  ktest servers test [NUMBER ...]     measure the ping of some or all
  ktest servers via NUMBER FIRST      chain: FIRST is another number, warp, psiphon, tor, or none
  ktest servers rename NUMBER NAME
  ktest servers delete NUMBER
  ktest servers forget NUMBER         accept a new SSH identity next time
  ktest servers update                download every subscription again

SSH:    ssh://user:password@host:22#Name
IKEv2:  ikev2://user:password@host#Name (uses the VPN built into Windows)
Connect with: ktest connect -mode server -server ID
`

type serverView struct {
	mobilebridge.DesktopServer
	Group mobilebridge.DesktopGroup
}

func listServers(store string, pings map[string]mobilebridge.DesktopServer) ([]serverView, error) {
	groups, err := mobilebridge.DesktopGroups(store)
	if err != nil {
		return nil, err
	}
	var out []serverView
	seen := map[string]bool{}
	for _, group := range groups {
		for _, server := range group.Servers {
			if seen[server.ID] {
				continue
			}
			seen[server.ID] = true
			if ping, ok := pings[server.ID]; ok {
				server.PingMS, server.PingError = ping.PingMS, ping.PingError
			}
			out = append(out, serverView{server, group})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return pingOrder(out[i].PingMS) < pingOrder(out[j].PingMS) })
	return out, nil
}

func pingOrder(ms int64) int64 {
	switch {
	case ms > 0:
		return ms
	case ms == 0:
		return 1 << 60
	}
	return 1 << 61
}

func pingText(t *term, server mobilebridge.DesktopServer) string {
	text := fmt.Sprintf("%d ms", server.PingMS)
	switch {
	case server.PingMS == 0:
		return ""
	case server.PingMS < 0:
		return t.Red(server.PingError)
	case server.PingMS <= 800:
		return t.Green(text)
	case server.PingMS <= 2000:
		return t.Yellow(text)
	}
	return t.paint("38;5;208", text)
}

func describeServer(t *term, server serverView, all []serverView) string {
	parts := []string{server.Detail}
	if server.Via != "" {
		parts = append(parts, "through "+viaName(server.Via, all))
	}
	if ping := pingText(t, server.DesktopServer); ping != "" {
		parts = append(parts, ping)
	}
	return strings.Join(parts, " · ")
}

func viaName(via string, all []serverView) string {
	mode, ok := strings.CutPrefix(via, "mode:")
	if ok {
		mode, _, _ = strings.Cut(mode, "/")
		if name, known := map[string]string{"aether": "WARP", "psiphon": "Psiphon", "tor": "Tor"}[mode]; known {
			return name
		}
		return mode
	}
	for _, server := range all {
		if server.ID == via {
			return server.Name
		}
	}
	return "a deleted server"
}

func parseVia(text string, all []serverView) (string, error) {
	switch choice := strings.ToLower(strings.TrimSpace(text)); choice {
	case "none", "-", "":
		return "", nil
	case "warp", "aether":
		return "mode:aether/auto", nil
	case "psiphon", "tor":
		return "mode:" + choice + "/auto", nil
	}
	server, err := pickServer(text, all)
	return server.ID, err
}

func pickServer(text string, all []serverView) (serverView, error) {
	text = strings.TrimSpace(text)
	if number, err := strconv.Atoi(text); err == nil && number >= 1 && number <= len(all) {
		return all[number-1], nil
	}
	for _, server := range all {
		if server.ID == text {
			return server, nil
		}
	}
	return serverView{}, fmt.Errorf("there is no server %q", text)
}

func testable(all []serverView) []string {
	var ids []string
	for _, server := range all {
		if server.Protocol != "ikev2" {
			ids = append(ids, server.ID)
		}
	}
	return ids
}

func updateServers(ctx context.Context, store string, report func(string, error)) error {
	groups, err := mobilebridge.DesktopGroups(store)
	if err != nil {
		return err
	}
	found := false
	for _, group := range groups {
		if group.URL == "" || ctx.Err() != nil {
			continue
		}
		found = true
		_, err := mobilebridge.UpdateSubscription(store, group.ID)
		report(group.Name, err)
	}
	if !found {
		return errors.New("there is no subscription yet; add its address first")
	}
	return nil
}

func runServers(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	base := defaultBase()
	_, _, o, err := loadPreferences(base)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	return serversCommand(ctx, args, o, newTerm(os.Stdout))
}

func serversCommand(ctx context.Context, args []string, o connectOptions, t *term) int {
	fail := func(err error) int {
		t.Line(toneFail, "%v", err)
		return 1
	}
	if err := configureServers(o); err != nil {
		return fail(err)
	}
	all, err := listServers(o.serverStore, nil)
	if err != nil {
		return fail(err)
	}
	command := "list"
	if len(args) > 0 {
		command, args = args[0], args[1:]
	}
	needs := map[string]int{"add": 1, "via": 2, "rename": 2, "delete": 1, "forget": 1}[command]
	if len(args) < needs {
		t.Printf("%s", serversHelp)
		return 2
	}
	show := func(list []serverView) {
		for i, server := range list {
			t.menuOption(strconv.Itoa(i+1), server.Name, describeServer(t, server, list)+" · "+server.ID)
		}
	}
	switch command {
	case "list":
		if len(all) == 0 {
			t.Note("No servers yet. Add one with: ktest servers add LINK")
		}
		show(all)
	case "add":
		if _, err := mobilebridge.AddServers(o.serverStore, strings.Join(args, "\n"), "", ""); err != nil {
			return fail(err)
		}
		now, err := listServers(o.serverStore, nil)
		if err != nil {
			return fail(err)
		}
		t.Line(toneOK, "%d new, %d in total", len(now)-len(all), len(now))
	case "test":
		ids := testable(all)
		if len(args) > 0 {
			ids = nil
			for _, arg := range args {
				server, err := pickServer(arg, all)
				if err != nil {
					return fail(err)
				}
				ids = append(ids, server.ID)
			}
		}
		pings, err := mobilebridge.TestDesktopServers(ctx, o.serverStore, ids)
		if err != nil {
			return fail(err)
		}
		tested, err := listServers(o.serverStore, pings)
		if err != nil {
			return fail(err)
		}
		show(slices.DeleteFunc(tested, func(server serverView) bool { return !slices.Contains(ids, server.ID) }))
	case "via":
		server, err := pickServer(args[0], all)
		if err != nil {
			return fail(err)
		}
		via, err := parseVia(args[1], all)
		if err == nil {
			err = mobilebridge.SetServerChain(o.serverStore, server.ID, via)
		}
		if err != nil {
			return fail(err)
		}
		t.Line(toneOK, "Saved")
	case "rename", "delete", "forget":
		server, err := pickServer(args[0], all)
		if err != nil {
			return fail(err)
		}
		switch command {
		case "rename":
			err = mobilebridge.RenameServer(o.serverStore, server.ID, strings.Join(args[1:], " "))
		case "delete":
			err = mobilebridge.DeleteServer(o.serverStore, server.Group.ID, server.ID)
		case "forget":
			err = mobilebridge.ForgetServerIdentity(o.serverStore, server.ID)
		}
		if err != nil {
			return fail(err)
		}
		t.Line(toneOK, "Saved")
	case "update":
		if err := updateServers(ctx, o.serverStore, func(name string, err error) {
			if err != nil {
				t.Line(toneWarn, "%s: %v", name, err)
			} else {
				t.Line(toneOK, "%s updated", name)
			}
		}); err != nil {
			return fail(err)
		}
	default:
		t.Printf("%s", serversHelp)
		if command != "help" && command != "-h" && command != "--help" {
			return 2
		}
	}
	return 0
}

func (t *terminal) serversMenu(base string, in *input) bool {
	message, kind := "", toneWarn
	var pings map[string]mobilebridge.DesktopServer
	ask := func(question string) (string, bool) {
		t.print("  %s > ", question)
		return in.read()
	}
	report := func(err error, done string) {
		message, kind = done, toneOK
		if err != nil {
			message, kind = err.Error(), toneWarn
		}
	}
	for {
		t.options.base = base
		if err := configureServers(t.options); err != nil {
			t.notice, t.noticeTone = err.Error(), toneWarn
			return true
		}
		all, err := listServers(t.options.serverStore, pings)
		if err != nil {
			t.notice, t.noticeTone = err.Error(), toneWarn
			return true
		}
		t.ui.menuViewHeight(18 + 2*len(all))
		t.ui.Heading("My servers", "VLESS, VMess, Trojan, Shadowsocks, SOCKS, WireGuard, SSH and IKEv2")
		if message != "" {
			t.ui.Line(kind, "%s", message)
			message = ""
		}
		for i, server := range all {
			description := describeServer(t.ui, server, all)
			if server.ID == t.options.server {
				description += " · " + t.ui.Cyan("Last used")
			}
			t.ui.menuOption(strconv.Itoa(i+1), server.Name, description)
		}
		if len(all) > 0 {
			t.ui.menuOption("f", "Fastest", "Test them and use the best one")
			t.ui.menuOption("t", "Test all", "")
		}
		t.ui.menuOption("a", "Add", "Links, WireGuard file path, or subscription address")
		t.ui.menuOption("s", "Add SSH", "")
		t.ui.menuOption("i", "Add IKEv2", "Uses the VPN built into Windows")
		t.ui.menuOption("u", "Update subscriptions", "")
		t.ui.menuOption("d", "Anti-DPI", map[bool]string{true: "On", false: "Off"}[t.options.serverAntiDPI]+" · every type except IKEv2")
		t.ui.menuOption("0", "Back", backHint)
		t.ui.Printf("\n  My servers > ")
		answer, ok := in.read()
		if !ok {
			return false
		}
		if isBackChoice(answer) {
			return true
		}
		switch strings.ToLower(answer) {
		case "":
		case "f":
			if len(testable(all)) == 0 {
				message = "Add a server first"
				continue
			}
			if !t.useServer(base, in, "auto") {
				return false
			}
		case "t":
			t.ui.Note("Testing %d servers. Press Enter to stop.", len(testable(all)))
			alive, _ := t.run(func(ctx context.Context) {
				found, err := mobilebridge.TestDesktopServers(ctx, t.options.serverStore, testable(all))
				if found != nil {
					pings = found
				}
				if err != nil && ctx.Err() == nil {
					report(err, "")
				}
			}, in.enter())
			if !alive {
				return false
			}
		case "a":
			text, ok := ask("Link, file path or subscription address")
			if !ok {
				return false
			}
			if text == "" {
				continue
			}
			if data, err := os.ReadFile(strings.Trim(text, `"`)); err == nil && len(data) < 1<<20 {
				text = string(data)
			}
			_, err := mobilebridge.AddServers(t.options.serverStore, text, "", "")
			report(err, "Added")
		case "s", "i":
			var fields []string
			questions := []string{"Name", "Address", "User name", "Password"}
			if answer == "s" || answer == "S" {
				questions = []string{"Name", "Address", "Port (Enter for 22)", "User name", "Password (Enter to use a key file)"}
			}
			for _, question := range questions {
				field, ok := ask(question)
				if !ok {
					return false
				}
				fields = append(fields, field)
			}
			if len(fields) == 4 {
				_, err = mobilebridge.AddIKEv2Server(t.options.serverStore, fields[0], fields[1], fields[2], fields[3], "", "", "")
				report(err, "Added")
				continue
			}
			key := ""
			if fields[4] == "" {
				path, ok := ask("Private key file")
				if !ok {
					return false
				}
				data, err := os.ReadFile(strings.Trim(path, `"`))
				if err != nil {
					report(err, "")
					continue
				}
				key = string(data)
			}
			port := 22
			if fields[2] != "" {
				if port, err = strconv.Atoi(fields[2]); err != nil {
					message = "The port must be a number"
					continue
				}
			}
			_, err = mobilebridge.AddSSHServer(t.options.serverStore, fields[0], fields[1], port, fields[3], fields[4], key)
			report(err, "Added")
		case "u":
			t.ui.Note("Updating. Press Enter to stop waiting.")
			alive, _ := t.run(func(ctx context.Context) {
				var failed []string
				err := updateServers(ctx, t.options.serverStore, func(name string, err error) {
					if err != nil {
						failed = append(failed, name+": "+err.Error())
					}
				})
				if err == nil && len(failed) > 0 {
					err = errors.New(strings.Join(failed, "; "))
				}
				report(err, "Updated")
			}, in.enter())
			if !alive {
				return false
			}
		case "d":
			t.options.serverAntiDPI = !t.options.serverAntiDPI
			t.rememberConnect("server-anti-dpi", strconv.FormatBool(t.options.serverAntiDPI))
		default:
			server, err := pickServer(answer, all)
			if err != nil {
				message = err.Error()
				continue
			}
			if !t.serverMenu(base, in, server, all) {
				return false
			}
		}
	}
}

func (t *terminal) useServer(base string, in *input, id string) bool {
	t.options.server = id
	t.rememberConnect("server", id)
	return t.connectFromMenu(base, in, ModeServer)
}

func (t *terminal) serverMenu(base string, in *input, server serverView, all []serverView) bool {
	message := ""
	for {
		t.ui.menuView()
		t.ui.Heading(server.Name, describeServer(t.ui, server, all))
		if message != "" {
			t.ui.Line(toneWarn, "%s", message)
			message = ""
		}
		t.ui.menuOption("1", "Connect", "")
		if server.Protocol != "ikev2" {
			t.ui.menuOption("2", "Chain", "Send this server through another connection first")
		}
		t.ui.menuOption("3", "Rename", "")
		t.ui.menuOption("4", "Delete", "")
		if server.Protocol == "ssh" {
			t.ui.menuOption("5", "Forget identity", "Accept a new SSH identity next time")
		}
		t.ui.menuOption("0", "Back", backHint)
		t.ui.Printf("\n  Select > ")
		answer, ok := in.read()
		if !ok {
			return false
		}
		if isBackChoice(answer) {
			return true
		}
		var err error
		switch {
		case answer == "" || answer == "1":
			return t.useServer(base, in, server.ID)
		case answer == "2" && server.Protocol != "ikev2":
			for i, other := range all {
				if other.ID != server.ID && other.Protocol != "ikev2" {
					t.ui.menuOption(strconv.Itoa(i+1), other.Name, other.Detail)
				}
			}
			t.print("  A number, warp, psiphon, tor, or none > ")
			choice, ok := in.read()
			if !ok {
				return false
			}
			if choice == "" {
				continue
			}
			var via string
			if via, err = parseVia(choice, all); err == nil {
				err = mobilebridge.SetServerChain(t.options.serverStore, server.ID, via)
			}
		case answer == "3":
			t.print("  New name > ")
			name, ok := in.read()
			if !ok {
				return false
			}
			if name == "" {
				continue
			}
			err = mobilebridge.RenameServer(t.options.serverStore, server.ID, name)
		case answer == "4":
			t.print("  Type y to delete %s > ", server.Name)
			choice, ok := in.read()
			if !ok {
				return false
			}
			if !isYes(choice) {
				continue
			}
			err = mobilebridge.DeleteServer(t.options.serverStore, server.Group.ID, server.ID)
		case answer == "5" && server.Protocol == "ssh":
			err = mobilebridge.ForgetServerIdentity(t.options.serverStore, server.ID)
		default:
			message = "Select an option from the list, or 0"
			continue
		}
		if err != nil {
			message = err.Error()
			continue
		}
		return true
	}
}
