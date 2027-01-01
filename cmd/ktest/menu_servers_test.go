package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/Nishef1/ktest/mobilebridge"
)

const (
	testVLESS = "vless://8a5b5a4e-9c1f-4a77-9a3e-0d7f0e1b2c3d@192.0.2.1:443?security=tls&type=ws&sni=a.example.com#First"
	testSSH   = "ssh://user:pass@192.0.2.2:22#Second"
)

func serverTerminal(t *testing.T, out *bytes.Buffer) *terminal {
	t.Helper()
	path := t.TempDir() + "/settings.json"
	t.Setenv("KTEST_SETTINGS_FILE", path)
	return &terminal{ui: newTerm(out), settings: userSettings{Connect: map[string]string{}}, settingsFile: path, options: defaultConnectOptions(t.TempDir())}
}

func TestServersMenuAddsChainsAndRemembersAntiDPI(t *testing.T) {
	var out bytes.Buffer
	term := serverTerminal(t, &out)
	lines := make(chan string, 32)
	for _, line := range []string{"a", testVLESS, "s", "Box", "192.0.2.3", "", "me", "secret", "i", "Office", "vpn.example.com", "me", "secret",
		"d", "1", "2", "2", "1", "3", "Renamed", "0"} {
		lines <- line
	}
	if !term.serversMenu(term.options.base, &input{lines: lines}) {
		t.Fatal("menu reported closed input")
	}
	all, err := listServers(term.options.serverStore, nil)
	if err != nil || len(all) != 3 {
		t.Fatalf("%v %+v\n%s", err, all, out.String())
	}
	if all[0].Name != "Renamed" || all[0].Via != all[1].ID || all[1].Protocol != "ssh" || all[2].Protocol != "ikev2" {
		t.Fatalf("%+v", all)
	}
	if text := out.String(); strings.Contains(text, "secret") {
		t.Fatal("a password was printed")
	}
	_, _, loaded, err := loadPreferences("package")
	if err != nil || !loaded.serverAntiDPI {
		t.Fatal(err, loaded.serverAntiDPI)
	}
}

func TestServersCommandManagesTheList(t *testing.T) {
	var out bytes.Buffer
	term := serverTerminal(t, &out)
	for _, step := range []struct {
		args string
		code int
	}{{"add " + testVLESS + " " + testSSH, 0}, {"list", 0}, {"via 1 2", 0}, {"via 2 1", 1}, {"via 1 warp", 0}, {"rename 2 New name", 0}, {"delete 9", 1}, {"forget 2", 0}, {"bogus", 2}, {"via 1", 2}} {
		if code := serversCommand(t.Context(), strings.Fields(step.args), term.options, term.ui); code != step.code {
			t.Fatalf("%q = %d\n%s", step.args, code, out.String())
		}
	}
	all, err := listServers(term.options.serverStore, nil)
	if err != nil || len(all) != 2 || all[0].Via != "mode:aether/auto" || all[1].Name != "New name" {
		t.Fatalf("%v %+v", err, all)
	}
	if text := describeServer(term.ui, all[0], all); !strings.Contains(text, "through WARP") {
		t.Fatal(text)
	}
}

func TestServersAreOrderedByPing(t *testing.T) {
	var out bytes.Buffer
	term := serverTerminal(t, &out)
	if code := serversCommand(t.Context(), []string{"add", testVLESS, testSSH}, term.options, term.ui); code != 0 {
		t.Fatal(out.String())
	}
	all, _ := listServers(term.options.serverStore, nil)
	pings := map[string]mobilebridge.DesktopServer{all[0].ID: {PingMS: -1, PingError: "Timeout"}, all[1].ID: {PingMS: 90}}
	sorted, err := listServers(term.options.serverStore, pings)
	if err != nil || sorted[0].ID != all[1].ID || pingText(term.ui, sorted[1].DesktopServer) != "Timeout" {
		t.Fatalf("%v %+v", err, sorted)
	}
}

func TestChainStartsOnlyWithModesThisComputerHas(t *testing.T) {
	base := defaultConnectOptions(t.TempDir())
	for _, mode := range []string{"aether", "psiphon", "tor"} {
		hop, err := hopOptions(base, mode, "auto", "127.0.0.1:45991")
		if err != nil || !hop.hop || hop.tun || !hop.noHTTP || hop.listen != "127.0.0.1:45991" {
			t.Fatalf("%s: %v %+v", mode, err, hop)
		}
	}
	base.aetherMethod, base.aetherGoolExitLoc, base.warm = "gool-h3", "NL", &warmExits{}
	saved, err := hopOptions(base, "aether", "auto", "127.0.0.1:45991")
	if err != nil || saved.aetherMethod != "gool-h3" || saved.aetherGoolExitLoc != "NL" || saved.warm != base.warm {
		t.Fatalf("a chain through WARP forgot the saved Aether choices: %v %+v", err, saved)
	}
	if _, err := hopOptions(base, "mozilla", "auto", "127.0.0.1:45991"); err == nil {
		t.Fatal("mozilla is not available on Windows")
	}
	if _, err := startHop(context.Background(), base, "lantern", ""); err == nil {
		t.Fatal("lantern is not available on Windows")
	}
}
