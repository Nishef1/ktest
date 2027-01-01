package main

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/Nishef1/ktest/internal/aether"
)

func scriptedTerminal(t *testing.T) *terminal {
	path := filepath.Join(t.TempDir(), "settings.json")
	t.Setenv("KTEST_SETTINGS_FILE", path)
	return &terminal{
		ui:           newTerm(&bytes.Buffer{}),
		settings:     userSettings{Connect: map[string]string{}},
		settingsFile: path,
		options:      defaultConnectOptions(t.TempDir()),
	}
}

func scripted(lines ...string) *input {
	feed := make(chan string, len(lines))
	for _, line := range lines {
		feed <- line
	}
	return &input{lines: feed}
}

func TestExitCountryMenuSetsOneForAllAndOnePerProtocol(t *testing.T) {
	term := scriptedTerminal(t)
	if !term.exitCountryMenu(scripted("1", "us", "3", "gb", "6", "nl", "0")) {
		t.Fatal("menu reported closed input")
	}
	routes, err := aether.ParseRouteOptions(term.settings.Connect["aether-route-options"])
	if err != nil {
		t.Fatal(err)
	}
	if routes.ExitCountry != "US" || routes.WGCountry != "GB" || term.options.aetherGoolExitLoc != "NL" {
		t.Fatalf("saved all=%q wireguard=%q gool=%q", routes.ExitCountry, routes.WGCountry, term.options.aetherGoolExitLoc)
	}
	if !term.exitCountryMenu(scripted("8", "0")) {
		t.Fatal("menu reported closed input")
	}
	if got := term.exitCountrySummary(); got != "auto" {
		t.Fatalf("after clearing: %q", got)
	}
}

func TestWindscribeMenuChoosesTheAetherMethod(t *testing.T) {
	term := scriptedTerminal(t)
	if !term.windscribeMenu(t.TempDir(), scripted("7", "2", "0")) {
		t.Fatal("menu reported closed input")
	}
	if want := aetherMethodChoices[1].value; term.settings.Connect["aether-method"] != want {
		t.Fatalf("saved method %q, want %q", term.settings.Connect["aether-method"], want)
	}
}
