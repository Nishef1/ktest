package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Nishef1/ktest/internal/smartproxy"
)

const windscribeConfigPage = "https://windscribe.com/myaccount/config-generator"

type wsLocation struct {
	country, city, wireGuard string
	free                     bool
	nodes                    []wsNode
}

func (l wsLocation) label() string {
	access := "Pro"
	if l.free {
		access = "Free"
	}
	if l.city == "" {
		return fmt.Sprintf("%-4s  %s", access, l.country)
	}
	return fmt.Sprintf("%-4s  %s · %s", access, l.country, l.city)
}

func windscribeLocations(body []byte) ([]wsLocation, error) {
	var list struct {
		Data []struct {
			Name        string   `json:"name"`
			PremiumOnly int      `json:"premium_only"`
			Nodes       []wsNode `json:"nodes"`
			Groups      []struct {
				City      string   `json:"city"`
				Nick      string   `json:"nick"`
				Pro       int      `json:"pro"`
				WireGuard string   `json:"wg_endpoint"`
				Nodes     []wsNode `json:"nodes"`
			} `json:"groups"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, err
	}
	var out []wsLocation
	for _, country := range list.Data {
		if len(country.Groups) == 0 && len(country.Nodes) > 0 {
			out = append(out, wsLocation{country: country.Name, free: country.PremiumOnly == 0, nodes: country.Nodes})
		}
		for _, group := range country.Groups {
			city := group.City
			if group.Nick != "" {
				city += " - " + group.Nick
			}
			out = append(out, wsLocation{country: country.Name, city: city, wireGuard: group.WireGuard,
				free: country.PremiumOnly == 0 && group.Pro == 0, nodes: group.Nodes})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the Windscribe list holds no locations")
	}
	slices.SortStableFunc(out, func(a, b wsLocation) int {
		if a.free != b.free {
			if a.free {
				return -1
			}
			return 1
		}
		return strings.Compare(a.country+a.city, b.country+b.city)
	})
	return out, nil
}

func windscribeListFile(locations []wsLocation) string {
	var b strings.Builder
	for _, l := range locations {
		fmt.Fprintln(&b, l.label())
		if l.wireGuard != "" {
			fmt.Fprintln(&b, "      WireGuard", l.wireGuard)
		}
		for _, n := range l.nodes {
			fmt.Fprintf(&b, "      %-40s OpenVPN TCP %-15s entry %s %s\n", n.Hostname, n.TCP, n.IP, n.IP3)
		}
	}
	return b.String()
}

func cachedWindscribeLocations(path string) ([]wsLocation, time.Time, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, time.Time{}, err
	}
	var lists map[string]wsCatalogList
	if err := json.Unmarshal(raw, &lists); err != nil {
		return nil, time.Time{}, err
	}
	var best []wsLocation
	var fetched time.Time
	for _, source := range wsCatalogURLs {
		list, ok := lists[source.name]
		if !ok {
			continue
		}
		locations, err := windscribeLocations(list.Body)
		if err == nil && (len(best) == 0 || best[0].city == "" && locations[0].city != "") {
			best, fetched = locations, list.Fetched
		}
	}
	if len(best) == 0 {
		return nil, time.Time{}, errors.New("no Windscribe list is saved yet")
	}
	return best, fetched, nil
}

func shapedHTTPClient() *http.Client {
	var sends []func(net.Conn, []byte) error
	sends = append(sends, smartproxy.SendNewerRecord)
	for _, u := range smartproxy.DesyncUpstreams() {
		if u.Send != nil && u.Network != "tcp6" {
			sends = append(sends, u.Send)
		}
	}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		failure := errors.New("no way to reach Windscribe worked")
		for _, send := range sends[:min(len(sends), 6)] {
			attempt, cancel := context.WithTimeout(ctx, 4*time.Second)
			raw, err := (&net.Dialer{}).DialContext(attempt, network, address)
			if err == nil {
				conn := tls.Client(smartproxy.ShapeHello(raw, send), &tls.Config{ServerName: host})
				if err = conn.HandshakeContext(attempt); err == nil {
					cancel()
					return conn, nil
				}
				_ = raw.Close()
			}
			cancel()
			failure = err
			if ctx.Err() != nil {
				break
			}
		}
		return nil, failure
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DialTLSContext: dial}}
}

func refreshWindscribeList(ctx context.Context, path, running string) {
	catalog := newWSNodeCatalog()
	catalog.load(path)
	through := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: running})}}
	for _, client := range []*http.Client{through, shapedHTTPClient()} {
		fresh := catalog.refresh(ctx, client, path, log.New(io.Discard, "", 0).Printf)
		client.CloseIdleConnections()
		if fresh || ctx.Err() != nil {
			return
		}
	}
}

func (t *terminal) windscribeServersMenu(base string, in *input) bool {
	t.ui.menuViewHeight(34)
	t.ui.Heading("Windscribe servers and configs", "Locations, their servers, and where Windscribe hands out config files.")
	cache := filepath.Join(base, "cache", "windscribe-nodes.json")
	locations, fetched, err := cachedWindscribeLocations(cache)
	if err != nil || time.Since(fetched) > wsCatalogMaxAge {
		t.ui.Note("Fetching the server list. Press Enter to stop.")
		if !t.foreground(func(ctx context.Context) { refreshWindscribeList(ctx, cache, t.options.httpListen) }, in.enter()) {
			return false
		}
		locations, fetched, err = cachedWindscribeLocations(cache)
	}
	if err != nil {
		t.ui.Line(toneWarn, "No server list: %v", err)
	} else {
		free := 0
		for _, l := range locations {
			if l.free {
				free++
				t.ui.Println("  " + l.label())
			}
		}
		t.ui.Line(toneInfo, "%d locations, %d free · list from %s", len(locations), free, fetched.Local().Format("2006-01-02 15:04"))
		file := filepath.Join(base, "windscribe-servers.txt")
		if err := os.WriteFile(file, []byte(windscribeListFile(locations)), 0o600); err != nil {
			t.ui.Line(toneWarn, "The list was not saved: %v", err)
		} else {
			t.ui.Line(toneOK, "Every server and address: %s", file)
		}
	}
	t.ui.Note("Config files: connect ktest, then open %s in your browser and sign in there.", windscribeConfigPage)
	t.ui.Note("Windscribe gives config files to paid plans. Add a WireGuard file under My servers,")
	t.ui.Note("then set its first connection to Aether: on a filtered line it does not connect directly.")
	t.ui.Printf("\n  Press Enter or 0 to return > ")
	_, ok := in.read()
	return ok
}
