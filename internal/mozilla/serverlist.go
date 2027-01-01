package mozilla

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Candidate describes one selectable Mozilla HTTPS CONNECT proxy edge.
type Candidate struct {
	CountryCode string `json:"country_code"`
	CountryName string `json:"country_name"`
	CityCode    string `json:"city_code"`
	CityName    string `json:"city_name"`
	Host        string `json:"host"`
	Hostname    string `json:"hostname"`
	Port        int    `json:"port"`
	Weight      int    `json:"weight"`
}

// City groups proxy candidates inside one Mozilla city.
type City struct {
	Code  string      `json:"code"`
	Name  string      `json:"name"`
	Hosts []Candidate `json:"hosts"`
}

// Country groups cities inside one Mozilla exit country.
type Country struct {
	Code   string `json:"code"`
	Name   string `json:"name"`
	Cities []City `json:"cities"`
}

// ParseServerList decodes Mozilla Remote Settings vpn-serverlist JSON.
func ParseServerList(raw []byte) ([]Country, error) {
	var root struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, err
	}

	type cityBucket struct {
		name  string
		hosts []Candidate
	}
	type countryBucket struct {
		name   string
		cities map[string]*cityBucket
	}
	countries := map[string]*countryBucket{}

	ingest := func(obj map[string]any) {
		cc := strings.ToLower(strings.TrimSpace(strOf(obj["code"])))
		if !isCountryCode(cc) {
			return
		}
		cName := strings.TrimSpace(strOf(obj["name"]))
		if cName == "" {
			cName = strings.ToUpper(cc)
		}
		rawCities, _ := obj["cities"].([]any)
		if len(rawCities) == 0 {
			return
		}
		cb := countries[cc]
		if cb == nil {
			cb = &countryBucket{name: cName, cities: map[string]*cityBucket{}}
			countries[cc] = cb
		}
		for _, rc := range rawCities {
			cm, ok := rc.(map[string]any)
			if !ok {
				continue
			}
			cityCode := strings.ToLower(strings.TrimSpace(strOf(cm["code"])))
			if cityCode == "" {
				continue
			}
			cityName := strings.TrimSpace(strOf(cm["name"]))
			if cityName == "" {
				cityName = strings.ToUpper(cityCode)
			}
			rawServers, _ := cm["servers"].([]any)
			if len(rawServers) == 0 {
				continue
			}
			ct := cb.cities[cityCode]
			if ct == nil {
				ct = &cityBucket{name: cityName}
				cb.cities[cityCode] = ct
			}
			for _, rs := range rawServers {
				sm, ok := rs.(map[string]any)
				if !ok {
					continue
				}
				if q, _ := sm["quarantined"].(bool); q {
					continue
				}
				hostname := strings.TrimSpace(strOf(sm["hostname"]))
				ipv4 := strings.TrimSpace(strOf(sm["ipv4_addr_in"]))
				ipv6 := strings.TrimSpace(strOf(sm["ipv6_addr_in"]))
				connectHost := ipv4
				if connectHost == "" {
					connectHost = ipv6
				}
				if connectHost == "" {
					connectHost = hostname
				}
				if connectHost == "" {
					continue
				}
				sniHost := hostname
				if sniHost == "" {
					sniHost = connectHost
				}
				directPort := intOf(sm["port"], -1)
				port := extractConnectPort(sm["protocols"], directPort)
				if port <= 0 {
					continue
				}
				weight := intOf(sm["weight"], 100)
				cand := Candidate{
					CountryCode: cc,
					CountryName: cName,
					CityCode:    cityCode,
					CityName:    cityName,
					Host:        connectHost,
					Hostname:    sniHost,
					Port:        port,
					Weight:      weight,
				}
				dup := false
				for _, ex := range ct.hosts {
					if ex.Host == cand.Host && ex.Hostname == cand.Hostname && ex.Port == cand.Port {
						dup = true
						break
					}
				}
				if !dup {
					ct.hosts = append(ct.hosts, cand)
				}
			}
		}
	}

	for _, rec := range root.Data {
		if nested, ok := rec["countries"].([]any); ok {
			for _, nc := range nested {
				if m, ok := nc.(map[string]any); ok {
					ingest(m)
				}
			}
			continue
		}
		if single, ok := rec["country"].(map[string]any); ok {
			ingest(single)
		}
		if _, hasCities := rec["cities"]; hasCities {
			ingest(rec)
		}
	}

	out := make([]Country, 0, len(countries))
	for cc, cb := range countries {
		cities := make([]City, 0, len(cb.cities))
		for code, ct := range cb.cities {
			if len(ct.hosts) == 0 {
				continue
			}
			sort.SliceStable(ct.hosts, func(i, j int) bool { return ct.hosts[i].Weight > ct.hosts[j].Weight })
			cities = append(cities, City{Code: code, Name: ct.name, Hosts: ct.hosts})
		}
		if len(cities) == 0 {
			continue
		}
		sort.SliceStable(cities, func(i, j int) bool { return strings.ToLower(cities[i].Name) < strings.ToLower(cities[j].Name) })
		out = append(out, Country{Code: cc, Name: cb.name, Cities: cities})
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

func isCountryCode(cc string) bool {
	return len(cc) == 2 && cc[0] >= 'a' && cc[0] <= 'z' && cc[1] >= 'a' && cc[1] <= 'z'
}

func extractConnectPort(raw any, directPort int) int {
	fallback := DefaultProxyPort
	if directPort >= 1 && directPort <= 65535 {
		fallback = directPort
	}
	list, ok := raw.([]any)
	if !ok || len(list) == 0 {
		return fallback
	}
	for _, elem := range list {
		switch v := elem.(type) {
		case string:
			low := strings.ToLower(strings.TrimSpace(v))
			if low == "connect" || low == "masque" {
				return fallback
			}
			if low == "https" {
				if directPort >= 1 && directPort <= 65535 {
					return directPort
				}
				return 443
			}
		case map[string]any:
			name := strings.ToLower(strings.TrimSpace(strOf(v["name"])))
			if name == "connect" || name == "https" || name == "masque" {
				if p := intOf(v["port"], -1); p >= 1 && p <= 65535 {
					return p
				}
				if arr, ok := v["ports"].([]any); ok && len(arr) > 0 {
					if p := intOf(arr[0], -1); p >= 1 && p <= 65535 {
						return p
					}
				}
				return fallback
			}
		}
	}
	return 0
}

// FetchServerList fetches and caches Mozilla's vpn-serverlist JSON.
func FetchServerList(ctx context.Context, client *http.Client, ep Endpoints, cachePath string) ([]Country, error) {
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.ServerListURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", DefaultUserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("mozilla server list HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	countries, err := ParseServerList(body)
	if err != nil {
		return nil, err
	}
	if cachePath != "" && len(countries) > 0 {
		_ = os.MkdirAll(filepath.Dir(cachePath), 0o700)
		tmp := cachePath + ".tmp"
		if os.WriteFile(tmp, body, 0o600) == nil {
			_ = os.Rename(tmp, cachePath)
		}
	}
	return countries, nil
}

// LoadCachedServerList reads a cached server list from disk.
func LoadCachedServerList(cachePath string) []Country {
	if cachePath == "" {
		return nil
	}
	raw, err := os.ReadFile(cachePath)
	if err != nil {
		return nil
	}
	countries, err := ParseServerList(raw)
	if err != nil {
		return nil
	}
	return countries
}

// PickBestCandidate concurrently TLS-probes candidates from every country (filtered by
// countryCode if non-empty/non-auto) and returns the fastest reachable edge.
func PickBestCandidate(ctx context.Context, countries []Country, countryCode string,
	dial func(context.Context, string, string) (net.Conn, error)) (Candidate, time.Duration, error) {
	want := strings.ToLower(strings.TrimSpace(countryCode))
	if want == "auto" || want == "any" {
		want = ""
	}
	pool := candidatePool(countries, want)
	if len(pool) == 0 {
		if want != "" {
			return Candidate{}, 0, fmt.Errorf("mozilla: no server in %s right now; choose another country or Automatic", strings.ToUpper(want))
		}
		return Candidate{}, 0, errors.New("mozilla: no matching proxy servers found")
	}

	type result struct {
		cand Candidate
		rtt  time.Duration
		ok   bool
	}
	if dial == nil {
		dial = (&net.Dialer{Timeout: 3 * time.Second}).DialContext
	}
	probes, stop := context.WithCancel(ctx)
	defer stop()
	resCh := make(chan result, len(pool))
	slots := make(chan struct{}, maxParallelProbes)
	for _, cand := range pool {
		go func(c Candidate) {
			slots <- struct{}{}
			defer func() { <-slots }()
			pctx, cancel := context.WithTimeout(probes, 3500*time.Millisecond)
			defer cancel()
			start := time.Now()
			addr := net.JoinHostPort(c.Host, fmt.Sprintf("%d", c.Port))
			ok := false
			for _, split := range []bool{false, true} {
				raw, err := dial(pctx, "tcp", addr)
				if err != nil {
					break
				}
				defer raw.Close()
				_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
				var wire net.Conn = raw
				if split {
					wire = &splitHello{Conn: raw, name: []byte(c.Hostname)}
				}
				tconn := tls.Client(wire, &tls.Config{ServerName: c.Hostname, NextProtos: []string{"http/1.1"}})
				if tconn.HandshakeContext(pctx) == nil {
					ok = true
					break
				}
			}
			if !ok {
				resCh <- result{cand: c}
				return
			}
			resCh <- result{cand: c, rtt: time.Since(start), ok: true}
		}(cand)
	}
	var best result
	var settled <-chan time.Time
	for waiting := len(pool); waiting > 0; {
		select {
		case r := <-resCh:
			waiting--
			if r.ok && (!best.ok || r.rtt < best.rtt) {
				best = r
			}
			if best.ok && settled == nil {
				timer := time.NewTimer(candidateGrace)
				defer timer.Stop()
				settled = timer.C
			}
		case <-settled:
			waiting = 0
		}
	}
	if !best.ok {
		return pool[0], 0, nil
	}
	return best.cand, best.rtt, nil
}

const (
	maxProbedServers  = 48
	maxParallelProbes = 16
	candidateGrace    = 400 * time.Millisecond
)

func candidatePool(countries []Country, want string) []Candidate {
	var pool []Candidate
	for round := 0; len(pool) < maxProbedServers; round++ {
		added := false
		for _, c := range countries {
			if want != "" && !strings.EqualFold(c.Code, want) {
				continue
			}
			if round >= len(c.Cities) || len(pool) >= maxProbedServers {
				continue
			}
			added = true
			if hosts := c.Cities[round].Hosts; len(hosts) > 0 {
				pool = append(pool, hosts[0])
			}
		}
		if !added {
			break
		}
	}
	return pool
}

func strOf(v any) string {
	s, _ := v.(string)
	return s
}

func intOf(v any, def int) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	default:
		return def
	}
}
