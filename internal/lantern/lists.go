package lantern

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/coreprocess"
)

const (
	poolParallel    = 4
	poolRounds      = 3
	singleFetchMax  = 14 * time.Second
	totalFetchMax   = 32 * time.Second
	enoughGoodCount = 2
	maxSavedPerCC   = 5
	weakRankCutoff  = 5
	cacheMaxAge     = 24 * time.Hour
)

var (
	stateFiles = []string{
		"config.json", "config_raw.json", "servers.json", "settings.json",
		"wg.key", "device_id.txt", "fronted_config.yaml.gz", "fronted_config.yaml.gz.http.json",
	}
	transientFiles = []string{"lantern.cache", "nd_last_good.json"}
	perServerMaps  = []string{"bandit_url_overrides", "bandit_report_tokens"}
)

// FoundServer represents one Lantern outbound extracted for a country.
type FoundServer struct {
	Address  string
	Rank     int
	Tag      string
	Outbound map[string]any
	Location map[string]any
	Server   map[string]any
	Links    map[string]any
}

// FetchFunc executes one region fetch into dir using locale/timezone.
type FetchFunc func(ctx context.Context, dir string, region LocalePair) error

// ListManager fetches, filters, and caches per-country Lantern server lists.
type ListManager struct {
	Binary  string
	HomeDir string
	Log     func(string)
	Fetch   FetchFunc
	Now     func() time.Time
	mu      sync.Mutex
}

// NewListManager constructs a ListManager backed by homeDir.
func NewListManager(binary, homeDir string, logFn func(string)) *ListManager {
	if logFn == nil {
		logFn = func(string) {}
	}
	return &ListManager{
		Binary:  binary,
		HomeDir: homeDir,
		Log:     logFn,
		Now:     time.Now,
	}
}

func (m *ListManager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *ListManager) savedDir(country string) string {
	return filepath.Join(m.HomeDir, "saved", country)
}

// Forget removes cached servers for country so the next connect re-fetches.
func (m *ListManager) Forget(country string) {
	cc := NormalizeCountry(country)
	if cc == "" || m.HomeDir == "" {
		return
	}
	_ = os.RemoveAll(m.savedDir(cc))
}

// Prepare populates dataDir with a fresh or cached server pool for country.
// Returns true when country-pinned servers were staged.
func (m *ListManager) Prepare(ctx context.Context, country, dataDir string) bool {
	cc := NormalizeCountry(country)
	if cc == "" || m.HomeDir == "" {
		return false
	}
	keep := m.savedDir(cc)
	if m.cacheFresh(keep) && copyState(keep, dataDir) {
		m.Log("lantern: reusing cached " + cc + " server list")
		return true
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cacheFresh(keep) && copyState(keep, dataDir) {
		return true
	}
	mergedDir, err := m.fetchPool(ctx, cc)
	if err != nil || mergedDir == "" {
		return false
	}
	ok := copyState(mergedDir, dataDir)
	if ok {
		replaceState(mergedDir, keep)
	}
	return ok
}

func (m *ListManager) cacheFresh(dir string) bool {
	st, err := os.Stat(filepath.Join(dir, "config.json"))
	if err != nil || st.IsDir() {
		return false
	}
	age := m.now().Sub(st.ModTime())
	return age >= -time.Minute && age < cacheMaxAge
}

func (m *ListManager) fetchPool(parent context.Context, country string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, totalFetchMax)
	defer cancel()

	regions := RegionsFor(country)
	found := map[string]FoundServer{}
	others := map[string]map[string]FoundServer{}
	baseDir := ""

	fetchFn := m.Fetch
	if fetchFn == nil {
		fetchFn = m.execFetchOnly
	}

	for round := 0; round < poolRounds; round++ {
		if ctx.Err() != nil {
			break
		}
		dirs := make([]string, poolParallel)
		var wg sync.WaitGroup
		for slot := 0; slot < poolParallel; slot++ {
			slotDir := filepath.Join(m.HomeDir, fmt.Sprintf("fetch-%d", slot))
			dirs[slot] = slotDir
			_ = os.MkdirAll(slotDir, 0o700)
			reg := regions[(round*poolParallel+slot)%len(regions)]
			wg.Add(1)
			go func(d string, r LocalePair) {
				defer wg.Done()
				fctx, fcancel := context.WithTimeout(ctx, singleFetchMax)
				defer fcancel()
				_ = fetchFn(fctx, d, r)
			}(slotDir, reg)
		}
		wg.Wait()

		for _, dir := range dirs {
			matched, err := ExtractServersForCountry(dir, country)
			if err == nil && len(matched) > 0 {
				if baseDir == "" {
					baseDir = filepath.Join(m.HomeDir, "merged")
					replaceState(dir, baseDir)
				}
				for _, s := range matched {
					if _, exists := found[s.Address]; !exists {
						found[s.Address] = s
					}
				}
			}
			for _, other := range SupportedCountries {
				if other.Code == country || m.cacheFresh(m.savedDir(other.Code)) {
					continue
				}
				extra, err := ExtractServersForCountry(dir, other.Code)
				if err != nil || len(extra) == 0 {
					continue
				}
				if others[other.Code] == nil {
					others[other.Code] = map[string]FoundServer{}
				}
				for _, s := range extra {
					if _, exists := others[other.Code][s.Address]; !exists {
						others[other.Code][s.Address] = s
					}
				}
			}
		}

		goodCount := 0
		for _, s := range found {
			if s.Rank < weakRankCutoff {
				goodCount++
			}
		}
		m.Log(fmt.Sprintf("lantern: %d %s servers after %d probes", len(found), country, (round+1)*poolParallel))
		if goodCount >= enoughGoodCount {
			break
		}
	}

	if baseDir == "" || len(found) == 0 {
		return "", fmt.Errorf("lantern: no %s servers returned", country)
	}

	// Opportunistically cache other countries returned by the same fetch wave.
	for code, pool := range others {
		usable := selectTopServers(pool, true)
		if len(usable) < enoughGoodCount {
			continue
		}
		if err := WriteFilteredConfig(baseDir, usable); err == nil {
			replaceState(baseDir, m.savedDir(code))
		}
	}

	selected := selectTopServers(found, true)
	if len(selected) == 0 {
		selected = selectTopServers(found, false)
	}
	if err := WriteFilteredConfig(baseDir, selected); err != nil {
		return "", err
	}
	return baseDir, nil
}

func selectTopServers(pool map[string]FoundServer, strongOnly bool) []FoundServer {
	out := make([]FoundServer, 0, len(pool))
	for _, s := range pool {
		if strongOnly && s.Rank >= weakRankCutoff {
			continue
		}
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Rank != out[j].Rank {
			return out[i].Rank < out[j].Rank
		}
		return out[i].Address < out[j].Address
	})
	if len(out) > maxSavedPerCC {
		out = out[:maxSavedPerCC]
	}
	return out
}

func (m *ListManager) execFetchOnly(ctx context.Context, dir string, region LocalePair) error {
	if m.Binary == "" {
		return fmt.Errorf("lantern: binary path is empty")
	}
	_ = os.Remove(filepath.Join(dir, "config.json"))
	deviceID, err := EnsureDeviceID(dir)
	if err != nil {
		return err
	}
	cmd := coreprocess.Command(ctx, m.Binary,
		"--data", dir,
		"--device-id", deviceID,
		"--locale", region.Locale,
		"--timezone", region.Timezone,
		"--log-level", "error",
		"--fetch-only",
	)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "HOME="+dir, "TMPDIR="+dir)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	return coreprocess.Run(cmd)
}

// ExtractServersForCountry parses Lantern's config.json (and optional
// servers.json) in dir and returns ranked outbounds matching country.
func ExtractServersForCountry(dir, country string) ([]FoundServer, error) {
	cc := NormalizeCountry(country)
	if cc == "" {
		return nil, fmt.Errorf("invalid country code %q", country)
	}
	rawCfg, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return nil, err
	}
	var cfg map[string]any
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return nil, err
	}
	locations, _ := cfg["outbound_locations"].(map[string]any)
	opts, _ := cfg["options"].(map[string]any)
	outbounds, _ := opts["outbounds"].([]any)

	serverByTag := map[string]map[string]any{}
	if rawSrv, err := os.ReadFile(filepath.Join(dir, "servers.json")); err == nil {
		var list []map[string]any
		if json.Unmarshal(rawSrv, &list) == nil {
			for _, item := range list {
				if tag, _ := item["tag"].(string); tag != "" {
					serverByTag[tag] = item
				}
			}
		}
	}

	var found []FoundServer
	for _, rawOut := range outbounds {
		out, ok := rawOut.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := out["tag"].(string)
		loc, ok := locations[tag].(map[string]any)
		if !ok {
			continue
		}
		locCC, _ := loc["country_code"].(string)
		if !strings.EqualFold(strings.TrimSpace(locCC), cc) {
			continue
		}
		serverHost, _ := out["server"].(string)
		serverPort := fmt.Sprintf("%v", out["server_port"])
		outType, _ := out["type"].(string)
		links := map[string]any{}
		for _, key := range perServerMaps {
			if m, ok := cfg[key].(map[string]any); ok {
				if v, exists := m[tag]; exists {
					links[key] = v
				}
			}
		}
		found = append(found, FoundServer{
			Address:  serverHost + ":" + serverPort,
			Rank:     RankOutbound(outType, tag),
			Tag:      tag,
			Outbound: out,
			Location: loc,
			Server:   serverByTag[tag],
			Links:    links,
		})
	}
	return found, nil
}

// WriteFilteredConfig rewrites config.json and servers.json in dir to contain
// only the selected servers, keeping per-server override/token maps consistent.
func WriteFilteredConfig(dir string, servers []FoundServer) error {
	cfgPath := filepath.Join(dir, "config.json")
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	var cfg map[string]any
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return err
	}
	opts, ok := cfg["options"].(map[string]any)
	if !ok {
		opts = map[string]any{}
		cfg["options"] = opts
	}

	outbounds := make([]any, 0, len(servers))
	locations := make(map[string]any, len(servers))
	srvList := make([]map[string]any, 0, len(servers))
	linkMaps := map[string]map[string]any{}
	for _, key := range perServerMaps {
		if _, exists := cfg[key]; exists {
			linkMaps[key] = map[string]any{}
		}
	}

	for _, s := range servers {
		outbounds = append(outbounds, s.Outbound)
		locations[s.Tag] = s.Location
		if s.Server != nil {
			srvList = append(srvList, s.Server)
		}
		for key, m := range linkMaps {
			if v, ok := s.Links[key]; ok {
				m[s.Tag] = v
			}
		}
	}
	opts["outbounds"] = outbounds
	cfg["outbound_locations"] = locations
	for key, m := range linkMaps {
		cfg[key] = m
	}

	outCfg, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(cfgPath, outCfg); err != nil {
		return err
	}
	outSrv, err := json.Marshal(srvList)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, "servers.json"), outSrv)
}

func copyState(from, to string) bool {
	if err := os.MkdirAll(to, 0o700); err != nil {
		return false
	}
	for _, name := range stateFiles {
		src := filepath.Join(from, name)
		dst := filepath.Join(to, name)
		data, err := os.ReadFile(src)
		if err != nil {
			_ = os.Remove(dst)
			continue
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			return false
		}
	}
	for _, name := range transientFiles {
		_ = os.Remove(filepath.Join(to, name))
	}
	_, err := os.Stat(filepath.Join(to, "config.json"))
	return err == nil
}

func replaceState(from, to string) {
	_ = os.RemoveAll(to)
	if !copyState(from, to) {
		_ = os.RemoveAll(to)
	}
}

func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
