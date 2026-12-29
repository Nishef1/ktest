package packetdesync

import (
	"context"
	"errors"
	"sync"
	"time"
)

const (
	// MinAutoTTL is the smallest decoy TTL probed during hop calibration.
	MinAutoTTL = 2
	// MaxAutoTTL is the largest decoy TTL probed during hop calibration.
	MaxAutoTTL = 10
	// DefaultAutoTTLCacheTTL bounds how long a calibrated TTL stays valid for a network fingerprint.
	DefaultAutoTTLCacheTTL = 24 * time.Hour
)

// TTLProbeFunc tests whether a short-TTL decoy at ttl reaches DPI without
// poisoning the destination handshake. Returning (true, nil) means ttl succeeded.
type TTLProbeFunc func(ctx context.Context, ttl int) (bool, error)

// TTLProbeResult records one probe attempt at a specific TTL.
type TTLProbeResult struct {
	TTL   int    `json:"ttl"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// AutoTTLResult is the outcome of a Decoy222.auto TTL calibration pass.
type AutoTTLResult struct {
	TTL          int              `json:"ttl"`
	Found        bool             `json:"found"`
	Tried        []TTLProbeResult `json:"tried"`
	NetworkKey   string           `json:"network_key,omitempty"`
	CalibratedAt time.Time        `json:"calibrated_at"`
}

// CalibrateDecoyTTL probes decoy TTL values across [minTTL, maxTTL] (default 2..10)
// in ascending order and returns the lowest TTL that succeeds so the decoy
// reaches ISP DPI while expiring before the CDN edge. When no TTL succeeds,
// it falls back to DefaultDecoyTTL with Found=false.
func CalibrateDecoyTTL(ctx context.Context, probe TTLProbeFunc, minTTL, maxTTL int) (AutoTTLResult, error) {
	if probe == nil {
		return AutoTTLResult{}, errors.New("packetdesync: nil TTL probe func")
	}
	if minTTL <= 0 {
		minTTL = MinAutoTTL
	}
	if maxTTL <= 0 {
		maxTTL = MaxAutoTTL
	}
	if minTTL > maxTTL {
		minTTL, maxTTL = maxTTL, minTTL
	}
	res := AutoTTLResult{
		TTL:          DefaultDecoyTTL,
		Found:        false,
		CalibratedAt: time.Now(),
	}
	for ttl := minTTL; ttl <= maxTTL; ttl++ {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		ok, err := probe(ctx, ttl)
		entry := TTLProbeResult{TTL: ttl, OK: ok}
		if err != nil {
			entry.Error = err.Error()
		}
		res.Tried = append(res.Tried, entry)
		if err == nil && ok {
			res.TTL = ttl
			res.Found = true
			return res, nil
		}
	}
	return res, nil
}

// AutoTTLCache caches calibrated decoy TTL values per network fingerprint.
type AutoTTLCache struct {
	mu       sync.Mutex
	maxAge   time.Duration
	now      func() time.Time
	entries  map[string]AutoTTLResult
	maxItems int
}

// NewAutoTTLCache creates an in-memory per-network TTL cache.
func NewAutoTTLCache(maxAge time.Duration) *AutoTTLCache {
	if maxAge <= 0 {
		maxAge = DefaultAutoTTLCacheTTL
	}
	return &AutoTTLCache{
		maxAge:   maxAge,
		now:      time.Now,
		entries:  make(map[string]AutoTTLResult),
		maxItems: 32,
	}
}

// Get returns a fresh cached calibration result for networkKey.
func (c *AutoTTLCache) Get(networkKey string) (AutoTTLResult, bool) {
	if c == nil || networkKey == "" {
		return AutoTTLResult{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	res, ok := c.entries[networkKey]
	if !ok {
		return AutoTTLResult{}, false
	}
	age := c.now().Sub(res.CalibratedAt)
	if age > c.maxAge || age < -time.Minute {
		delete(c.entries, networkKey)
		return AutoTTLResult{}, false
	}
	return res, true
}

// Set stores a calibration result for networkKey, pruning stale entries.
func (c *AutoTTLCache) Set(networkKey string, res AutoTTLResult) {
	if c == nil || networkKey == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	res.NetworkKey = networkKey
	if res.CalibratedAt.IsZero() {
		res.CalibratedAt = now
	}
	for k, v := range c.entries {
		if now.Sub(v.CalibratedAt) > c.maxAge {
			delete(c.entries, k)
		}
	}
	if len(c.entries) >= c.maxItems {
		oldestKey := ""
		var oldestTime time.Time
		for k, v := range c.entries {
			if k != networkKey && (oldestKey == "" || v.CalibratedAt.Before(oldestTime)) {
				oldestKey, oldestTime = k, v.CalibratedAt
			}
		}
		if oldestKey != "" {
			delete(c.entries, oldestKey)
		}
	}
	c.entries[networkKey] = res
}

// Invalidate drops cached entries for networkKey. When networkKey is empty,
// all cached entries are cleared (e.g. on a global network switch).
func (c *AutoTTLCache) Invalidate(networkKey string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if networkKey == "" {
		clear(c.entries)
		return
	}
	delete(c.entries, networkKey)
}

// LoadOrCalibrate returns a fresh cached TTL for networkKey, or runs
// CalibrateDecoyTTL across 2..10 and stores the result when Found=true.
func (c *AutoTTLCache) LoadOrCalibrate(ctx context.Context, networkKey string, probe TTLProbeFunc) (AutoTTLResult, bool, error) {
	if cached, ok := c.Get(networkKey); ok {
		return cached, true, nil
	}
	res, err := CalibrateDecoyTTL(ctx, probe, MinAutoTTL, MaxAutoTTL)
	res.NetworkKey = networkKey
	if c != nil && c.now != nil {
		res.CalibratedAt = c.now()
	}
	if err == nil && res.Found {
		c.Set(networkKey, res)
	}
	return res, false, err
}

// DefaultAutoTTLCache holds process-wide calibrated decoy TTL values keyed by
// network fingerprint.
var DefaultAutoTTLCache = NewAutoTTLCache(DefaultAutoTTLCacheTTL)

var (
	activeNetworkKeyMu sync.RWMutex
	activeNetworkKey   string
)

// SetActiveNetworkKey records the current network fingerprint so live
// ResolveZeroCopyTTL calls without an explicit NetworkKey cache per network.
func SetActiveNetworkKey(key string) {
	activeNetworkKeyMu.Lock()
	activeNetworkKey = key
	activeNetworkKeyMu.Unlock()
}

// ActiveNetworkKey returns the current process-wide network fingerprint key.
func ActiveNetworkKey() string {
	activeNetworkKeyMu.RLock()
	defer activeNetworkKeyMu.RUnlock()
	return activeNetworkKey
}

// ResolveZeroCopyTTL applies a cached or freshly calibrated TTL to cfg when
// cfg.DecoyTTL is unset (<= 0). When probe is nil, it falls back to the
// platform's default live TTL prober (active on Linux/Android >= 4.19; clean
// no-op on other platforms). Explicit user TTL values are preserved.
func ResolveZeroCopyTTL(ctx context.Context, cfg ZeroCopyConfig, networkKey string, probe TTLProbeFunc) ZeroCopyConfig {
	if cfg.DecoyTTL > 0 {
		return cfg.Normalized()
	}
	if networkKey == "" {
		networkKey = cfg.NetworkKey
	}
	if networkKey == "" {
		networkKey = ActiveNetworkKey()
	}
	if cached, ok := DefaultAutoTTLCache.Get(networkKey); ok && cached.Found {
		cfg.DecoyTTL = cached.TTL
		return cfg.Normalized()
	}
	if probe == nil {
		decoySNI := cfg.DecoySNI
		if decoySNI == "" {
			decoySNI = DefaultDecoySNI
		}
		realSNI := "www.chess.com"
		if decoySNI == "www.chess.com" {
			realSNI = DefaultDecoySNI
		}
		probe = defaultLiveTTLProbe(LiveTTLProbeConfig{
			DecoySNI: decoySNI,
			RealSNI:  realSNI,
		})
	}
	if probe != nil {
		if res, err := CalibrateDecoyTTLBounded(ctx, DefaultAutoTTLBudget, probe); err == nil && res.Found {
			res.NetworkKey = networkKey
			DefaultAutoTTLCache.Set(networkKey, res)
			cfg.DecoyTTL = res.TTL
			return cfg.Normalized()
		}
	}
	return cfg.Normalized()
}
