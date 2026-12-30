package autoconnect

import (
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/pathdiag"
)

// DefaultClassifierCacheTTL keeps firewall classifications fresh without
// re-probing on every quick reconnect.
const DefaultClassifierCacheTTL = 15 * time.Minute

// ClassifierCache memoizes FirewallProfile per network fingerprint with a
// short TTL.
type ClassifierCache struct {
	mu      sync.Mutex
	maxAge  time.Duration
	now     func() time.Time
	entries map[string]cachedProfile
}

type cachedProfile struct {
	profile pathdiag.FirewallProfile
	at      time.Time
}

// NewClassifierCache creates an in-memory firewall profile cache.
func NewClassifierCache(maxAge time.Duration) *ClassifierCache {
	if maxAge <= 0 {
		maxAge = DefaultClassifierCacheTTL
	}
	return &ClassifierCache{
		maxAge:  maxAge,
		now:     time.Now,
		entries: make(map[string]cachedProfile),
	}
}

// Get returns a fresh cached profile for networkKey.
func (c *ClassifierCache) Get(networkKey string) (pathdiag.FirewallProfile, bool) {
	if c == nil || networkKey == "" {
		return pathdiag.FirewallProfile{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[networkKey]
	if !ok {
		return pathdiag.FirewallProfile{}, false
	}
	if age := c.now().Sub(e.at); age > c.maxAge || age < -time.Minute {
		delete(c.entries, networkKey)
		return pathdiag.FirewallProfile{}, false
	}
	return e.profile, true
}

// Set stores a firewall profile for networkKey.
func (c *ClassifierCache) Set(networkKey string, p pathdiag.FirewallProfile) {
	if c == nil || networkKey == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[networkKey] = cachedProfile{profile: p, at: c.now()}
}
