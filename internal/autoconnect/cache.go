package autoconnect

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/pathdiag"
)

const (
	// DefaultWinnerTTL controls how long a proven-healthy recipe stays eligible
	// for fast reconnect on the same network fingerprint.
	DefaultWinnerTTL = 24 * time.Hour
	maxCachedNets    = 32
)

// WinnerEntry stores the last proven-healthy recipe and per-recipe penalties
// for one network fingerprint.
type WinnerEntry struct {
	NetworkKey string                   `json:"network_key"`
	Recipe     CandidateRecipe          `json:"recipe"`
	HasWinner  bool                     `json:"has_winner"`
	Profile    pathdiag.FirewallProfile `json:"profile"`
	VerifiedAt time.Time                `json:"verified_at"`
	Penalties  map[string]int           `json:"penalties,omitempty"`
}

type cacheFile struct {
	Version  int                    `json:"version"`
	Networks map[string]WinnerEntry `json:"networks"`
}

// Store persists winning recipes and stall penalties per network fingerprint.
// An empty path keeps state purely in memory.
type Store struct {
	mu     sync.Mutex
	path   string
	maxAge time.Duration
	now    func() time.Time
	data   cacheFile
	loaded bool
}

// NewStore creates a per-network winner cache backed by path (or memory if empty).
func NewStore(path string) *Store {
	return &Store{
		path:   path,
		maxAge: DefaultWinnerTTL,
		now:    time.Now,
		data:   cacheFile{Version: 1, Networks: map[string]WinnerEntry{}},
	}
}

func (s *Store) loadLocked() {
	if s.loaded {
		return
	}
	s.loaded = true
	if s.path == "" {
		return
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return
	}
	var parsed cacheFile
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed.Version != 1 || parsed.Networks == nil {
		return
	}
	s.data = parsed
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// GetWinner returns a fresh, unpenalized proven-healthy winner for networkKey.
func (s *Store) GetWinner(networkKey string) (WinnerEntry, bool) {
	if s == nil || networkKey == "" {
		return WinnerEntry{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	e, ok := s.data.Networks[networkKey]
	if !ok || !e.HasWinner || e.Recipe.ID == "" {
		return WinnerEntry{}, false
	}
	age := s.now().Sub(e.VerifiedAt)
	if age > s.maxAge || age < -time.Minute {
		return WinnerEntry{}, false
	}
	if e.Penalties[e.Recipe.ID] >= 100 {
		return WinnerEntry{}, false
	}
	return e, true
}

// Penalties returns a copy of stored recipe penalties for networkKey.
func (s *Store) Penalties(networkKey string) map[string]int {
	if s == nil || networkKey == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	src := s.data.Networks[networkKey].Penalties
	if len(src) == 0 {
		return nil
	}
	cp := make(map[string]int, len(src))
	for k, v := range src {
		cp[k] = v
	}
	return cp
}

// RecordWinner saves recipe as the verified healthy winner for networkKey and
// clears its penalty.
func (s *Store) RecordWinner(networkKey string, recipe CandidateRecipe, profile pathdiag.FirewallProfile) error {
	if s == nil || networkKey == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	e := s.data.Networks[networkKey]
	e.NetworkKey = networkKey
	e.Recipe = recipe
	e.HasWinner = true
	e.Profile = profile
	e.VerifiedAt = s.now()
	if e.Penalties != nil {
		delete(e.Penalties, recipe.ID)
	}
	s.data.Networks[networkKey] = e
	s.pruneLocked(networkKey)
	return s.saveLocked()
}

// RecordPenalty adds delta to recipeID's penalty for networkKey (e.g. +100 on
// upload stall, +25 on generic failure).
func (s *Store) RecordPenalty(networkKey, recipeID string, delta int) error {
	if s == nil || networkKey == "" || recipeID == "" || delta <= 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	e := s.data.Networks[networkKey]
	e.NetworkKey = networkKey
	if e.Penalties == nil {
		e.Penalties = map[string]int{}
	}
	e.Penalties[recipeID] += delta
	if e.Recipe.ID == recipeID && e.Penalties[recipeID] >= 100 {
		e.HasWinner = false
	}
	s.data.Networks[networkKey] = e
	return s.saveLocked()
}

// Clear drops cached state for networkKey (or all networks if empty).
func (s *Store) Clear(networkKey string) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	if networkKey == "" {
		clear(s.data.Networks)
	} else {
		delete(s.data.Networks, networkKey)
	}
	return s.saveLocked()
}

func (s *Store) pruneLocked(keep string) {
	now := s.now()
	for k, v := range s.data.Networks {
		if k != keep && now.Sub(v.VerifiedAt) > s.maxAge {
			delete(s.data.Networks, k)
		}
	}
	for len(s.data.Networks) > maxCachedNets {
		oldest := ""
		var at time.Time
		for k, v := range s.data.Networks {
			if k != keep && (oldest == "" || v.VerifiedAt.Before(at)) {
				oldest, at = k, v.VerifiedAt
			}
		}
		if oldest == "" {
			break
		}
		delete(s.data.Networks, oldest)
	}
}

// ErrNoHealthyCandidate is returned when every candidate failed or stalled.
var ErrNoHealthyCandidate = errors.New("autoconnect: no healthy anti-censorship candidate succeeded")
