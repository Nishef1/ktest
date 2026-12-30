package autoconnect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	// PenaltyTTL lets a profile that once stalled be tried again later: ISP
	// throttling changes from day to day.
	PenaltyTTL    = 24 * time.Hour
	maxCachedNets = 32
)

type penalty struct {
	Score int       `json:"score"`
	At    time.Time `json:"at"`
}

type penaltyFile struct {
	Version  int                           `json:"version"`
	Networks map[string]map[string]penalty `json:"networks"`
}

// Store persists stall penalties per network fingerprint. An empty path keeps
// state purely in memory.
type Store struct {
	mu     sync.Mutex
	path   string
	now    func() time.Time
	data   penaltyFile
	loaded bool
}

const penaltyFileVersion = 2

// NewStore creates a penalty store backed by path (or memory if empty).
func NewStore(path string) *Store {
	return &Store{
		path: path,
		now:  time.Now,
		data: penaltyFile{Version: penaltyFileVersion, Networks: map[string]map[string]penalty{}},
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
	var parsed penaltyFile
	if json.Unmarshal(raw, &parsed) != nil || parsed.Version != penaltyFileVersion || parsed.Networks == nil {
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
	raw, err := json.Marshal(s.data)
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

// Penalties returns the unexpired penalties for networkKey.
func (s *Store) Penalties(networkKey string) map[string]int {
	if s == nil || networkKey == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	out := map[string]int{}
	for id, p := range s.data.Networks[networkKey] {
		if s.now().Sub(p.At) <= PenaltyTTL {
			out[id] = p.Score
		}
	}
	return out
}

// RecordPenalty adds delta to id's penalty for networkKey.
func (s *Store) RecordPenalty(networkKey, id string, delta int) error {
	if s == nil || networkKey == "" || id == "" || delta <= 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	entries := s.data.Networks[networkKey]
	if entries == nil {
		entries = map[string]penalty{}
		s.data.Networks[networkKey] = entries
	}
	p := entries[id]
	if s.now().Sub(p.At) > PenaltyTTL {
		p.Score = 0
	}
	entries[id] = penalty{Score: p.Score + delta, At: s.now()}
	s.pruneLocked(networkKey)
	return s.saveLocked()
}

// Forgive drops id's penalty after it proved healthy on networkKey.
func (s *Store) Forgive(networkKey, id string) error {
	if s == nil || networkKey == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadLocked()
	if _, ok := s.data.Networks[networkKey][id]; !ok {
		return nil
	}
	delete(s.data.Networks[networkKey], id)
	if len(s.data.Networks[networkKey]) == 0 {
		delete(s.data.Networks, networkKey)
	}
	return s.saveLocked()
}

func (s *Store) pruneLocked(keep string) {
	newest := func(entries map[string]penalty) (at time.Time) {
		for _, p := range entries {
			if p.At.After(at) {
				at = p.At
			}
		}
		return at
	}
	for len(s.data.Networks) > maxCachedNets {
		oldest := ""
		var at time.Time
		for key, entries := range s.data.Networks {
			if t := newest(entries); key != keep && (oldest == "" || t.Before(at)) {
				oldest, at = key, t
			}
		}
		delete(s.data.Networks, oldest)
	}
}
