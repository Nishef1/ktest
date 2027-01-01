package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const triedLifetime = 12 * time.Hour

type triedRoutes map[string]map[string]time.Time

type triedMemory struct {
	mu      sync.Mutex
	path    string
	network string
	until   triedRoutes
}

func loadTriedMemory(path, network string) *triedMemory {
	m := &triedMemory{path: path, network: network, until: triedRoutes{}}
	if data, err := os.ReadFile(path); err == nil {
		if json.Unmarshal(data, &m.until) != nil || m.until == nil {
			m.until = triedRoutes{}
		}
	}
	return m
}

func (m *triedMemory) failed(target, carrier string) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return time.Now().Before(m.until[m.network+" "+target][carrier])
}

func (m *triedMemory) add(target, carrier string) {
	if m == nil || m.network == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	key := m.network + " " + target
	if m.until[key] == nil {
		m.until[key] = map[string]time.Time{}
	}
	m.until[key][carrier] = time.Now().Add(triedLifetime)
}

func (m *triedMemory) save() error {
	if m == nil || m.path == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for target, carriers := range m.until {
		for carrier, until := range carriers {
			if now.After(until) {
				delete(carriers, carrier)
			}
		}
		if len(carriers) == 0 {
			delete(m.until, target)
		}
	}
	data, err := json.Marshal(m.until)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(m.path, data, 0o600)
}
