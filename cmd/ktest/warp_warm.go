package main

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/tlsshape"
)

const warmExitLife = 15 * time.Minute

type warmExits struct {
	mu            sync.Mutex
	kept          *warpFound
	network, core string
	timer         *time.Timer
}

func warmIdentity(p aetherProfile) string { return p.ID() + "|" + p.MTU }

func (w *warmExits) keep(found *warpFound, network, core string) {
	if w == nil {
		found.rc.stop()
		return
	}
	w.drop()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.kept, w.network, w.core = found, network, core
	w.timer = time.AfterFunc(warmExitLife, w.drop)
}

func (w *warmExits) release() (*warpFound, string, string) {
	if w == nil {
		return nil, "", ""
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	kept := w.kept
	w.kept = nil
	if w.timer != nil {
		w.timer.Stop()
	}
	return kept, w.network, w.core
}

func (w *warmExits) drop() {
	if kept, _, _ := w.release(); kept != nil {
		kept.rc.stop()
	}
}

func (w *warmExits) take(profiles []aetherProfile, network, core string) *warpFound {
	kept, keptNetwork, keptCore := w.release()
	if kept == nil {
		return nil
	}
	select {
	case <-kept.rc.done:
		return nil
	default:
	}
	at := slices.IndexFunc(profiles, func(p aetherProfile) bool { return warmIdentity(p) == warmIdentity(kept.p) })
	if at < 0 || network != keptNetwork || core != keptCore {
		kept.rc.stop()
		return nil
	}
	return &warpFound{p: profiles[at], port: kept.port, rc: kept.rc}
}

func (m *warpManager) keepsWarm(p aetherProfile) bool {
	return m.o.warm != nil && !m.diagnosis && m.capacity() == 1 && p.ExitNode() == "" && !p.LocalCarrier() &&
		!(m.o.carrierSource != nil && carriesExit(p))
}

func (m *warpManager) retireOnStop(w *warpFound) {
	select {
	case <-w.rc.done:
	default:
		if m.keepsWarm(w.p) {
			m.o.warm.keep(w, m.network, m.core)
			return
		}
	}
	w.rc.stop()
}

func (m *warpManager) adoptWarm(ctx context.Context) []measuredAetherExit {
	if m.diagnosis {
		m.o.warm.drop()
		return nil
	}
	found := m.o.warm.take(m.profs, m.network, m.core)
	if found == nil {
		return nil
	}
	check, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	ip, country, err := probeExitLocation(check, fmt.Sprintf("127.0.0.1:%d", found.port))
	if err != nil {
		found.rc.stop()
		return nil
	}
	history, _ := cachedNetwork(m.network, m.core)
	result, ok := history.Results[tlsshape.HistoryKey(found.p)]
	if !ok {
		result = measurementFor(found.p)
	}
	result.State, result.Failure, result.ExitIP, result.Country = "verified", "", ip, country
	if country == "IR" {
		result.State = "carrier"
	}
	if m.attempted == nil {
		m.attempted = map[string]bool{}
	}
	m.attempted[found.p.ID()] = true
	m.t.Note("Reusing the exit that is already up; no new search")
	return []measuredAetherExit{{found, result}}
}
