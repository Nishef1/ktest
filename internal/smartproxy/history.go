package smartproxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"
)

type savedScore struct {
	Wins      int     `json:"wins"`
	Fails     int     `json:"fails"`
	LatencyMS float64 `json:"latency_ms"`
	Kind      string  `json:"kind,omitempty"`
}
type savedDestination struct {
	Winner   string                `json:"winner"`
	Updated  time.Time             `json:"updated"`
	Routes   map[string]savedScore `json:"routes"`
	Kind     string                `json:"kind,omitempty"`
	Credited string                `json:"credited,omitempty"`
	Cuts     int                   `json:"cuts,omitempty"`
}

type savedPrior struct {
	Sites   int            `json:"sites"`
	Wins    map[string]int `json:"wins,omitempty"`
	Losses  map[string]int `json:"losses,omitempty"`
	Updated time.Time      `json:"updated"`
}
type savedHistory struct {
	Version      int                         `json:"version"`
	Key          string                      `json:"key"`
	Destinations map[string]savedDestination `json:"destinations"`
	Priors       map[string]savedPrior       `json:"priors,omitempty"`
	Shapes       []string                    `json:"shapes,omitempty"`
	QUIC         map[string]savedOpener      `json:"quic,omitempty"`
	Whole        map[string]time.Time        `json:"whole,omitempty"`
	Cut          map[string]time.Time        `json:"cut,omitempty"`
	Cutting      time.Time                   `json:"cutting"`
	Warmed       map[string]time.Time        `json:"warmed,omitempty"`
	Edges        []string                    `json:"edges,omitempty"`
}

func recent(saved map[string]time.Time, limit time.Duration) map[string]time.Time {
	now := time.Now()
	out := map[string]time.Time{}
	for key, at := range saved {
		if now.Sub(at) < limit && at.Sub(now) < time.Minute {
			out[key] = at
		}
	}
	return out
}

func unexpired(saved map[string]time.Time, limit time.Duration) map[string]time.Time {
	now := time.Now()
	out := map[string]time.Time{}
	for address, until := range saved {
		if now.Before(until) && until.Sub(now) <= limit && len(out) < cutMax {
			out[address] = until
		}
	}
	return out
}

func historyDestination(host, port string) string {
	sum := sha256.Sum256([]byte(destinationKey(host, port)))
	return hex.EncodeToString(sum[:])
}

var errInvalidHistory = errors.New("invalid route history")

func readHistory(file string) (savedHistory, error) {
	var h savedHistory
	f, err := os.Open(file)
	if err != nil {
		return h, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 || json.Unmarshal(raw, &h) != nil || h.Version != 1 {
		return h, errInvalidHistory
	}
	return h, nil
}

func loadPriors(saved map[string]savedPrior) map[FailureKind]*familyPrior {
	out := map[FailureKind]*familyPrior{}
	for key, sp := range saved {
		kind := kindFromKey(key)
		if !kind.informative() || time.Since(sp.Updated) >= priorTTL || time.Until(sp.Updated) > time.Minute {
			continue
		}
		pr := &familyPrior{sites: sp.Sites, wins: map[string]int{}, losses: map[string]int{}, updated: sp.Updated}
		for f, n := range sp.Wins {
			pr.wins[f] = min(max(n, 0), priorCap)
		}
		for f, n := range sp.Losses {
			pr.losses[f] = min(max(n, 0), priorCap)
		}
		out[kind] = pr
	}
	return out
}

func (p *Proxy) loadHistory() {
	if p.cfg.HistoryFile == "" || p.cfg.HistoryKey == "" {
		return
	}
	h, err := readHistory(p.cfg.HistoryFile)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		if errors.Is(err, errInvalidHistory) {
			p.logf("Invalid route history preserved; live learning continues")
		}
		p.cfg.HistoryFile = ""
		return
	}
	if h.Key == p.cfg.HistoryKey {
		p.saved = h.Destinations
		p.quicWinners = h.QUIC
		p.wholeAddresses = unexpired(h.Whole, goodTTL)
		p.cutAddresses = unexpired(h.Cut, badTTL)
		p.warmed = recent(h.Warmed, badTTL)
		p.edges.clean = cleanEdges(h.Edges)
		if time.Until(h.Cutting) <= cuttingTTL {
			p.cutting = h.Cutting
		}
		p.priors = loadPriors(h.Priors)
		for _, text := range h.Shapes {
			if shape, err := ParseShape(text); err == nil {
				p.learn(shape)
			}
		}
	}
}

func HistorySummary(file, key string) string {
	h, err := readHistory(file)
	if err != nil || h.Key != key {
		return ""
	}
	return summarizePriors(loadPriors(h.Priors))
}

func (p *Proxy) SaveHistory() error {
	if p.cfg.HistoryFile == "" || p.cfg.HistoryKey == "" {
		return nil
	}
	p.mu.Lock()
	h := savedHistory{Version: 1, Key: p.cfg.HistoryKey, Destinations: map[string]savedDestination{}, Priors: map[string]savedPrior{}, Shapes: slices.Clone(p.search.learned)}
	for kind, pr := range p.priors {
		if pr.sites == 0 && len(pr.wins) == 0 && len(pr.losses) == 0 {
			continue
		}
		sp := savedPrior{Sites: pr.sites, Wins: map[string]int{}, Losses: map[string]int{}, Updated: pr.updated}
		if sp.Updated.IsZero() {
			sp.Updated = time.Now()
		}
		for f, n := range pr.wins {
			sp.Wins[f] = n
		}
		for f, n := range pr.losses {
			sp.Losses[f] = n
		}
		h.Priors[kindKeys[kind]] = sp
	}
	for key, s := range p.saved {
		h.Destinations[key] = s
	}
	h.Whole = unexpired(p.wholeAddresses, goodTTL)
	h.Cut = unexpired(p.cutAddresses, badTTL)
	h.Cutting = p.cutting
	h.Warmed = recent(p.warmed, badTTL)
	h.Edges = cleanEdges(p.edges.clean)
	h.QUIC = map[string]savedOpener{}
	for key, known := range p.quicWinners {
		if time.Since(known.Updated) < p.cfg.MemoryTTL && time.Until(known.Updated) <= time.Minute {
			h.QUIC[key] = known
		}
	}
	for key, m := range p.mem {
		s := savedDestination{Winner: m.winner, Updated: m.updated, Routes: map[string]savedScore{},
			Kind: kindKeys[m.kind], Credited: m.credited, Cuts: m.cuts}
		for name, score := range m.routes {
			if !score.rejected {
				s.Routes[name] = savedScore{score.wins, score.fails, score.ewmaMS, kindKeys[score.kind]}
			}
		}
		sum := sha256.Sum256([]byte(key))
		h.Destinations[hex.EncodeToString(sum[:])] = s
	}
	p.mu.Unlock()
	keys := make([]string, 0, len(h.Destinations))
	for key, s := range h.Destinations {
		if time.Since(s.Updated) >= p.cfg.MemoryTTL || time.Until(s.Updated) > time.Minute {
			delete(h.Destinations, key)
			continue
		}
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return h.Destinations[keys[i]].Updated.After(h.Destinations[keys[j]].Updated) })
	for _, key := range keys[min(len(keys), 2048):] {
		delete(h.Destinations, key)
	}
	raw, err := json.Marshal(h)
	if err != nil {
		return err
	}
	if len(raw) > 1<<20 {
		return errors.New("route history exceeds size limit")
	}
	if err = os.MkdirAll(filepath.Dir(p.cfg.HistoryFile), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(p.cfg.HistoryFile), ".routes-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(raw)
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), p.cfg.HistoryFile)
}

func (p *Proxy) MaintainHistory(ctx context.Context, beforeFinal func()) {
	if p.historyChanged == nil {
		return
	}
	var saved uint64
	flush := func() bool {
		p.mu.Lock()
		changed := p.historyUpdates
		p.mu.Unlock()
		if changed == saved {
			return true
		}
		if err := p.SaveHistory(); err != nil {
			p.logf("Route history not saved: %v", err)
			return false
		}
		saved = changed
		return true
	}
	var timer *time.Timer
	var tick <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	schedule := func() {
		if tick != nil {
			return
		}
		if timer == nil {
			timer = time.NewTimer(30 * time.Second)
		} else {
			timer.Reset(30 * time.Second)
		}
		tick = timer.C
	}
	for {
		select {
		case <-ctx.Done():
			beforeFinal()
			flush()
			return
		case <-p.historyChanged:
			schedule()
		case <-tick:
			tick = nil
			if !flush() {
				schedule()
			}
		}
	}
}
