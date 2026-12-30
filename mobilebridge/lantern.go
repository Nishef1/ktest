package mobilebridge

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"time"

	"github.com/Nishef1/ktest/internal/lantern"
)

// LanternAvailable reports whether a packaged Lantern (Radiance) core binary
// exists in libraryDir (Android nativeLibraryDir or desktop core folder).
func LanternAvailable(libraryDir string) bool {
	return lantern.FindBinary(libraryDir) != ""
}

// LanternCountries returns the selectable Lantern exit countries as JSON.
func LanternCountries() string {
	raw, err := json.Marshal(struct {
		Countries []lantern.Country `json:"countries"`
	}{Countries: lantern.SupportedCountries})
	if err != nil {
		return `{"countries":[]}`
	}
	return string(raw)
}

func launchLanternManaged(ctx context.Context, opts nativeOptions) (*nativeCore, error) {
	bin := lantern.FindBinary(opts.libraryDir)
	if bin == "" {
		return nil, errors.New("Lantern core binary (liblantern.so) is not packaged in this build yet")
	}
	stateRoot := opts.stateDir
	if stateRoot == "" && opts.privateDir != "" {
		stateRoot = filepath.Join(opts.privateDir, "lantern")
	}
	if stateRoot == "" {
		return nil, errors.New("Lantern requires an app-private state directory")
	}
	logBuf := &stageLog{}
	country := lantern.NormalizeCountry(opts.method)
	inst, err := lantern.Start(ctx, lantern.Options{
		Binary:     bin,
		StateDir:   stateRoot,
		Country:    country,
		WaitBudget: 95 * time.Second,
		Log:        logBuf.add,
	})
	if err != nil {
		return nil, err
	}
	methodLabel := "lantern"
	if country != "" {
		methodLabel = "lantern-" + country
	}
	done := make(chan struct{})
	// A chosen country is a preference: the core falls back to another one
	// (--fallback-auto), so the exit is not required to match it.
	nc := &nativeCore{
		address:    inst.Addr,
		method:     methodLabel,
		tlsSummary: "Lantern Radiance core",
		cancel:     inst.Cancel,
		done:       done,
		log:        logBuf,
	}
	go func() {
		<-inst.Done()
		nc.err = inst.Err()
		close(done)
	}()
	return nc, nil
}
