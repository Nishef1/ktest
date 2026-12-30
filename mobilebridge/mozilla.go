package mobilebridge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Nishef1/ktest/internal/mozilla"
	"github.com/Nishef1/ktest/internal/sockswire"
)

var (
	mozPendingMu sync.Mutex
	mozPending   mozilla.SignInChallenge
)

func mozStore(privateDir string) *mozilla.Store {
	if privateDir == "" {
		return mozilla.NewStore("")
	}
	return mozilla.NewStore(filepath.Join(privateDir, "mozilla-state.json"))
}

func mozServerCachePath(privateDir string) string {
	if privateDir == "" {
		return ""
	}
	return filepath.Join(privateDir, "mozilla-serverlist.json")
}

// MozillaStatus returns the current Firefox/Mozilla VPN sign-in and quota state as JSON.
func MozillaStatus(privateDir string) string {
	st := mozStore(privateDir).Load()
	countries := mozilla.LoadCachedServerList(mozServerCachePath(privateDir))
	raw, err := json.Marshal(struct {
		SignedIn        bool   `json:"signed_in"`
		Email           string `json:"email,omitempty"`
		ProxyPassReady  bool   `json:"proxy_pass_ready"`
		QuotaLimit      int64  `json:"quota_limit,omitempty"`
		QuotaRemaining  int64  `json:"quota_remaining,omitempty"`
		QuotaUnlimited  bool   `json:"quota_unlimited,omitempty"`
		CachedCountries int    `json:"cached_countries"`
	}{
		SignedIn:        st.SignedIn(),
		Email:           st.Email,
		ProxyPassReady:  st.ProxyPassFresh(time.Now()),
		QuotaLimit:      st.QuotaLimit,
		QuotaRemaining:  st.QuotaRemaining,
		QuotaUnlimited:  st.QuotaUnlimited,
		CachedCountries: len(countries),
	})
	if err != nil {
		return `{"signed_in":false}`
	}
	return string(raw)
}

// MozillaStartSignIn creates a fresh PKCE S256 Firefox Accounts login URL.
func MozillaStartSignIn() (string, error) {
	ch, err := mozilla.NewBrowserSignIn(mozilla.DefaultEndpoints())
	if err != nil {
		return "", err
	}
	mozPendingMu.Lock()
	mozPending = ch
	mozPendingMu.Unlock()
	raw, err := json.Marshal(struct {
		URL   string `json:"url"`
		State string `json:"state"`
	}{URL: ch.URL, State: ch.State})
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// MozillaFinishSignIn validates callbackOrCode against the pending PKCE
// challenge, exchanges OAuth tokens, mints a Guardian ProxyPass JWT, and saves state.
func MozillaFinishSignIn(privateDir, callbackOrCode string) (string, error) {
	if !realPrivateDirectory(privateDir) {
		return "", errors.New("Mozilla sign-in requires an app-private directory")
	}
	mozPendingMu.Lock()
	ch := mozPending
	mozPendingMu.Unlock()
	if ch.Verifier == "" {
		return "", errors.New("start Firefox sign-in before submitting the callback URL")
	}
	code, err := mozilla.ExtractCodeFromCallback(callbackOrCode, ch.State)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 20 * time.Second}
	ep := mozilla.DefaultEndpoints()

	st, err := mozilla.ExchangeCode(ctx, client, ep, code, ch.Verifier)
	if err != nil {
		return "", err
	}
	pass, perr := mozilla.MintProxyPass(ctx, client, ep, st.AccessToken)
	if perr == nil {
		st.ProxyPass = pass.Token
		st.ProxyPassExp = pass.ExpiresAt
		st.QuotaLimit = pass.QuotaLimit
		st.QuotaRemaining = pass.QuotaRemaining
		st.QuotaUnlimited = pass.QuotaUnlimited
	}
	if err := mozStore(privateDir).Save(st); err != nil {
		return "", err
	}
	mozPendingMu.Lock()
	mozPending = mozilla.SignInChallenge{}
	mozPendingMu.Unlock()
	// Best-effort warm server list cache.
	_, _ = mozilla.FetchServerList(ctx, client, ep, mozServerCachePath(privateDir))
	return MozillaStatus(privateDir), nil
}

// MozillaSignOut clears saved Mozilla credentials and server cache.
func MozillaSignOut(privateDir string) error {
	return mozStore(privateDir).Clear()
}

// MozillaCountries returns cached Mozilla exit countries as JSON.
func MozillaCountries(privateDir string) string {
	list := mozilla.LoadCachedServerList(mozServerCachePath(privateDir))
	type item struct {
		Code string `json:"code"`
		Name string `json:"name"`
	}
	out := make([]item, 0, len(list))
	for _, c := range list {
		out = append(out, item{Code: strings.ToUpper(c.Code), Name: c.Name})
	}
	raw, err := json.Marshal(struct {
		Countries []item `json:"countries"`
	}{Countries: out})
	if err != nil {
		return `{"countries":[]}`
	}
	return string(raw)
}

// MozillaRefreshServers fetches and caches the latest Mozilla VPN server list.
func MozillaRefreshServers(privateDir string) (string, error) {
	if !realPrivateDirectory(privateDir) {
		return "", errors.New("Mozilla server refresh requires an app-private directory")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := mozilla.FetchServerList(ctx, &http.Client{Timeout: 18 * time.Second}, mozilla.DefaultEndpoints(), mozServerCachePath(privateDir)); err != nil {
		return "", err
	}
	return MozillaCountries(privateDir), nil
}

func refreshMozillaProxyPass(ctx context.Context, privateDir string) (mozilla.TokenState, string, error) {
	store := mozStore(privateDir)
	st := store.Load()
	if !st.SignedIn() {
		return st, "", errors.New("Mozilla requires signing in with a free Firefox account first")
	}
	client := &http.Client{Timeout: 20 * time.Second}
	ep := mozilla.DefaultEndpoints()
	if !st.AccessTokenFresh(time.Now()) {
		if strings.TrimSpace(st.RefreshToken) == "" {
			return st, "", errors.New("Firefox session expired; please sign in again")
		}
		refreshed, err := mozilla.Refresh(ctx, client, ep, st.RefreshToken)
		if err != nil {
			return st, "", fmt.Errorf("Firefox session could not be refreshed (sign out and sign in again if this persists): %w", err)
		}
		st.AccessToken = refreshed.AccessToken
		st.RefreshToken = refreshed.RefreshToken
		st.ExpiresAt = refreshed.ExpiresAt
		if refreshed.Email != "" {
			st.Email = refreshed.Email
		}
		_ = store.Save(st)
	}
	pass, err := mozilla.MintProxyPass(ctx, client, ep, st.AccessToken)
	if err != nil {
		return st, "", err
	}
	st.ProxyPass = pass.Token
	st.ProxyPassExp = pass.ExpiresAt
	st.QuotaLimit = pass.QuotaLimit
	st.QuotaRemaining = pass.QuotaRemaining
	st.QuotaUnlimited = pass.QuotaUnlimited
	_ = store.Save(st)
	return st, pass.Token, nil
}

func launchMozillaManaged(ctx context.Context, opts nativeOptions) (*nativeCore, error) {
	if opts.privateDir == "" {
		return nil, errors.New("Mozilla requires an app-private directory")
	}
	logBuf := &stageLog{}
	store := mozStore(opts.privateDir)
	st := store.Load()
	if !st.SignedIn() {
		return nil, errors.New("Sign in with your free Firefox account first to use Mozilla mode")
	}
	jwt := st.ProxyPass
	if !st.ProxyPassFresh(time.Now()) {
		logBuf.add("mozilla: minting fresh ProxyPass JWT")
		var err error
		st, jwt, err = refreshMozillaProxyPass(ctx, opts.privateDir)
		if err != nil {
			return nil, err
		}
	}
	cachePath := mozServerCachePath(opts.privateDir)
	countries := mozilla.LoadCachedServerList(cachePath)
	if len(countries) == 0 {
		logBuf.add("mozilla: fetching server list")
		var err error
		countries, err = mozilla.FetchServerList(ctx, &http.Client{Timeout: 18 * time.Second}, mozilla.DefaultEndpoints(), cachePath)
		if err != nil {
			return nil, err
		}
	}
	wantCountry := strings.ToUpper(strings.TrimSpace(opts.method))
	if wantCountry == "AUTO" {
		wantCountry = ""
	}
	cand, rtt, err := mozilla.PickBestCandidate(ctx, countries, wantCountry)
	if err != nil {
		return nil, err
	}
	logBuf.add("mozilla: selected " + cand.CityName + " (" + strings.ToUpper(cand.CountryCode) + ") " + rtt.String())

	var dialCtx func(context.Context, string, string) (net.Conn, error)
	usesCarrier := false
	if opts.carrier != "" {
		carrierAddr := opts.carrier
		dialCtx = func(dctx context.Context, _, addr string) (net.Conn, error) {
			h, p, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return sockswire.Dial(dctx, carrierAddr, h, p, 8*time.Second)
		}
		usesCarrier = true
		logBuf.add("mozilla: dialing edge through local Fast anti-DPI carrier")
	}
	// ctx only bounds startup. The relay lives until nativeCore.cancel runs.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	relay, err := mozilla.StartRelay(context.Background(), mozilla.RelayOptions{
		Candidate:   cand,
		ProxyPass:   jwt,
		UseUTLS:     true,
		DialContext: dialCtx,
		OnAuthRefresh: func(rctx context.Context) (string, error) {
			_, fresh, err := refreshMozillaProxyPass(rctx, opts.privateDir)
			return fresh, err
		},
	})
	if err != nil {
		return nil, err
	}

	done := make(chan struct{})
	nc := &nativeCore{
		address:             relay.Addr,
		method:              "mozilla-" + strings.ToUpper(cand.CountryCode),
		requestedCountry:    wantCountry,
		tlsSummary:          "Mozilla HTTPS CONNECT · uTLS Firefox",
		cancel:              relay.Cancel,
		done:                done,
		log:                 logBuf,
		usesExternalCarrier: usesCarrier,
	}
	go func() {
		<-relay.Done()
		close(done)
	}()
	return nc, nil
}
