// Package mozilla provides a clean-room Go client for Mozilla's Firefox
// Accounts OAuth PKCE sign-in, Guardian ProxyPass token API, VPN server list,
// and an in-process SOCKS5 -> TLS HTTP CONNECT relay using a Firefox uTLS
// fingerprint. No external native binary is required.
package mozilla

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	BrowserClientID = "a2270f727f45f648"
	BrowserRedirect = "https://accounts.firefox.com/oauth/success/" + BrowserClientID
	OAuthScope      = "profile https://identity.mozilla.com/apps/vpn"

	DefaultAuthURL        = "https://accounts.firefox.com/authorization"
	DefaultOAuthTokenURL  = "https://oauth.accounts.firefox.com/v1/token"
	DefaultOAuthFallback  = "https://api.accounts.firefox.com/v1/oauth/token"
	DefaultGuardianToken  = "https://vpn.mozilla.org/api/v1/fpn/token"
	DefaultGuardianStatus = "https://vpn.mozilla.org/api/v1/fpn/status"
	DefaultGuardianAct    = "https://vpn.mozilla.org/api/v1/fpn/activate"
	DefaultServerListURL  = "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/vpn-serverlist/records"
	DefaultProxyPort      = 2499
	DefaultUserAgent      = "MozillaVPN/2.24.0 (sys:android 14)"
)

// Endpoints holds Mozilla control-plane URLs (overridable in tests).
type Endpoints struct {
	AuthURL        string
	OAuthTokenURL  string
	OAuthFallback  string
	GuardianToken  string
	GuardianStatus string
	GuardianAct    string
	ServerListURL  string
}

// DefaultEndpoints returns Mozilla's production control-plane endpoints.
func DefaultEndpoints() Endpoints {
	return Endpoints{
		AuthURL:        DefaultAuthURL,
		OAuthTokenURL:  DefaultOAuthTokenURL,
		OAuthFallback:  DefaultOAuthFallback,
		GuardianToken:  DefaultGuardianToken,
		GuardianStatus: DefaultGuardianStatus,
		GuardianAct:    DefaultGuardianAct,
		ServerListURL:  DefaultServerListURL,
	}
}

// TokenState persists a signed-in Firefox OAuth session and latest ProxyPass JWT.
type TokenState struct {
	Email          string `json:"email,omitempty"`
	AccessToken    string `json:"access_token,omitempty"`
	RefreshToken   string `json:"refresh_token,omitempty"`
	ExpiresAt      int64  `json:"expires_at,omitempty"`
	ProxyPass      string `json:"proxy_pass,omitempty"`
	ProxyPassExp   int64  `json:"proxy_pass_exp,omitempty"`
	QuotaLimit     int64  `json:"quota_limit,omitempty"`
	QuotaRemaining int64  `json:"quota_remaining,omitempty"`
	QuotaUnlimited bool   `json:"quota_unlimited,omitempty"`
}

// SignedIn reports whether a usable OAuth session is stored.
func (t TokenState) SignedIn() bool {
	return strings.TrimSpace(t.AccessToken) != "" || strings.TrimSpace(t.RefreshToken) != ""
}

// ProxyPassFresh reports whether the cached ProxyPass JWT is still valid.
func (t TokenState) ProxyPassFresh(now time.Time) bool {
	if strings.TrimSpace(t.ProxyPass) == "" {
		return false
	}
	if t.ProxyPassExp <= 0 {
		return true
	}
	return now.Unix()+60 < t.ProxyPassExp
}

// AccessTokenFresh reports whether the OAuth access token is still valid.
func (t TokenState) AccessTokenFresh(now time.Time) bool {
	if strings.TrimSpace(t.AccessToken) == "" {
		return false
	}
	if t.ExpiresAt <= 0 {
		return true
	}
	return now.Unix()+60 < t.ExpiresAt
}

// Store atomically persists TokenState inside an app-private JSON file (0600).
type Store struct {
	mu   sync.Mutex
	path string
}

// NewStore creates a TokenState store at path.
func NewStore(path string) *Store {
	return &Store{path: path}
}

// Load reads TokenState from disk, returning a zero value if absent/corrupt.
func (s *Store) Load() TokenState {
	if s == nil || s.path == "" {
		return TokenState{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return TokenState{}
	}
	var st TokenState
	if json.Unmarshal(raw, &st) != nil {
		return TokenState{}
	}
	return st
}

// Save writes TokenState atomically with mode 0600.
func (s *Store) Save(st TokenState) error {
	if s == nil || s.path == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(st)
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

// Clear removes persisted credentials.
func (s *Store) Clear() error {
	if s == nil || s.path == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	err := os.Remove(s.path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// ExtractJWTExpiry extracts the exp claim from a JWT, compensating for local
// clock skew when iat/nbf is present.
func ExtractJWTExpiry(jwt string, now time.Time) int64 {
	parts := strings.Split(strings.TrimSpace(jwt), ".")
	if len(parts) < 2 {
		return 0
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return 0
	}
	var claims struct {
		Exp int64 `json:"exp"`
		Iat int64 `json:"iat"`
		Nbf int64 `json:"nbf"`
	}
	if json.Unmarshal(raw, &claims) != nil || claims.Exp <= 0 {
		return 0
	}
	start := claims.Nbf
	if start <= 0 {
		start = claims.Iat
	}
	nowSec := now.Unix()
	if start > 0 && claims.Exp > start {
		diff := nowSec - start
		if diff > 60 || diff < -60 {
			return nowSec + (claims.Exp - start)
		}
	}
	return claims.Exp
}
