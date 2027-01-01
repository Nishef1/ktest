package mozilla

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SignInChallenge represents one pending Firefox Accounts browser PKCE login.
type SignInChallenge struct {
	URL      string `json:"url"`
	State    string `json:"state"`
	Verifier string `json:"verifier"`
}

// NewBrowserSignIn generates a fresh PKCE S256 login challenge URL for Firefox Accounts.
func NewBrowserSignIn(ep Endpoints) (SignInChallenge, error) {
	if ep.AuthURL == "" {
		ep.AuthURL = DefaultAuthURL
	}
	var vBytes [32]byte
	if _, err := rand.Read(vBytes[:]); err != nil {
		return SignInChallenge{}, err
	}
	verifier := base64.RawURLEncoding.EncodeToString(vBytes[:])
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	var sBytes [16]byte
	if _, err := rand.Read(sBytes[:]); err != nil {
		return SignInChallenge{}, err
	}
	state := hex.EncodeToString(sBytes[:])

	u, err := url.Parse(ep.AuthURL)
	if err != nil {
		return SignInChallenge{}, err
	}
	q := u.Query()
	q.Set("client_id", BrowserClientID)
	q.Set("redirect_uri", BrowserRedirect)
	q.Set("scope", OAuthScope)
	q.Set("response_type", "code")
	q.Set("access_type", "offline")
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("action", "email")
	u.RawQuery = q.Encode()

	return SignInChallenge{
		URL:      u.String(),
		State:    state,
		Verifier: verifier,
	}, nil
}

// ExtractCodeFromCallback accepts either a full Firefox OAuth success URL or a
// bare authorization code, validating state when a URL is supplied.
func ExtractCodeFromCallback(rawInput, expectedState string) (string, error) {
	trimmed := strings.TrimSpace(rawInput)
	if trimmed == "" {
		return "", errors.New("authorization code or redirect URL is empty")
	}
	if !strings.Contains(trimmed, "://") && !strings.Contains(trimmed, "code=") {
		return trimmed, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid callback URL: %w", err)
	}
	q := u.Query()
	if errMsg := q.Get("error"); errMsg != "" {
		return "", fmt.Errorf("Firefox sign-in rejected: %s", errMsg)
	}
	if expectedState != "" {
		gotState := q.Get("state")
		if gotState == "" || !strings.EqualFold(gotState, expectedState) {
			return "", errors.New("OAuth state mismatch; restart sign-in")
		}
	}
	code := strings.TrimSpace(q.Get("code"))
	if code == "" {
		return "", errors.New("callback URL does not contain an authorization code")
	}
	return code, nil
}

// ExchangeCode trades an authorization code + PKCE verifier for OAuth tokens.
func ExchangeCode(ctx context.Context, client *http.Client, ep Endpoints, code, verifier string) (TokenState, error) {
	body := map[string]string{
		"grant_type":    "authorization_code",
		"client_id":     BrowserClientID,
		"code":          strings.TrimSpace(code),
		"code_verifier": strings.TrimSpace(verifier),
		"redirect_uri":  BrowserRedirect,
	}
	return postToken(ctx, client, ep, body)
}

// Refresh exchanges a refresh_token for a fresh access_token.
func Refresh(ctx context.Context, client *http.Client, ep Endpoints, refreshToken string) (TokenState, error) {
	body := map[string]string{
		"grant_type":    "refresh_token",
		"client_id":     BrowserClientID,
		"refresh_token": strings.TrimSpace(refreshToken),
		"scope":         OAuthScope,
	}
	st, err := postToken(ctx, client, ep, body)
	if err != nil {
		return TokenState{}, err
	}
	if st.RefreshToken == "" {
		st.RefreshToken = strings.TrimSpace(refreshToken)
	}
	return st, nil
}

func postToken(ctx context.Context, client *http.Client, ep Endpoints, payload map[string]string) (TokenState, error) {
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	urls := []string{ep.OAuthTokenURL, ep.OAuthFallback}
	raw, err := json.Marshal(payload)
	if err != nil {
		return TokenState{}, err
	}
	var lastErr error
	for _, target := range urls {
		if strings.TrimSpace(target) == "" {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(raw))
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", DefaultUserAgent)

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		_ = resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("Firefox OAuth HTTP %d%s", resp.StatusCode, oauthReason(data))
			if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized {
				break
			}
			continue
		}
		var parsed struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
			ExpiresIn    int64  `json:"expires_in"`
			Email        string `json:"email"`
		}
		if err := json.Unmarshal(data, &parsed); err != nil {
			lastErr = err
			continue
		}
		if strings.TrimSpace(parsed.AccessToken) == "" {
			lastErr = errors.New("Firefox OAuth response omitted access_token")
			continue
		}
		exp := int64(0)
		if parsed.ExpiresIn > 0 {
			exp = time.Now().Unix() + parsed.ExpiresIn
		}
		return TokenState{
			Email:        strings.TrimSpace(parsed.Email),
			AccessToken:  strings.TrimSpace(parsed.AccessToken),
			RefreshToken: strings.TrimSpace(parsed.RefreshToken),
			ExpiresAt:    exp,
		}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no Firefox OAuth endpoint configured")
	}
	return TokenState{}, lastErr
}

func oauthReason(body []byte) string {
	var reply struct {
		Errno   int    `json:"errno"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &reply) != nil || reply.Message == "" {
		return ""
	}
	if reply.Errno == 105 || reply.Errno == 172 {
		return ": this sign-in code was already used or has expired. Start the sign-in again"
	}
	return fmt.Sprintf(": %.120s (%d)", reply.Message, reply.Errno)
}
