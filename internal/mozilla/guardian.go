package mozilla

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ProxyPass holds a minted Mozilla Guardian proxy JWT and quota metadata.
type ProxyPass struct {
	Token          string
	ExpiresAt      int64
	QuotaLimit     int64
	QuotaRemaining int64
	QuotaUnlimited bool
}

// ErrQuotaExceeded indicates the free Mozilla VPN monthly quota is exhausted.
var ErrQuotaExceeded = errors.New("mozilla: monthly proxy quota exceeded")

// ErrAuthRejected indicates Guardian rejected the Firefox OAuth access token.
var ErrAuthRejected = errors.New("mozilla: Guardian rejected Firefox OAuth token")

// MintProxyPass requests a ProxyPass JWT from Mozilla Guardian. On an initial
// 401/403 it activates the FPN service once and retries automatically.
func MintProxyPass(ctx context.Context, client *http.Client, ep Endpoints, accessToken string) (ProxyPass, error) {
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	if strings.TrimSpace(accessToken) == "" {
		return ProxyPass{}, ErrAuthRejected
	}
	pass, code, err := requestProxyPass(ctx, client, ep.GuardianToken, accessToken)
	if err == nil {
		return pass, nil
	}
	if code == http.StatusUnauthorized || code == http.StatusForbidden {
		_ = activateFPN(ctx, client, ep.GuardianAct, accessToken)
		pass, _, retryErr := requestProxyPass(ctx, client, ep.GuardianToken, accessToken)
		return pass, retryErr
	}
	return ProxyPass{}, err
}

func requestProxyPass(ctx context.Context, client *http.Client, tokenURL, accessToken string) (ProxyPass, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tokenURL, nil)
	if err != nil {
		return ProxyPass{}, 0, err
	}
	setGuardianHeaders(req, accessToken)
	resp, err := client.Do(req)
	if err != nil {
		return ProxyPass{}, 0, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	unlimited := strings.EqualFold(resp.Header.Get("X-Quota-Unlimited"), "true")
	limit := parseHeaderInt64(resp.Header, "X-Quota-Limit", "Quota-Limit")
	remaining := parseHeaderInt64(resp.Header, "X-Quota-Remaining", "Quota-Remaining")

	if resp.StatusCode == http.StatusPaymentRequired || resp.StatusCode == http.StatusTooManyRequests ||
		(!unlimited && resp.Header.Get("X-Quota-Remaining") != "" && remaining <= 0) {
		return ProxyPass{}, resp.StatusCode, ErrQuotaExceeded
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return ProxyPass{}, resp.StatusCode, ErrAuthRejected
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ProxyPass{}, resp.StatusCode, fmt.Errorf("mozilla Guardian HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		Token          string `json:"token"`
		ExpiresAt      int64  `json:"expires_at"`
		MaxBytes       int64  `json:"max_bytes"`
		QuotaRemaining int64  `json:"quota_remaining"`
	}
	jwt := ""
	if json.Unmarshal(body, &parsed) == nil && strings.TrimSpace(parsed.Token) != "" {
		jwt = strings.TrimSpace(parsed.Token)
		if parsed.MaxBytes > 0 {
			limit = parsed.MaxBytes
		}
		if parsed.QuotaRemaining > 0 {
			remaining = parsed.QuotaRemaining
		}
	} else {
		candidate := strings.TrimSpace(string(body))
		if strings.Count(candidate, ".") == 2 {
			jwt = candidate
		}
	}
	if jwt == "" {
		return ProxyPass{}, resp.StatusCode, errors.New("mozilla Guardian omitted ProxyPass JWT")
	}
	exp := parsed.ExpiresAt
	if exp <= 0 {
		exp = ExtractJWTExpiry(jwt, time.Now())
	}
	return ProxyPass{
		Token:          jwt,
		ExpiresAt:      exp,
		QuotaLimit:     limit,
		QuotaRemaining: remaining,
		QuotaUnlimited: unlimited,
	}, resp.StatusCode, nil
}

func activateFPN(ctx context.Context, client *http.Client, activateURL, accessToken string) error {
	if strings.TrimSpace(activateURL) == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, activateURL, bytes.NewReader([]byte("{}")))
	if err != nil {
		return err
	}
	setGuardianHeaders(req, accessToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	return resp.Body.Close()
}

func setGuardianHeaders(req *http.Request, accessToken string) {
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(accessToken))
	req.Header.Set("User-Agent", DefaultUserAgent)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Cache-Control", "max-age=0")
}

func parseHeaderInt64(h http.Header, keys ...string) int64 {
	for _, k := range keys {
		if raw := strings.TrimSpace(h.Get(k)); raw != "" {
			if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
				return n
			}
		}
	}
	return 0
}
