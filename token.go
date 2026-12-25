package swiish

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const defaultTokenExchangeURL = "https://console.swii.sh/auth/token"

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "[::1]" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func validateTokenURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("invalid token exchange URL %q", raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("insecure http token exchange URL %q is not allowed (https required)", raw)
	default:
		return fmt.Errorf("unsupported token exchange URL scheme %q (https required)", u.Scheme)
	}
}

// TokenProvider dynamically supplies a gateway authentication token (such as a fresh
// swt1. capability token) on each connect and reconnect.
type TokenProvider func(ctx context.Context) (string, error)

// OIDCTokenProvider dynamically supplies a federated OIDC workload JWT (for example
// from Kubernetes, GitHub Actions, AWS, or GCP) that the SDK automatically exchanges
// at POST /auth/token for a short-lived swt1. session token.
type OIDCTokenProvider func(ctx context.Context) (string, error)

type tokenExchangeResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	ExpiresAt   int64  `json:"expires_at"`
	Org         string `json:"org"`
	NetworkID   string `json:"network_id"`
}

// ResolveTokenURL determines the POST /auth/token endpoint URL from explicit config,
// SWIISH_TOKEN_URL / SWIISH_CONSOLE_URL environment variables, or GatewayAddr.
func ResolveTokenURL(tokenURL, gatewayAddr string) string {
	if v := strings.TrimSpace(tokenURL); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("SWIISH_TOKEN_URL")); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("SWIISH_CONSOLE_URL")); v != "" {
		return strings.TrimRight(v, "/") + "/auth/token"
	}
	if gw := strings.TrimSpace(gatewayAddr); gw != "" {
		host := gw
		if h, _, err := net.SplitHostPort(gw); err == nil && h != "" {
			host = h
		}
		lower := strings.ToLower(host)
		if strings.HasPrefix(lower, "edge.") && len(host) > len("edge.") {
			return "https://console." + host[len("edge."):] + "/auth/token"
		}
		if host != "" {
			return "https://" + host + "/auth/token"
		}
	}
	return defaultTokenExchangeURL
}

type exchangingTokenResolver struct {
	tokenURL          string
	org               string
	networkID         string
	appKey            string
	oidcToken         string
	oidcTokenFile     string
	oidcTokenProvider OIDCTokenProvider
	httpClient        *http.Client

	mu           sync.Mutex
	cachedToken  string
	refreshAfter time.Time
}

func newExchangingTokenResolver(cfg Config, rootCAs *x509.CertPool) *exchangingTokenResolver {
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		tlsConf := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			RootCAs:            rootCAs,
			InsecureSkipVerify: cfg.InsecureSkipVerify, // #nosec G402 – explicit caller opt-in only
		}
		httpClient = &http.Client{
			Timeout:   15 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsConf},
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &exchangingTokenResolver{
		tokenURL:          ResolveTokenURL(cfg.TokenURL, cfg.GatewayAddr),
		org:               strings.TrimSpace(cfg.Org),
		networkID:         strings.TrimSpace(cfg.NetworkID),
		appKey:            strings.TrimSpace(cfg.AppKey),
		oidcToken:         strings.TrimSpace(cfg.OIDCToken),
		oidcTokenFile:     strings.TrimSpace(cfg.OIDCTokenFile),
		oidcTokenProvider: cfg.OIDCTokenProvider,
		httpClient:        httpClient,
	}
}

func (r *exchangingTokenResolver) Token(ctx context.Context) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.cachedToken != "" && time.Now().Before(r.refreshAfter) {
		return r.cachedToken, nil
	}

	tok, refreshAfter, err := r.exchange(ctx)
	if err != nil {
		return "", err
	}
	r.cachedToken = tok
	r.refreshAfter = refreshAfter
	return tok, nil
}

func (r *exchangingTokenResolver) Invalidate() {
	r.mu.Lock()
	r.cachedToken = ""
	r.refreshAfter = time.Time{}
	r.mu.Unlock()
}

func (r *exchangingTokenResolver) exchange(ctx context.Context) (string, time.Time, error) {
	if err := validateTokenURL(r.tokenURL); err != nil {
		return "", time.Time{}, err
	}
	payload := map[string]string{}
	if r.appKey != "" {
		payload["grant_type"] = "app_key"
		payload["app_key"] = r.appKey
	} else {
		jwt, err := r.resolveOIDCJWT(ctx)
		if err != nil {
			return "", time.Time{}, err
		}
		payload["grant_type"] = "urn:ietf:params:oauth:grant-type:token-exchange"
		payload["subject_token"] = jwt
	}
	if r.org != "" {
		payload["org"] = r.org
	}
	if r.networkID != "" {
		payload["network_id"] = r.networkID
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return "", time.Time{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.tokenURL, bytes.NewReader(body))
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("swiish token exchange at %s failed: %w", r.tokenURL, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", time.Time{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return "", time.Time{}, fmt.Errorf("swiish token exchange at %s returned HTTP %d: %s", r.tokenURL, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var parsed tokenExchangeResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return "", time.Time{}, fmt.Errorf("decode token exchange response: %w", err)
	}
	if strings.TrimSpace(parsed.AccessToken) == "" {
		return "", time.Time{}, errors.New("token exchange response missing access_token")
	}

	now := time.Now()
	var ttl time.Duration
	if parsed.ExpiresAt > 0 {
		ttl = time.Until(time.Unix(parsed.ExpiresAt, 0))
	} else if parsed.ExpiresIn > 0 {
		ttl = time.Duration(parsed.ExpiresIn) * time.Second
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	// Refresh proactively at 75% of TTL (or at least 30s before expiry when TTL > 1m).
	refreshDelay := ttl * 3 / 4
	if ttl > time.Minute && ttl-refreshDelay < 30*time.Second {
		refreshDelay = ttl - 30*time.Second
	}
	if refreshDelay < time.Second {
		refreshDelay = time.Second
	}
	return strings.TrimSpace(parsed.AccessToken), now.Add(refreshDelay), nil
}

func (r *exchangingTokenResolver) resolveOIDCJWT(ctx context.Context) (string, error) {
	if r.oidcTokenProvider != nil {
		tok, err := r.oidcTokenProvider(ctx)
		if err != nil {
			return "", fmt.Errorf("OIDCTokenProvider failed: %w", err)
		}
		if trimmed := strings.TrimSpace(tok); trimmed != "" {
			return trimmed, nil
		}
		return "", errors.New("OIDCTokenProvider returned empty token")
	}
	if r.oidcTokenFile != "" {
		raw, err := os.ReadFile(r.oidcTokenFile)
		if err != nil {
			return "", fmt.Errorf("read OIDCTokenFile %q: %w", r.oidcTokenFile, err)
		}
		if trimmed := strings.TrimSpace(string(raw)); trimmed != "" {
			return trimmed, nil
		}
		return "", fmt.Errorf("OIDCTokenFile %q is empty", r.oidcTokenFile)
	}
	if r.oidcToken != "" {
		return r.oidcToken, nil
	}
	return "", errors.New("no OIDC workload token configured")
}
