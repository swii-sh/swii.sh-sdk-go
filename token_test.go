package swiish

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestResolveTokenURL(t *testing.T) {
	t.Setenv("SWIISH_TOKEN_URL", "")
	t.Setenv("SWIISH_CONSOLE_URL", "")

	if got := ResolveTokenURL("", "edge.swii.sh:5858"); got != "https://console.swii.sh/auth/token" {
		t.Fatalf("expected https://console.swii.sh/auth/token, got %q", got)
	}
	if got := ResolveTokenURL("", "edge.example.com:5858"); got != "https://console.example.com/auth/token" {
		t.Fatalf("expected https://console.example.com/auth/token, got %q", got)
	}
	if got := ResolveTokenURL("https://custom.local/token", "edge.swii.sh:5858"); got != "https://custom.local/token" {
		t.Fatalf("expected explicit token URL, got %q", got)
	}
}

func TestExchangingTokenResolverAppKeyCacheAndInvalidate(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if body["grant_type"] != "app_key" || body["app_key"] != "swk1.test" {
			http.Error(w, "bad grant", http.StatusBadRequest)
			return
		}
		tok := "swt1.first"
		if n > 1 {
			tok = "swt1.second"
		}
		_ = json.NewEncoder(w).Encode(tokenExchangeResponse{
			AccessToken: tok,
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			ExpiresAt:   time.Now().Add(time.Hour).Unix(),
		})
	}))
	defer srv.Close()

	resolver := newExchangingTokenResolver(Config{
		AppKey:     "swk1.test",
		Org:        "acme",
		TokenURL:   srv.URL,
		HTTPClient: srv.Client(),
	}, nil)

	tok1, err := resolver.Token(context.Background())
	if err != nil {
		t.Fatalf("first exchange failed: %v", err)
	}
	if tok1 != "swt1.first" {
		t.Fatalf("expected swt1.first, got %q", tok1)
	}

	// Second call hits cache.
	tokCached, err := resolver.Token(context.Background())
	if err != nil || tokCached != "swt1.first" || calls.Load() != 1 {
		t.Fatalf("expected cached token on 1 call, got tok=%q calls=%d err=%v", tokCached, calls.Load(), err)
	}

	// After Invalidate(), next call exchanges fresh token.
	resolver.Invalidate()
	tok2, err := resolver.Token(context.Background())
	if err != nil || tok2 != "swt1.second" || calls.Load() != 2 {
		t.Fatalf("expected refreshed token on 2 calls, got tok=%q calls=%d err=%v", tok2, calls.Load(), err)
	}
}

func TestExchangingTokenResolverOIDCFileRotation(t *testing.T) {
	dir := t.TempDir()
	jwtPath := filepath.Join(dir, "sa-token")
	if err := os.WriteFile(jwtPath, []byte("jwt.v1.sig\n"), 0o600); err != nil {
		t.Fatalf("write jwt: %v", err)
	}

	var seenJWT string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if body["grant_type"] != "urn:ietf:params:oauth:grant-type:token-exchange" || body["org"] != "acme" {
			http.Error(w, "bad grant", http.StatusBadRequest)
			return
		}
		seenJWT = body["subject_token"]
		_ = json.NewEncoder(w).Encode(tokenExchangeResponse{
			AccessToken: "swt1.for-" + seenJWT,
			TokenType:   "Bearer",
			ExpiresIn:   3600,
			ExpiresAt:   time.Now().Add(time.Hour).Unix(),
		})
	}))
	defer srv.Close()

	resolver := newExchangingTokenResolver(Config{
		Org:           "acme",
		OIDCTokenFile: jwtPath,
		TokenURL:      srv.URL,
		HTTPClient:    srv.Client(),
	}, nil)

	tok1, err := resolver.Token(context.Background())
	if err != nil || tok1 != "swt1.for-jwt.v1.sig" {
		t.Fatalf("unexpected tok1=%q err=%v", tok1, err)
	}

	// Simulate Kubernetes rotating the projected ServiceAccount token on disk.
	if err := os.WriteFile(jwtPath, []byte("jwt.v2.sig"), 0o600); err != nil {
		t.Fatalf("rotate jwt: %v", err)
	}
	resolver.Invalidate()

	tok2, err := resolver.Token(context.Background())
	if err != nil || tok2 != "swt1.for-jwt.v2.sig" {
		t.Fatalf("unexpected rotated tok2=%q err=%v", tok2, err)
	}
}

func TestApplyEnvDefaultsPromotesSWK1InAuthToken(t *testing.T) {
	t.Setenv("SWIISH_AUTH_TOKEN", "swk1.secret")
	t.Setenv("SWIISH_APP_KEY", "")
	cfg := applyEnvDefaults(Config{})
	if cfg.AppKey != "swk1.secret" || cfg.AuthToken != "" {
		t.Fatalf("expected swk1. promoted to AppKey, got AppKey=%q AuthToken=%q", cfg.AppKey, cfg.AuthToken)
	}
}
