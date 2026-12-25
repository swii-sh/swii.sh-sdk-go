package swiish

import (
	"bytes"
	"context"
	"crypto/rand"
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

const (
	// DefaultAuthPoleURL is the default hosted Auth Pole service endpoint.
	DefaultAuthPoleURL = "https://authpole.swii.sh"
	// DefaultAuthPoleOrganization is the default Auth Pole tenant/organization ID.
	DefaultAuthPoleOrganization = "default"
)

var defaultAuthPoleScopes = []string{"openid", "profile", "email"}

// AuthPoleConfig describes how a swiish portal integrates with Auth Pole.
type AuthPoleConfig struct {
	URL          string   `json:"url,omitempty" yaml:"url,omitempty"`
	Organization string   `json:"organization,omitempty" yaml:"organization,omitempty"`
	AccessToken  string   `json:"access_token,omitempty" yaml:"access_token,omitempty"`
	AdminToken   string   `json:"admin_token,omitempty" yaml:"admin_token,omitempty"`
	ClientID     string   `json:"client_id,omitempty" yaml:"client_id,omitempty"`
	ClientSecret string   `json:"client_secret,omitempty" yaml:"client_secret,omitempty"`
	IDP          string   `json:"idp,omitempty" yaml:"idp,omitempty"`
	AllowedIDPs  []string `json:"allowed_idps,omitempty" yaml:"allowed_idps,omitempty"`
	Scopes       []string `json:"scopes,omitempty" yaml:"scopes,omitempty"`
	RedirectURL  string   `json:"redirect_url,omitempty" yaml:"redirect_url,omitempty"`
}

// AuthPoleIssuerURL returns the tenant-scoped OIDC issuer URL for an Auth Pole server.
func AuthPoleIssuerURL(baseURL, org string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = DefaultAuthPoleURL
	}
	if strings.TrimSpace(org) == "" {
		org = DefaultAuthPoleOrganization
	}
	return fmt.Sprintf("%s/organizations/%s", base, url.PathEscape(org))
}

// DefaultPortalRedirectURIs returns standard HTTPS callback URIs for a portal host.
// HTTP is included only for loopback development hosts.
func DefaultPortalRedirectURIs(portalHost string) []string {
	host := strings.TrimSpace(portalHost)
	if host == "" {
		return nil
	}
	uris := []string{
		fmt.Sprintf("https://%s/_swiish/callback", host),
	}
	hostname := strings.ToLower(host)
	if idx := strings.LastIndexByte(hostname, ':'); idx >= 0 && !strings.HasPrefix(hostname, "[") {
		hostname = hostname[:idx]
	} else if strings.HasPrefix(hostname, "[") {
		if end := strings.IndexByte(hostname, ']'); end > 0 {
			hostname = hostname[1:end]
		}
	}
	if hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1" {
		uris = append(uris, fmt.Sprintf("http://%s/_swiish/callback", host))
	}
	return uris
}

type authPoleApplication struct {
	ID             string   `json:"id"`
	OrganizationID string   `json:"organization_id"`
	Name           string   `json:"name"`
	ClientID       string   `json:"client_id"`
	ClientSecret   string   `json:"client_secret"`
	RedirectURIs   []string `json:"redirect_uris"`
	AllowedIDPs    []string `json:"allowed_idps,omitempty"`
	Scopes         []string `json:"scopes,omitempty"`
	Public         bool     `json:"public"`
	Version        string   `json:"version,omitempty"`
}

type authPoleProvisionRequest struct {
	Organization string
	PortalName   string
	ClientID     string
	ClientSecret string
	RedirectURIs []string
	RedirectURL  string
	IDP          string
	AllowedIDPs  []string
	Scopes       []string
}

type authPoleProvisionedApp struct {
	Issuer         string
	OrganizationID string
	AppID          string
	ClientID       string
	ClientSecret   string
	RedirectURIs   []string
	RedirectURL    string
	AllowedIDPs    []string
	Scopes         []string
	IDP            string
}

func (p *authPoleProvisionedApp) toOIDCConfig() *OIDCConfig {
	if p == nil {
		return nil
	}
	scopes := p.Scopes
	if len(scopes) == 0 {
		scopes = append([]string(nil), defaultAuthPoleScopes...)
	}
	return &OIDCConfig{
		Issuer:       p.Issuer,
		ClientID:     p.ClientID,
		ClientSecret: p.ClientSecret,
		Scopes:       scopes,
		RedirectURL:  p.RedirectURL,
		IDP:          p.IDP,
	}
}

type authPoleClient struct {
	baseURL    string
	adminToken string
	httpClient *http.Client
}

func newAuthPoleClient(baseURL, adminToken string, httpClient *http.Client) *authPoleClient {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = DefaultAuthPoleURL
	}
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) > 0 && !sameOrigin(via[0].URL, req.URL) {
					req.Header.Del("Authorization")
					req.Header.Del("X-Admin-Token")
				}
				if len(via) >= 10 {
					return errors.New("stopped after 10 redirects")
				}
				return nil
			},
		}
	}
	return &authPoleClient{
		baseURL:    base,
		adminToken: strings.TrimSpace(adminToken),
		httpClient: httpClient,
	}
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func isLoopbackHostname(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func (c *authPoleClient) endpointURL(path string) (string, error) {
	u, err := url.Parse(c.baseURL)
	if err != nil || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("authpole: invalid base URL %q", c.baseURL)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHostname(u.Hostname())) {
		return "", fmt.Errorf("authpole: base URL %q must use https", c.baseURL)
	}
	clean := url.URL{
		Scheme: u.Scheme,
		Host:   u.Host,
		Path:   strings.TrimRight(u.Path, "/") + path,
	}
	return clean.String(), nil
}

// ResolveOIDC resolves an AuthPoleConfig into an *OIDCConfig. If ClientID is set,
// it builds the OIDC config directly; otherwise it auto-provisions an application
// in Auth Pole using AccessToken or AdminToken.
func (c *AuthPoleConfig) ResolveOIDC(ctx context.Context, portalName string, defaultRedirectURIs []string, httpClient *http.Client) (*OIDCConfig, error) {
	if c == nil {
		return nil, nil
	}

	baseURL := strings.TrimRight(strings.TrimSpace(c.URL), "/")
	if baseURL == "" {
		baseURL = DefaultAuthPoleURL
	}
	org := strings.TrimSpace(c.Organization)
	if org == "" {
		org = DefaultAuthPoleOrganization
	}
	scopes := c.Scopes
	if len(scopes) == 0 {
		scopes = append([]string(nil), defaultAuthPoleScopes...)
	}

	if strings.TrimSpace(c.ClientID) != "" {
		return &OIDCConfig{
			Issuer:       AuthPoleIssuerURL(baseURL, org),
			ClientID:     strings.TrimSpace(c.ClientID),
			ClientSecret: c.ClientSecret,
			Scopes:       scopes,
			RedirectURL:  strings.TrimSpace(c.RedirectURL),
			IDP:          strings.TrimSpace(c.IDP),
		}, nil
	}

	bearerToken := strings.TrimSpace(c.AccessToken)
	if bearerToken == "" {
		bearerToken = strings.TrimSpace(c.AdminToken)
	}
	if bearerToken == "" {
		return nil, errors.New("authpole: an OIDC access_token (or admin_token for headless use) is required when client_id is not set")
	}

	redirectURIs := defaultRedirectURIs
	if c.RedirectURL != "" {
		redirectURIs = []string{c.RedirectURL}
	}
	if len(redirectURIs) == 0 && portalName != "" {
		redirectURIs = DefaultPortalRedirectURIs(portalName)
	}

	client := newAuthPoleClient(baseURL, bearerToken, httpClient)
	provisioned, err := client.provisionApp(ctx, authPoleProvisionRequest{
		Organization: org,
		PortalName:   portalName,
		RedirectURIs: redirectURIs,
		RedirectURL:  strings.TrimSpace(c.RedirectURL),
		IDP:          strings.TrimSpace(c.IDP),
		AllowedIDPs:  c.AllowedIDPs,
		Scopes:       scopes,
	})
	if err != nil {
		return nil, err
	}
	return provisioned.toOIDCConfig(), nil
}

func (c *authPoleClient) provisionApp(ctx context.Context, req authPoleProvisionRequest) (*authPoleProvisionedApp, error) {
	if c.adminToken == "" {
		return nil, errors.New("authpole: admin token is required")
	}

	org := strings.TrimSpace(req.Organization)
	if org == "" {
		org = DefaultAuthPoleOrganization
	}

	appID := strings.TrimSpace(req.ClientID)
	if appID != "" {
		cleanID, ok := sanitizeAppID(appID)
		if !ok {
			return nil, fmt.Errorf("authpole: invalid client_id %q", appID)
		}
		appID = cleanID
	} else {
		slug := sanitizeSlug(req.PortalName)
		if slug == "" {
			suffix, err := randomHex(6)
			if err != nil {
				return nil, fmt.Errorf("authpole: generate app id: %w", err)
			}
			slug = suffix
		}
		appID = "swiish_" + slug
	}

	scopes := req.Scopes
	if len(scopes) == 0 {
		scopes = append([]string(nil), defaultAuthPoleScopes...)
	}

	allowedIDPs := append([]string(nil), req.AllowedIDPs...)
	if len(allowedIDPs) == 0 && strings.TrimSpace(req.IDP) != "" {
		allowedIDPs = []string{strings.TrimSpace(req.IDP)}
	}

	redirects := mergeUniqueStrings(nil, req.RedirectURIs)
	if req.RedirectURL != "" {
		redirects = mergeUniqueStrings(redirects, []string{req.RedirectURL})
	}

	const maxCASAttempts = 3
	for attempt := 0; attempt < maxCASAttempts; attempt++ {
		existing, version, found, err := c.getApp(ctx, org, appID)
		if err != nil {
			return nil, err
		}

		var payload authPoleApplication
		method := http.MethodPost
		relPath := "/api/v1/apps"
		expectedVersion := ""

		if found && existing != nil {
			method = http.MethodPut
			relPath = "/api/v1/apps/" + url.PathEscape(appID)
			expectedVersion = version
			if expectedVersion == "" {
				expectedVersion = strings.TrimPrefix(strings.TrimSpace(existing.Version), "W/")
			}

			secret := existing.ClientSecret
			if req.ClientSecret != "" {
				secret = req.ClientSecret
			}
			if secret == "" {
				secret, err = randomHex(24)
				if err != nil {
					return nil, fmt.Errorf("authpole: generate client secret: %w", err)
				}
			}

			mergedAllowed := existing.AllowedIDPs
			if len(allowedIDPs) > 0 {
				mergedAllowed = allowedIDPs
			}
			mergedRedirects := mergeUniqueStrings(existing.RedirectURIs, redirects)
			desiredName := portalAppName(req.PortalName, existing.Name)

			if existing.ClientSecret != "" &&
				existing.ClientSecret == secret &&
				!existing.Public &&
				existing.Name == desiredName &&
				stringSlicesEqual(existing.RedirectURIs, mergedRedirects) &&
				stringSlicesEqual(existing.AllowedIDPs, mergedAllowed) &&
				stringSlicesEqual(existing.Scopes, scopes) {
				return &authPoleProvisionedApp{
					Issuer:         AuthPoleIssuerURL(c.baseURL, org),
					OrganizationID: org,
					AppID:          existing.ID,
					ClientID:       existing.ClientID,
					ClientSecret:   existing.ClientSecret,
					RedirectURIs:   existing.RedirectURIs,
					RedirectURL:    req.RedirectURL,
					AllowedIDPs:    existing.AllowedIDPs,
					Scopes:         existing.Scopes,
					IDP:            strings.TrimSpace(req.IDP),
				}, nil
			}

			payload = authPoleApplication{
				ID:             appID,
				OrganizationID: org,
				Name:           desiredName,
				ClientID:       appID,
				ClientSecret:   secret,
				RedirectURIs:   mergedRedirects,
				AllowedIDPs:    mergedAllowed,
				Scopes:         scopes,
				Public:         false,
				Version:        expectedVersion,
			}
		} else {
			secret := req.ClientSecret
			if secret == "" {
				secret, err = randomHex(24)
				if err != nil {
					return nil, fmt.Errorf("authpole: generate client secret: %w", err)
				}
			}

			payload = authPoleApplication{
				ID:             appID,
				OrganizationID: org,
				Name:           portalAppName(req.PortalName, ""),
				ClientID:       appID,
				ClientSecret:   secret,
				RedirectURIs:   redirects,
				AllowedIDPs:    allowedIDPs,
				Scopes:         scopes,
				Public:         false,
			}
		}

		saved, conflict, err := c.saveApp(ctx, org, method, relPath, expectedVersion, &payload)
		if conflict && attempt+1 < maxCASAttempts {
			continue
		}
		if err != nil {
			return nil, err
		}

		return &authPoleProvisionedApp{
			Issuer:         AuthPoleIssuerURL(c.baseURL, org),
			OrganizationID: org,
			AppID:          saved.ID,
			ClientID:       saved.ClientID,
			ClientSecret:   saved.ClientSecret,
			RedirectURIs:   saved.RedirectURIs,
			RedirectURL:    req.RedirectURL,
			AllowedIDPs:    saved.AllowedIDPs,
			Scopes:         saved.Scopes,
			IDP:            strings.TrimSpace(req.IDP),
		}, nil
	}

	return nil, fmt.Errorf("authpole: save app %q failed after %d CAS conflict retries", appID, maxCASAttempts)
}

func (c *authPoleClient) getApp(ctx context.Context, org, appID string) (*authPoleApplication, string, bool, error) {
	endpoint, err := c.endpointURL("/api/v1/apps/" + url.PathEscape(appID))
	if err != nil {
		return nil, "", false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, "", false, fmt.Errorf("authpole: build get app request: %w", err)
	}
	c.setAdminHeaders(req, org, "")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, "", false, fmt.Errorf("authpole: get app %q: %w", appID, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, "", false, fmt.Errorf("authpole: read get app response: %w", err)
	}

	if resp.StatusCode == http.StatusNotFound {
		return nil, "", false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", false, fmt.Errorf("authpole: get app %q returned HTTP %d: %s", appID, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var app authPoleApplication
	if err := json.Unmarshal(body, &app); err != nil {
		return nil, "", false, fmt.Errorf("authpole: decode app %q: %w", appID, err)
	}
	version := strings.TrimSpace(app.Version)
	if version == "" {
		version = strings.TrimSpace(resp.Header.Get("ETag"))
	}
	version = strings.TrimPrefix(version, "W/")
	return &app, version, true, nil
}

func (c *authPoleClient) saveApp(ctx context.Context, org, method, relPath, expectedVersion string, app *authPoleApplication) (*authPoleApplication, bool, error) {
	raw, err := json.Marshal(app)
	if err != nil {
		return nil, false, fmt.Errorf("authpole: encode app: %w", err)
	}

	endpoint, err := c.endpointURL(relPath)
	if err != nil {
		return nil, false, err
	}

	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, false, fmt.Errorf("authpole: build save app request: %w", err)
	}
	c.setAdminHeaders(req, org, expectedVersion)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("authpole: save app %q: %w", app.ID, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, false, fmt.Errorf("authpole: read save app response: %w", err)
	}
	if resp.StatusCode == http.StatusConflict {
		return nil, true, fmt.Errorf("authpole: save app %q returned HTTP %d: %s", app.ID, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, false, fmt.Errorf("authpole: save app %q returned HTTP %d: %s", app.ID, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var saved authPoleApplication
	if err := json.Unmarshal(body, &saved); err != nil {
		return nil, false, fmt.Errorf("authpole: decode saved app %q: %w", app.ID, err)
	}
	return &saved, false, nil
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (c *authPoleClient) setAdminHeaders(req *http.Request, org, expectedVersion string) {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Organization-ID", org)
	req.Header.Set("Authorization", "Bearer "+c.adminToken)
	req.Header.Set("X-Admin-Token", c.adminToken)
	if expectedVersion != "" {
		req.Header.Set("X-Expected-Version", expectedVersion)
	}
}

func portalAppName(portalName, fallback string) string {
	if strings.TrimSpace(portalName) != "" {
		return "swiish: " + strings.TrimSpace(portalName)
	}
	if fallback != "" {
		return fallback
	}
	return "swiish portal"
}

const (
	slugAlphabet  = "abcdefghijklmnopqrstuvwxyz0123456789"
	appIDAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."
)

func sanitizeSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	prevUnderscore := false
	for _, r := range s {
		if idx := strings.IndexRune(slugAlphabet, r); idx >= 0 {
			b.WriteByte(slugAlphabet[idx])
			prevUnderscore = false
		} else if !prevUnderscore && b.Len() > 0 {
			b.WriteByte('_')
			prevUnderscore = true
		}
	}
	return strings.Trim(b.String(), "_")
}

func sanitizeAppID(s string) (string, bool) {
	if s == "" || s == "." || s == ".." || strings.Contains(s, "..") {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		idx := strings.IndexByte(appIDAlphabet, s[i])
		if idx < 0 {
			return "", false
		}
		b.WriteByte(appIDAlphabet[idx])
	}
	return b.String(), true
}

func mergeUniqueStrings(base, extra []string) []string {
	seen := make(map[string]bool, len(base)+len(extra))
	var out []string
	for _, s := range base {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range extra {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
