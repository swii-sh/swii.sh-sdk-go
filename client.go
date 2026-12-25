// Package swiish provides the Go client SDK for embedding swii.sh zero-trust
// portals and overlay listeners directly inside Go applications.
package swiish

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/swii-sh/swii.sh-proto/pb"
)

type streamProofContextKey struct{}

// PortalTLSConfig configures gateway-managed TLS termination, SNI routing, and
// optional automated ACME certificate issuance for a portal.
type PortalTLSConfig struct {
	Enabled bool
	SNI     string
}

// OIDCConfig defines external OIDC authentication settings enforced at the gateway.
type OIDCConfig struct {
	Issuer       string   `json:"issuer" yaml:"issuer"`
	ClientID     string   `json:"client_id" yaml:"client_id"`
	ClientSecret string   `json:"client_secret,omitempty" yaml:"client_secret,omitempty"`
	Scopes       []string `json:"scopes,omitempty" yaml:"scopes,omitempty"`
	RedirectURL  string   `json:"redirect_url,omitempty" yaml:"redirect_url,omitempty"`
	IDP          string   `json:"idp,omitempty" yaml:"idp,omitempty"`
}

// ToProto converts OIDCConfig to pb.OIDCConfig.
func (c *OIDCConfig) ToProto() *pb.OIDCConfig {
	if c == nil {
		return nil
	}
	return &pb.OIDCConfig{
		Issuer:       c.Issuer,
		ClientId:     c.ClientID,
		ClientSecret: c.ClientSecret,
		Scopes:       c.Scopes,
		RedirectUrl:  c.RedirectURL,
	}
}

// Config configures a swiish client SDK connection and listener.
type Config struct {
	// GatewayAddr is the address of the parent swiish gateway (e.g. "edge.swii.sh:5858").
	// Falls back to SWIISH_GATEWAY when empty.
	GatewayAddr string

	// Org is the multitenant organization slug (e.g. "acme" for <name>.acme.swii.sh).
	// Falls back to SWIISH_ORG when empty, and is used as NetworkID when NetworkID is empty.
	Org string

	// Domain is an optional verified custom domain owned by the organization (e.g. "acme.com").
	// When set without an explicit PortalTLS.SNI, the portal SNI is derived as <name>.<domain>
	// (without the org slug). Falls back to SWIISH_DOMAIN when empty.
	Domain string

	// NetworkID scopes this listener to a named overlay network or organization realm.
	// Falls back to SWIISH_NETWORK_ID, then Org / SWIISH_ORG, when empty.
	NetworkID string

	// AuthToken is the secret token for token strategy authentication (or stateless swt1. capability token).
	// If an swk1. app key is supplied here, it is automatically exchanged for short-lived swt1. tokens.
	// Falls back to SWIISH_AUTH_TOKEN when empty.
	AuthToken string

	// AppKey is an org-scoped, revocable swk1. app key automatically exchanged at TokenURL
	// for short-lived swt1. session tokens on connect and reconnect.
	// Falls back to SWIISH_APP_KEY when empty.
	AppKey string

	// OIDCToken is a federated OIDC workload JWT (e.g. GitHub Actions OIDC) exchanged at TokenURL
	// for short-lived swt1. session tokens. Falls back to SWIISH_OIDC_TOKEN when empty.
	OIDCToken string

	// OIDCTokenFile is the path to an auto-rotating OIDC workload JWT file (such as a Kubernetes
	// projected ServiceAccount token) re-read and exchanged automatically on connect and reconnect.
	// Falls back to SWIISH_OIDC_TOKEN_FILE when empty.
	OIDCTokenFile string

	// TokenURL overrides the POST /auth/token exchange endpoint used by AppKey and OIDC workload auth.
	// Falls back to SWIISH_TOKEN_URL, <SWIISH_CONSOLE_URL>/auth/token, or derived from GatewayAddr.
	TokenURL string

	// TokenProvider optionally supplies a dynamic gateway auth token (e.g. fresh swt1.)
	// on every connect and reconnect.
	TokenProvider TokenProvider

	// OIDCTokenProvider optionally supplies a dynamic OIDC workload JWT (e.g. from cloud metadata)
	// that the SDK exchanges at TokenURL for a short-lived swt1. token.
	OIDCTokenProvider OIDCTokenProvider

	// HTTPClient is an optional HTTP client used for token exchange requests.
	HTTPClient *http.Client

	// AuthCert is the path to the certificate file for mTLS strategy authentication.
	// Falls back to SWIISH_AUTH_CERT when empty.
	AuthCert string

	// AuthKey is the path to the private key file for mTLS strategy authentication.
	// Falls back to SWIISH_AUTH_KEY when empty.
	AuthKey string

	// AuthCA is the optional path to a PEM-encoded CA certificate pool used to verify
	// the gateway TLS certificate and asymmetric stream authorization proofs.
	// Falls back to SWIISH_AUTH_CA when empty.
	AuthCA string

	// Scheme determines the gateway protocol handler (e.g. "http", "tcp", "ssh").
	// Falls back to SWIISH_SCHEME, or "http" if both are empty.
	Scheme string

	// Name is the portal name registered on the gateway (e.g. "my-app").
	// Falls back to SWIISH_PORTAL_NAME when empty.
	Name string

	// OIDC configures optional OIDC external authentication on the portal.
	OIDC *OIDCConfig

	// AuthPole configures optional Auth Pole authorization on the portal.
	// When OIDC is nil and AuthPole is set, Listen resolves (or auto-provisions)
	// the Auth Pole OIDC configuration automatically.
	AuthPole *AuthPoleConfig

	// PortalTLS configures gateway-side TLS termination, custom SNI, and automatic ACME certs.
	// Falls back to SWIISH_PORTAL_TLS_ENABLED and SWIISH_PORTAL_SNI when nil.
	PortalTLS *PortalTLSConfig

	// InsecureSkipVerify disables verification of the gateway TLS certificate.
	// By default the gateway certificate is verified against AuthCA (if set) or system roots.
	// Falls back to SWIISH_INSECURE_SKIP_VERIFY when false.
	InsecureSkipVerify bool

	// TLSConfig is the optional custom TLS configuration for the QUIC transport layer.
	TLSConfig *tls.Config

	// ProofRootCAs optionally specifies a dedicated CA pool for verifying
	// asymmetric StreamAuthorizationProofs, separate from TLSConfig.RootCAs.
	// Defaults to the CA loaded from AuthCA when nil.
	ProofRootCAs *x509.CertPool

	// AllowInsecureLegacyStreams permits unsigned streams without a StreamAuthorizationProof.
	// Defaults to false (fail closed).
	AllowInsecureLegacyStreams bool

	// Logger is an optional custom structured logger. If nil, slog.Default() is used.
	Logger *slog.Logger
}

// Identity holds the verified end-user identity extracted from a request's StreamAuthorizationProof.
type Identity struct {
	UserID   string
	Realm    string
	Email    string
	Username string
	Name     string
	Roles    []string
	Claims   map[string]string
	Proof    *pb.StreamAuthorizationProof
}

func parseEnvBool(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func resolveDomainSNI(name, domain string) string {
	dom := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(domain)), ".")
	pName := strings.TrimSpace(name)
	if dom == "" || pName == "" {
		return ""
	}
	if strings.HasSuffix(strings.ToLower(pName), "."+dom) {
		return pName
	}
	return pName + "." + dom
}

func applyEnvDefaults(cfg Config) Config {
	if cfg.GatewayAddr == "" {
		cfg.GatewayAddr = strings.TrimSpace(os.Getenv("SWIISH_GATEWAY"))
	}
	if cfg.Org == "" {
		cfg.Org = strings.TrimSpace(os.Getenv("SWIISH_ORG"))
	}
	if cfg.Domain == "" {
		cfg.Domain = strings.TrimSpace(os.Getenv("SWIISH_DOMAIN"))
	}
	if cfg.NetworkID == "" {
		cfg.NetworkID = strings.TrimSpace(os.Getenv("SWIISH_NETWORK_ID"))
	}
	if cfg.NetworkID == "" && cfg.Org != "" {
		cfg.NetworkID = cfg.Org
	}
	if cfg.AuthToken == "" {
		cfg.AuthToken = strings.TrimSpace(os.Getenv("SWIISH_AUTH_TOKEN"))
	}
	if cfg.AppKey == "" {
		cfg.AppKey = strings.TrimSpace(os.Getenv("SWIISH_APP_KEY"))
	}
	if cfg.AppKey == "" && strings.HasPrefix(cfg.AuthToken, "swk1.") {
		cfg.AppKey = cfg.AuthToken
		cfg.AuthToken = ""
	}
	if cfg.OIDCToken == "" {
		cfg.OIDCToken = strings.TrimSpace(os.Getenv("SWIISH_OIDC_TOKEN"))
	}
	if cfg.OIDCTokenFile == "" {
		cfg.OIDCTokenFile = strings.TrimSpace(os.Getenv("SWIISH_OIDC_TOKEN_FILE"))
	}
	if cfg.TokenURL == "" {
		cfg.TokenURL = strings.TrimSpace(os.Getenv("SWIISH_TOKEN_URL"))
	}
	if cfg.AuthCert == "" {
		cfg.AuthCert = strings.TrimSpace(os.Getenv("SWIISH_AUTH_CERT"))
	}
	if cfg.AuthKey == "" {
		cfg.AuthKey = strings.TrimSpace(os.Getenv("SWIISH_AUTH_KEY"))
	}
	if cfg.AuthCA == "" {
		cfg.AuthCA = strings.TrimSpace(os.Getenv("SWIISH_AUTH_CA"))
	}
	if cfg.Scheme == "" {
		cfg.Scheme = strings.TrimSpace(os.Getenv("SWIISH_SCHEME"))
	}
	if cfg.Scheme == "" {
		cfg.Scheme = "http"
	}
	if cfg.Name == "" {
		cfg.Name = strings.TrimSpace(os.Getenv("SWIISH_PORTAL_NAME"))
	}
	if cfg.PortalTLS == nil {
		envEnabled := parseEnvBool(os.Getenv("SWIISH_PORTAL_TLS_ENABLED"))
		envSNI := strings.TrimSpace(os.Getenv("SWIISH_PORTAL_SNI"))
		if envSNI == "" {
			envSNI = resolveDomainSNI(cfg.Name, cfg.Domain)
		}
		if envEnabled || envSNI != "" {
			cfg.PortalTLS = &PortalTLSConfig{
				Enabled: envEnabled,
				SNI:     envSNI,
			}
		}
	} else if strings.TrimSpace(cfg.PortalTLS.SNI) == "" {
		if derived := resolveDomainSNI(cfg.Name, cfg.Domain); derived != "" {
			cp := *cfg.PortalTLS
			cp.SNI = derived
			cfg.PortalTLS = &cp
		}
	}
	if !cfg.InsecureSkipVerify && parseEnvBool(os.Getenv("SWIISH_INSECURE_SKIP_VERIFY")) {
		cfg.InsecureSkipVerify = true
	}
	return cfg
}

// StreamProof returns the verified StreamAuthorizationProof attached to a stream
// accepted from a listener returned by Listen, if present.
func StreamProof(conn net.Conn) (*pb.StreamAuthorizationProof, bool) {
	if pc, ok := conn.(*ProofConn); ok && pc.Proof() != nil {
		return pc.Proof(), true
	}
	return nil, false
}

// ContextWithProof attaches a StreamAuthorizationProof to ctx.
func ContextWithProof(ctx context.Context, proof *pb.StreamAuthorizationProof) context.Context {
	if proof == nil {
		return ctx
	}
	return context.WithValue(ctx, streamProofContextKey{}, proof)
}

// ConnContext returns an http.Server ConnContext hook that attaches the verified
// StreamAuthorizationProof from an accepted swiish net.Conn onto each request's
// context so handlers can inspect it via RequestProof(r).
func ConnContext(next func(context.Context, net.Conn) context.Context) func(context.Context, net.Conn) context.Context {
	return func(ctx context.Context, c net.Conn) context.Context {
		if proof, ok := StreamProof(c); ok {
			ctx = ContextWithProof(ctx, proof)
		}
		if next != nil {
			ctx = next(ctx, c)
		}
		return ctx
	}
}

// RequestProof retrieves the verified StreamAuthorizationProof attached to an
// incoming HTTP request by ConnContext or ListenAndServeHTTP, if present.
func RequestProof(r *http.Request) (*pb.StreamAuthorizationProof, bool) {
	if r == nil {
		return nil, false
	}
	proof, ok := r.Context().Value(streamProofContextKey{}).(*pb.StreamAuthorizationProof)
	return proof, ok && proof != nil
}

// RequestIdentity returns the structured, cryptographically verified client identity
// from an HTTP request's StreamAuthorizationProof, if present.
func RequestIdentity(r *http.Request) (Identity, bool) {
	proof, ok := RequestProof(r)
	if !ok || proof.GetClient() == nil {
		return Identity{}, false
	}
	cl := proof.GetClient()
	claims := make(map[string]string, len(cl.GetClaims()))
	for k, v := range cl.GetClaims() {
		claims[k] = v
	}
	var roles []string
	if raw := strings.TrimSpace(claims["roles"]); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			if role := strings.TrimSpace(part); role != "" {
				roles = append(roles, role)
			}
		}
	}
	return Identity{
		UserID:   cl.GetUserId(),
		Realm:    cl.GetRealm(),
		Email:    claims["email"],
		Username: claims["preferred_username"],
		Name:     claims["name"],
		Roles:    roles,
		Claims:   claims,
		Proof:    proof,
	}, true
}

// Listen connects to the remote gateway, authenticates, registers the portal
// subscription, and returns a net.Listener.
// The returned listener yields incoming connection streams dialled by the gateway.
func Listen(ctx context.Context, cfg Config) (net.Listener, error) {
	cfg = applyEnvDefaults(cfg)

	if cfg.GatewayAddr == "" {
		return nil, errors.New("swiish.Listen: GatewayAddr must be set")
	}
	if cfg.NetworkID == "" {
		return nil, errors.New("swiish.Listen: NetworkID must be set")
	}
	if cfg.Scheme == "" || cfg.Name == "" {
		return nil, errors.New("swiish.Listen: Scheme and Name must be set")
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	portalHost := cfg.Name
	if cfg.PortalTLS != nil && strings.TrimSpace(cfg.PortalTLS.SNI) != "" {
		portalHost = strings.TrimSpace(cfg.PortalTLS.SNI)
	}

	oidcCfg := cfg.OIDC
	if oidcCfg == nil && cfg.AuthPole != nil {
		var err error
		oidcCfg, err = cfg.AuthPole.ResolveOIDC(ctx, cfg.Name, DefaultPortalRedirectURIs(portalHost), nil)
		if err != nil {
			return nil, fmt.Errorf("swiish.Listen: failed to configure Auth Pole: %w", err)
		}
	}

	var caPool *x509.CertPool
	if cfg.AuthCA != "" {
		caBytes, err := os.ReadFile(cfg.AuthCA)
		if err != nil {
			return nil, fmt.Errorf("swiish.Listen: failed to read AuthCA %q: %w", cfg.AuthCA, err)
		}
		caPool = x509.NewCertPool()
		if !caPool.AppendCertsFromPEM(caBytes) {
			return nil, fmt.Errorf("swiish.Listen: failed to parse AuthCA certificates from %q", cfg.AuthCA)
		}
	}

	var (
		clientCert      *tls.Certificate
		tokenProvider   = cfg.TokenProvider
		invalidateToken func()
	)
	if tokenProvider == nil && (cfg.AppKey != "" || cfg.OIDCToken != "" || cfg.OIDCTokenFile != "" || cfg.OIDCTokenProvider != nil) {
		resolver := newExchangingTokenResolver(cfg, caPool)
		tokenProvider = resolver.Token
		invalidateToken = resolver.Invalidate
	}

	if cfg.AuthToken == "" && tokenProvider == nil {
		if cfg.AuthCert != "" && cfg.AuthKey != "" {
			cert, err := tls.LoadX509KeyPair(cfg.AuthCert, cfg.AuthKey)
			if err != nil {
				return nil, fmt.Errorf("swiish.Listen: failed to load cert: %w", err)
			}
			clientCert = &cert
		} else {
			return nil, errors.New("swiish.Listen: either AuthToken or AuthCert/AuthKey (or AppKey, OIDCToken/OIDCTokenFile, or TokenProvider) must be configured")
		}
	}

	var clientTLS *tls.Config
	if cfg.TLSConfig != nil {
		clientTLS = cfg.TLSConfig.Clone()
	} else {
		clientTLS = &tls.Config{
			InsecureSkipVerify: cfg.InsecureSkipVerify, // #nosec G402 – explicit caller opt-in only
			MinVersion:         tls.VersionTLS13,
			NextProtos:         []string{"swiish", "quic", "amp"},
		}
	}
	if caPool != nil && clientTLS.RootCAs == nil {
		clientTLS.RootCAs = caPool
	}
	if clientCert != nil && len(clientTLS.Certificates) == 0 {
		clientTLS.Certificates = []tls.Certificate{*clientCert}
	}

	var portalTLS *PortalTLSConfig
	if cfg.PortalTLS != nil && (cfg.PortalTLS.Enabled || strings.TrimSpace(cfg.PortalTLS.SNI) != "") {
		portalTLS = &PortalTLSConfig{
			Enabled: cfg.PortalTLS.Enabled,
			SNI:     strings.TrimSpace(cfg.PortalTLS.SNI),
		}
	}

	proofRootCAs := cfg.ProofRootCAs
	if proofRootCAs == nil {
		proofRootCAs = caPool
	}

	ln, err := dialQuic(ctx, logger, dialOptions{
		Addr:                       cfg.GatewayAddr,
		NetworkID:                  cfg.NetworkID,
		AuthToken:                  cfg.AuthToken,
		TokenProvider:              tokenProvider,
		InvalidateToken:            invalidateToken,
		Cert:                       clientCert,
		TLSConfig:                  clientTLS,
		RootCAs:                    clientTLS.RootCAs,
		ProofRootCAs:               proofRootCAs,
		AllowInsecureLegacyStreams: cfg.AllowInsecureLegacyStreams,
		Scheme:                     cfg.Scheme,
		Name:                       cfg.Name,
		OIDC:                       oidcCfg,
		PortalTLS:                  portalTLS,
	})
	if err != nil {
		return nil, fmt.Errorf("swiish.Listen: failed to establish connection: %w", err)
	}

	return ln, nil
}

// ListenAndServeHTTP connects to the gateway via Listen, serves handler with an
// http.Server configured with ConnContext (so handlers can read RequestProof),
// and gracefully closes when ctx is canceled.
func ListenAndServeHTTP(ctx context.Context, cfg Config, handler http.Handler) error {
	if handler == nil {
		return errors.New("swiish.ListenAndServeHTTP: handler must not be nil")
	}
	ln, err := Listen(ctx, cfg)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           handler,
		ConnContext:       ConnContext(nil),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		<-ctx.Done()
		_ = srv.Close()
		_ = ln.Close()
	}()
	go func() {
		errCh <- srv.Serve(ln)
	}()
	err = <-errCh
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return nil
	}
	return err
}
