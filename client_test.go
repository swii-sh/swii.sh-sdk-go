package swiish

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/swii-sh/swii.sh-proto/pb"
)

func TestApplyEnvDefaultsAndPrecedence(t *testing.T) {
	t.Setenv("SWIISH_GATEWAY", "gw.swii.sh:5858")
	t.Setenv("SWIISH_NETWORK_ID", "env-net")
	t.Setenv("SWIISH_AUTH_TOKEN", "swt1.env-token")
	t.Setenv("SWIISH_AUTH_CERT", "/tmp/env.crt")
	t.Setenv("SWIISH_AUTH_KEY", "/tmp/env.key")
	t.Setenv("SWIISH_AUTH_CA", "/tmp/env-ca.pem")
	t.Setenv("SWIISH_SCHEME", "tcp")
	t.Setenv("SWIISH_PORTAL_NAME", "env-app")
	t.Setenv("SWIISH_PORTAL_TLS_ENABLED", "true")
	t.Setenv("SWIISH_PORTAL_SNI", "app.example.com")
	t.Setenv("SWIISH_INSECURE_SKIP_VERIFY", "true")

	fromEnv := applyEnvDefaults(Config{})
	assert.Equal(t, "gw.swii.sh:5858", fromEnv.GatewayAddr)
	assert.Equal(t, "env-net", fromEnv.NetworkID)
	assert.Equal(t, "swt1.env-token", fromEnv.AuthToken)
	assert.Equal(t, "/tmp/env.crt", fromEnv.AuthCert)
	assert.Equal(t, "/tmp/env.key", fromEnv.AuthKey)
	assert.Equal(t, "/tmp/env-ca.pem", fromEnv.AuthCA)
	assert.Equal(t, "tcp", fromEnv.Scheme)
	assert.Equal(t, "env-app", fromEnv.Name)
	assert.True(t, fromEnv.InsecureSkipVerify)
	require.NotNil(t, fromEnv.PortalTLS)
	assert.True(t, fromEnv.PortalTLS.Enabled)
	assert.Equal(t, "app.example.com", fromEnv.PortalTLS.SNI)

	explicit := applyEnvDefaults(Config{
		GatewayAddr: "custom:5858",
		NetworkID:   "custom-net",
		AuthToken:   "explicit-token",
		Scheme:      "ssh",
		Name:        "custom-app",
		PortalTLS:   &PortalTLSConfig{Enabled: false, SNI: ""},
	})
	assert.Equal(t, "custom:5858", explicit.GatewayAddr)
	assert.Equal(t, "custom-net", explicit.NetworkID)
	assert.Equal(t, "explicit-token", explicit.AuthToken)
	assert.Equal(t, "ssh", explicit.Scheme)
	assert.Equal(t, "custom-app", explicit.Name)
	require.NotNil(t, explicit.PortalTLS)
	assert.False(t, explicit.PortalTLS.Enabled)
	assert.Equal(t, "", explicit.PortalTLS.SNI)
}

func TestRequestProofAndContextWithProof(t *testing.T) {
	p, _ := RequestProof(nil)
	assert.Nil(t, p)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	_, ok := RequestProof(req)
	assert.False(t, ok)
	_, ok = RequestIdentity(req)
	assert.False(t, ok)

	proof := &pb.StreamAuthorizationProof{
		SessionId:    "sess-123",
		TargetPortal: "app.swii.sh",
		Client: &pb.ClientIdentity{
			UserId: "alice",
			Realm:  "oidc",
			Claims: map[string]string{
				"email":              "alice@example.com",
				"preferred_username": "alice_w",
				"name":               "Alice Wonder",
				"roles":              "admin, builder",
			},
		},
	}

	ctx := ContextWithProof(req.Context(), proof)
	req = req.WithContext(ctx)

	got, ok := RequestProof(req)
	require.True(t, ok)
	require.NotNil(t, got)
	assert.Equal(t, "sess-123", got.SessionId)
	assert.Equal(t, "alice", got.GetClient().GetUserId())
	assert.Equal(t, "alice@example.com", got.GetClient().GetClaims()["email"])

	id, ok := RequestIdentity(req)
	require.True(t, ok)
	assert.Equal(t, "alice", id.UserID)
	assert.Equal(t, "oidc", id.Realm)
	assert.Equal(t, "alice@example.com", id.Email)
	assert.Equal(t, "alice_w", id.Username)
	assert.Equal(t, "Alice Wonder", id.Name)
	assert.Equal(t, []string{"admin", "builder"}, id.Roles)
	assert.Same(t, proof, id.Proof)
}

func TestListenValidationWithEmptyEnv(t *testing.T) {
	t.Setenv("SWIISH_GATEWAY", "")
	t.Setenv("SWIISH_NETWORK_ID", "")
	t.Setenv("SWIISH_AUTH_TOKEN", "")
	t.Setenv("SWIISH_AUTH_CERT", "")
	t.Setenv("SWIISH_AUTH_KEY", "")
	t.Setenv("SWIISH_AUTH_CA", "")
	t.Setenv("SWIISH_SCHEME", "")
	t.Setenv("SWIISH_PORTAL_NAME", "")

	_, err := Listen(context.Background(), Config{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "GatewayAddr must be set")

	_, err = Listen(context.Background(), Config{GatewayAddr: "127.0.0.1:5858"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "NetworkID must be set")

	_, err = Listen(context.Background(), Config{GatewayAddr: "127.0.0.1:5858", NetworkID: "net"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Scheme and Name must be set")

	_, err = Listen(context.Background(), Config{
		GatewayAddr: "127.0.0.1:5858",
		NetworkID:   "net",
		Name:        "app",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "AuthToken or AuthCert/AuthKey")
}

func TestVerifyProofHMAC(t *testing.T) {
	token := "my-secret-token"
	proof := &pb.StreamAuthorizationProof{
		SessionId:    "sess-1",
		ExpiresAt:    time.Now().Add(time.Minute).Unix(),
		TargetPortal: "http://app",
		Client: &pb.ClientIdentity{
			UserId: "alice",
			Realm:  "oidc",
			Claims: map[string]string{"email": "alice@example.com"},
		},
	}

	signable := GetSignableBytes(proof, "gw-1")
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write(signable)
	proof.Hops = append(proof.Hops, &pb.HopSignature{
		NodeId:    "gw-1",
		KeyType:   "hmac-sha256",
		Signature: mac.Sum(nil),
	})

	require.NoError(t, VerifyProofHMAC(proof, token))
	require.Error(t, VerifyProofHMAC(proof, "wrong-token"))

	// Version 2 proof with length-prefixed canonical digest must verify cleanly.
	proofV2 := &pb.StreamAuthorizationProof{
		SessionId:    proof.SessionId,
		ExpiresAt:    proof.ExpiresAt,
		TargetPortal: proof.TargetPortal,
		Client:       proof.Client,
		Version:      ProofVersionV2,
	}
	macV2 := hmac.New(sha256.New, []byte(token))
	macV2.Write(GetSignableBytesV2(proofV2, "gw-1"))
	proofV2.Hops = append(proofV2.Hops, &pb.HopSignature{
		NodeId:    "gw-1",
		KeyType:   "hmac-sha256",
		Signature: macV2.Sum(nil),
	})
	require.NoError(t, VerifyProofHMAC(proofV2, token))

	// Unsupported version must be rejected.
	badVer := &pb.StreamAuthorizationProof{
		SessionId:    proofV2.SessionId,
		ExpiresAt:    proofV2.ExpiresAt,
		TargetPortal: proofV2.TargetPortal,
		Client:       proofV2.Client,
		Version:      99,
		Hops:         proofV2.Hops,
	}
	require.Error(t, VerifyProofHMAC(badVer, token))

	// Target portal binding checks.
	require.NoError(t, VerifyTargetPortal(proof, "http://app"))
	require.Error(t, VerifyTargetPortal(proof, "http://other"))
	require.Error(t, VerifyTargetPortal(&pb.StreamAuthorizationProof{}, "http://app"))
}

func TestV2ProofDigestVector(t *testing.T) {
	proof := &pb.StreamAuthorizationProof{
		SessionId:    "sess-vector-1",
		ExpiresAt:    1893456000,
		TargetPortal: "http://app.acme.swii.sh",
		Version:      ProofVersionV2,
		Client: &pb.ClientIdentity{
			UserId: "alice",
			Realm:  "acme",
			Claims: map[string]string{
				"email": "alice@example.com",
				"role":  "admin",
			},
		},
		Hops: []*pb.HopSignature{{
			NodeId:    "gw-1",
			KeyType:   "hmac-sha256",
			Signature: []byte{0x01, 0x02, 0x03, 0x04},
		}},
	}
	got := GetSignableBytesV2(proof, "relay-2")
	assert.Equal(t, "81d51e377e2e1f9f701ce5e45e883a51ebb072f40f66f2b4ef4118c3fd2d49d6", hex.EncodeToString(got))
}

func TestTokenResolverRejectsInsecureRemoteConsoleURL(t *testing.T) {
	require.Error(t, validateTokenURL("http://console.example.com/auth/token"))
	r := newExchangingTokenResolver(Config{
		AuthToken: "swk1.dummy",
		TokenURL:  "http://console.example.com/auth/token",
	}, nil)
	_, err := r.Token(context.Background())
	require.Error(t, err)
}

func TestMultitenantOrgAndDomainDefaults(t *testing.T) {
	t.Setenv("SWIISH_NETWORK_ID", "")
	t.Setenv("SWIISH_ORG", "acme")
	t.Setenv("SWIISH_DOMAIN", "acme.com")
	t.Setenv("SWIISH_PORTAL_NAME", "api")
	t.Setenv("SWIISH_PORTAL_SNI", "")
	t.Setenv("SWIISH_PORTAL_TLS_ENABLED", "")

	fromEnv := applyEnvDefaults(Config{})
	assert.Equal(t, "acme", fromEnv.Org)
	assert.Equal(t, "acme", fromEnv.NetworkID)
	assert.Equal(t, "acme.com", fromEnv.Domain)
	require.NotNil(t, fromEnv.PortalTLS)
	assert.Equal(t, "api.acme.com", fromEnv.PortalTLS.SNI)

	// Explicit SNI takes precedence over Domain.
	withSNI := applyEnvDefaults(Config{
		Org:       "acme",
		Domain:    "acme.com",
		Name:      "api",
		PortalTLS: &PortalTLSConfig{Enabled: true, SNI: "custom.acme.com"},
	})
	require.NotNil(t, withSNI.PortalTLS)
	assert.Equal(t, "custom.acme.com", withSNI.PortalTLS.SNI)

	// Already-qualified Name does not double-append Domain.
	alreadyQualified := applyEnvDefaults(Config{
		Org:    "acme",
		Domain: ".ACME.com",
		Name:   "api.acme.com",
	})
	require.NotNil(t, alreadyQualified.PortalTLS)
	assert.Equal(t, "api.acme.com", alreadyQualified.PortalTLS.SNI)
}

