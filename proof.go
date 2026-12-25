package swiish

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/swii-sh/swii.sh-proto/pb"
)

// GetSignableBytes returns the deterministic signable byte slice for a given hop.
func GetSignableBytes(proof *pb.StreamAuthorizationProof, nodeID string) []byte {
	h := sha256.New()
	h.Write([]byte(proof.SessionId))

	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(proof.ExpiresAt))
	h.Write(buf[:])

	h.Write([]byte(proof.TargetPortal))
	if proof.Client != nil {
		h.Write([]byte(proof.Client.UserId))
		h.Write([]byte(proof.Client.Realm))

		keys := make([]string, 0, len(proof.Client.Claims))
		for k := range proof.Client.Claims {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			h.Write([]byte(k))
			h.Write([]byte(proof.Client.Claims[k]))
		}
	}
	h.Write([]byte(nodeID))

	for _, hop := range proof.Hops {
		h.Write([]byte(hop.NodeId))
		h.Write(hop.Signature)
	}

	return h.Sum(nil)
}

// ProofVersionV2 identifies length-prefixed canonical StreamAuthorizationProof signing.
const ProofVersionV2 uint32 = 2

const proofV2Domain = "swiish-proof-v2\x00"

func writeLenPrefixed(h interface{ Write([]byte) (int, error) }, b []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write(b)
}

// GetSignableBytesV2 returns the length-prefixed canonical SHA-256 digest for a given hop.
func GetSignableBytesV2(proof *pb.StreamAuthorizationProof, nodeID string) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte(proofV2Domain))
	writeLenPrefixed(h, []byte(proof.SessionId))

	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(proof.ExpiresAt))
	_, _ = h.Write(buf[:])

	writeLenPrefixed(h, []byte(proof.TargetPortal))
	if proof.Client == nil {
		_, _ = h.Write([]byte{0x00})
	} else {
		_, _ = h.Write([]byte{0x01})
		writeLenPrefixed(h, []byte(proof.Client.UserId))
		writeLenPrefixed(h, []byte(proof.Client.Realm))

		var countBuf [4]byte
		binary.BigEndian.PutUint32(countBuf[:], uint32(len(proof.Client.Claims)))
		_, _ = h.Write(countBuf[:])

		keys := make([]string, 0, len(proof.Client.Claims))
		for k := range proof.Client.Claims {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			writeLenPrefixed(h, []byte(k))
			writeLenPrefixed(h, []byte(proof.Client.Claims[k]))
		}
	}

	writeLenPrefixed(h, []byte(nodeID))

	var hopCountBuf [4]byte
	binary.BigEndian.PutUint32(hopCountBuf[:], uint32(len(proof.Hops)))
	_, _ = h.Write(hopCountBuf[:])
	for _, hop := range proof.Hops {
		writeLenPrefixed(h, []byte(hop.NodeId))
		writeLenPrefixed(h, hop.Signature)
	}

	return h.Sum(nil)
}

func signableBytesForVersion(proof *pb.StreamAuthorizationProof, nodeID string, version uint32) ([]byte, error) {
	switch version {
	case 0, 1:
		return GetSignableBytes(proof, nodeID), nil
	case ProofVersionV2:
		return GetSignableBytesV2(proof, nodeID), nil
	default:
		return nil, fmt.Errorf("unsupported stream proof version %d", version)
	}
}

// VerifyTargetPortal ensures a verified proof is bound to expectedPortal (if non-empty).
func VerifyTargetPortal(proof *pb.StreamAuthorizationProof, expectedPortal string) error {
	if proof == nil {
		return errors.New("stream proof is nil")
	}
	if proof.TargetPortal == "" {
		return errors.New("stream proof missing target_portal")
	}
	if expectedPortal != "" && proof.TargetPortal != expectedPortal {
		return fmt.Errorf("stream proof target_portal %q does not match expected %q", proof.TargetPortal, expectedPortal)
	}
	return nil
}

// VerifyProofAsymmetric verifies the entire signature chain of a proof in an mTLS environment.
func VerifyProofAsymmetric(proof *pb.StreamAuthorizationProof, trustedCAPool *x509.CertPool) error {
	if proof == nil {
		return errors.New("stream proof is nil")
	}
	if proof.ExpiresAt <= 0 || time.Now().Unix() > proof.ExpiresAt {
		return fmt.Errorf("stream proof expired (expires=%d)", proof.ExpiresAt)
	}
	if len(proof.Hops) == 0 {
		return errors.New("stream proof contains no hop signatures")
	}
	if trustedCAPool == nil {
		return errors.New("trusted CA pool is required")
	}
	for i, hop := range proof.Hops {
		if hop.KeyType != "asymmetric" && hop.KeyType != "ed25519" {
			return fmt.Errorf("unsupported key type %q for hop index %d (%s)", hop.KeyType, i, hop.NodeId)
		}
		if len(hop.Cert) == 0 {
			return fmt.Errorf("hop index %d (%s) is missing certificate", i, hop.NodeId)
		}

		cert, err := x509.ParseCertificate(hop.Cert)
		if err != nil {
			return fmt.Errorf("failed to parse certificate for hop index %d (%s): %w", i, hop.NodeId, err)
		}
		if cert.IsCA {
			return fmt.Errorf("CA certificate rejected for hop index %d (%s)", i, hop.NodeId)
		}
		if cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
			return fmt.Errorf("certificate for hop index %d (%s) lacks digitalSignature key usage", i, hop.NodeId)
		}

		opts := x509.VerifyOptions{
			Roots:     trustedCAPool,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}
		if _, err = cert.Verify(opts); err != nil {
			return fmt.Errorf("certificate verification failed for hop index %d (%s): %w", i, hop.NodeId, err)
		}

		if cert.Subject.CommonName != hop.NodeId {
			return fmt.Errorf("certificate CN %q does not match hop node_id %q", cert.Subject.CommonName, hop.NodeId)
		}
		if _, isEd := cert.PublicKey.(ed25519.PublicKey); isEd && hop.KeyType != "ed25519" {
			return fmt.Errorf("hop index %d (%s) Ed25519 key requires key type ed25519", i, hop.NodeId)
		} else if !isEd && hop.KeyType != "asymmetric" {
			return fmt.Errorf("hop index %d (%s) key type %s does not match certificate key", i, hop.NodeId, hop.KeyType)
		}

		subProof := &pb.StreamAuthorizationProof{
			SessionId:    proof.SessionId,
			ExpiresAt:    proof.ExpiresAt,
			TargetPortal: proof.TargetPortal,
			Client:       proof.Client,
			Hops:         proof.Hops[:i],
			Version:      proof.Version,
		}

		signable, err := signableBytesForVersion(subProof, hop.NodeId, proof.Version)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(signable)

		if err = verifySignature(cert.PublicKey, digest[:], hop.Signature); err != nil {
			return fmt.Errorf("signature verification failed at hop index %d (%s): %w", i, hop.NodeId, err)
		}
	}
	return nil
}

// VerifyProofHMAC verifies the entire HMAC chain of a proof.
func VerifyProofHMAC(proof *pb.StreamAuthorizationProof, token string) error {
	if proof == nil {
		return errors.New("stream proof is nil")
	}
	if proof.ExpiresAt <= 0 || time.Now().Unix() > proof.ExpiresAt {
		return fmt.Errorf("stream proof expired (expires=%d)", proof.ExpiresAt)
	}
	if len(proof.Hops) == 0 {
		return errors.New("stream proof contains no hop signatures")
	}
	if token == "" {
		return errors.New("HMAC verification token is empty")
	}
	for i, hop := range proof.Hops {
		if hop.KeyType != "hmac-sha256" {
			return fmt.Errorf("unexpected key type %q for hop %s (expected hmac-sha256)", hop.KeyType, hop.NodeId)
		}

		subProof := &pb.StreamAuthorizationProof{
			SessionId:    proof.SessionId,
			ExpiresAt:    proof.ExpiresAt,
			TargetPortal: proof.TargetPortal,
			Client:       proof.Client,
			Hops:         proof.Hops[:i],
			Version:      proof.Version,
		}

		signable, err := signableBytesForVersion(subProof, hop.NodeId, proof.Version)
		if err != nil {
			return err
		}
		mac := hmac.New(sha256.New, []byte(token))
		mac.Write(signable)
		expected := mac.Sum(nil)

		if !hmac.Equal(hop.Signature, expected) {
			return fmt.Errorf("invalid HMAC signature at hop index %d (%s)", i, hop.NodeId)
		}
	}
	return nil
}

func verifySignature(pubKey any, digest []byte, signature []byte) error {
	switch pub := pubKey.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(pub, digest, signature) {
			return errors.New("invalid ECDSA signature")
		}
		return nil
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, signature)
	case ed25519.PublicKey:
		if !ed25519.Verify(pub, digest, signature) {
			return errors.New("invalid Ed25519 signature")
		}
		return nil
	default:
		return fmt.Errorf("unsupported public key type: %T", pubKey)
	}
}
