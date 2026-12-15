package viracochan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

const (
	// SignatureAlgorithmV2 identifies the native v0.2.0 signature format.
	SignatureAlgorithmV2 = "vc-schnorr-secp256k1-v2"
)

// ErrUnsupportedSignatureAlgorithm is returned when a config's SigAlg field
// contains an unrecognised algorithm identifier.
var ErrUnsupportedSignatureAlgorithm = errors.New("unsupported signature algorithm")

// ErrSignatureRequired is returned when a signature is required but the config
// carries none.
var ErrSignatureRequired = errors.New("signature required")

// Signer provides cryptographic signing capabilities.
type Signer struct {
	privateKey string
	publicKey  string
}

// NewSigner creates new signer with generated keypair.
func NewSigner() (*Signer, error) {
	privateKey, err := btcec.NewPrivateKey()
	if err != nil {
		return nil, err
	}

	return &Signer{
		privateKey: hex.EncodeToString(privateKey.Serialize()),
		publicKey:  hex.EncodeToString(schnorr.SerializePubKey(privateKey.PubKey())),
	}, nil
}

// NewSignerFromKey creates signer from existing private key.
func NewSignerFromKey(privateKey string) (*Signer, error) {
	priv, err := decodePrivateKey(privateKey)
	if err != nil {
		return nil, err
	}

	return &Signer{
		privateKey: hex.EncodeToString(priv.Serialize()),
		publicKey:  hex.EncodeToString(schnorr.SerializePubKey(priv.PubKey())),
	}, nil
}

// PublicKey returns the public key.
func (s *Signer) PublicKey() string {
	return s.publicKey
}

// Sign signs a config using the native v0.2.0 signature format.
func (s *Signer) Sign(cfg *Config) error {
	if cfg.Meta.CS == "" {
		return errors.New("config must have checksum before signing")
	}

	hash := makeSigningHashV2(cfg)
	sig, err := s.signHash(hash[:])
	if err != nil {
		return err
	}

	cfg.Meta.Signature = sig
	cfg.Meta.SigAlg = SignatureAlgorithmV2
	return nil
}

// Verify verifies a config's signature.
func (s *Signer) Verify(cfg *Config, publicKey string) error {
	return VerifyConfigSignature(cfg, publicKey)
}

// VerifyConfigSignature verifies a config's signature without requiring a
// Signer instance. Only the public key is needed for verification.
func VerifyConfigSignature(cfg *Config, publicKey string) error {
	if cfg.Meta.Signature == "" {
		return fmt.Errorf("%w: config has no signature", ErrSignatureRequired)
	}

	switch cfg.Meta.SigAlg {
	case SignatureAlgorithmV2:
		hash := makeSigningHashV2(cfg)
		return verifyHash(hash[:], cfg.Meta.Signature, publicKey)
	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedSignatureAlgorithm, cfg.Meta.SigAlg)
	}
}

func makeSigningPayloadV2(cfg *Config) []byte {
	contentHash := sha256.Sum256(signingContent(cfg.Content))
	return []byte(fmt.Sprintf("viracochan:sig:v2:%s:%d:%s:%s",
		cfg.Meta.CS,
		cfg.Meta.Version,
		cfg.Meta.Time.UTC().Format(time.RFC3339Nano),
		hex.EncodeToString(contentHash[:])))
}

// signingContent returns the content bytes covered by the signature. The
// content is compacted first so that insignificant whitespace (for example the
// indentation added by Manager.Export) does not invalidate the signature.
// Content written by Manager is already compact, so signatures made before
// this normalization was introduced remain valid.
func signingContent(content json.RawMessage) []byte {
	var buf bytes.Buffer
	if err := json.Compact(&buf, content); err != nil {
		return content
	}
	return buf.Bytes()
}

func makeSigningHashV2(cfg *Config) [32]byte {
	return sha256.Sum256(makeSigningPayloadV2(cfg))
}

func (s *Signer) signHash(hash []byte) (string, error) {
	priv, err := decodePrivateKey(s.privateKey)
	if err != nil {
		return "", err
	}

	sig, err := schnorr.Sign(priv, hash)
	if err != nil {
		return "", err
	}

	return hex.EncodeToString(sig.Serialize()), nil
}

func verifyHash(hash []byte, signature, publicKey string) error {
	pubKeyBytes, err := hex.DecodeString(publicKey)
	if err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}

	pubKey, err := schnorr.ParsePubKey(pubKeyBytes)
	if err != nil {
		return fmt.Errorf("invalid public key: %w", err)
	}

	sigBytes, err := hex.DecodeString(signature)
	if err != nil {
		return fmt.Errorf("invalid signature: %w", err)
	}

	sig, err := schnorr.ParseSignature(sigBytes)
	if err != nil {
		return fmt.Errorf("invalid signature: %w", err)
	}

	if !sig.Verify(hash, pubKey) {
		return errors.New("invalid signature")
	}

	return nil
}

func decodePrivateKey(privateKey string) (*btcec.PrivateKey, error) {
	privateKeyBytes, err := hex.DecodeString(privateKey)
	if err != nil {
		return nil, fmt.Errorf("invalid private key: %w", err)
	}
	if len(privateKeyBytes) != btcec.PrivKeyBytesLen {
		return nil, fmt.Errorf("invalid private key length: got %d, want %d", len(privateKeyBytes), btcec.PrivKeyBytesLen)
	}

	// Second return (public key) is intentionally discarded; callers derive it
	// via schnorr.SerializePubKey which produces the x-only form we need.
	priv, _ := btcec.PrivKeyFromBytes(privateKeyBytes)
	return priv, nil
}

// SignedConfig extends Config with signature verification.
type SignedConfig struct {
	*Config
	signer *Signer
}

// NewSignedConfig creates new signed configuration.
func NewSignedConfig(cfg *Config, signer *Signer) *SignedConfig {
	return &SignedConfig{
		Config: cfg,
		signer: signer,
	}
}

// Update updates config and signs it.
func (sc *SignedConfig) Update(content json.RawMessage) error {
	sc.Content = content

	if err := sc.UpdateMeta(); err != nil {
		return err
	}

	if sc.signer != nil {
		return sc.signer.Sign(sc.Config)
	}

	return nil
}

// VerifySignature verifies the config's signature.
func (sc *SignedConfig) VerifySignature(publicKey string) error {
	if sc.signer == nil {
		return errors.New("no signer available")
	}
	return sc.signer.Verify(sc.Config, publicKey)
}

// VerifyChainSignatures verifies all signatures in a config chain. Every
// config must be signed: an unsigned config fails with ErrSignatureRequired,
// so that stripping a signature cannot bypass verification.
func VerifyChainSignatures(configs []*Config, publicKey string) error {
	for i, cfg := range configs {
		if err := VerifyConfigSignature(cfg, publicKey); err != nil {
			return fmt.Errorf("signature verification failed at index %d: %w", i, err)
		}
	}

	return nil
}
