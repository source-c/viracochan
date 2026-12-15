package viracochan

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

const (
	// SignatureAlgorithmV2 identifies the native v0.2.0 Schnorr signature
	// format, stored in Meta.Signature / Meta.SigAlg. It is what Schnorr-only
	// signers write. It is not quantum-resistant.
	SignatureAlgorithmV2 = "vc-schnorr-secp256k1-v2"

	// SignatureAlgorithmSchnorrV3 identifies a secp256k1 Schnorr signature
	// over the v3 payload, stored in Meta.Signatures. Hybrid signers write it
	// alongside an ML-DSA signature. It is not quantum-resistant on its own.
	SignatureAlgorithmSchnorrV3 = "vc-schnorr-secp256k1-v3"

	// SignatureAlgorithmMLDSA65 identifies an ML-DSA-65 (FIPS 204) signature
	// over the v3 payload, stored in Meta.Signatures. It is quantum-resistant.
	SignatureAlgorithmMLDSA65 = "vc-mldsa65-v3"
)

const (
	// publicKeySeparator joins the component keys of a multi-key public key.
	publicKeySeparator = "+"

	schnorrKeyPrefix = "secp256k1:"
	mldsaKeyPrefix   = "mldsa65:"

	// mldsaSigningContext is the FIPS 204 context string for config signatures.
	mldsaSigningContext = "viracochan:sig:v3"
)

// ErrUnsupportedSignatureAlgorithm is returned when a config's SigAlg field
// contains an unrecognised algorithm identifier.
var ErrUnsupportedSignatureAlgorithm = errors.New("unsupported signature algorithm")

// ErrSignatureRequired is returned when a signature is required but the config
// carries none.
var ErrSignatureRequired = errors.New("signature required")

// Signer provides cryptographic signing capabilities.
//
// A Signer holds a secp256k1 Schnorr key, an ML-DSA-65 key, or both (hybrid):
//
//   - Schnorr only (NewSigner, NewSignerFromKey): writes one
//     SignatureAlgorithmV2 signature. Not quantum-resistant.
//   - ML-DSA only (NewMLDSASigner, NewMLDSASignerFromSeed): writes one
//     SignatureAlgorithmMLDSA65 signature.
//   - Hybrid (NewHybridSigner, NewHybridSignerFromKeys): writes a
//     SignatureAlgorithmSchnorrV3 and a SignatureAlgorithmMLDSA65 signature;
//     verification against the signer's public key requires both.
type Signer struct {
	privateKey string // hex secp256k1 private key; empty when the signer has no Schnorr key
	publicKey  string // hex x-only secp256k1 public key
	mldsaKey   *mldsa.PrivateKey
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

// NewMLDSASigner creates a post-quantum signer with a generated ML-DSA-65 key.
func NewMLDSASigner() (*Signer, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	return &Signer{mldsaKey: key}, nil
}

// NewMLDSASignerFromSeed creates a post-quantum signer from a hex-encoded
// 32-byte ML-DSA seed (the FIPS 204 private key seed).
func NewMLDSASignerFromSeed(seed string) (*Signer, error) {
	key, err := decodeMLDSASeed(seed)
	if err != nil {
		return nil, err
	}
	return &Signer{mldsaKey: key}, nil
}

// NewHybridSigner creates a hybrid signer with generated Schnorr and
// ML-DSA-65 keys.
func NewHybridSigner() (*Signer, error) {
	signer, err := NewSigner()
	if err != nil {
		return nil, err
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	signer.mldsaKey = key
	return signer, nil
}

// NewHybridSignerFromKeys creates a hybrid signer from a hex secp256k1 private
// key and a hex-encoded 32-byte ML-DSA seed. Reusing the Schnorr key that
// signed an existing chain lets Manager.CounterSign vouch for that chain.
func NewHybridSignerFromKeys(schnorrPrivateKey, mldsaSeed string) (*Signer, error) {
	signer, err := NewSignerFromKey(schnorrPrivateKey)
	if err != nil {
		return nil, err
	}
	key, err := decodeMLDSASeed(mldsaSeed)
	if err != nil {
		return nil, err
	}
	signer.mldsaKey = key
	return signer, nil
}

// PublicKey returns the signer's public key in the form accepted by
// VerifyConfigSignature and WithSignatureVerification:
//
//   - Schnorr only: the hex x-only secp256k1 key.
//   - ML-DSA only: "mldsa65:" followed by the unpadded base64url key.
//   - Hybrid: both, joined by "+". Verifying against it requires both
//     signatures, so a forged Schnorr signature alone is not enough.
func (s *Signer) PublicKey() string {
	parts := make([]string, 0, 2)
	if s.publicKey != "" {
		parts = append(parts, s.publicKey)
	}
	if s.mldsaKey != nil {
		parts = append(parts, mldsaKeyPrefix+base64.RawURLEncoding.EncodeToString(s.mldsaKey.PublicKey().Bytes()))
	}
	return strings.Join(parts, publicKeySeparator)
}

// PostQuantum reports whether the signer produces a quantum-resistant
// signature (that is, whether it holds an ML-DSA key).
func (s *Signer) PostQuantum() bool {
	return s.mldsaKey != nil
}

// schnorrOnly reports whether the signer writes the single-signature v2 format.
func (s *Signer) schnorrOnly() bool {
	return s.mldsaKey == nil
}

// Sign signs a config.
//
// A Schnorr-only signer writes (and replaces) the SignatureAlgorithmV2
// signature. A post-quantum or hybrid signer adds its signatures to
// Meta.Signatures, replacing its own earlier ones and leaving everything else,
// so signing an already-signed config counter-signs it.
func (s *Signer) Sign(cfg *Config) error {
	if cfg.Meta.CS == "" {
		return errors.New("config must have checksum before signing")
	}

	if s.schnorrOnly() {
		hash := makeSigningHashV2(cfg)
		sig, err := s.signHash(hash[:])
		if err != nil {
			return err
		}

		cfg.Meta.Signature = hex.EncodeToString(sig)
		cfg.Meta.SigAlg = SignatureAlgorithmV2
		return nil
	}

	// Build every signature before touching cfg, so a failure leaves it as is.
	var added []ConfigSignature

	if s.privateKey != "" {
		payload, err := makeSigningPayloadV3(cfg, SignatureAlgorithmSchnorrV3)
		if err != nil {
			return err
		}
		hash := sha256.Sum256(payload)
		sig, err := s.signHash(hash[:])
		if err != nil {
			return err
		}
		pub, err := hex.DecodeString(s.publicKey)
		if err != nil {
			return err
		}
		added = append(added, newConfigSignature(SignatureAlgorithmSchnorrV3, pub, sig))
	}

	payload, err := makeSigningPayloadV3(cfg, SignatureAlgorithmMLDSA65)
	if err != nil {
		return err
	}
	sig, err := s.mldsaKey.Sign(nil, payload, &mldsa.Options{Context: mldsaSigningContext})
	if err != nil {
		return err
	}
	added = append(added, newConfigSignature(SignatureAlgorithmMLDSA65, s.mldsaKey.PublicKey().Bytes(), sig))

	// Copy before modifying: the slice may be shared with another Config.
	sigs := make([]ConfigSignature, 0, len(cfg.Meta.Signatures)+len(added))
	for _, existing := range cfg.Meta.Signatures {
		replaced := false
		for _, a := range added {
			if existing.Alg == a.Alg && existing.KeyID == a.KeyID {
				replaced = true
				break
			}
		}
		if !replaced {
			sigs = append(sigs, existing)
		}
	}
	sigs = append(sigs, added...)

	cfg.Meta.Signatures = sigs
	return nil
}

// Verify verifies a config's signature.
func (s *Signer) Verify(cfg *Config, publicKey string) error {
	return VerifyConfigSignature(cfg, publicKey)
}

// VerifyConfigSignature verifies that a config is validly signed by the given
// public key, without requiring a Signer instance.
//
// publicKey is a hex Schnorr key, an "mldsa65:" key, or several keys joined by
// "+" (as returned by a hybrid Signer's PublicKey). With several keys, the
// config must carry a valid signature from every one of them; a missing one
// fails with ErrSignatureRequired. Signatures of algorithms this version does
// not know are ignored.
func VerifyConfigSignature(cfg *Config, publicKey string) error {
	if !cfg.Meta.Signed() {
		return fmt.Errorf("%w: config has no signature", ErrSignatureRequired)
	}

	keys, err := parsePublicKey(publicKey)
	if err != nil {
		return err
	}

	for _, key := range keys {
		if err := key.verify(cfg); err != nil {
			return err
		}
	}
	return nil
}

// verificationKey is one parsed component of a public key string.
type verificationKey struct {
	schnorr *btcec.PublicKey
	mldsa   *mldsa.PublicKey
}

func parsePublicKey(publicKey string) ([]verificationKey, error) {
	parts := strings.Split(publicKey, publicKeySeparator)
	keys := make([]verificationKey, 0, len(parts))

	for _, part := range parts {
		part = strings.TrimSpace(part)

		if encoded, ok := strings.CutPrefix(part, mldsaKeyPrefix); ok {
			raw, err := base64.RawURLEncoding.DecodeString(encoded)
			if err != nil {
				return nil, fmt.Errorf("invalid public key: %w", err)
			}
			pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
			if err != nil {
				return nil, fmt.Errorf("invalid public key: %w", err)
			}
			keys = append(keys, verificationKey{mldsa: pub})
			continue
		}

		raw, err := hex.DecodeString(strings.TrimPrefix(part, schnorrKeyPrefix))
		if err != nil {
			return nil, fmt.Errorf("invalid public key: %w", err)
		}
		pub, err := schnorr.ParsePubKey(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid public key: %w", err)
		}
		keys = append(keys, verificationKey{schnorr: pub})
	}

	return keys, nil
}

// verify checks that cfg carries at least one valid signature made by this key.
func (k verificationKey) verify(cfg *Config) error {
	if k.mldsa != nil {
		return k.verifyMLDSA(cfg)
	}
	return k.verifySchnorr(cfg)
}

func (k verificationKey) verifySchnorr(cfg *Config) error {
	var firstErr error
	note := func(err error) {
		if firstErr == nil {
			firstErr = err
		}
	}

	if cfg.Meta.Signature != "" {
		switch cfg.Meta.SigAlg {
		case SignatureAlgorithmV2:
			hash := makeSigningHashV2(cfg)
			sig, err := hex.DecodeString(cfg.Meta.Signature)
			if err != nil {
				note(fmt.Errorf("invalid signature: %w", err))
			} else if err := verifySchnorrHash(hash[:], sig, k.schnorr); err != nil {
				note(err)
			} else {
				return nil
			}
		default:
			note(fmt.Errorf("%w: %q", ErrUnsupportedSignatureAlgorithm, cfg.Meta.SigAlg))
		}
	}

	for _, entry := range cfg.Meta.Signatures {
		if entry.Alg != SignatureAlgorithmSchnorrV3 {
			continue
		}
		sig, err := base64.RawURLEncoding.DecodeString(entry.Sig)
		if err != nil {
			note(fmt.Errorf("invalid signature: %w", err))
			continue
		}
		payload, err := makeSigningPayloadV3(cfg, SignatureAlgorithmSchnorrV3)
		if err != nil {
			return err
		}
		hash := sha256.Sum256(payload)
		if err := verifySchnorrHash(hash[:], sig, k.schnorr); err != nil {
			note(err)
			continue
		}
		return nil
	}

	if firstErr != nil {
		return firstErr
	}
	return fmt.Errorf("%w: config has no Schnorr signature", ErrSignatureRequired)
}

func (k verificationKey) verifyMLDSA(cfg *Config) error {
	var firstErr error

	for _, entry := range cfg.Meta.Signatures {
		if entry.Alg != SignatureAlgorithmMLDSA65 {
			continue
		}
		sig, err := base64.RawURLEncoding.DecodeString(entry.Sig)
		if err == nil {
			var payload []byte
			payload, err = makeSigningPayloadV3(cfg, SignatureAlgorithmMLDSA65)
			if err != nil {
				return err
			}
			err = mldsa.Verify(k.mldsa, payload, sig, &mldsa.Options{Context: mldsaSigningContext})
			if err == nil {
				return nil
			}
		}
		if firstErr == nil {
			firstErr = fmt.Errorf("invalid signature: %w", err)
		}
	}

	if firstErr != nil {
		return firstErr
	}
	return fmt.Errorf("%w: config has no ML-DSA-65 signature", ErrSignatureRequired)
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

// makeSigningPayloadV3 builds the message signed by v3 algorithms.
//
// It names the signature algorithm (so a signature cannot be replayed as
// another algorithm's), the checksum and its algorithm, the version and time,
// and a SHA-512 digest of the canonical content. Because the content is
// canonicalized, re-serializing it (key order, whitespace) does not invalidate
// the signature. The separate SHA-512 digest keeps the signature's binding to
// the content at full strength even when the chain checksum is SHA-256.
func makeSigningPayloadV3(cfg *Config, alg string) ([]byte, error) {
	canonical, err := canonicalContent(cfg.Content)
	if err != nil {
		return nil, fmt.Errorf("canonicalize content: %w", err)
	}
	contentHash := sha512.Sum512(canonical)

	csAlg := cfg.Meta.CSAlg
	if csAlg == "" {
		csAlg = ChecksumSHA256
	}

	return []byte(fmt.Sprintf("viracochan:sig:v3:%s:%s:%s:%d:%s:%s",
		alg,
		csAlg,
		cfg.Meta.CS,
		cfg.Meta.Version,
		cfg.Meta.Time.UTC().Format(time.RFC3339Nano),
		hex.EncodeToString(contentHash[:]))), nil
}

func newConfigSignature(alg string, publicKey, sig []byte) ConfigSignature {
	fingerprint := sha256.Sum256(publicKey)
	return ConfigSignature{
		Alg:   alg,
		KeyID: hex.EncodeToString(fingerprint[:8]),
		Sig:   base64.RawURLEncoding.EncodeToString(sig),
	}
}

// signHash makes a Schnorr signature over a 32-byte hash.
func (s *Signer) signHash(hash []byte) ([]byte, error) {
	priv, err := decodePrivateKey(s.privateKey)
	if err != nil {
		return nil, err
	}

	sig, err := schnorr.Sign(priv, hash)
	if err != nil {
		return nil, err
	}

	return sig.Serialize(), nil
}

func verifySchnorrHash(hash, signature []byte, publicKey *btcec.PublicKey) error {
	sig, err := schnorr.ParseSignature(signature)
	if err != nil {
		return fmt.Errorf("invalid signature: %w", err)
	}

	if !sig.Verify(hash, publicKey) {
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

func decodeMLDSASeed(seed string) (*mldsa.PrivateKey, error) {
	seedBytes, err := hex.DecodeString(seed)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-DSA seed: %w", err)
	}
	if len(seedBytes) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("invalid ML-DSA seed length: got %d, want %d", len(seedBytes), mldsa.PrivateKeySize)
	}

	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seedBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-DSA seed: %w", err)
	}
	return key, nil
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
