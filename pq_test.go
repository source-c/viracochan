package viracochan

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

func newSignedTestConfig(t *testing.T, signer *Signer, content string) *Config {
	t.Helper()
	cfg := &Config{Content: json.RawMessage(content)}
	if err := cfg.UpdateMeta(); err != nil {
		t.Fatalf("UpdateMeta failed: %v", err)
	}
	if err := signer.Sign(cfg); err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	return cfg
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return hex.EncodeToString(b)
}

func newSchnorrKeyHex(t *testing.T) string {
	t.Helper()
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("NewPrivateKey failed: %v", err)
	}
	return hex.EncodeToString(priv.Serialize())
}

func mustSigner(t *testing.T) func(*Signer, error) *Signer {
	t.Helper()
	return func(s *Signer, err error) *Signer {
		t.Helper()
		if err != nil {
			t.Fatalf("signer construction failed: %v", err)
		}
		return s
	}
}

func signatureAlgs(cfg *Config) []string {
	algs := make([]string, 0, len(cfg.Meta.Signatures))
	for _, s := range cfg.Meta.Signatures {
		algs = append(algs, s.Alg)
	}
	return algs
}

// ---- checksum algorithm agility ----

func TestChecksumAlgorithmDefaultIsUntaggedSHA256(t *testing.T) {
	ctx := context.Background()
	manager, err := NewManager(NewMemoryStorage())
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	cfg, err := manager.Create(ctx, "cfg", map[string]int{"a": 1})
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if cfg.Meta.CSAlg != "" {
		t.Errorf("default checksum must stay untagged for compatibility, got %q", cfg.Meta.CSAlg)
	}
	if len(cfg.Meta.CS) != 64 {
		t.Errorf("default checksum must be SHA-256 (64 hex chars), got %d", len(cfg.Meta.CS))
	}
}

func TestChecksumAlgorithmSelectable(t *testing.T) {
	ctx := context.Background()

	for alg, hexLen := range map[string]int{ChecksumSHA256: 64, ChecksumSHA384: 96, ChecksumSHA512: 128} {
		manager, err := NewManager(NewMemoryStorage(), WithChecksumAlgorithm(alg))
		if err != nil {
			t.Fatalf("NewManager(%s) failed: %v", alg, err)
		}
		cfg, err := manager.Create(ctx, "cfg", map[string]int{"a": 1})
		if err != nil {
			t.Fatalf("Create failed: %v", err)
		}
		if cfg.Meta.CSAlg != alg {
			t.Errorf("%s: cs_alg = %q", alg, cfg.Meta.CSAlg)
		}
		if len(cfg.Meta.CS) != hexLen {
			t.Errorf("%s: checksum length = %d, want %d", alg, len(cfg.Meta.CS), hexLen)
		}
		if err := cfg.Validate(); err != nil {
			t.Errorf("%s: Validate failed: %v", alg, err)
		}
		if _, err := manager.Update(ctx, "cfg", map[string]int{"a": 2}); err != nil {
			t.Fatalf("Update failed: %v", err)
		}
		if err := manager.ValidateChain(ctx, "cfg"); err != nil {
			t.Errorf("%s: ValidateChain failed: %v", alg, err)
		}
	}
}

func TestChecksumAlgorithmTagIsBoundAndValidated(t *testing.T) {
	cfg := &Config{Meta: Meta{CSAlg: ChecksumSHA512}, Content: json.RawMessage(`{"a":1}`)}
	if err := cfg.UpdateMeta(); err != nil {
		t.Fatalf("UpdateMeta failed: %v", err)
	}

	retagged := *cfg
	retagged.Meta.CSAlg = ChecksumSHA256
	if err := retagged.Validate(); !errors.Is(err, ErrChecksumMismatch) {
		t.Errorf("changing cs_alg must break the checksum, got %v", err)
	}

	unknown := *cfg
	unknown.Meta.CSAlg = "md5"
	if err := unknown.Validate(); !errors.Is(err, ErrUnsupportedChecksumAlgorithm) {
		t.Errorf("expected ErrUnsupportedChecksumAlgorithm, got %v", err)
	}

	if _, err := NewManager(NewMemoryStorage(), WithChecksumAlgorithm("md5")); !errors.Is(err, ErrUnsupportedChecksumAlgorithm) {
		t.Errorf("NewManager must reject unknown checksum algorithm, got %v", err)
	}
}

func TestChecksumAlgorithmInheritedAndSwitchable(t *testing.T) {
	ctx := context.Background()
	storage := NewMemoryStorage()

	strong, err := NewManager(storage, WithChecksumAlgorithm(ChecksumSHA512))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := strong.Create(ctx, "strong", 1); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	// A manager with no preference keeps the chain's algorithm.
	plain, err := NewManager(storage)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	updated, err := plain.Update(ctx, "strong", 2)
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if updated.Meta.CSAlg != ChecksumSHA512 {
		t.Errorf("chain algorithm must be inherited, got %q", updated.Meta.CSAlg)
	}
	rolled, err := plain.Rollback(ctx, "strong", 1)
	if err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}
	if rolled.Meta.CSAlg != ChecksumSHA512 {
		t.Errorf("rollback must inherit chain algorithm, got %q", rolled.Meta.CSAlg)
	}

	// An existing SHA-256 chain can be moved to a stronger algorithm mid-chain.
	if _, err := plain.Create(ctx, "legacy", 1); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	strong2, err := NewManager(storage, WithChecksumAlgorithm(ChecksumSHA512))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	switched, err := strong2.Update(ctx, "legacy", 2)
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if switched.Meta.CSAlg != ChecksumSHA512 || len(switched.Meta.PrevCS) != 64 {
		t.Errorf("expected sha512 version linked to sha256 predecessor, got alg=%q prev_cs len=%d", switched.Meta.CSAlg, len(switched.Meta.PrevCS))
	}
	for _, id := range []string{"strong", "legacy"} {
		if err := strong2.ValidateChain(ctx, id); err != nil {
			t.Errorf("ValidateChain(%s) failed: %v", id, err)
		}
	}
}

// ---- signature agility ----

func TestSchnorrSignerFormatUnchanged(t *testing.T) {
	signer := mustSigner(t)(NewSigner())
	cfg := newSignedTestConfig(t, signer, `{"a":1}`)

	if cfg.Meta.SigAlg != SignatureAlgorithmV2 || cfg.Meta.Signature == "" || len(cfg.Meta.Signatures) != 0 {
		t.Fatalf("Schnorr-only signer must keep the v2 wire format, got alg=%q sigs=%v", cfg.Meta.SigAlg, signatureAlgs(cfg))
	}
	if signer.PostQuantum() {
		t.Error("Schnorr-only signer is not post-quantum")
	}
	if strings.ContainsAny(signer.PublicKey(), "+:") {
		t.Errorf("Schnorr public key must stay bare hex, got %q", signer.PublicKey())
	}
}

func TestMLDSASignAndVerify(t *testing.T) {
	signer := mustSigner(t)(NewMLDSASigner())
	other := mustSigner(t)(NewMLDSASigner())
	cfg := newSignedTestConfig(t, signer, `{"a":1}`)

	if !signer.PostQuantum() {
		t.Error("ML-DSA signer must report PostQuantum")
	}
	if !strings.HasPrefix(signer.PublicKey(), "mldsa65:") {
		t.Errorf("unexpected public key form %q", signer.PublicKey()[:16])
	}
	if got := signatureAlgs(cfg); len(got) != 1 || got[0] != SignatureAlgorithmMLDSA65 {
		t.Fatalf("expected one %s signature, got %v", SignatureAlgorithmMLDSA65, got)
	}
	if cfg.Meta.Signature != "" || cfg.Meta.SigAlg != "" {
		t.Error("ML-DSA signer must not write the legacy signature fields")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("signatures must not affect the checksum: %v", err)
	}
	if err := VerifyConfigSignature(cfg, signer.PublicKey()); err != nil {
		t.Fatalf("verification failed: %v", err)
	}
	if err := VerifyConfigSignature(cfg, other.PublicKey()); err == nil {
		t.Error("verification with another key must fail")
	}

	tampered := *cfg
	tampered.Content = json.RawMessage(`{"a":2}`)
	if err := VerifyConfigSignature(&tampered, signer.PublicKey()); err == nil {
		t.Error("verification must fail after content tampering")
	}

	versioned := *cfg
	versioned.Meta.Version = 7
	if err := VerifyConfigSignature(&versioned, signer.PublicKey()); err == nil {
		t.Error("verification must fail after version tampering")
	}
}

func TestMLDSASignerFromSeedIsStable(t *testing.T) {
	seed := randomHex(t, 32)
	a := mustSigner(t)(NewMLDSASignerFromSeed(seed))
	b := mustSigner(t)(NewMLDSASignerFromSeed(seed))
	if a.PublicKey() != b.PublicKey() {
		t.Fatal("same seed must yield the same public key")
	}

	cfg := newSignedTestConfig(t, a, `{"a":1}`)
	if err := VerifyConfigSignature(cfg, b.PublicKey()); err != nil {
		t.Fatalf("verification failed: %v", err)
	}

	if _, err := NewMLDSASignerFromSeed("abcd"); err == nil {
		t.Error("short seed must be rejected")
	}
}

func TestHybridSignRequiresBothSignatures(t *testing.T) {
	schnorrKey := newSchnorrKeyHex(t)
	hybrid := mustSigner(t)(NewHybridSignerFromKeys(schnorrKey, randomHex(t, 32)))
	classic := mustSigner(t)(NewSignerFromKey(schnorrKey))

	cfg := newSignedTestConfig(t, hybrid, `{"a":1}`)
	algs := strings.Join(signatureAlgs(cfg), ",")
	if !strings.Contains(algs, SignatureAlgorithmSchnorrV3) || !strings.Contains(algs, SignatureAlgorithmMLDSA65) || len(cfg.Meta.Signatures) != 2 {
		t.Fatalf("hybrid signer must add a Schnorr and an ML-DSA signature, got %v", signatureAlgs(cfg))
	}

	parts := strings.Split(hybrid.PublicKey(), "+")
	if len(parts) != 2 || parts[0] != classic.PublicKey() {
		t.Fatalf("hybrid public key must be <schnorr>+<mldsa65>, got %d parts", len(parts))
	}

	if err := VerifyConfigSignature(cfg, hybrid.PublicKey()); err != nil {
		t.Fatalf("hybrid verification failed: %v", err)
	}
	for _, part := range parts {
		if err := VerifyConfigSignature(cfg, part); err != nil {
			t.Errorf("component key must verify on its own: %v", err)
		}
	}

	// Stripping the ML-DSA signature must fail verification against the hybrid key.
	stripped := *cfg
	stripped.Meta.Signatures = nil
	for _, s := range cfg.Meta.Signatures {
		if s.Alg != SignatureAlgorithmMLDSA65 {
			stripped.Meta.Signatures = append(stripped.Meta.Signatures, s)
		}
	}
	if err := VerifyConfigSignature(&stripped, hybrid.PublicKey()); !errors.Is(err, ErrSignatureRequired) {
		t.Errorf("missing ML-DSA signature: expected ErrSignatureRequired, got %v", err)
	}

	// Downgrade: a valid Schnorr-only signature from the same Schnorr key is
	// what an attacker who broke that key could produce.
	downgraded := newSignedTestConfig(t, classic, `{"a":1}`)
	if err := VerifyConfigSignature(downgraded, classic.PublicKey()); err != nil {
		t.Fatalf("sanity: classic signature must verify with the classic key: %v", err)
	}
	if err := VerifyConfigSignature(downgraded, hybrid.PublicKey()); !errors.Is(err, ErrSignatureRequired) {
		t.Errorf("Schnorr-only config must not satisfy the hybrid key, got %v", err)
	}

	// A corrupted ML-DSA signature is invalid, not merely missing.
	corrupted := *cfg
	corrupted.Meta.Signatures = append([]ConfigSignature(nil), cfg.Meta.Signatures...)
	for i, s := range corrupted.Meta.Signatures {
		if s.Alg == SignatureAlgorithmMLDSA65 {
			corrupted.Meta.Signatures[i].Sig = "AAAA" + s.Sig[4:]
		}
	}
	if err := VerifyConfigSignature(&corrupted, hybrid.PublicKey()); err == nil || errors.Is(err, ErrSignatureRequired) {
		t.Errorf("corrupted ML-DSA signature must be reported as invalid, got %v", err)
	}
}

// v3 signatures cover canonical content, so re-serialization that reorders
// keys or changes whitespace does not invalidate them.
func TestV3SignatureSurvivesReserialization(t *testing.T) {
	hybrid := mustSigner(t)(NewHybridSigner())
	cfg := newSignedTestConfig(t, hybrid, `{"a":1,"b":{"c":2,"d":3}}`)

	reordered := *cfg
	reordered.Content = json.RawMessage("{\n  \"b\": {\"d\": 3, \"c\": 2},\n  \"a\": 1\n}")
	if err := reordered.Validate(); err != nil {
		t.Fatalf("checksum must be order-insensitive: %v", err)
	}
	if err := VerifyConfigSignature(&reordered, hybrid.PublicKey()); err != nil {
		t.Fatalf("v3 signature must survive key reordering: %v", err)
	}
}

func TestSignReplacesOwnSignatureAndKeepsOthers(t *testing.T) {
	first := mustSigner(t)(NewMLDSASigner())
	second := mustSigner(t)(NewMLDSASigner())

	cfg := newSignedTestConfig(t, first, `{"a":1}`)
	if err := second.Sign(cfg); err != nil {
		t.Fatalf("Sign failed: %v", err)
	}
	if err := first.Sign(cfg); err != nil {
		t.Fatalf("re-Sign failed: %v", err)
	}
	if len(cfg.Meta.Signatures) != 2 {
		t.Fatalf("expected 2 signatures (one per signer), got %d", len(cfg.Meta.Signatures))
	}
	if err := VerifyConfigSignature(cfg, first.PublicKey()+"+"+second.PublicKey()); err != nil {
		t.Fatalf("both signers must verify: %v", err)
	}
}

func TestUpdateMetaClearsSignatures(t *testing.T) {
	hybrid := mustSigner(t)(NewHybridSigner())
	cfg := newSignedTestConfig(t, hybrid, `{"a":1}`)
	if err := cfg.UpdateMeta(); err != nil {
		t.Fatalf("UpdateMeta failed: %v", err)
	}
	if cfg.Meta.Signed() {
		t.Fatal("a new version must not inherit the previous version's signatures")
	}
}

func TestVerifyIgnoresUnknownAlgorithmsAndRejectsBadKeys(t *testing.T) {
	signer := mustSigner(t)(NewMLDSASigner())
	cfg := newSignedTestConfig(t, signer, `{"a":1}`)
	cfg.Meta.Signatures = append(cfg.Meta.Signatures, ConfigSignature{Alg: "vc-future-alg-v9", Sig: "AAAA"})

	if err := VerifyConfigSignature(cfg, signer.PublicKey()); err != nil {
		t.Fatalf("unknown algorithms must be ignored: %v", err)
	}
	for _, key := range []string{"", "mldsa65:not-base64!", "mldsa65:AAAA", "zz", signer.PublicKey() + "+"} {
		if err := VerifyConfigSignature(cfg, key); err == nil {
			t.Errorf("malformed public key %q must be rejected", key)
		}
	}
}

func TestHybridSignatureSurvivesExportImport(t *testing.T) {
	ctx := context.Background()
	hybrid := mustSigner(t)(NewHybridSigner())

	source, err := NewManager(NewMemoryStorage(), WithSigner(hybrid))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := source.Create(ctx, "cfg", map[string]interface{}{"x": 1, "y": map[string]int{"z": 2}}); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	exported, err := source.Export(ctx, "cfg")
	if err != nil {
		t.Fatalf("Export failed: %v", err)
	}

	target, err := NewManager(NewMemoryStorage(), WithSignatureVerification(hybrid.PublicKey()))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if err := target.Import(ctx, "cfg", exported); err != nil {
		t.Fatalf("Import of hybrid-signed config failed: %v", err)
	}
}

// stripStoredSignatureAlg removes every signature of the given algorithm from
// all stored copies, as an attacker with storage write access would.
func stripStoredSignatureAlg(t *testing.T, ctx context.Context, storage Storage, id, alg string) {
	t.Helper()

	journal := NewJournal(storage, "journal.jsonl")
	entries, err := journal.ReadAll(ctx)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	store := NewConfigStorage(storage, "configs")
	for _, entry := range entries {
		if entry.ID != id || entry.Config == nil {
			continue
		}
		var kept []ConfigSignature
		for _, s := range entry.Config.Meta.Signatures {
			if s.Alg != alg {
				kept = append(kept, s)
			}
		}
		entry.Config.Meta.Signatures = kept
		if err := store.Save(ctx, id, entry.Config); err != nil {
			t.Fatalf("Save failed: %v", err)
		}
	}
	if err := journal.Rewrite(ctx, entries); err != nil {
		t.Fatalf("Rewrite failed: %v", err)
	}
}

func TestManagerHybridPolicyRejectsDowngrade(t *testing.T) {
	ctx := context.Background()
	storage := NewMemoryStorage()
	hybrid := mustSigner(t)(NewHybridSigner())

	writer, err := NewManager(storage, WithSigner(hybrid), WithSignatureVerification())
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := writer.Create(ctx, "cfg", map[string]int{"a": 1}); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if _, err := writer.Update(ctx, "cfg", map[string]int{"a": 2}); err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	reader, err := NewManager(storage, WithSignatureVerification(hybrid.PublicKey()))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if history, err := reader.GetHistory(ctx, "cfg"); err != nil || len(history) != 2 {
		t.Fatalf("hybrid-signed chain must load: len=%d err=%v", len(history), err)
	}
	if err := reader.ValidateChain(ctx, "cfg"); err != nil {
		t.Fatalf("ValidateChain failed: %v", err)
	}

	stripStoredSignatureAlg(t, ctx, storage, "cfg", SignatureAlgorithmMLDSA65)

	reader, err = NewManager(storage, WithSignatureVerification(hybrid.PublicKey()))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := reader.GetLatest(ctx, "cfg"); !errors.Is(err, ErrSignatureRequired) {
		t.Errorf("GetLatest: Schnorr-only config must be rejected under a hybrid policy, got %v", err)
	}
	if err := reader.ValidateChain(ctx, "cfg"); !errors.Is(err, ErrSignatureRequired) {
		t.Errorf("ValidateChain: expected ErrSignatureRequired, got %v", err)
	}
}

// ---- counter-signing existing chains ----

type counterSignFixture struct {
	storage    *MemoryStorage
	schnorrKey string
	classic    *Signer
	hybrid     *Signer
}

// newCounterSignFixture builds a 3-version chain signed with Schnorr v2 only,
// and a hybrid signer that reuses the same Schnorr key.
func newCounterSignFixture(t *testing.T) *counterSignFixture {
	t.Helper()
	ctx := context.Background()

	f := &counterSignFixture{storage: NewMemoryStorage(), schnorrKey: newSchnorrKeyHex(t)}
	f.classic = mustSigner(t)(NewSignerFromKey(f.schnorrKey))
	f.hybrid = mustSigner(t)(NewHybridSignerFromKeys(f.schnorrKey, randomHex(t, 32)))

	writer, err := NewManager(f.storage, WithSigner(f.classic))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := writer.Create(ctx, "cfg", map[string]int{"a": 1}); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	for i := 2; i <= 3; i++ {
		if _, err := writer.Update(ctx, "cfg", map[string]int{"a": i}); err != nil {
			t.Fatalf("Update failed: %v", err)
		}
	}
	return f
}

func (f *counterSignFixture) manager(t *testing.T, signer *Signer) *Manager {
	t.Helper()
	m, err := NewManager(f.storage, WithSigner(signer))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	return m
}

// loadsUnderHybridPolicy reports whether the whole chain is acceptable to a
// reader that trusts only the hybrid key.
func (f *counterSignFixture) loadsUnderHybridPolicy(t *testing.T) error {
	t.Helper()
	ctx := context.Background()
	reader, err := NewManager(f.storage, WithSignatureVerification(f.hybrid.PublicKey()))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	history, err := reader.GetHistory(ctx, "cfg")
	if err != nil {
		return err
	}
	if len(history) != 3 {
		t.Fatalf("expected 3 versions, got %d", len(history))
	}
	if _, err := reader.GetLatest(ctx, "cfg"); err != nil {
		return err
	}
	return reader.ValidateChain(ctx, "cfg")
}

func TestCounterSignUpgradesExistingChain(t *testing.T) {
	ctx := context.Background()
	f := newCounterSignFixture(t)

	if err := f.loadsUnderHybridPolicy(t); !errors.Is(err, ErrSignatureRequired) {
		t.Fatalf("before counter-signing the chain must fail a hybrid policy, got %v", err)
	}

	report, err := f.manager(t, f.hybrid).CounterSign(ctx, CounterSignOptions{})
	if err != nil {
		t.Fatalf("CounterSign failed: %v", err)
	}
	if report.ConfigFilesScanned != 3 || report.ConfigFilesCounterSigned != 3 || report.ConfigFilesAlreadyCurrent != 0 {
		t.Errorf("unexpected config report: %+v", report)
	}
	if report.JournalEntriesScanned != 3 || report.JournalEntriesCounterSigned != 3 {
		t.Errorf("unexpected journal report: %+v", report)
	}

	if err := f.loadsUnderHybridPolicy(t); err != nil {
		t.Fatalf("counter-signed chain must satisfy the hybrid policy: %v", err)
	}

	// Original signatures are preserved, and files agree with the journal.
	store := NewConfigStorage(f.storage, "configs")
	entries, err := NewJournal(f.storage, "journal.jsonl").ReadAll(ctx)
	if err != nil {
		t.Fatalf("ReadAll failed: %v", err)
	}
	for _, entry := range entries {
		stored, err := store.Load(ctx, "cfg", entry.Version)
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		if stored.Meta.SigAlg != SignatureAlgorithmV2 {
			t.Errorf("v%d: original v2 signature must be kept", entry.Version)
		}
		if err := VerifyConfigSignature(stored, f.classic.PublicKey()); err != nil {
			t.Errorf("v%d: original Schnorr signature no longer verifies: %v", entry.Version, err)
		}
		a, _ := json.Marshal(stored.Meta)
		b, _ := json.Marshal(entry.Config.Meta)
		if string(a) != string(b) {
			t.Errorf("v%d: config file and journal entry carry different signatures", entry.Version)
		}
	}

	// Running again changes nothing.
	again, err := f.manager(t, f.hybrid).CounterSign(ctx, CounterSignOptions{})
	if err != nil {
		t.Fatalf("second CounterSign failed: %v", err)
	}
	if again.ConfigFilesCounterSigned != 0 || again.ConfigFilesAlreadyCurrent != 3 ||
		again.JournalEntriesCounterSigned != 0 || again.JournalEntriesAlreadyCurrent != 3 {
		t.Errorf("counter-signing must be idempotent: %+v", again)
	}

	// The chain can still be extended afterwards.
	extended := f.manager(t, f.hybrid)
	if _, err := extended.Update(ctx, "cfg", map[string]int{"a": 4}); err != nil {
		t.Fatalf("Update after counter-signing failed: %v", err)
	}
	if err := extended.ValidateChain(ctx, "cfg"); err != nil {
		t.Fatalf("ValidateChain failed: %v", err)
	}
}

func TestCounterSignDryRunWritesNothing(t *testing.T) {
	ctx := context.Background()
	f := newCounterSignFixture(t)

	report, err := f.manager(t, f.hybrid).CounterSign(ctx, CounterSignOptions{DryRun: true})
	if err != nil {
		t.Fatalf("CounterSign failed: %v", err)
	}
	if report.ConfigFilesCounterSigned != 3 || report.JournalEntriesCounterSigned != 3 {
		t.Errorf("dry run must report what would change: %+v", report)
	}
	if err := f.loadsUnderHybridPolicy(t); !errors.Is(err, ErrSignatureRequired) {
		t.Fatalf("dry run must not write signatures, got %v", err)
	}
}

func TestCounterSignRefusesUntrustedHistory(t *testing.T) {
	ctx := context.Background()
	f := newCounterSignFixture(t)

	// A hybrid signer with a different Schnorr key has no basis to vouch for
	// signatures made by someone else.
	stranger := mustSigner(t)(NewHybridSigner())
	if _, err := f.manager(t, stranger).CounterSign(ctx, CounterSignOptions{}); err == nil {
		t.Fatal("history signed by an unknown key must not be counter-signed")
	}
	if err := f.loadsUnderHybridPolicy(t); err == nil {
		t.Fatal("refused counter-signing must not write anything")
	}

	// Naming the key that made the existing signatures allows it.
	report, err := f.manager(t, stranger).CounterSign(ctx, CounterSignOptions{ExistingKeys: []string{f.classic.PublicKey()}})
	if err != nil {
		t.Fatalf("CounterSign with ExistingKeys failed: %v", err)
	}
	if report.ConfigFilesCounterSigned != 3 {
		t.Errorf("unexpected report: %+v", report)
	}
}

func TestCounterSignUnsignedHistoryNeedsOptIn(t *testing.T) {
	ctx := context.Background()
	storage := NewMemoryStorage()
	hybrid := mustSigner(t)(NewHybridSigner())

	plain, err := NewManager(storage)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := plain.Create(ctx, "cfg", 1); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	manager, err := NewManager(storage, WithSigner(hybrid))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := manager.CounterSign(ctx, CounterSignOptions{}); !errors.Is(err, ErrSignatureRequired) {
		t.Fatalf("unsigned history must be refused by default, got %v", err)
	}
	report, err := manager.CounterSign(ctx, CounterSignOptions{AllowUnsigned: true})
	if err != nil {
		t.Fatalf("CounterSign with AllowUnsigned failed: %v", err)
	}
	if report.ConfigFilesCounterSigned != 1 {
		t.Errorf("unexpected report: %+v", report)
	}
}

func TestCounterSignRequiresPostQuantumSigner(t *testing.T) {
	ctx := context.Background()
	f := newCounterSignFixture(t)

	if _, err := f.manager(t, f.classic).CounterSign(ctx, CounterSignOptions{}); err == nil {
		t.Fatal("counter-signing with a Schnorr-only signer adds no protection and must be refused")
	}

	unsigned, err := NewManager(f.storage)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := unsigned.CounterSign(ctx, CounterSignOptions{}); err == nil {
		t.Fatal("counter-signing without a signer must be refused")
	}
}

func TestCounterSignRefusesBrokenChain(t *testing.T) {
	ctx := context.Background()
	f := newCounterSignFixture(t)

	store := NewConfigStorage(f.storage, "configs")
	data, err := f.storage.Read(ctx, store.makeKey("cfg", 2))
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	tampered := strings.Replace(string(data), `"a":2`, `"a":20`, 1)
	if tampered == string(data) {
		t.Fatal("fixture content not found")
	}
	if err := f.storage.Write(ctx, store.makeKey("cfg", 2), []byte(tampered)); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	if _, err := f.manager(t, f.hybrid).CounterSign(ctx, CounterSignOptions{}); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("tampered chain must not be counter-signed, got %v", err)
	}
}

func TestLegacyMigrationRequiresSchnorrOnlySigner(t *testing.T) {
	ctx := context.Background()
	hybrid := mustSigner(t)(NewHybridSigner())

	manager, err := NewManager(NewMemoryStorage(), WithSigner(hybrid))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := manager.MigrateLegacySignatures(ctx, SignatureMigrationOptions{}); err == nil {
		t.Fatal("legacy migration writes v2 signatures and must refuse a post-quantum signer")
	}
}
