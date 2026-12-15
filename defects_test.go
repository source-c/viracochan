package viracochan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
)

// Integers beyond 2^53 must not be rounded through float64 when the checksum
// is computed, otherwise distinct contents share a checksum.
func TestChecksumDistinguishesLargeIntegers(t *testing.T) {
	ctx := context.Background()
	manager, err := NewManager(NewMemoryStorage())
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	cfg, err := manager.Create(ctx, "n", json.RawMessage(`{"amount":9007199254740993}`))
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	tampered := *cfg
	tampered.Content = json.RawMessage(`{"amount":9007199254740992}`)
	if err := tampered.Validate(); !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("tampered large integer must fail validation, got %v", err)
	}
}

// Equivalent spellings of the same number keep producing the same checksum,
// as they did before large integers were handled exactly.
func TestChecksumNumberSpellingsEquivalent(t *testing.T) {
	base := &Config{Content: json.RawMessage(`{"a":100,"b":1.5}`)}
	if err := base.UpdateMeta(); err != nil {
		t.Fatalf("UpdateMeta failed: %v", err)
	}

	for _, content := range []string{`{"a":1e2,"b":1.5}`, `{"a":100.0,"b":1.50}`, `{ "b": 1.5, "a": 100 }`} {
		other := *base
		other.Content = json.RawMessage(content)
		if err := other.Validate(); err != nil {
			t.Errorf("content %s should validate against the same checksum: %v", content, err)
		}
	}
}

// Checksums written before the large-integer fix must still validate.
func TestChecksumBackwardCompatibleWithStoredSample(t *testing.T) {
	data, err := os.ReadFile("app-settings-export.json")
	if err != nil {
		t.Fatalf("read sample: %v", err)
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("unmarshal sample: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("stored sample no longer validates: %v", err)
	}
}

func TestChecksumRejectsTrailingContent(t *testing.T) {
	cfg := &Config{Content: json.RawMessage(`{"a":1} {"b":2}`)}
	if err := cfg.UpdateMeta(); err == nil {
		t.Fatal("expected error for content with trailing data")
	}
}

// Export re-indents the content; the signature must still verify after the
// exported bytes are imported elsewhere.
func TestSignatureSurvivesExportImport(t *testing.T) {
	ctx := context.Background()
	signer, err := NewSigner()
	if err != nil {
		t.Fatalf("NewSigner failed: %v", err)
	}

	source, err := NewManager(NewMemoryStorage(), WithSigner(signer))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := source.Create(ctx, "cfg", map[string]interface{}{"x": 1, "y": map[string]interface{}{"z": 2}}); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	exported, err := source.Export(ctx, "cfg")
	if err != nil {
		t.Fatalf("Export failed: %v", err)
	}

	target, err := NewManager(NewMemoryStorage())
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if err := target.Import(ctx, "cfg", exported); err != nil {
		t.Fatalf("Import failed: %v", err)
	}

	imported, err := target.GetLatest(ctx, "cfg")
	if err != nil {
		t.Fatalf("GetLatest failed: %v", err)
	}
	if err := VerifyConfigSignature(imported, signer.PublicKey()); err != nil {
		t.Fatalf("signature must survive export/import: %v", err)
	}
}

func TestVerifyChainSignaturesRejectsUnsigned(t *testing.T) {
	signer, err := NewSigner()
	if err != nil {
		t.Fatalf("NewSigner failed: %v", err)
	}

	cfg := &Config{Content: json.RawMessage(`{"a":1}`)}
	if err := cfg.UpdateMeta(); err != nil {
		t.Fatalf("UpdateMeta failed: %v", err)
	}
	if err := signer.Sign(cfg); err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	cfg.Meta.Signature = ""
	cfg.Meta.SigAlg = ""

	err = VerifyChainSignatures([]*Config{cfg}, signer.PublicKey())
	if !errors.Is(err, ErrSignatureRequired) {
		t.Fatalf("expected ErrSignatureRequired for stripped signature, got %v", err)
	}
}

func TestManagerVerifyWorksWithoutSigner(t *testing.T) {
	signer, err := NewSigner()
	if err != nil {
		t.Fatalf("NewSigner failed: %v", err)
	}
	cfg := &Config{Content: json.RawMessage(`{"a":1}`)}
	if err := cfg.UpdateMeta(); err != nil {
		t.Fatalf("UpdateMeta failed: %v", err)
	}
	if err := signer.Sign(cfg); err != nil {
		t.Fatalf("Sign failed: %v", err)
	}

	verifier, err := NewManager(NewMemoryStorage())
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if err := verifier.Verify(cfg, signer.PublicKey()); err != nil {
		t.Fatalf("verification needs only the public key: %v", err)
	}
}

// stripStoredSignatures removes signatures from every stored copy of a config,
// as an attacker with write access to the storage would.
func stripStoredSignatures(t *testing.T, ctx context.Context, storage Storage, id string) {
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
		entry.Config.Meta.Signature = ""
		entry.Config.Meta.SigAlg = ""
		if err := store.Save(ctx, id, entry.Config); err != nil {
			t.Fatalf("Save failed: %v", err)
		}
	}
	if err := journal.Rewrite(ctx, entries); err != nil {
		t.Fatalf("Rewrite failed: %v", err)
	}
}

func TestSignatureVerificationRejectsStrippedSignatures(t *testing.T) {
	ctx := context.Background()
	storage := NewMemoryStorage()
	signer, err := NewSigner()
	if err != nil {
		t.Fatalf("NewSigner failed: %v", err)
	}

	writer, err := NewManager(storage, WithSigner(signer))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := writer.Create(ctx, "cfg", map[string]int{"a": 1}); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if _, err := writer.Update(ctx, "cfg", map[string]int{"a": 2}); err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	newReader := func() *Manager {
		reader, err := NewManager(storage, WithSignatureVerification(signer.PublicKey()))
		if err != nil {
			t.Fatalf("NewManager failed: %v", err)
		}
		return reader
	}

	reader := newReader()
	if _, err := reader.GetLatest(ctx, "cfg"); err != nil {
		t.Fatalf("signed chain must load: %v", err)
	}
	if err := reader.ValidateChain(ctx, "cfg"); err != nil {
		t.Fatalf("signed chain must validate: %v", err)
	}

	stripStoredSignatures(t, ctx, storage, "cfg")

	reader = newReader()
	if _, err := reader.GetLatest(ctx, "cfg"); !errors.Is(err, ErrSignatureRequired) {
		t.Errorf("GetLatest: expected ErrSignatureRequired, got %v", err)
	}
	if _, err := reader.Get(ctx, "cfg", 1); !errors.Is(err, ErrSignatureRequired) {
		t.Errorf("Get: expected ErrSignatureRequired, got %v", err)
	}
	if _, err := reader.GetHistory(ctx, "cfg"); !errors.Is(err, ErrSignatureRequired) {
		t.Errorf("GetHistory: expected ErrSignatureRequired, got %v", err)
	}
	if _, err := reader.Reconstruct(ctx, "cfg"); !errors.Is(err, ErrSignatureRequired) {
		t.Errorf("Reconstruct: expected ErrSignatureRequired, got %v", err)
	}
	if err := reader.ValidateChain(ctx, "cfg"); !errors.Is(err, ErrSignatureRequired) {
		t.Errorf("ValidateChain: expected ErrSignatureRequired, got %v", err)
	}
}

func TestSignatureVerificationRejectsUntrustedKey(t *testing.T) {
	ctx := context.Background()
	storage := NewMemoryStorage()
	signer, _ := NewSigner()
	other, _ := NewSigner()

	writer, err := NewManager(storage, WithSigner(other))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := writer.Create(ctx, "cfg", map[string]int{"a": 1}); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	reader, err := NewManager(storage, WithSignatureVerification(signer.PublicKey()))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := reader.GetLatest(ctx, "cfg"); err == nil {
		t.Fatal("config signed by an untrusted key must be rejected")
	}
}

func TestSignatureVerificationRejectsUnsignedImport(t *testing.T) {
	ctx := context.Background()
	signer, _ := NewSigner()

	unsigned, err := NewManager(NewMemoryStorage())
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := unsigned.Create(ctx, "cfg", map[string]int{"a": 1}); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	exported, err := unsigned.Export(ctx, "cfg")
	if err != nil {
		t.Fatalf("Export failed: %v", err)
	}

	target, err := NewManager(NewMemoryStorage(), WithSignatureVerification(signer.PublicKey()))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if err := target.Import(ctx, "cfg", exported); !errors.Is(err, ErrSignatureRequired) {
		t.Fatalf("expected ErrSignatureRequired, got %v", err)
	}
}

func TestSignatureVerificationDefaultsToSignerKey(t *testing.T) {
	ctx := context.Background()
	signer, _ := NewSigner()

	manager, err := NewManager(NewMemoryStorage(), WithSignatureVerification(), WithSigner(signer))
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := manager.Create(ctx, "cfg", map[string]int{"a": 1}); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if _, err := manager.Update(ctx, "cfg", map[string]int{"a": 2}); err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	if _, err := NewManager(NewMemoryStorage(), WithSignatureVerification()); err == nil {
		t.Fatal("verification with neither trusted keys nor a signer must be rejected")
	}
}

func TestCreateRejectsExistingID(t *testing.T) {
	ctx := context.Background()
	storage := NewMemoryStorage()

	manager, err := NewManager(storage)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := manager.Create(ctx, "cfg", 1); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if _, err := manager.Create(ctx, "cfg", 2); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists, got %v", err)
	}

	// A manager with a cold cache must reject it too, and the chain must
	// still be loadable afterwards.
	fresh, err := NewManager(storage)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := fresh.Create(ctx, "cfg", 3); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists from fresh manager, got %v", err)
	}
	latest, err := fresh.GetLatest(ctx, "cfg")
	if err != nil {
		t.Fatalf("GetLatest failed: %v", err)
	}
	if latest.Meta.Version != 1 || string(latest.Content) != "1" {
		t.Fatalf("original config was altered: v%d %s", latest.Meta.Version, latest.Content)
	}
}

// Run with -race: concurrent reads on a cold cache must not race on the cache.
func TestConcurrentGetLatestColdCache(t *testing.T) {
	ctx := context.Background()
	storage := NewMemoryStorage()

	writer, err := NewManager(storage)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	const n = 32
	for i := 0; i < n; i++ {
		if _, err := writer.Create(ctx, fmt.Sprintf("id%d", i), i); err != nil {
			t.Fatalf("Create failed: %v", err)
		}
	}

	reader, err := NewManager(storage)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			if _, err := reader.GetLatest(ctx, fmt.Sprintf("id%d", i)); err != nil {
				t.Errorf("GetLatest failed: %v", err)
			}
		}(i)
		go func(i int) {
			defer wg.Done()
			if _, err := reader.Export(ctx, fmt.Sprintf("id%d", i)); err != nil {
				t.Errorf("Export failed: %v", err)
			}
		}(i)
	}
	wg.Wait()
}

func TestMemoryStorageListRespectsPathBoundary(t *testing.T) {
	ctx := context.Background()
	storage := NewMemoryStorage()

	manager, err := NewManager(storage)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if _, err := manager.Create(ctx, "app", 1); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if _, err := manager.Create(ctx, "app2", 1); err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	for i := 2; i <= 3; i++ {
		if _, err := manager.Update(ctx, "app2", i); err != nil {
			t.Fatalf("Update failed: %v", err)
		}
	}

	history, err := manager.GetHistory(ctx, "app")
	if err != nil {
		t.Fatalf("GetHistory failed: %v", err)
	}
	if len(history) != 1 {
		t.Fatalf("history of %q leaked versions of %q: got %d entries, want 1", "app", "app2", len(history))
	}

	all, err := storage.List(ctx, "")
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(all) != 5 { // 1 + 3 config files and the journal
		t.Fatalf("empty prefix must list everything: got %d paths", len(all))
	}
}
