package viracochan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func policyManager(t *testing.T, storage Storage, opts ...ManagerOption) *Manager {
	t.Helper()
	m, err := NewManager(storage, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func policySigner(t *testing.T) *Signer {
	t.Helper()
	s, err := NewSigner()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// A verifying manager must not write a version it would itself reject.
func TestVerifyingManagerRefusesUnacceptableWrites(t *testing.T) {
	ctx := context.Background()
	signer := policySigner(t)

	managers := map[string]func(Storage) *Manager{
		"no signer": func(s Storage) *Manager {
			return policyManager(t, s, WithSignatureVerification(signer.PublicKey()))
		},
		"untrusted signer": func(s Storage) *Manager {
			return policyManager(t, s, WithSigner(policySigner(t)), WithSignatureVerification(signer.PublicKey()))
		},
	}

	for name, newManager := range managers {
		t.Run(name, func(t *testing.T) {
			storage := NewMemoryStorage()
			writer := policyManager(t, storage, WithSigner(signer), WithSignatureVerification())
			if _, err := writer.Create(ctx, "app", map[string]int{"a": 1}); err != nil {
				t.Fatal(err)
			}

			m := newManager(storage)
			if _, err := m.Update(ctx, "app", map[string]int{"a": 2}); err == nil {
				t.Error("Update must be refused")
			}
			if _, err := m.Rollback(ctx, "app", 1); err == nil {
				t.Error("Rollback must be refused")
			}
			if _, err := m.Create(ctx, "new", map[string]int{"a": 1}); err == nil {
				t.Error("Create must be refused")
			}
			if name == "no signer" {
				if _, err := m.Update(ctx, "app", 1); !errors.Is(err, ErrSignatureRequired) {
					t.Errorf("want ErrSignatureRequired, got %v", err)
				}
			}

			// Nothing was written: the chain is intact for everyone else.
			fresh := policyManager(t, storage, WithSigner(signer), WithSignatureVerification())
			latest, err := fresh.GetLatest(ctx, "app")
			if err != nil {
				t.Fatalf("chain must stay readable: %v", err)
			}
			if latest.Meta.Version != 1 {
				t.Fatalf("want version 1, got %d", latest.Meta.Version)
			}
			if _, err := fresh.Update(ctx, "app", map[string]int{"a": 3}); err != nil {
				t.Fatalf("chain must stay writable: %v", err)
			}
			if exists, _ := storage.Exists(ctx, "configs/new/v1.json"); exists {
				t.Error("refused Create left a file behind")
			}
		})
	}
}

// Journal entries without an embedded config must not let a chain pass
// ValidateChain unverified.
func TestValidateChainChecksConfiglessEntries(t *testing.T) {
	ctx := context.Background()
	signer := policySigner(t)

	t.Run("forged journal", func(t *testing.T) {
		storage := NewMemoryStorage()
		journal := `{"id":"x","v":1,"cs":"aa","t":"2026-01-01T00:00:00Z","op":"create"}
{"id":"x","v":2,"cs":"bb","prev_cs":"aa","t":"2026-01-02T00:00:00Z","op":"update"}
`
		if err := storage.Write(ctx, "journal.jsonl", []byte(journal)); err != nil {
			t.Fatal(err)
		}
		m := policyManager(t, storage, WithSignatureVerification(signer.PublicKey()))
		if err := m.ValidateChain(ctx, "x"); err == nil {
			t.Fatal("a journal with no configs behind it must not validate")
		}
	})

	t.Run("stripped configs fall back to stored files", func(t *testing.T) {
		storage := NewMemoryStorage()
		w := policyManager(t, storage, WithSigner(signer), WithSignatureVerification())
		if _, err := w.Create(ctx, "app", map[string]int{"a": 1}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Update(ctx, "app", map[string]int{"a": 2}); err != nil {
			t.Fatal(err)
		}
		stripJournalConfigs(t, storage)

		m := policyManager(t, storage, WithSignatureVerification(signer.PublicKey()))
		if err := m.ValidateChain(ctx, "app"); err != nil {
			t.Fatalf("signed stored files must satisfy the policy: %v", err)
		}

		// Now replace a stored file with an unsigned copy.
		cfg, err := loadConfigAtPath(ctx, storage, "configs/app/v1.json")
		if err != nil {
			t.Fatal(err)
		}
		cfg.Meta.Signature, cfg.Meta.SigAlg = "", ""
		if err := writeConfigAtPath(ctx, storage, "configs/app/v1.json", cfg); err != nil {
			t.Fatal(err)
		}
		if err := m.ValidateChain(ctx, "app"); !errors.Is(err, ErrSignatureRequired) {
			t.Fatalf("want ErrSignatureRequired, got %v", err)
		}
	})
}

func stripJournalConfigs(t *testing.T, storage Storage) {
	t.Helper()
	ctx := context.Background()
	raw, err := storage.Read(ctx, "journal.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var entry JournalEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatal(err)
		}
		entry.Config = nil
		data, _ := json.Marshal(&entry)
		out.Write(data)
		out.WriteByte('\n')
	}
	if err := storage.Write(ctx, "journal.jsonl", []byte(out.String())); err != nil {
		t.Fatal(err)
	}
}

// A validly signed config stored under another version's name is rejected.
func TestSignedConfigCannotReplaceAnotherVersion(t *testing.T) {
	ctx := context.Background()
	signer := policySigner(t)
	storage := NewMemoryStorage()
	w := policyManager(t, storage, WithSigner(signer), WithSignatureVerification())
	if _, err := w.Create(ctx, "app", map[string]string{"k": "one"}); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"two", "three"} {
		if _, err := w.Update(ctx, "app", map[string]string{"k": k}); err != nil {
			t.Fatal(err)
		}
	}

	old, err := storage.Read(ctx, "configs/app/v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.Write(ctx, "configs/app/v3.json", old); err != nil {
		t.Fatal(err)
	}

	r := policyManager(t, storage, WithSignatureVerification(signer.PublicKey()))
	if cfg, err := r.Get(ctx, "app", 3); err == nil {
		t.Fatalf("Get(3) returned version %d content %s", cfg.Meta.Version, cfg.Content)
	}
}

// Journal entry fields that order the chain must agree with the signed config,
// so entries cannot be rearranged to present an old version as the latest.
func TestJournalEntriesCannotBeReordered(t *testing.T) {
	ctx := context.Background()
	signer := policySigner(t)
	storage := NewMemoryStorage()
	w := policyManager(t, storage, WithSigner(signer), WithSignatureVerification())
	if _, err := w.Create(ctx, "app", map[string]string{"k": "one"}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Update(ctx, "app", map[string]string{"k": "two"}); err != nil {
		t.Fatal(err)
	}

	raw, err := storage.Read(ctx, "journal.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var entries []map[string]json.RawMessage
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var e map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, e)
	}
	first, second := entries[0], entries[1]

	// Present the second config as the head and the first as its successor.
	forged := fmt.Sprintf(
		`{"id":"app","v":1,"cs":%s,"t":%s,"op":"create","config":%s}`+"\n"+
			`{"id":"app","v":2,"cs":%s,"prev_cs":%s,"t":%s,"op":"update","config":%s}`+"\n",
		second["cs"], first["t"], second["config"],
		first["cs"], second["cs"], second["t"], first["config"])
	if err := storage.Write(ctx, "journal.jsonl", []byte(forged)); err != nil {
		t.Fatal(err)
	}

	r := policyManager(t, storage, WithSignatureVerification(signer.PublicKey()))
	if cfg, err := r.GetLatest(ctx, "app"); err == nil {
		t.Fatalf("GetLatest returned version %d content %s from a reordered journal", cfg.Meta.Version, cfg.Content)
	}
	if err := r.ValidateChain(ctx, "app"); err == nil {
		t.Fatal("ValidateChain accepted a reordered journal")
	}
}

// A stored version that fails its checksum must fail GetHistory, not vanish
// from the result.
func TestGetHistoryReportsCorruptedVersion(t *testing.T) {
	ctx := context.Background()
	storage := NewMemoryStorage()
	m := policyManager(t, storage)
	if _, err := m.Create(ctx, "app", map[string]int{"a": 1}); err != nil {
		t.Fatal(err)
	}
	for _, a := range []int{2, 3} {
		if _, err := m.Update(ctx, "app", map[string]int{"a": a}); err != nil {
			t.Fatal(err)
		}
	}

	raw, err := storage.Read(ctx, "configs/app/v2.json")
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), `"a":2`, `"a":666`, 1)
	if tampered == string(raw) {
		t.Fatal("test setup: content not found")
	}
	if err := storage.Write(ctx, "configs/app/v2.json", []byte(tampered)); err != nil {
		t.Fatal(err)
	}

	history, err := m.GetHistory(ctx, "app")
	if !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("want ErrChecksumMismatch, got %d configs and err=%v", len(history), err)
	}
}
