# Viracochan

A Go library for versioned configuration management with cryptographic integrity, journaling, and state reconstruction capabilities. Heavily inspired by [this article](https://canny.substack.com/p/merkleforest-privacy) .

## Features

- **Versioned Configurations**: Every change creates a new immutable version
- **Cryptographic Integrity**: SHA-256 checksums (SHA-384/SHA-512 optional) ensure data integrity
- **Chain Validation**: Each version links to its predecessor via checksums
- **Journaling**: All changes are recorded in an append-only journal
- **State Reconstruction**: Rebuild state from scattered data sources
- **Optional Signing**: secp256k1 Schnorr, post-quantum ML-DSA-65, or both (hybrid)
- **Storage Abstraction**: Works with any filesystem-like storage backend
- **Deterministic Checksums**: Canonical JSON ensures reproducible checksums

## Installation

```bash
go get github.com/source-c/viracochan
```

Requires Go 1.27 or newer.

## Quick Start

```go
package main

import (
    "context"
    "log"
    "github.com/source-c/viracochan"
)

func main() {
    ctx := context.Background()

    // Create storage backend
    storage := viracochan.NewMemoryStorage()

    // Create manager
    manager, err := viracochan.NewManager(storage)
    if err != nil {
        log.Fatal(err)
    }

    // Create configuration (fails with ErrAlreadyExists if the ID exists)
    config := map[string]interface{}{
        "database": map[string]interface{}{
            "host": "localhost",
            "port": 5432,
        },
    }

    cfg, err := manager.Create(ctx, "app-config", config)
    if err != nil {
        log.Fatal(err)
    }

    log.Printf("Created config version %d", cfg.Meta.Version)
}
```

## Core Concepts

### Configuration Metadata

Every configuration has metadata that ensures integrity and tracks history:

```go
type Meta struct {
    Version   uint64    `json:"v"`                 // Auto-incremented version
    Time      time.Time `json:"t"`                 // UTC timestamp
    PrevCS    string    `json:"prev_cs,omitempty"` // Previous version's checksum
    CS        string    `json:"cs"`                // Current checksum
    CSAlg     string    `json:"cs_alg,omitempty"`  // Checksum algorithm; empty means SHA-256
    Signature string    `json:"sig,omitempty"`     // Schnorr-only signature (v2 format)
    SigAlg    string    `json:"sig_alg,omitempty"` // Algorithm of that signature

    Signatures []ConfigSignature `json:"sigs,omitempty"` // Further algorithm-tagged signatures
}
```

### Chain Validation

Configurations form a chain where each version:
- Has a version number exactly 1 higher than its predecessor
- Contains the checksum of the previous version
- Has a timestamp >= its predecessor
- Has a valid checksum of its canonical content

### Journaling

All operations are recorded in a journal that enables:
- Audit trail of all changes
- State reconstruction from journal entries
- Recovery from scattered or incomplete data

### State Reconstruction

The library can reconstruct the latest state from various sources:
- Complete journal entries
- Scattered configuration files
- Out-of-order entries (using the `Resequence` algorithm)

## Storage Backends

### Memory Storage (Testing)

```go
storage := viracochan.NewMemoryStorage()
```

### File Storage (Production)

```go
storage, err := viracochan.NewFileStorage("/var/lib/myapp/configs")
```

Writes are atomic (temp file plus rename), and the journal is appended in
place. Whether writes are also flushed to stable storage (fsync) before they
return is controlled by `WithSync`:

```go
// Durable: a completed write survives a crash or power loss
storage, err := viracochan.NewFileStorage(dir, viracochan.WithSync(true))

// Fast: recent writes can be lost if the machine goes down
storage, err = viracochan.NewFileStorage(dir, viracochan.WithSync(false))
```

The default is **on for Linux and FreeBSD and off on every other platform**
(set at build time). Syncing costs one or more device flushes per write, and
on macOS each one is a full flush to the physical disk. Pass `WithSync`
explicitly when the choice matters; `storage.SyncEnabled()` reports what is
in effect.

### Custom Storage

Implement the `Storage` interface:

```go
type Storage interface {
    Read(ctx context.Context, path string) ([]byte, error)
    Write(ctx context.Context, path string, data []byte) error
    List(ctx context.Context, prefix string) ([]string, error)
    Delete(ctx context.Context, path string) error
    Exists(ctx context.Context, path string) (bool, error)
}
```

A storage may also implement the optional `Appender` interface
(`Append(ctx, path, data) error`). The journal then writes only the new entry
instead of rewriting the whole file on every change.

## Cryptographic Signing

Enable native secp256k1 Schnorr signatures for authentication. Post-quantum
and hybrid signing is described [below](#post-quantum-signatures).

Schnorr-signed configs carry two metadata fields: `sig` (the hex-encoded Schnorr
signature) and `sig_alg` (currently `"vc-schnorr-secp256k1-v2"`, exposed as
the `SignatureAlgorithmV2` constant). Both fields, and the `sigs` list used by
the post-quantum signers, are excluded from the checksum calculation so
signing never alters the integrity chain.

```go
// Create signer (generates a new keypair)
signer, err := viracochan.NewSigner()

// Or recreate from an existing hex-encoded private key
signer, err := viracochan.NewSignerFromKey(privateKey)

// Create manager with signing — all Create/Update calls will be signed
manager, err := viracochan.NewManager(
    storage,
    viracochan.WithSigner(signer),
)

// Verify via manager
err = manager.Verify(cfg, signer.PublicKey())

// Or verify without a Signer instance (only the public key is needed)
err = viracochan.VerifyConfigSignature(cfg, publicKey)
```

Signatures are only checked on read when you ask for it. To make a manager
reject anything not signed by a trusted key (including configs whose signature
was stripped), enable verification:

```go
manager, err := viracochan.NewManager(
    storage,
    viracochan.WithSignatureVerification(trustedPublicKey), // one or more keys
)

// With no keys given, the configured signer's own public key is trusted
manager, err = viracochan.NewManager(
    storage,
    viracochan.WithSigner(signer),
    viracochan.WithSignatureVerification(),
)
```

Unsigned configs then fail with `ErrSignatureRequired` on `Get`, `GetLatest`,
`GetHistory`, `Reconstruct`, `ValidateChain`, `Import`, `Export`, `Update` and
`Rollback`. `VerifyChainSignatures` likewise fails on any unsigned config.

A verifying manager also refuses to write what it could not read back:
`Create`, `Update` and `Rollback` fail without a signer, or with a signer
whose key is not trusted.

The signature does not cover the ID a config is stored under. With write
access to the storage one still cannot forge or alter a config, but can copy a
signed config to another ID or delete the newest versions. Protect the storage
accordingly.

### Post-quantum signatures

Schnorr signatures can be forged by a sufficiently large quantum computer.
Viracochan can sign with ML-DSA-65 (FIPS 204, from Go's `crypto/mldsa`,
which requires Go 1.27) instead of, or alongside, Schnorr:

```go
// Hybrid: every config gets a Schnorr and an ML-DSA-65 signature
signer, err := viracochan.NewHybridSigner()
signer, err = viracochan.NewHybridSignerFromKeys(schnorrPrivateKeyHex, mldsaSeedHex)

// ML-DSA-65 only
signer, err = viracochan.NewMLDSASigner()
signer, err = viracochan.NewMLDSASignerFromSeed(mldsaSeedHex) // 32-byte seed, hex

manager, err := viracochan.NewManager(
    storage,
    viracochan.WithSigner(signer),
    viracochan.WithSignatureVerification(), // enforce the signer's own key
)
```

| Signer | Writes | `PublicKey()` |
|---|---|---|
| `NewSigner` (Schnorr only) | `sig` / `sig_alg` = `vc-schnorr-secp256k1-v2`, unchanged | hex key |
| `NewMLDSASigner` | one `sigs` entry, `vc-mldsa65-v3` | `mldsa65:<base64url>` |
| `NewHybridSigner` | two `sigs` entries, `vc-schnorr-secp256k1-v3` and `vc-mldsa65-v3` | `<hex>+mldsa65:<base64url>` |

A public key made of several keys joined by `+` requires a valid signature
from **every** one of them. Trusting a hybrid key therefore rejects a config
that carries only a Schnorr signature, which is what someone who had broken
the Schnorr key could produce. Trusting just the Schnorr half gives no
post-quantum protection.

v3 signatures cover the canonical form of the content, so re-serializing a
config (key order, whitespace) does not invalidate them. An ML-DSA-65
signature is 3,309 bytes (about 4.4 KB encoded) and is stored in both the
config file and the journal entry.

#### Counter-signing existing chains

Existing versions keep their Schnorr-only signatures and would be rejected by
a hybrid policy. `CounterSign` adds the new signatures to every stored version
and journal entry without removing the old ones. Run it while the Schnorr
signatures can still be trusted; afterwards they prove nothing.

```go
hybrid, err := viracochan.NewHybridSignerFromKeys(currentSchnorrKeyHex, newMLDSASeedHex)
manager, err := viracochan.NewManager(storage, viracochan.WithSigner(hybrid))

report, err := manager.CounterSign(ctx, viracochan.CounterSignOptions{DryRun: true})
report, err = manager.CounterSign(ctx, viracochan.CounterSignOptions{})
```

Every chain is validated first, and each existing signature must verify
against the signer's own Schnorr key or one of `ExistingKeys`; unsigned
configs are refused unless `AllowUnsigned` is set. If anything is refused,
nothing is written. From the command line:

```bash
export VIRACOCHAN_MLDSA_SEED=$(openssl rand -hex 32)   # keep this secret and safe
export VIRACOCHAN_SCHNORR_KEY=<hex-key>                # the key already in use

go run ./cmd/countersign -dir /var/lib/myapp/configs -dry-run
go run ./cmd/countersign -dir /var/lib/myapp/configs
```

Legacy v0.1.x signatures must be migrated first (below), with a Schnorr-only
signer.

For a complete walkthrough run `go run ./cmd/demo-post-quantum`; runnable
examples are in `example_test.go`.

#### Key handling

The library never stores private keys: you pass them in when creating a
signer and keeping them safe is up to you. Both keys are 32 random bytes in
hex (`openssl rand -hex 32`), the Schnorr private key and the ML-DSA seed.
Signers created without key material (`NewSigner`, `NewMLDSASigner`,
`NewHybridSigner`) generate keys that cannot be read back, so use the
`...FromKey`, `...FromSeed` and `...FromKeys` constructors for keys that must
outlive the process. Readers need only the public key from
`signer.PublicKey()`, which is not secret.

To rotate a key, create a signer with the new key material, run `CounterSign`
with the old public key in `ExistingKeys`, and then sign new versions with the
new signer. `WithSignatureVerification` accepts several public keys, so
readers can trust the old and the new key during the switch and drop the old
one afterwards. A lost key cannot sign new versions, but what it already
signed stays verifiable.

### Checksum algorithm

Checksums are SHA-256 by default, which is not threatened by quantum
computers. If you need SHA-384 or SHA-512 (for example for CNSA 2.0):

```go
manager, err := viracochan.NewManager(
    storage,
    viracochan.WithChecksumAlgorithm(viracochan.ChecksumSHA512),
)
```

New versions are tagged with `cs_alg`, which is itself covered by the
checksum. An existing chain switches from its next version on; earlier
versions keep validating as SHA-256.

### Migrating From v0.1.x

`v0.2.0` replaces the legacy nostr-event signature format with native Schnorr
signatures. Legacy signatures cannot be verified at rest (the nostr event's
`CreatedAt` timestamp was never persisted), so the migrator trusts the checksum
chain for integrity and re-signs each config with the v2 format.

**Batch migration** (all configs and journal entries):

```go
// Preview changes without writing
report, err := manager.MigrateLegacySignatures(ctx, viracochan.SignatureMigrationOptions{
    DryRun: true,
})
fmt.Println(report) // prints per-category counters

// Apply migration
report, err = manager.MigrateLegacySignatures(ctx, viracochan.SignatureMigrationOptions{})
```

The returned `SignatureMigrationReport` contains counters for configs and
journal entries that were migrated, already current, or unsigned.

**Single-config migration** (useful outside the manager):

```go
err := viracochan.MigrateLegacyConfig(cfg, signer)
```

**CLI tool** for file-based storage:

```bash
# Dry-run first
go run ./cmd/migrate-signatures -dir /var/lib/myapp/configs -private-key <hex-key> -dry-run

# Apply
go run ./cmd/migrate-signatures -dir /var/lib/myapp/configs -private-key <hex-key>
```

## Advanced Usage

### Configuration History

```go
// Get all versions
history, err := manager.GetHistory(ctx, "config-id")

// Get specific version
cfg, err := manager.Get(ctx, "config-id", 3)

// Get latest version
latest, err := manager.GetLatest(ctx, "config-id")
```

### Rollback

```go
// Rollback to version 3 (creates new version with old content)
rolled, err := manager.Rollback(ctx, "config-id", 3)
```

### State Reconstruction

```go
// Reconstruct from journal and scattered files
cfg, err := manager.Reconstruct(ctx, "config-id")

// Resequence out-of-order journal entries
journal := viracochan.NewJournal(storage, "journal.jsonl")
entries, _ := journal.ReadAll(ctx)
ordered, err := journal.Resequence(entries)
```

### Import/Export

```go
// Export configuration
data, err := manager.Export(ctx, "config-id")

// Import configuration
err = manager.Import(ctx, "new-id", data)
```

### Watch for Changes

```go
// Watch for configuration updates
ch, err := manager.Watch(ctx, "config-id", 1*time.Second)

for cfg := range ch {
    log.Printf("Config updated to version %d", cfg.Meta.Version)
}
```

### Journal Compaction

```go
// Compact journal to reduce size (keeps recent entries)
err = manager.Compact(ctx)
```

## Validation

The library provides comprehensive validation:

```go
// Validate single configuration (checksum integrity)
err = cfg.Validate()

// Validate chain continuity between two versions
err = cfg2.NextOf(cfg1)

// Validate entire chain via the manager
err = manager.ValidateChain(ctx, "config-id")

// Verify a single config's signature (no Signer instance needed)
err = viracochan.VerifyConfigSignature(cfg, publicKey)

// Verify all signatures in a chain
configs, _ := manager.GetHistory(ctx, "config-id")
err = viracochan.VerifyChainSignatures(configs, publicKey)
```

## Design Philosophy

Viracochan follows these principles:

1. **Immutability**: Once created, versions never change
2. **Determinism**: Same content always produces same checksum
3. **Forward Linking**: Each version knows its predecessor
4. **Self-Validation**: Configurations validate their own integrity
5. **Reconstruction**: State can be rebuilt from any combination of valid data

## Implementation Details

### Canonical JSON

The library uses canonical JSON for deterministic checksums:
- Keys are sorted alphabetically
- Timestamps use RFC3339 with microsecond precision
- Consistent handling of empty/nil values
- No unnecessary whitespace
- Integers are preserved exactly; other numbers are normalized as float64

### Checksum Calculation

```
checksum = HASH(canonical_json_without_cs_and_signatures + timestamp_string)
```

`HASH` is SHA-256 unless `cs_alg` selects SHA-384 or SHA-512.

### Version Chain

```
v1 (cs: abc...) → v2 (prev_cs: abc..., cs: def...) → v3 (prev_cs: def..., cs: ghi...)
```

## Testing

Run the comprehensive test suite:

```bash
go test ./...
```

Run with race detection:

```bash
go test -race ./...
```

## Docs compilation

```bash
cd docs/article
pandoc merkle-forest-privacy.md -s -o merkle-forest-privacy.html --mathjax
```
