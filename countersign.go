package viracochan

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// CounterSignOptions controls Manager.CounterSign.
type CounterSignOptions struct {
	// DryRun reports what would change without writing anything.
	DryRun bool

	// ExistingKeys are the public keys whose signatures on the stored configs
	// are trusted. A signed config is counter-signed only if its current
	// signature verifies against one of them, so that counter-signing cannot
	// lend a post-quantum signature to history someone else forged.
	//
	// When empty, the Schnorr key of the manager's hybrid signer is used: the
	// usual case of adding an ML-DSA key next to the Schnorr key already in use.
	ExistingKeys []string

	// AllowUnsigned also counter-signs configs that carry no signature at
	// all, vouching for them on the strength of the checksum chain alone.
	AllowUnsigned bool
}

// CounterSignReport summarizes a counter-signing run.
type CounterSignReport struct {
	ConfigFilesScanned           int // Total config files examined.
	ConfigFilesCounterSigned     int // Config files that received the signer's signatures.
	ConfigFilesAlreadyCurrent    int // Config files already validly signed by the signer.
	JournalEntriesScanned        int // Total journal entries examined.
	JournalEntriesCounterSigned  int // Journal entries that received the signer's signatures.
	JournalEntriesAlreadyCurrent int // Journal entries already validly signed by the signer.
}

// String formats the report for human-readable output.
func (r *CounterSignReport) String() string {
	if r == nil {
		return "no counter-sign report"
	}

	return strings.Join([]string{
		fmt.Sprintf("config files scanned: %d", r.ConfigFilesScanned),
		fmt.Sprintf("config files counter-signed: %d", r.ConfigFilesCounterSigned),
		fmt.Sprintf("config files already current: %d", r.ConfigFilesAlreadyCurrent),
		fmt.Sprintf("journal entries scanned: %d", r.JournalEntriesScanned),
		fmt.Sprintf("journal entries counter-signed: %d", r.JournalEntriesCounterSigned),
		fmt.Sprintf("journal entries already current: %d", r.JournalEntriesAlreadyCurrent),
	}, "\n")
}

// CounterSign adds the manager's post-quantum signatures to every stored
// version of every configuration, and to the journal, without removing the
// signatures already there. It is how a chain signed only with Schnorr keys is
// brought under a post-quantum (or hybrid) verification policy.
//
// It must be run while the existing signatures can still be trusted: once the
// Schnorr key is forgeable, old signatures prove nothing and there is nothing
// left to vouch for.
//
// Before anything is written, every chain's checksums and links are validated
// and every existing signature is checked against ExistingKeys. Any failure
// aborts the run with nothing written. The run is idempotent.
func (m *Manager) CounterSign(ctx context.Context, opts CounterSignOptions) (*CounterSignReport, error) {
	if m.signer == nil {
		return nil, errors.New("no signer configured")
	}
	if !m.signer.PostQuantum() {
		return nil, errors.New("counter-signing requires a post-quantum or hybrid signer")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	cs := &counterSigner{
		signer:        m.signer,
		ownKey:        m.signer.PublicKey(),
		existingKeys:  opts.ExistingKeys,
		allowUnsigned: opts.AllowUnsigned,
		signedByCS:    make(map[string]Meta),
	}
	if len(cs.existingKeys) == 0 && m.signer.publicKey != "" {
		cs.existingKeys = []string{m.signer.publicKey}
	}

	report := &CounterSignReport{}

	configFiles, err := m.loadValidatedConfigFiles(ctx)
	if err != nil {
		return nil, err
	}

	// Sign everything in memory first; write only once nothing was refused.
	var changedFiles []migrationConfigFile
	for _, configFile := range configFiles {
		report.ConfigFilesScanned++

		changed, err := cs.apply(configFile.cfg)
		if err != nil {
			return nil, fmt.Errorf("counter-sign config %s: %w", configFile.path, err)
		}
		if changed {
			report.ConfigFilesCounterSigned++
			changedFiles = append(changedFiles, configFile)
		} else {
			report.ConfigFilesAlreadyCurrent++
		}
	}

	entries, err := m.journal.ReadAll(ctx)
	if err != nil {
		return nil, err
	}
	report.JournalEntriesScanned = len(entries)

	for _, entry := range entries {
		if entry.Config == nil {
			continue
		}

		changed, err := cs.apply(entry.Config)
		if err != nil {
			return nil, fmt.Errorf("counter-sign journal entry %s v%d: %w", entry.ID, entry.Version, err)
		}
		if changed {
			report.JournalEntriesCounterSigned++
		} else {
			report.JournalEntriesAlreadyCurrent++
		}
	}

	if opts.DryRun {
		return report, nil
	}

	for _, configFile := range changedFiles {
		if err := writeConfigAtPath(ctx, m.storage, configFile.path, configFile.cfg); err != nil {
			return nil, fmt.Errorf("write config %s: %w", configFile.path, err)
		}
	}
	if report.JournalEntriesCounterSigned > 0 {
		if err := m.journal.Rewrite(ctx, entries); err != nil {
			return nil, err
		}
	}

	m.cacheReset()
	return report, nil
}

// counterSigner applies one signer's signatures to stored configs, giving every
// copy of the same version (config file and journal entry) identical bytes.
type counterSigner struct {
	signer        *Signer
	ownKey        string
	existingKeys  []string
	allowUnsigned bool
	signedByCS    map[string]Meta // signatures already produced, by checksum
}

// apply counter-signs cfg in place. It reports false when cfg was already
// validly signed by the signer.
func (c *counterSigner) apply(cfg *Config) (bool, error) {
	if VerifyConfigSignature(cfg, c.ownKey) == nil {
		c.signedByCS[cfg.Meta.CS] = cfg.Meta
		return false, nil
	}

	if err := cfg.Validate(); err != nil {
		return false, fmt.Errorf("invalid configuration: %w", err)
	}
	if err := c.checkExisting(cfg); err != nil {
		return false, err
	}

	// Reuse the signatures made for another copy of this version. The
	// checksum covers everything but the signatures, so equal checksums mean
	// the signed message is the same.
	if meta, ok := c.signedByCS[cfg.Meta.CS]; ok {
		cfg.Meta.Signatures = slices.Clone(meta.Signatures)
		if VerifyConfigSignature(cfg, c.ownKey) == nil {
			return true, nil
		}
	}

	if err := c.signer.Sign(cfg); err != nil {
		return false, err
	}
	c.signedByCS[cfg.Meta.CS] = cfg.Meta
	return true, nil
}

// checkExisting decides whether the signer may vouch for cfg as it stands.
func (c *counterSigner) checkExisting(cfg *Config) error {
	if !cfg.Meta.Signed() {
		if c.allowUnsigned {
			return nil
		}
		return fmt.Errorf("%w: config is unsigned; set AllowUnsigned to counter-sign it anyway", ErrSignatureRequired)
	}

	if len(c.existingKeys) == 0 {
		return errors.New("config is signed but no ExistingKeys were given to check its signature against")
	}

	var lastErr error
	for _, key := range c.existingKeys {
		if lastErr = VerifyConfigSignature(cfg, key); lastErr == nil {
			return nil
		}
	}
	return fmt.Errorf("existing signature is not by a trusted key: %w", lastErr)
}
