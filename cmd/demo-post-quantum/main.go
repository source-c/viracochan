package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/source-c/viracochan"
)

const configID = "payment-gateway"

func main() {
	dataDir := flag.String("dir", "./post-quantum-demo", "data directory")
	flag.Parse()

	ctx := context.Background()

	// Start from a clean directory
	os.RemoveAll(*dataDir)

	storage, err := viracochan.NewFileStorage(*dataDir)
	if err != nil {
		log.Fatal("Failed to create storage:", err)
	}

	fmt.Println("=== Viracochan Post-Quantum Migration Demo ===")
	fmt.Printf("Data directory: %s\n", *dataDir)

	// Key material. In production these come from your secret store; here
	// they are generated fresh on every run and never leave this process.
	schnorrKey := randomHex(32)
	mldsaSeed := randomHex(32)

	schnorrOnly, err := viracochan.NewSignerFromKey(schnorrKey)
	if err != nil {
		log.Fatal("Failed to create Schnorr signer:", err)
	}
	// The hybrid signer reuses the Schnorr key already in use and adds a new
	// ML-DSA-65 key next to it.
	hybrid, err := viracochan.NewHybridSignerFromKeys(schnorrKey, mldsaSeed)
	if err != nil {
		log.Fatal("Failed to create hybrid signer:", err)
	}

	fmt.Printf("Schnorr public key: %s\n", shorten(schnorrOnly.PublicKey()))
	fmt.Printf("Hybrid public key:  %s\n", shorten(hybrid.PublicKey()))

	// ------------------------------------------------------------------
	step(1, "Today: a chain signed with Schnorr only")

	classic, err := viracochan.NewManager(storage, viracochan.WithSigner(schnorrOnly))
	if err != nil {
		log.Fatal("Failed to create manager:", err)
	}
	if _, err := classic.Create(ctx, configID, gatewayConfig(1)); err != nil {
		log.Fatal("Failed to create config:", err)
	}
	for revision := 2; revision <= 3; revision++ {
		if _, err := classic.Update(ctx, configID, gatewayConfig(revision)); err != nil {
			log.Fatal("Failed to update config:", err)
		}
	}
	printHistory(ctx, classic)
	fmt.Printf("Size of v1 on disk: %d bytes\n", versionSize(*dataDir, 1))

	// ------------------------------------------------------------------
	step(2, "A reader that requires the hybrid key rejects that chain")

	err = hybridReader(storage, hybrid).ValidateChain(ctx, configID)
	expect(errors.Is(err, viracochan.ErrSignatureRequired), "chain rejected: %v", err)

	// ------------------------------------------------------------------
	step(3, "Counter-sign the existing chain (while Schnorr is still trustworthy)")

	upgrader, err := viracochan.NewManager(storage, viracochan.WithSigner(hybrid))
	if err != nil {
		log.Fatal("Failed to create manager:", err)
	}

	preview, err := upgrader.CounterSign(ctx, viracochan.CounterSignOptions{DryRun: true})
	if err != nil {
		log.Fatal("Dry run failed:", err)
	}
	fmt.Printf("Dry run: %d config files and %d journal entries would be counter-signed\n",
		preview.ConfigFilesCounterSigned, preview.JournalEntriesCounterSigned)

	report, err := upgrader.CounterSign(ctx, viracochan.CounterSignOptions{})
	if err != nil {
		log.Fatal("Counter-signing failed:", err)
	}
	fmt.Println(indent(report.String()))

	again, err := upgrader.CounterSign(ctx, viracochan.CounterSignOptions{})
	if err != nil {
		log.Fatal("Second counter-signing run failed:", err)
	}
	expect(again.ConfigFilesCounterSigned == 0, "running it again changes nothing (%d already current)",
		again.ConfigFilesAlreadyCurrent)

	// ------------------------------------------------------------------
	step(4, "The same reader now accepts the chain")

	reader := hybridReader(storage, hybrid)
	err = reader.ValidateChain(ctx, configID)
	expect(err == nil, "chain accepted under the hybrid policy")
	printHistory(ctx, reader)
	fmt.Printf("Size of v1 on disk: %d bytes (the ML-DSA-65 signature is 3,309 bytes)\n", versionSize(*dataDir, 1))

	history, err := reader.GetHistory(ctx, configID)
	if err != nil {
		log.Fatal("Failed to read history:", err)
	}
	err = viracochan.VerifyChainSignatures(history, schnorrOnly.PublicKey())
	expect(err == nil, "original Schnorr signatures are kept and still verify")

	// ------------------------------------------------------------------
	step(5, "From now on: sign hybrid and enforce it")

	writer, err := viracochan.NewManager(
		storage,
		viracochan.WithSigner(hybrid),
		viracochan.WithSignatureVerification(), // trust the signer's own (hybrid) key
	)
	if err != nil {
		log.Fatal("Failed to create manager:", err)
	}
	updated, err := writer.Update(ctx, configID, gatewayConfig(4))
	if err != nil {
		log.Fatal("Failed to update config:", err)
	}
	fmt.Printf("Wrote v%d with signatures: %s\n", updated.Meta.Version, describeSignatures(updated))

	// ------------------------------------------------------------------
	step(6, "Attack: someone who has broken the Schnorr key forges a version")

	// With the Schnorr private key (which a quantum computer could derive from
	// the public key) and write access to the storage, an attacker can append
	// a version carrying a perfectly valid Schnorr signature.
	attacker, err := viracochan.NewManager(storage, viracochan.WithSigner(schnorrOnly))
	if err != nil {
		log.Fatal("Failed to create manager:", err)
	}
	forged := gatewayConfig(5)
	forged["payout_account"] = "attacker-account"
	forgedCfg, err := attacker.Update(ctx, configID, forged)
	if err != nil {
		log.Fatal("Failed to write forged version:", err)
	}
	fmt.Printf("Forged v%d written with signatures: %s\n", forgedCfg.Meta.Version, describeSignatures(forgedCfg))

	// A reader that trusts only the Schnorr key is fooled.
	schnorrReader, err := viracochan.NewManager(storage, viracochan.WithSignatureVerification(schnorrOnly.PublicKey()))
	if err != nil {
		log.Fatal("Failed to create manager:", err)
	}
	fooled, err := schnorrReader.GetLatest(ctx, configID)
	expect(err == nil && fooled.Meta.Version == forgedCfg.Meta.Version,
		"a reader trusting only the Schnorr key ACCEPTS the forged version")

	// A reader that trusts the hybrid key is not: the forged version has no
	// ML-DSA signature, and the attacker cannot produce one.
	_, err = hybridReader(storage, hybrid).GetLatest(ctx, configID)
	expect(errors.Is(err, viracochan.ErrSignatureRequired),
		"a reader trusting the hybrid key REJECTS it: %v", err)

	// ------------------------------------------------------------------
	fmt.Println("\n=== Summary ===")
	fmt.Println("1. Create a hybrid signer that reuses the current Schnorr key and adds an ML-DSA seed")
	fmt.Println("2. Run CounterSign once, while the Schnorr signatures can still be trusted")
	fmt.Println("3. Sign new versions with the hybrid signer")
	fmt.Println("4. Make every reader trust the hybrid public key, not the Schnorr key alone")
}

// hybridReader returns a manager that holds no private key and accepts only
// configs carrying both the Schnorr and the ML-DSA signature.
func hybridReader(storage viracochan.Storage, hybrid *viracochan.Signer) *viracochan.Manager {
	reader, err := viracochan.NewManager(storage, viracochan.WithSignatureVerification(hybrid.PublicKey()))
	if err != nil {
		log.Fatal("Failed to create reader:", err)
	}
	return reader
}

func gatewayConfig(revision int) map[string]interface{} {
	return map[string]interface{}{
		"revision":       revision,
		"endpoint":       "https://pay.example.com",
		"payout_account": "company-account",
		"timeout_ms":     1000 + revision*250,
	}
}

func printHistory(ctx context.Context, manager *viracochan.Manager) {
	history, err := manager.GetHistory(ctx, configID)
	if err != nil {
		log.Fatal("Failed to read history:", err)
	}
	for _, cfg := range history {
		fmt.Printf("  v%d  %s\n", cfg.Meta.Version, describeSignatures(cfg))
	}
}

// describeSignatures lists the signature algorithms a config carries.
func describeSignatures(cfg *viracochan.Config) string {
	var algs []string
	if cfg.Meta.Signature != "" {
		algs = append(algs, cfg.Meta.SigAlg)
	}
	for _, sig := range cfg.Meta.Signatures {
		algs = append(algs, sig.Alg)
	}
	if len(algs) == 0 {
		return "(unsigned)"
	}
	return strings.Join(algs, " + ")
}

func versionSize(dataDir string, version int) int64 {
	info, err := os.Stat(filepath.Join(dataDir, "configs", configID, fmt.Sprintf("v%d.json", version)))
	if err != nil {
		log.Fatal("Failed to stat config file:", err)
	}
	return info.Size()
}

func step(n int, title string) {
	fmt.Printf("\n--- Step %d: %s ---\n", n, title)
}

// expect prints a checked statement, and stops the demo if it does not hold.
func expect(ok bool, format string, args ...interface{}) {
	msg := fmt.Sprintf(format, args...)
	if !ok {
		log.Fatalf("✗ expected: %s", msg)
	}
	fmt.Printf("✓ %s\n", msg)
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		log.Fatal("Failed to generate key material:", err)
	}
	return hex.EncodeToString(b)
}

func shorten(key string) string {
	parts := strings.Split(key, "+")
	for i, part := range parts {
		if len(part) > 24 {
			parts[i] = part[:24] + "..."
		}
	}
	return strings.Join(parts, " + ")
}

func indent(s string) string {
	return "  " + strings.ReplaceAll(s, "\n", "\n  ")
}
