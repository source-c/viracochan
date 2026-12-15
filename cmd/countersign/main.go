// Command countersign adds post-quantum (ML-DSA-65) signatures to every stored
// config version and journal entry, keeping the signatures already there.
//
// Run it while the existing Schnorr signatures can still be trusted. Afterwards
// readers can enforce the printed public key with WithSignatureVerification.
//
// Keys are read from the environment so they do not appear in the process
// list or shell history:
//
//	VIRACOCHAN_MLDSA_SEED    hex-encoded 32-byte ML-DSA seed (required),
//	                         e.g. generated once with: openssl rand -hex 32
//	VIRACOCHAN_SCHNORR_KEY   hex secp256k1 private key (optional); when set the
//	                         signer is hybrid and existing signatures made with
//	                         this key are trusted automatically
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/source-c/viracochan"
)

const (
	envMLDSASeed  = "VIRACOCHAN_MLDSA_SEED"
	envSchnorrKey = "VIRACOCHAN_SCHNORR_KEY"
)

func main() {
	var (
		dir           string
		journal       string
		existingKeys  string
		allowUnsigned bool
		dryRun        bool
	)

	flag.StringVar(&dir, "dir", "", "storage root directory")
	flag.StringVar(&journal, "journal", "journal.jsonl", "journal path relative to the storage root")
	flag.StringVar(&existingKeys, "existing-keys", "",
		"comma-separated public keys whose existing signatures are trusted (default: the Schnorr key from "+envSchnorrKey+")")
	flag.BoolVar(&allowUnsigned, "allow-unsigned", false, "also counter-sign configs that carry no signature")
	flag.BoolVar(&dryRun, "dry-run", false, "report what would change without writing")
	flag.Parse()

	if dir == "" {
		fmt.Fprintln(os.Stderr, "-dir is required")
		os.Exit(2)
	}
	seed := os.Getenv(envMLDSASeed)
	if seed == "" {
		fmt.Fprintln(os.Stderr, envMLDSASeed+" must be set")
		os.Exit(2)
	}

	var (
		signer *viracochan.Signer
		err    error
	)
	if schnorrKey := os.Getenv(envSchnorrKey); schnorrKey != "" {
		signer, err = viracochan.NewHybridSignerFromKeys(schnorrKey, seed)
	} else {
		signer, err = viracochan.NewMLDSASignerFromSeed(seed)
	}
	if err != nil {
		log.Fatal(err)
	}

	storage, err := viracochan.NewFileStorage(dir)
	if err != nil {
		log.Fatal(err)
	}

	manager, err := viracochan.NewManager(
		storage,
		viracochan.WithSigner(signer),
		viracochan.WithJournalPath(journal),
	)
	if err != nil {
		log.Fatal(err)
	}

	opts := viracochan.CounterSignOptions{
		DryRun:        dryRun,
		AllowUnsigned: allowUnsigned,
	}
	for _, key := range strings.Split(existingKeys, ",") {
		if key = strings.TrimSpace(key); key != "" {
			opts.ExistingKeys = append(opts.ExistingKeys, key)
		}
	}

	report, err := manager.CounterSign(context.Background(), opts)
	if err != nil {
		log.Fatal(err)
	}

	if dryRun {
		fmt.Println("dry-run: no files were modified")
	}
	fmt.Println(report.String())
	fmt.Println("public key to trust (WithSignatureVerification):")
	fmt.Println(signer.PublicKey())
}
