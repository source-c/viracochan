// Demo: Audit Trail and Compliance
// Shows comprehensive audit logging, chain verification, and compliance reporting
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/source-c/viracochan"
)

// Keys and values of the sample configuration documents and audit events.
const (
	keyEncryption     = "encryption"
	keyVersion        = "version"
	keySecurity       = "security"
	keyMFARequired    = "mfa_required"
	keySessionTimeout = "session_timeout"
	keyCompliance     = "compliance"
	keyGDPR           = "gdpr"
	keyHIPAA          = "hipaa"
	keySOX            = "sox"
	encryptionAES256  = "AES-256"
	actionUpdate      = "UPDATE"
)

type AuditEvent struct {
	Timestamp       time.Time              `json:"timestamp"`
	Actor           string                 `json:"actor"`
	Action          string                 `json:"action"`
	ConfigID        string                 `json:"config_id"`
	Version         uint64                 `json:"version"`
	Checksum        string                 `json:"checksum"`
	Changes         map[string]interface{} `json:"changes,omitempty"`
	Signature       string                 `json:"signature,omitempty"`
	Verified        bool                   `json:"verified"`
	ComplianceFlags map[string]bool        `json:"compliance_flags,omitempty"`
}

type AuditLog struct {
	Events  []AuditEvent
	storage viracochan.Storage
}

func NewAuditLog(storage viracochan.Storage) *AuditLog {
	return &AuditLog{
		Events:  []AuditEvent{},
		storage: storage,
	}
}

func (a *AuditLog) Record(event AuditEvent) error {
	a.Events = append(a.Events, event)

	// Persist to storage
	data, err := json.MarshalIndent(a.Events, "", "  ")
	if err != nil {
		return err
	}

	return a.storage.Write(context.Background(), "audit.log", data)
}

func (a *AuditLog) GenerateReport() string {
	var report strings.Builder

	report.WriteString("=== AUDIT REPORT ===\n")
	fmt.Fprintf(&report, "Total Events: %d\n", len(a.Events))
	fmt.Fprintf(&report, "Period: %s to %s\n\n",
		a.Events[0].Timestamp.Format(time.RFC3339),
		a.Events[len(a.Events)-1].Timestamp.Format(time.RFC3339))

	// Group by actor
	byActor := make(map[string][]AuditEvent)
	for _, event := range a.Events {
		byActor[event.Actor] = append(byActor[event.Actor], event)
	}

	report.WriteString("Activity by Actor:\n")
	for actor, events := range byActor {
		fmt.Fprintf(&report, "  %s: %d actions\n", actor, len(events))
	}

	// Compliance summary
	report.WriteString("\nCompliance Summary:\n")
	compliant := 0
	nonCompliant := 0
	for _, event := range a.Events {
		if event.Verified && allCompliant(event.ComplianceFlags) {
			compliant++
		} else {
			nonCompliant++
		}
	}
	fmt.Fprintf(&report, "  Compliant: %d\n", compliant)
	fmt.Fprintf(&report, "  Non-Compliant: %d\n", nonCompliant)

	return report.String()
}

func allCompliant(flags map[string]bool) bool {
	for _, v := range flags {
		if !v {
			return false
		}
	}
	return true
}

type ComplianceChecker struct {
	rules map[string]func(*viracochan.Config) bool
}

func NewComplianceChecker() *ComplianceChecker {
	return &ComplianceChecker{
		rules: map[string]func(*viracochan.Config) bool{
			"has_signature": func(cfg *viracochan.Config) bool {
				return cfg.Meta.Signature != ""
			},
			"valid_checksum": func(cfg *viracochan.Config) bool {
				return cfg.Validate() == nil
			},
			"recent_update": func(cfg *viracochan.Config) bool {
				return time.Since(cfg.Meta.Time) < 30*24*time.Hour
			},
			"version_continuity": func(cfg *viracochan.Config) bool {
				return cfg.Meta.Version > 0
			},
		},
	}
}

func (c *ComplianceChecker) Check(cfg *viracochan.Config) map[string]bool {
	results := make(map[string]bool)
	for name, rule := range c.rules {
		results[name] = rule(cfg)
	}
	return results
}

func main() {
	var (
		dataDir = flag.String("dir", "./audit-demo", "data directory")
		actors  = flag.Int("actors", 3, "number of actors to simulate")
	)
	flag.Parse()

	ctx := context.Background()

	// Clean up previous runs
	os.RemoveAll(*dataDir)

	fmt.Println("=== Audit Trail and Compliance Demo ===")
	fmt.Printf("Simulating %d actors with comprehensive audit logging\n\n", *actors)

	// Initialize storage and audit log
	storage, err := viracochan.NewFileStorage(*dataDir)
	if err != nil {
		log.Fatal("Failed to create storage:", err)
	}

	d := &auditDemo{
		dataDir:  *dataDir,
		configID: "compliance-config",
		auditLog: NewAuditLog(storage),
		checker:  NewComplianceChecker(),
	}

	d.createActors(*actors)
	d.createInitialConfig(ctx, storage)
	d.applyUpdates(ctx, storage, *actors)
	d.rollback(ctx)
	history := d.verifyChain(ctx)
	d.analyzeCompliance()
	d.analyzeForensics()
	d.exportReport(history)
}

// auditDemo carries the state shared by the phases of the demo.
type auditDemo struct {
	dataDir  string
	configID string

	auditLog *AuditLog
	checker  *ComplianceChecker

	signers    []*viracochan.Signer
	actorNames []string
	managers   []*viracochan.Manager // one per actor, in actor order
}

// createActors creates one signer per simulated actor.
func (d *auditDemo) createActors(actors int) {
	// Create d.signers for different actors
	d.signers = make([]*viracochan.Signer, actors)
	d.actorNames = make([]string, actors)
	for i := 0; i < actors; i++ {
		signer, err := viracochan.NewSigner()
		if err != nil {
			log.Fatal("Failed to create signer:", err)
		}
		d.signers[i] = signer
		d.actorNames[i] = fmt.Sprintf("actor-%d", i+1)
		fmt.Printf("Actor %d: %s (pubkey: %s)\n",
			i+1, d.actorNames[i], signer.PublicKey()[:12]+"...")
	}
}

// createInitialConfig has the first actor create the configuration.
func (d *auditDemo) createInitialConfig(ctx context.Context, storage viracochan.Storage) {
	// Phase 1: Initial configuration by Actor 1
	fmt.Println("\n--- Phase 1: Initial Configuration ---")

	manager1, err := viracochan.NewManager(
		storage,
		viracochan.WithSigner(d.signers[0]),
		viracochan.WithJournalPath("actor-1.journal"),
	)
	if err != nil {
		log.Fatal("Failed to create manager:", err)
	}

	initialConfig := map[string]interface{}{
		keyVersion: "1.0.0",
		keySecurity: map[string]interface{}{
			keyEncryption:     encryptionAES256,
			keyMFARequired:    true,
			keySessionTimeout: 3600,
		},
		keyCompliance: map[string]interface{}{
			keyGDPR:  true,
			keyHIPAA: false,
			keySOX:   true,
		},
		"created_by": d.actorNames[0],
		"created_at": time.Now().UTC().Format(time.RFC3339),
	}

	cfg, err := manager1.Create(ctx, d.configID, initialConfig)
	if err != nil {
		log.Fatal("Failed to create config:", err)
	}

	// Record audit event
	if err := d.auditLog.Record(AuditEvent{
		Timestamp:       time.Now(),
		Actor:           d.actorNames[0],
		Action:          "CREATE",
		ConfigID:        d.configID,
		Version:         cfg.Meta.Version,
		Checksum:        cfg.Meta.CS,
		Signature:       cfg.Meta.Signature,
		Verified:        true,
		ComplianceFlags: d.checker.Check(cfg),
	}); err != nil {
		log.Printf("Failed to record audit event: %v", err)
	}

	fmt.Printf("✓ %s created v%d (signed)\n", d.actorNames[0], cfg.Meta.Version)

	d.managers = []*viracochan.Manager{manager1}
}

// applyUpdates has the actors take turns updating the configuration.
func (d *auditDemo) applyUpdates(ctx context.Context, storage viracochan.Storage, actors int) {
	// Phase 2: Updates by different actors
	fmt.Println("\n--- Phase 2: Multi-Actor Updates ---")

	// Create d.managers for other actors
	for i := 1; i < actors; i++ {
		m, err := viracochan.NewManager(
			storage,
			viracochan.WithSigner(d.signers[i]),
			viracochan.WithJournalPath(fmt.Sprintf("actor-%d.journal", i+1)),
		)
		if err != nil {
			log.Fatal("Failed to create manager:", err)
		}
		d.managers = append(d.managers, m)
	}

	// Simulate various updates
	updates := []struct {
		actor       int
		changes     map[string]interface{}
		description string
	}{
		{
			actor: 1,
			changes: map[string]interface{}{
				keyCompliance: map[string]interface{}{
					keyGDPR:  true,
					keyHIPAA: true,
					keySOX:   true,
				},
			},
			description: "Enable HIPAA compliance",
		},
		{
			actor: 0,
			changes: map[string]interface{}{
				keySecurity: map[string]interface{}{
					keyEncryption:     encryptionAES256,
					keyMFARequired:    true,
					keySessionTimeout: 1800,
					"ip_whitelist":    []string{"10.0.0.0/8", "192.168.0.0/16"},
				},
			},
			description: "Add IP whitelist and reduce session timeout",
		},
		{
			actor: 2,
			changes: map[string]interface{}{
				"monitoring": map[string]interface{}{
					"enabled":        true,
					"level":          "verbose",
					"retention_days": 90,
				},
			},
			description: "Enable monitoring",
		},
		{
			actor: 0,
			changes: map[string]interface{}{
				keyVersion: "2.0.0",
				"features": map[string]interface{}{
					"api_v2":   true,
					"webhooks": true,
					"sso":      false,
				},
			},
			description: "Major version update with new features",
		},
		{
			actor: 1,
			changes: map[string]interface{}{
				keySecurity: map[string]interface{}{
					keyEncryption:     "AES-256-GCM",
					keyMFARequired:    true,
					keySessionTimeout: 1800,
					"password_policy": map[string]interface{}{
						"min_length":      12,
						"require_special": true,
						"require_numbers": true,
					},
				},
			},
			description: "Strengthen password policy",
		},
	}

	for _, update := range updates {
		if update.actor >= len(d.managers) {
			continue
		}

		// Get current config
		current, err := d.managers[update.actor].GetLatest(ctx, d.configID)
		if err != nil {
			fmt.Printf("✗ %s failed to get latest: %v\n", d.actorNames[update.actor], err)
			continue
		}

		// Merge changes
		var content map[string]interface{}
		if err := json.Unmarshal(current.Content, &content); err != nil {
			log.Printf("Failed to unmarshal content: %v", err)
		}
		for k, v := range update.changes {
			content[k] = v
		}
		content["last_modified_by"] = d.actorNames[update.actor]
		content["last_modified_at"] = time.Now().UTC().Format(time.RFC3339)

		// Update configuration
		newCfg, err := d.managers[update.actor].Update(ctx, d.configID, content)
		if err != nil {
			fmt.Printf("✗ %s failed to update: %v\n", d.actorNames[update.actor], err)
			continue
		}

		// Verify previous actor's signature
		verified := false
		for i, signer := range d.signers {
			if err := d.managers[update.actor].Verify(current, signer.PublicKey()); err == nil {
				verified = true
				fmt.Printf("✓ %s: %s (v%d, verified sig from %s)\n",
					d.actorNames[update.actor],
					update.description,
					newCfg.Meta.Version,
					d.actorNames[i])
				break
			}
		}

		if !verified {
			fmt.Printf("⚠ %s: %s (v%d, signature not verified)\n",
				d.actorNames[update.actor],
				update.description,
				newCfg.Meta.Version)
		}

		// Record audit event
		if err := d.auditLog.Record(AuditEvent{
			Timestamp:       time.Now(),
			Actor:           d.actorNames[update.actor],
			Action:          actionUpdate,
			ConfigID:        d.configID,
			Version:         newCfg.Meta.Version,
			Checksum:        newCfg.Meta.CS,
			Changes:         update.changes,
			Signature:       newCfg.Meta.Signature,
			Verified:        verified,
			ComplianceFlags: d.checker.Check(newCfg),
		}); err != nil {
			log.Printf("Failed to record audit event: %v", err)
		}

		time.Sleep(100 * time.Millisecond) // Ensure different timestamps
	}
}

// rollback has the first actor roll the configuration back.
func (d *auditDemo) rollback(ctx context.Context) {
	// Phase 3: Rollback operation
	fmt.Println("\n--- Phase 3: Rollback Operation ---")

	// Actor 0 performs rollback
	rollbackVersion := uint64(3)
	fmt.Printf("%s initiating rollback to v%d...\n", d.actorNames[0], rollbackVersion)

	rolledBack, err := d.managers[0].Rollback(ctx, d.configID, rollbackVersion)
	if err != nil {
		fmt.Printf("✗ Rollback failed: %v\n", err)
	} else {
		fmt.Printf("✓ Rolled back to v%d content, created new v%d\n",
			rollbackVersion, rolledBack.Meta.Version)

		// Record rollback audit event
		if err := d.auditLog.Record(AuditEvent{
			Timestamp:       time.Now(),
			Actor:           d.actorNames[0],
			Action:          fmt.Sprintf("ROLLBACK_TO_V%d", rollbackVersion),
			ConfigID:        d.configID,
			Version:         rolledBack.Meta.Version,
			Checksum:        rolledBack.Meta.CS,
			Signature:       rolledBack.Meta.Signature,
			Verified:        true,
			ComplianceFlags: d.checker.Check(rolledBack),
		}); err != nil {
			log.Printf("Failed to record audit event: %v", err)
		}
	}
}

// verifyChain validates every version and identifies who signed it. It returns
// the full history.
func (d *auditDemo) verifyChain(ctx context.Context) []*viracochan.Config {
	// Phase 4: Chain verification
	fmt.Println("\n--- Phase 4: Complete Chain Verification ---")

	history, err := d.managers[0].GetHistory(ctx, d.configID)
	if err != nil {
		log.Fatal("Failed to get history:", err)
	}

	fmt.Printf("Found %d versions in history\n", len(history))

	// Verify entire chain
	fmt.Println("\nVerifying chain integrity:")
	for i, cfg := range history {
		// Check basic validation
		if err := cfg.Validate(); err != nil {
			fmt.Printf("  ✗ v%d: invalid checksum\n", cfg.Meta.Version)
			continue
		}

		// Check chain continuity
		if i > 0 {
			if err := cfg.NextOf(history[i-1]); err != nil {
				fmt.Printf("  ✗ v%d: chain break - %v\n", cfg.Meta.Version, err)
				continue
			}
		}

		// Verify signature
		signatureValid := false
		var signerName string
		for j, signer := range d.signers {
			if err := d.managers[0].Verify(cfg, signer.PublicKey()); err == nil {
				signatureValid = true
				signerName = d.actorNames[j]
				break
			}
		}

		if signatureValid {
			fmt.Printf("  ✓ v%d: valid (signed by %s)\n", cfg.Meta.Version, signerName)
		} else {
			fmt.Printf("  ⚠ v%d: valid but signature not recognized\n", cfg.Meta.Version)
		}

		// Record verification audit
		if err := d.auditLog.Record(AuditEvent{
			Timestamp:       time.Now(),
			Actor:           "SYSTEM",
			Action:          "VERIFY",
			ConfigID:        d.configID,
			Version:         cfg.Meta.Version,
			Checksum:        cfg.Meta.CS,
			Signature:       cfg.Meta.Signature,
			Verified:        signatureValid,
			ComplianceFlags: d.checker.Check(cfg),
		}); err != nil {
			log.Printf("Failed to record audit event: %v", err)
		}
	}

	return history
}

// analyzeCompliance reports how often each compliance rule passed.
func (d *auditDemo) analyzeCompliance() {
	// Phase 5: Compliance Report
	fmt.Println("\n--- Phase 5: Compliance Analysis ---")

	// Analyze compliance across versions
	complianceStats := make(map[string]int)
	for _, event := range d.auditLog.Events {
		for rule, passed := range event.ComplianceFlags {
			if passed {
				complianceStats[rule]++
			}
		}
	}

	fmt.Println("\nCompliance Rule Statistics:")
	rules := []string{}
	for rule := range complianceStats {
		rules = append(rules, rule)
	}
	sort.Strings(rules)

	for _, rule := range rules {
		percentage := float64(complianceStats[rule]) / float64(len(d.auditLog.Events)) * 100
		fmt.Printf("  %s: %d/%d (%.1f%%)\n",
			rule, complianceStats[rule], len(d.auditLog.Events), percentage)
	}
}

// analyzeForensics looks for suspicious activity patterns in the audit log.
func (d *auditDemo) analyzeForensics() {
	// Phase 6: Forensic Analysis
	fmt.Println("\n--- Phase 6: Forensic Analysis ---")

	// Detect suspicious patterns
	fmt.Println("\nActivity Timeline:")

	// Group events by time window
	timeWindows := make(map[string][]AuditEvent)
	for _, event := range d.auditLog.Events {
		window := event.Timestamp.Format("15:04")
		timeWindows[window] = append(timeWindows[window], event)
	}

	for window, events := range timeWindows {
		if len(events) > 2 {
			fmt.Printf("  ⚠ High activity at %s: %d events\n", window, len(events))
		}
	}

	// Check for rapid successive updates
	for i := 1; i < len(d.auditLog.Events); i++ {
		timeDiff := d.auditLog.Events[i].Timestamp.Sub(d.auditLog.Events[i-1].Timestamp)
		if timeDiff < 1*time.Second && d.auditLog.Events[i].Action == actionUpdate {
			fmt.Printf("  ⚠ Rapid update detected: v%d to v%d in %v\n",
				d.auditLog.Events[i-1].Version,
				d.auditLog.Events[i].Version,
				timeDiff)
		}
	}
}

// exportReport prints the audit report, saves the full audit log and prints
// the compliance certificate.
func (d *auditDemo) exportReport(history []*viracochan.Config) {
	// Phase 7: Export Audit Report
	fmt.Println("\n--- Phase 7: Audit Report Generation ---")

	report := d.auditLog.GenerateReport()
	fmt.Println(report)

	// Save detailed audit log
	auditData, err := json.MarshalIndent(d.auditLog.Events, "", "  ")
	if err != nil {
		log.Fatal("Failed to marshal audit log:", err)
	}

	auditFile := filepath.Join(d.dataDir, "complete-audit.json")
	if err := os.WriteFile(auditFile, auditData, 0o600); err != nil {
		log.Fatal("Failed to save audit log:", err)
	}

	fmt.Printf("\n✓ Complete audit log saved to %s (%d bytes)\n", auditFile, len(auditData))

	// Generate compliance certificate
	fmt.Println("\n=== Compliance Certificate ===")
	fmt.Printf("Organization: Demo Corp\n")
	fmt.Printf("Audit Period: %s\n", time.Now().Format("2006-01-02"))
	fmt.Printf("Total Configurations Audited: %d\n", len(history))
	fmt.Printf("Total Audit Events: %d\n", len(d.auditLog.Events))

	compliantCount := 0
	for _, event := range d.auditLog.Events {
		if event.Verified && allCompliant(event.ComplianceFlags) {
			compliantCount++
		}
	}
	complianceRate := float64(compliantCount) / float64(len(d.auditLog.Events)) * 100

	fmt.Printf("Compliance Rate: %.1f%%\n", complianceRate)
	switch {
	case complianceRate >= 90:
		fmt.Println("Status: ✓ COMPLIANT")
	case complianceRate >= 70:
		fmt.Println("Status: ⚠ PARTIALLY COMPLIANT")
	default:
		fmt.Println("Status: ✗ NON-COMPLIANT")
	}

	fmt.Println("\n✓ Audit trail and compliance demo completed")
}
