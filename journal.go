package viracochan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// JournalEntry represents a single change in the journal
type JournalEntry struct {
	ID        string    `json:"id"`
	Version   uint64    `json:"v"`
	CS        string    `json:"cs"`
	PrevCS    string    `json:"prev_cs,omitempty"`
	Time      time.Time `json:"t"`
	Operation string    `json:"op"`
	Config    *Config   `json:"config,omitempty"`
}

// matches checks that the entry's own fields agree with cfg. Those fields
// decide the order of the chain but are covered by neither the checksum nor a
// signature, so on their own they could be rewritten to reorder valid configs.
func (e *JournalEntry) matches(cfg *Config) error {
	switch {
	case e.CS != cfg.Meta.CS:
		return errors.New("checksum does not match its config")
	case e.Version != cfg.Meta.Version:
		return fmt.Errorf("version %d does not match its config (version %d)", e.Version, cfg.Meta.Version)
	case e.PrevCS != cfg.Meta.PrevCS:
		return errors.New("prev_cs does not match its config")
	case !e.Time.Equal(cfg.Meta.Time):
		return errors.New("time does not match its config")
	}
	return nil
}

// Journal manages change log for configurations
type Journal struct {
	storage Storage
	path    string
	mu      sync.Mutex

	// tailChecked records that the end of the journal file has been checked
	// (and repaired if needed) since this instance started appending.
	tailChecked bool
}

// NewJournal creates new journal instance
func NewJournal(storage Storage, path string) *Journal {
	return &Journal{
		storage: storage,
		path:    path,
	}
}

func isMissingJournalError(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, os.ErrNotExist) || os.IsNotExist(err)
}

// Append adds entry to journal.
//
// When the storage implements Appender, only the new entry is written, so the
// cost does not grow with the journal. Otherwise the journal is read and
// written back in full.
func (j *Journal) Append(ctx context.Context, entry *JournalEntry) error {
	j.mu.Lock()
	defer j.mu.Unlock()

	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	data = append(data, '\n')

	appender, ok := j.storage.(Appender)
	if !ok {
		return j.appendByRewrite(ctx, data)
	}

	if !j.tailChecked {
		if err := j.repairTail(ctx, appender); err != nil {
			return err
		}
		j.tailChecked = true
	}

	return appender.Append(ctx, j.path, data)
}

// appendByRewrite appends to storages that cannot append in place.
func (j *Journal) appendByRewrite(ctx context.Context, line []byte) error {
	existing, err := j.storage.Read(ctx, j.path)
	if err != nil && !isMissingJournalError(err) {
		// Writing now would replace the journal with this one entry.
		return err
	}

	existing = cleanJournalTail(existing)

	newData := make([]byte, 0, len(existing)+len(line))
	newData = append(newData, existing...)
	newData = append(newData, line...)

	return j.storage.Write(ctx, j.path, newData)
}

// repairTail makes sure the journal ends on an entry boundary before the first
// in-place append. An append interrupted by a crash can leave an unterminated
// fragment at the end; appending after it would fuse the fragment and the new
// entry into one corrupt line.
//
// Removing a fragment rewrites the file, which is not safe against another
// process appending at that same moment. It only happens once, after a crash.
func (j *Journal) repairTail(ctx context.Context, appender Appender) error {
	existing, err := j.storage.Read(ctx, j.path)
	if err != nil {
		if isMissingJournalError(err) {
			return nil
		}
		return err
	}

	cleaned := cleanJournalTail(existing)
	switch {
	case len(cleaned) == len(existing):
		return nil
	case len(cleaned) > len(existing):
		// A complete final entry that only lacked its newline.
		return appender.Append(ctx, j.path, cleaned[len(existing):])
	default:
		return j.storage.Write(ctx, j.path, cleaned)
	}
}

// cleanJournalTail returns data ending on an entry boundary: a complete final
// entry gets its missing newline, and a torn (unparsable) final fragment is
// dropped. Data that already ends in a newline is returned unchanged.
func cleanJournalTail(data []byte) []byte {
	if len(data) == 0 || data[len(data)-1] == '\n' {
		return data
	}

	start := bytes.LastIndexByte(data, '\n') + 1
	var entry JournalEntry
	if json.Unmarshal(data[start:], &entry) != nil {
		return data[:start]
	}

	cleaned := make([]byte, 0, len(data)+1)
	cleaned = append(cleaned, data...)
	return append(cleaned, '\n')
}

// parseJournal decodes newline-delimited journal entries. An unterminated,
// unparsable final line is the remains of an interrupted append and is
// skipped; any other unparsable line is an error.
func parseJournal(data []byte) ([]*JournalEntry, error) {
	var entries []*JournalEntry

	for len(data) > 0 {
		line, rest, terminated := bytes.Cut(data, []byte{'\n'})
		data = rest

		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(line) == 0 {
			continue
		}

		var entry JournalEntry
		if err := json.Unmarshal(line, &entry); err != nil {
			if !terminated {
				break
			}
			return nil, fmt.Errorf("invalid journal entry: %w", err)
		}
		entries = append(entries, &entry)
	}

	return entries, nil
}

// ReadAll reads all journal entries
func (j *Journal) ReadAll(ctx context.Context) ([]*JournalEntry, error) {
	j.mu.Lock()
	defer j.mu.Unlock()

	data, err := j.storage.Read(ctx, j.path)
	if err != nil {
		if isMissingJournalError(err) {
			return nil, nil
		}
		return nil, err
	}

	return parseJournal(data)
}

// Resequence rebuilds ordered chain from scattered journal entries
func (j *Journal) Resequence(entries []*JournalEntry) ([]*JournalEntry, error) {
	if len(entries) == 0 {
		return nil, nil
	}

	csToEntry := make(map[string]*JournalEntry, len(entries))
	prevToEntries := make(map[string][]*JournalEntry, len(entries))
	csSet := make(map[string]struct{}, len(entries))

	for _, entry := range entries {
		if entry.CS == "" {
			continue
		}
		csToEntry[entry.CS] = entry
		prevToEntries[entry.PrevCS] = append(prevToEntries[entry.PrevCS], entry)
		csSet[entry.CS] = struct{}{}
	}

	var head *JournalEntry
	for _, entry := range entries {
		if entry.PrevCS == "" || (entry.PrevCS != "" && csToEntry[entry.PrevCS] == nil) {
			if head != nil {
				return nil, fmt.Errorf("multiple chain heads found")
			}
			head = entry
		}
	}

	if head == nil {
		return nil, fmt.Errorf("no chain head found")
	}

	ordered := make([]*JournalEntry, 0, len(entries))
	current := head

	for current != nil {
		ordered = append(ordered, current)
		nexts := prevToEntries[current.CS]

		if len(nexts) == 0 {
			break
		}
		if len(nexts) > 1 {
			return nil, fmt.Errorf("fork detected at version %d", current.Version)
		}

		current = nexts[0]
	}

	if len(ordered) != len(entries) {
		return nil, fmt.Errorf("incomplete chain: found %d of %d entries", len(ordered), len(entries))
	}

	return ordered, nil
}

// ValidateChain verifies integrity of entry sequence
func (j *Journal) ValidateChain(entries []*JournalEntry) error {
	if len(entries) == 0 {
		return nil
	}

	for i, entry := range entries {
		if entry.Config != nil {
			if err := entry.Config.Validate(); err != nil {
				return fmt.Errorf("entry %d invalid: %w", i, err)
			}

			if entry.CS != entry.Config.Meta.CS {
				return fmt.Errorf("entry %d checksum mismatch", i)
			}
			if err := entry.matches(entry.Config); err != nil {
				return fmt.Errorf("entry %d: %w", i, err)
			}
		}

		if i > 0 {
			prev := entries[i-1]
			if entry.PrevCS != prev.CS {
				return fmt.Errorf("chain break at %d: prev_cs mismatch", i)
			}
			if entry.Version != prev.Version+1 {
				return fmt.Errorf("version break at %d: %d -> %d", i, prev.Version, entry.Version)
			}
			if entry.Time.Before(prev.Time) {
				return fmt.Errorf("timestamp regression at %d", i)
			}
		}
	}

	return nil
}

// FindByID returns all entries for specific configuration ID
func (j *Journal) FindByID(ctx context.Context, id string) ([]*JournalEntry, error) {
	all, err := j.ReadAll(ctx)
	if err != nil {
		return nil, err
	}

	var filtered []*JournalEntry
	for _, entry := range all {
		if entry.ID == id {
			filtered = append(filtered, entry)
		}
	}

	return filtered, nil
}

// Compact removes redundant entries while preserving chain integrity
func (j *Journal) Compact(ctx context.Context) error {
	j.mu.Lock()
	defer j.mu.Unlock()

	// Read without locking since we already have the lock
	data, err := j.storage.Read(ctx, j.path)
	if err != nil {
		if isMissingJournalError(err) {
			return nil
		}
		return err
	}

	entries, err := parseJournal(data)
	if err != nil {
		return err
	}

	byID := make(map[string][]*JournalEntry)
	for _, entry := range entries {
		byID[entry.ID] = append(byID[entry.ID], entry)
	}

	var compacted []*JournalEntry
	for id, idEntries := range byID {
		ordered, err := j.Resequence(idEntries)
		if err != nil {
			fmt.Printf("Warning: skipping %s due to resequence error: %v\n", id, err)
			compacted = append(compacted, idEntries...)
			continue
		}

		if len(ordered) > 10 {
			compacted = append(compacted, ordered[len(ordered)-10:]...)
		} else {
			compacted = append(compacted, ordered...)
		}
	}

	var buf strings.Builder
	for _, entry := range compacted {
		data, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		buf.Write(data)
		buf.WriteByte('\n')
	}

	return j.storage.Write(ctx, j.path, []byte(buf.String()))
}

// Rewrite replaces the journal contents with the provided entries.
func (j *Journal) Rewrite(ctx context.Context, entries []*JournalEntry) error {
	j.mu.Lock()
	defer j.mu.Unlock()

	var buf strings.Builder
	for _, entry := range entries {
		data, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		buf.Write(data)
		buf.WriteByte('\n')
	}

	return j.storage.Write(ctx, j.path, []byte(buf.String()))
}

// Reconstruct rebuilds latest state from journal and scattered files
func (j *Journal) Reconstruct(ctx context.Context, id string, storage Storage) (*Config, error) {
	entries, err := j.FindByID(ctx, id)
	if err != nil {
		return nil, err
	}

	if len(entries) == 0 {
		cs := NewConfigStorage(storage, "configs")
		return cs.LoadLatest(ctx, id)
	}

	ordered, err := j.Resequence(entries)
	if err != nil {
		return nil, fmt.Errorf("failed to resequence: %w", err)
	}

	if err := j.ValidateChain(ordered); err != nil {
		return nil, fmt.Errorf("invalid chain: %w", err)
	}

	latest := ordered[len(ordered)-1]
	if latest.Config != nil {
		return latest.Config, nil
	}

	cs := NewConfigStorage(storage, "configs")
	return cs.Load(ctx, id, latest.Version)
}

// JournalReader provides streaming read of journal entries
type JournalReader struct {
	storage Storage
	path    string
	offset  int64
}

// NewJournalReader creates new streaming journal reader
func NewJournalReader(storage Storage, path string) *JournalReader {
	return &JournalReader{
		storage: storage,
		path:    path,
	}
}

// Next reads next journal entry. It returns io.EOF when no further complete
// entry is available; an entry still being written is not consumed, so a later
// call returns it once it is complete.
func (jr *JournalReader) Next(ctx context.Context) (*JournalEntry, error) {
	data, err := jr.storage.Read(ctx, jr.path)
	if err != nil {
		return nil, err
	}

	for jr.offset < int64(len(data)) {
		rest := data[jr.offset:]
		line, after, terminated := bytes.Cut(rest, []byte{'\n'})
		consumed := int64(len(rest) - len(after))

		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(line) == 0 {
			jr.offset += consumed
			continue
		}

		var entry JournalEntry
		if err := json.Unmarshal(line, &entry); err != nil {
			if !terminated {
				return nil, io.EOF
			}
			jr.offset += consumed
			return nil, err
		}

		jr.offset += consumed
		return &entry, nil
	}

	return nil, io.EOF
}

// Reset resets reader to beginning
func (jr *JournalReader) Reset() {
	jr.offset = 0
}
