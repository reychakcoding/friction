// SPDX-FileCopyrightText: 2026 The Struggle Tracker Authors
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package daemon

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	_ "modernc.org/sqlite"

	"github.com/hackclub/struggle-tracker/internal/protocol"
)

const (
	// GenesisPrevHash anchors the very first row of ledger_buckets.
	GenesisPrevHash = "0000000000000000000000000000000000000000000000000000000000000000"

	// ClockRollbackTolerance permits up to 60 seconds of minor clock jitter
	// (e.g. NTP slew) before rejecting a bucket as backdated.
	ClockRollbackTolerance = 60 * time.Second

	metaKeyMachineSalt = "machine_salt"
	metaKeyChainTip    = "chain_tip_hash"
	metaKeyChainCount  = "chain_row_count"

	// RedactedPlaceholder replaces prompt/output text in redacted audit exports.
	RedactedPlaceholder = "[REDACTED]"

	auditFormatVersion = "1.0"
)

// ErrClockRollback is returned when AppendBucket rejects a bucket whose UTC
// timestamp precedes the latest committed bucket by more than
// ClockRollbackTolerance.
var ErrClockRollback = errors.New("daemon: clock rollback detected")

// SecurityEvent records a tamper/integrity event detected by the local vault.
type SecurityEvent struct {
	ID         int64     `json:"id"`
	RecordedAt time.Time `json:"recorded_at"`
	EventType  string    `json:"event_type"`
	Detail     string    `json:"detail"`
}

// AuditManifest describes the contents and integrity of an exported .tar.zst
// audit bundle.
type AuditManifest struct {
	FormatVersion     string            `json:"format_version"`
	ExportedAt        string            `json:"exported_at"`
	ProjectID         string            `json:"project_id"`
	ProjectName       string            `json:"project_name"`
	Redacted          bool              `json:"redacted"`
	ChainVerified     bool              `json:"chain_verified"`
	LedgerBucketCount int               `json:"ledger_bucket_count"`
	GitCommitCount    int               `json:"git_commit_count"`
	HarnessTraceCount int               `json:"harness_trace_count"`
	Files             map[string]string `json:"files"`
}

// AuditGitCommit is one line of git_progression.jsonl inside an audit bundle.
type AuditGitCommit struct {
	ID         int64  `json:"id"`
	Timestamp  string `json:"timestamp"`
	ProjectID  string `json:"project_id"`
	CommitHash string `json:"commit_hash"`
	DiffHash   string `json:"diff_hash"`
	DiffStats  string `json:"diff_stats"`
	FilePath   string `json:"file_path,omitempty"`
}

// AuditHarnessTrace is one line of harness_trace.jsonl inside an audit bundle.
type AuditHarnessTrace struct {
	ID              int64   `json:"id"`
	Timestamp       string  `json:"timestamp"`
	BucketTS        string  `json:"bucket_ts"`
	EventType       string  `json:"event_type"`
	ProjectID       string  `json:"project_id"`
	FilePath        string  `json:"file_path,omitempty"`
	DiffHash        string  `json:"diff_hash,omitempty"`
	ExitCode        int     `json:"exit_code"`
	PromptLength    int     `json:"prompt_length"`
	OutputLength    int     `json:"output_length"`
	PromptSHA256    string  `json:"prompt_sha256,omitempty"`
	OutputSHA256    string  `json:"output_sha256,omitempty"`
	ModelName       string  `json:"model_name,omitempty"`
	HarnessName     string  `json:"harness_name,omitempty"`
	RawPrompt       string  `json:"raw_prompt,omitempty"`
	RawOutput       string  `json:"raw_output,omitempty"`
	InputEntropy    int     `json:"input_entropy"`
	FocusTarget     string  `json:"focus_target,omitempty"`
	DurationSeconds float64 `json:"duration_seconds,omitempty"`
	CommandDigest   string  `json:"command_digest,omitempty"`
}

// Vault is the pure-Go SQLite tamper-evident local ledger and raw event store.
type Vault struct {
	mu          sync.Mutex
	db          *sql.DB
	dbPath      string
	machineSalt string
	resolver    *Resolver
}

// OpenVault opens (or initializes) a pure-Go SQLite vault at dbPath, enables
// WAL mode, ensures a 32-byte cryptographic machine_salt exists, and installs
// that salt into the package scorer.
func OpenVault(dbPath string) (*Vault, error) {
	if dbPath == "" {
		return nil, errors.New("daemon: OpenVault: empty db path")
	}
	if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("daemon: create vault dir: %w", err)
		}
	}

	dsn := dbPath
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("daemon: open sqlite vault: %w", err)
	}
	// Single connection keeps SQLite writes serialized and RSS minimal.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("daemon: exec %q: %w", p, err)
		}
	}

	if err := initVaultSchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	salt, err := loadOrCreateMachineSalt(db)
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	SetMachineSalt([]byte(salt))
	return &Vault{
		db:          db,
		dbPath:      dbPath,
		machineSalt: salt,
		resolver:    NewResolver([]byte(salt)),
	}, nil
}

// Close closes the underlying SQLite connection.
func (v *Vault) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.db == nil {
		return nil
	}
	err := v.db.Close()
	v.db = nil
	return err
}

// MachineSalt returns the hex-encoded 32-byte machine salt persisted in meta.
func (v *Vault) MachineSalt() string {
	return v.machineSalt
}

// Resolver returns a project Resolver bound to this vault's machine salt.
func (v *Vault) Resolver() *Resolver {
	return v.resolver
}

// DBPath returns the filesystem path of the SQLite vault.
func (v *Vault) DBPath() string {
	return v.dbPath
}

// DB exposes the underlying *sql.DB only within package daemon tests or
// diagnostics; external callers must use Vault methods.
func (v *Vault) DB() *sql.DB {
	return v.db
}

func initVaultSchema(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS meta (
			key   TEXT PRIMARY KEY,
			value TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS raw_events (
			id                INTEGER PRIMARY KEY AUTOINCREMENT,
			timestamp         TEXT NOT NULL,
			bucket_ts         TEXT NOT NULL,
			event_type        TEXT NOT NULL,
			project_id        TEXT NOT NULL,
			project_path      TEXT NOT NULL,
			file_path         TEXT NOT NULL,
			diff_hash         TEXT NOT NULL,
			exit_code         INTEGER NOT NULL,
			prompt_length     INTEGER NOT NULL,
			output_length     INTEGER NOT NULL,
			model_name        TEXT NOT NULL,
			harness_name      TEXT NOT NULL,
			raw_prompt        TEXT NOT NULL,
			raw_output        TEXT NOT NULL,
			raw_prompt_sha256 TEXT NOT NULL,
			raw_output_sha256 TEXT NOT NULL,
			input_entropy     INTEGER NOT NULL,
			focus_target      TEXT NOT NULL,
			duration_seconds  REAL NOT NULL,
			command_digest    TEXT NOT NULL,
			commit_hash       TEXT NOT NULL,
			diff_stats        TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_raw_events_project_ts ON raw_events (project_id, timestamp);`,
		`CREATE INDEX IF NOT EXISTS idx_raw_events_bucket ON raw_events (bucket_ts, project_id);`,
		`CREATE TABLE IF NOT EXISTS ledger_buckets (
			seq                   INTEGER PRIMARY KEY AUTOINCREMENT,
			bucket_ts             TEXT NOT NULL,
			project_id            TEXT NOT NULL,
			project_name          TEXT NOT NULL,
			effective_seconds     REAL NOT NULL,
			multiplier            REAL NOT NULL,
			category              TEXT NOT NULL,
			edit_count            INTEGER NOT NULL,
			files_touched         INTEGER NOT NULL,
			ai_calls              INTEGER NOT NULL,
			cmd_runs              INTEGER NOT NULL,
			exit_code_transitions INTEGER NOT NULL,
			diff_hash_digest      TEXT NOT NULL,
			is_oneshot_flagged    INTEGER NOT NULL,
			trust_flags           TEXT NOT NULL,
			loop_signature        TEXT NOT NULL,
			event_digest          TEXT NOT NULL,
			prev_hash             TEXT NOT NULL,
			entry_hash            TEXT NOT NULL,
			synced                INTEGER NOT NULL DEFAULT 0,
			UNIQUE(bucket_ts, project_id)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_ledger_project_seq ON ledger_buckets (project_id, seq);`,
		`CREATE INDEX IF NOT EXISTS idx_ledger_synced ON ledger_buckets (synced, seq);`,
		`CREATE TABLE IF NOT EXISTS security_events (
			id          INTEGER PRIMARY KEY AUTOINCREMENT,
			recorded_at TEXT NOT NULL,
			event_type  TEXT NOT NULL,
			detail      TEXT NOT NULL
		);`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			return fmt.Errorf("daemon: init vault schema: %w", err)
		}
	}
	return nil
}

func loadOrCreateMachineSalt(db *sql.DB) (string, error) {
	var salt string
	err := db.QueryRow(`SELECT value FROM meta WHERE key = ?`, metaKeyMachineSalt).Scan(&salt)
	if err == nil && len(salt) == 64 {
		return salt, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("daemon: read machine_salt: %w", err)
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("daemon: generate machine_salt: %w", err)
	}
	salt = hex.EncodeToString(raw)

	if _, err := db.Exec(
		`INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		metaKeyMachineSalt, salt,
	); err != nil {
		return "", fmt.Errorf("daemon: persist machine_salt: %w", err)
	}
	if _, err := db.Exec(
		`INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?), (?, ?)`,
		metaKeyChainTip, GenesisPrevHash,
		metaKeyChainCount, "0",
	); err != nil {
		return "", fmt.Errorf("daemon: init chain meta: %w", err)
	}
	return salt, nil
}

// RecordRawEvent persists a RawEvent inside the local vault only. Exact byte
// lengths and SHA-256 digests of raw_prompt and raw_output are stored so
// redacted audit exports remain cryptographically verifiable.
func (v *Vault) RecordRawEvent(ev protocol.RawEvent) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	ts := ev.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	bucketTS := protocol.AlignBucket(ts)

	projectID := ""
	if ev.ProjectPath != "" {
		projectID = ComputeProjectID([]byte(v.machineSalt), ev.ProjectPath)
	}

	promptLen := ev.PromptLength
	if promptLen == 0 && len(ev.RawPrompt) > 0 {
		promptLen = len(ev.RawPrompt)
	}
	outputLen := len(ev.RawOutput)

	promptSHA := ""
	if len(ev.RawPrompt) > 0 {
		sum := sha256.Sum256([]byte(ev.RawPrompt))
		promptSHA = hex.EncodeToString(sum[:])
	}
	outputSHA := ""
	if len(ev.RawOutput) > 0 {
		sum := sha256.Sum256([]byte(ev.RawOutput))
		outputSHA = hex.EncodeToString(sum[:])
	}

	_, err := v.db.Exec(
		`INSERT INTO raw_events (
			timestamp, bucket_ts, event_type, project_id, project_path, file_path,
			diff_hash, exit_code, prompt_length, output_length, model_name, harness_name,
			raw_prompt, raw_output, raw_prompt_sha256, raw_output_sha256,
			input_entropy, focus_target, duration_seconds, command_digest,
			commit_hash, diff_stats
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ts.Format(time.RFC3339Nano),
		protocol.FormatTS(bucketTS),
		ev.EventType,
		projectID,
		ev.ProjectPath,
		ev.FilePath,
		ev.DiffHash,
		ev.ExitCode,
		promptLen,
		outputLen,
		ev.ModelName,
		ev.HarnessName,
		ev.RawPrompt,
		ev.RawOutput,
		promptSHA,
		outputSHA,
		ev.InputEntropy,
		ev.FocusTarget,
		ev.DurationSeconds,
		ev.CommandDigest,
		ev.CommitHash,
		ev.DiffStats,
	)
	if err != nil {
		return fmt.Errorf("daemon: insert raw_event: %w", err)
	}
	return nil
}

// AppendBucket appends a ScoredBucket to the hash-chained ledger_buckets table.
// It rejects system clock backdating older than the latest committed bucket_ts
// minus ClockRollbackTolerance and logs a clock_rollback_detected security event.
func (v *Vault) AppendBucket(b protocol.ScoredBucket) (protocol.ScoredBucket, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	b.BucketTS = protocol.AlignBucket(b.BucketTS)
	if len(b.TrustFlags) > 0 {
		sorted := append([]string(nil), b.TrustFlags...)
		sort.Strings(sorted)
		b.TrustFlags = sorted
	} else {
		b.TrustFlags = []string{}
	}

	tx, err := v.db.Begin()
	if err != nil {
		return protocol.ScoredBucket{}, fmt.Errorf("daemon: begin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Fetch latest row for monotonic clock check and prev_hash link.
	var prevHash string
	var latestTSStr string
	var rowCount int64
	err = tx.QueryRow(
		`SELECT bucket_ts, entry_hash FROM ledger_buckets ORDER BY seq DESC LIMIT 1`,
	).Scan(&latestTSStr, &prevHash)
	if errors.Is(err, sql.ErrNoRows) {
		prevHash = GenesisPrevHash
	} else if err != nil {
		return protocol.ScoredBucket{}, fmt.Errorf("daemon: read latest ledger row: %w", err)
	} else {
		latestTS, parseErr := protocol.ParseTS(latestTSStr)
		if parseErr != nil {
			return protocol.ScoredBucket{}, fmt.Errorf("daemon: parse latest bucket_ts %q: %w", latestTSStr, parseErr)
		}
		if b.BucketTS.Before(latestTS.Add(-ClockRollbackTolerance)) {
			detail := fmt.Sprintf("rejected bucket_ts=%s older than latest_ts=%s minus %s",
				protocol.FormatTS(b.BucketTS), protocol.FormatTS(latestTS), ClockRollbackTolerance)
			if _, secErr := tx.Exec(
				`INSERT INTO security_events (recorded_at, event_type, detail) VALUES (?, ?, ?)`,
				time.Now().UTC().Format(time.RFC3339Nano),
				protocol.TrustClockRollback,
				detail,
			); secErr != nil {
				return protocol.ScoredBucket{}, fmt.Errorf("daemon: record clock rollback: %w", secErr)
			}
			if commitErr := tx.Commit(); commitErr != nil {
				return protocol.ScoredBucket{}, fmt.Errorf("daemon: commit clock rollback event: %w", commitErr)
			}
			return protocol.ScoredBucket{}, fmt.Errorf("%w: %s", ErrClockRollback, detail)
		}
	}

	if err := tx.QueryRow(`SELECT COUNT(*) FROM ledger_buckets`).Scan(&rowCount); err != nil {
		return protocol.ScoredBucket{}, fmt.Errorf("daemon: count ledger rows: %w", err)
	}

	flagsJSON, err := json.Marshal(b.TrustFlags)
	if err != nil {
		return protocol.ScoredBucket{}, fmt.Errorf("daemon: marshal trust_flags: %w", err)
	}

	eventDigest := protocol.EventDigest(b)
	entryHash := protocol.EntryHash(prevHash, b, eventDigest, v.machineSalt)
	b.PrevHash = prevHash
	b.EntryHash = entryHash

	oneshotInt := 0
	if b.IsOneshotFlagged {
		oneshotInt = 1
	}

	if _, err := tx.Exec(
		`INSERT INTO ledger_buckets (
			bucket_ts, project_id, project_name, effective_seconds, multiplier,
			category, edit_count, files_touched, ai_calls, cmd_runs,
			exit_code_transitions, diff_hash_digest, is_oneshot_flagged,
			trust_flags, loop_signature, event_digest, prev_hash, entry_hash, synced
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
		protocol.FormatTS(b.BucketTS),
		b.ProjectID,
		b.ProjectName,
		b.EffectiveSeconds,
		b.Multiplier,
		b.Category,
		b.EditCount,
		b.FilesTouched,
		b.AICalls,
		b.CmdRuns,
		b.ExitCodeTransitions,
		b.DiffHashDigest,
		oneshotInt,
		string(flagsJSON),
		b.LoopSignature,
		eventDigest,
		prevHash,
		entryHash,
	); err != nil {
		return protocol.ScoredBucket{}, fmt.Errorf("daemon: insert ledger_bucket: %w", err)
	}

	if _, err := tx.Exec(
		`INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		metaKeyChainTip, entryHash,
	); err != nil {
		return protocol.ScoredBucket{}, fmt.Errorf("daemon: update chain tip: %w", err)
	}
	if _, err := tx.Exec(
		`INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		metaKeyChainCount, strconv.FormatInt(rowCount+1, 10),
	); err != nil {
		return protocol.ScoredBucket{}, fmt.Errorf("daemon: update chain count: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return protocol.ScoredBucket{}, fmt.Errorf("daemon: commit ledger_bucket: %w", err)
	}
	return b, nil
}

// VerifyChain walks ledger_buckets from genesis in seq order and validates:
//   - prev_hash chain continuity (catches deletions, insertions, reorderings)
//   - recomputed event_digest from row columns (catches modified metrics)
//   - recomputed entry_hash using machine_salt (catches forged hashes)
//   - chain tip hash and row count recorded in meta (catches tail truncation)
func (v *Vault) VerifyChain() (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.verifyChainLocked()
}

func (v *Vault) verifyChainLocked() (bool, error) {
	rows, err := v.db.Query(
		`SELECT seq, bucket_ts, project_id, project_name, effective_seconds, multiplier,
			category, edit_count, files_touched, ai_calls, cmd_runs,
			exit_code_transitions, diff_hash_digest, is_oneshot_flagged,
			trust_flags, loop_signature, event_digest, prev_hash, entry_hash
		FROM ledger_buckets
		ORDER BY seq ASC`,
	)
	if err != nil {
		return false, fmt.Errorf("daemon: query ledger_buckets: %w", err)
	}
	defer func() { _ = rows.Close() }()

	expectedPrev := GenesisPrevHash
	var count int64
	for rows.Next() {
		var (
			seq               int64
			tsStr             string
			oneshotInt        int
			flagsJSON         string
			storedEventDigest string
			storedPrevHash    string
			storedEntryHash   string
			b                 protocol.ScoredBucket
		)
		if err := rows.Scan(
			&seq, &tsStr, &b.ProjectID, &b.ProjectName, &b.EffectiveSeconds, &b.Multiplier,
			&b.Category, &b.EditCount, &b.FilesTouched, &b.AICalls, &b.CmdRuns,
			&b.ExitCodeTransitions, &b.DiffHashDigest, &oneshotInt,
			&flagsJSON, &b.LoopSignature, &storedEventDigest, &storedPrevHash, &storedEntryHash,
		); err != nil {
			return false, fmt.Errorf("daemon: scan ledger row: %w", err)
		}
		ts, err := protocol.ParseTS(tsStr)
		if err != nil {
			return false, fmt.Errorf("daemon: seq=%d invalid bucket_ts %q: %w", seq, tsStr, err)
		}
		b.BucketTS = ts
		b.IsOneshotFlagged = oneshotInt != 0
		if err := json.Unmarshal([]byte(flagsJSON), &b.TrustFlags); err != nil {
			return false, fmt.Errorf("daemon: seq=%d invalid trust_flags JSON: %w", seq, err)
		}

		if storedPrevHash != expectedPrev {
			return false, fmt.Errorf("daemon: seq=%d prev_hash mismatch (got %s, want %s)", seq, storedPrevHash, expectedPrev)
		}

		recomputedDigest := protocol.EventDigest(b)
		if storedEventDigest != recomputedDigest {
			return false, fmt.Errorf("daemon: seq=%d event_digest mismatch (got %s, want %s)", seq, storedEventDigest, recomputedDigest)
		}

		recomputedEntry := protocol.EntryHash(expectedPrev, b, recomputedDigest, v.machineSalt)
		if storedEntryHash != recomputedEntry {
			return false, fmt.Errorf("daemon: seq=%d entry_hash mismatch (got %s, want %s)", seq, storedEntryHash, recomputedEntry)
		}

		expectedPrev = storedEntryHash
		count++
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("daemon: iterate ledger_buckets: %w", err)
	}

	var storedTip, storedCountStr string
	if err := v.db.QueryRow(`SELECT value FROM meta WHERE key = ?`, metaKeyChainTip).Scan(&storedTip); err == nil {
		if storedTip != expectedPrev {
			return false, fmt.Errorf("daemon: chain tip mismatch (got %s, want %s) — possible tail truncation", expectedPrev, storedTip)
		}
	}
	if err := v.db.QueryRow(`SELECT value FROM meta WHERE key = ?`, metaKeyChainCount).Scan(&storedCountStr); err == nil {
		if storedCount, err := strconv.ParseInt(storedCountStr, 10, 64); err == nil && storedCount != count {
			return false, fmt.Errorf("daemon: chain row count mismatch (got %d, want %d) — possible deletion", count, storedCount)
		}
	}

	return true, nil
}

// HistoryForProject returns up to limit trailing scored buckets for projectID
// in chronological order (oldest first).
func (v *Vault) HistoryForProject(projectID string, limit int) ([]protocol.ScoredBucket, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if limit <= 0 {
		limit = 60
	}
	rows, err := v.db.Query(
		`SELECT bucket_ts, project_id, project_name, effective_seconds, multiplier,
			category, edit_count, files_touched, ai_calls, cmd_runs,
			exit_code_transitions, diff_hash_digest, is_oneshot_flagged,
			trust_flags, loop_signature, prev_hash, entry_hash
		FROM (
			SELECT * FROM ledger_buckets
			WHERE project_id = ?
			ORDER BY seq DESC
			LIMIT ?
		)
		ORDER BY seq ASC`,
		projectID, limit,
	)
	if err != nil {
		return nil, fmt.Errorf("daemon: query project history: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []protocol.ScoredBucket
	for rows.Next() {
		b, err := scanBucketRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// UnsyncedBuckets returns up to limit unsynced ledger rows in chronological
// order for the background sync worker.
func (v *Vault) UnsyncedBuckets(limit int) ([]protocol.ScoredBucket, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if limit <= 0 {
		limit = 100
	}
	rows, err := v.db.Query(
		`SELECT bucket_ts, project_id, project_name, effective_seconds, multiplier,
			category, edit_count, files_touched, ai_calls, cmd_runs,
			exit_code_transitions, diff_hash_digest, is_oneshot_flagged,
			trust_flags, loop_signature, prev_hash, entry_hash
		FROM ledger_buckets
		WHERE synced = 0
		ORDER BY seq ASC
		LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, fmt.Errorf("daemon: query unsynced buckets: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []protocol.ScoredBucket
	for rows.Next() {
		b, err := scanBucketRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// MarkSynced marks the given buckets as synced in ledger_buckets.
func (v *Vault) MarkSynced(buckets []protocol.ScoredBucket) error {
	if len(buckets) == 0 {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()

	tx, err := v.db.Begin()
	if err != nil {
		return fmt.Errorf("daemon: begin mark synced tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.Prepare(`UPDATE ledger_buckets SET synced = 1 WHERE bucket_ts = ? AND project_id = ?`)
	if err != nil {
		return fmt.Errorf("daemon: prepare mark synced: %w", err)
	}
	defer func() { _ = stmt.Close() }()

	for _, b := range buckets {
		if _, err := stmt.Exec(protocol.FormatTS(b.BucketTS), b.ProjectID); err != nil {
			return fmt.Errorf("daemon: mark synced %s/%s: %w", protocol.FormatTS(b.BucketTS), b.ProjectID, err)
		}
	}
	return tx.Commit()
}

// AllBucketsSince returns all scored buckets at or after since (UTC), ordered
// chronologically.
func (v *Vault) AllBucketsSince(since time.Time) ([]protocol.ScoredBucket, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	rows, err := v.db.Query(
		`SELECT bucket_ts, project_id, project_name, effective_seconds, multiplier,
			category, edit_count, files_touched, ai_calls, cmd_runs,
			exit_code_transitions, diff_hash_digest, is_oneshot_flagged,
			trust_flags, loop_signature, prev_hash, entry_hash
		FROM ledger_buckets
		WHERE bucket_ts >= ?
		ORDER BY seq ASC`,
		protocol.FormatTS(since.UTC()),
	)
	if err != nil {
		return nil, fmt.Errorf("daemon: query buckets since: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []protocol.ScoredBucket
	for rows.Next() {
		b, err := scanBucketRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// CountUnsynced returns the number of ledger_buckets rows awaiting server sync.
func (v *Vault) CountUnsynced() int {
	v.mu.Lock()
	defer v.mu.Unlock()

	var n int
	if err := v.db.QueryRow(`SELECT COUNT(*) FROM ledger_buckets WHERE synced = 0`).Scan(&n); err != nil {
		return 0
	}
	return n
}

// ComputeStreakDays counts consecutive UTC days ending today (or yesterday)
// that have positive effective_seconds.
func (v *Vault) ComputeStreakDays(now time.Time) int {
	v.mu.Lock()
	defer v.mu.Unlock()

	rows, err := v.db.Query(
		`SELECT substr(bucket_ts, 1, 10) AS day
		FROM ledger_buckets
		WHERE effective_seconds > 0
		GROUP BY day
		ORDER BY day DESC`,
	)
	if err != nil {
		return 0
	}
	defer func() { _ = rows.Close() }()

	days := make(map[string]struct{})
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err == nil {
			days[d] = struct{}{}
		}
	}
	if len(days) == 0 {
		return 0
	}

	cur := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)
	if _, ok := days[cur.Format("2006-01-02")]; !ok {
		cur = cur.AddDate(0, 0, -1)
	}
	streak := 0
	for {
		if _, ok := days[cur.Format("2006-01-02")]; !ok {
			break
		}
		streak++
		cur = cur.AddDate(0, 0, -1)
	}
	return streak
}

// SecurityEvents returns all recorded security/integrity events chronologically.
func (v *Vault) SecurityEvents() ([]SecurityEvent, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	rows, err := v.db.Query(`SELECT id, recorded_at, event_type, detail FROM security_events ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("daemon: query security_events: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []SecurityEvent
	for rows.Next() {
		var ev SecurityEvent
		var tsStr string
		if err := rows.Scan(&ev.ID, &tsStr, &ev.EventType, &ev.Detail); err != nil {
			return nil, fmt.Errorf("daemon: scan security_event: %w", err)
		}
		if t, err := time.Parse(time.RFC3339Nano, tsStr); err == nil {
			ev.RecordedAt = t
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// RawEventsForBucket returns raw events matching a project and aligned bucket timestamp.
func (v *Vault) RawEventsForBucket(projectID string, bucketTS time.Time) ([]protocol.RawEvent, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	rows, err := v.db.Query(
		`SELECT id, timestamp, event_type, project_path, file_path, diff_hash,
			exit_code, prompt_length, model_name, harness_name, raw_prompt,
			raw_output, input_entropy, focus_target, duration_seconds,
			command_digest, commit_hash, diff_stats
		FROM raw_events
		WHERE project_id = ? AND bucket_ts = ?
		ORDER BY timestamp ASC, id ASC`,
		projectID, protocol.FormatTS(protocol.AlignBucket(bucketTS)),
	)
	if err != nil {
		return nil, fmt.Errorf("daemon: query raw_events for bucket: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var out []protocol.RawEvent
	for rows.Next() {
		var (
			id    int64
			tsStr string
			ev    protocol.RawEvent
		)
		if err := rows.Scan(
			&id, &tsStr, &ev.EventType, &ev.ProjectPath, &ev.FilePath, &ev.DiffHash,
			&ev.ExitCode, &ev.PromptLength, &ev.ModelName, &ev.HarnessName, &ev.RawPrompt,
			&ev.RawOutput, &ev.InputEntropy, &ev.FocusTarget, &ev.DurationSeconds,
			&ev.CommandDigest, &ev.CommitHash, &ev.DiffStats,
		); err != nil {
			return nil, fmt.Errorf("daemon: scan raw_event: %w", err)
		}
		ev.ID = strconv.FormatInt(id, 10)
		if t, err := time.Parse(time.RFC3339Nano, tsStr); err == nil {
			ev.Timestamp = t
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// ExportAuditBundle creates a Zstandard-compressed .tar.zst audit archive for
// projectID containing:
//   - manifest.json
//   - ledger.jsonl
//   - git_progression.jsonl
//   - harness_trace.jsonl
//
// When redactPrompts is true, raw_prompt and raw_output fields are replaced
// with "[REDACTED]" while preserving exact byte lengths, timestamps, model
// names, tool cadence, and SHA-256 digests.
func (v *Vault) ExportAuditBundle(projectID, outputPath string, redactPrompts bool) error {
	if projectID == "" {
		return errors.New("daemon: ExportAuditBundle: empty projectID")
	}
	if outputPath == "" {
		return errors.New("daemon: ExportAuditBundle: empty outputPath")
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	chainOK, chainErr := v.verifyChainLocked()
	if chainErr != nil && !chainOK {
		// Record chain status faithfully in manifest.json instead of silently hiding it.
		chainOK = false
	}

	// 1. Build ledger.jsonl
	ledgerBuf, projectName, ledgerCount, err := v.buildLedgerJSONL(projectID)
	if err != nil {
		return err
	}

	// 2. Build git_progression.jsonl and harness_trace.jsonl
	gitBuf, gitCount, traceBuf, traceCount, err := v.buildRawTraceJSONL(projectID, redactPrompts)
	if err != nil {
		return err
	}

	// 3. Build manifest.json with SHA-256 checksums of every sibling file.
	fileHashes := map[string]string{
		"ledger.jsonl":          sha256Hex(ledgerBuf),
		"git_progression.jsonl": sha256Hex(gitBuf),
		"harness_trace.jsonl":   sha256Hex(traceBuf),
	}
	manifest := AuditManifest{
		FormatVersion:     auditFormatVersion,
		ExportedAt:        time.Now().UTC().Format(time.RFC3339),
		ProjectID:         projectID,
		ProjectName:       projectName,
		Redacted:          redactPrompts,
		ChainVerified:     chainOK,
		LedgerBucketCount: ledgerCount,
		GitCommitCount:    gitCount,
		HarnessTraceCount: traceCount,
		Files:             fileHashes,
	}
	manifestBuf, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("daemon: marshal manifest: %w", err)
	}
	manifestBuf = append(manifestBuf, '\n')

	// 4. Write deterministic .tar.zst archive.
	if dir := filepath.Dir(outputPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("daemon: create export dir: %w", err)
		}
	}
	outFile, err := os.Create(outputPath)
	if err != nil {
		return fmt.Errorf("daemon: create audit bundle %q: %w", outputPath, err)
	}

	zw, err := zstd.NewWriter(outFile)
	if err != nil {
		_ = outFile.Close()
		return fmt.Errorf("daemon: init zstd writer: %w", err)
	}
	tw := tar.NewWriter(zw)

	entries := []struct {
		name string
		data []byte
	}{
		{name: "manifest.json", data: manifestBuf},
		{name: "ledger.jsonl", data: ledgerBuf},
		{name: "git_progression.jsonl", data: gitBuf},
		{name: "harness_trace.jsonl", data: traceBuf},
	}
	modTime := time.Now().UTC()
	for _, entry := range entries {
		hdr := &tar.Header{
			Name:    entry.name,
			Mode:    0o644,
			Size:    int64(len(entry.data)),
			ModTime: modTime,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = zw.Close()
			_ = outFile.Close()
			return fmt.Errorf("daemon: write tar header %s: %w", entry.name, err)
		}
		if _, err := tw.Write(entry.data); err != nil {
			_ = tw.Close()
			_ = zw.Close()
			_ = outFile.Close()
			return fmt.Errorf("daemon: write tar body %s: %w", entry.name, err)
		}
	}

	if err := tw.Close(); err != nil {
		_ = zw.Close()
		_ = outFile.Close()
		return fmt.Errorf("daemon: close tar writer: %w", err)
	}
	if err := zw.Close(); err != nil {
		_ = outFile.Close()
		return fmt.Errorf("daemon: close zstd writer: %w", err)
	}
	if err := outFile.Close(); err != nil {
		return fmt.Errorf("daemon: close audit bundle: %w", err)
	}
	return nil
}

func (v *Vault) buildLedgerJSONL(projectID string) (data []byte, projectName string, count int, err error) {
	rows, err := v.db.Query(
		`SELECT bucket_ts, project_id, project_name, effective_seconds, multiplier,
			category, edit_count, files_touched, ai_calls, cmd_runs,
			exit_code_transitions, diff_hash_digest, is_oneshot_flagged,
			trust_flags, loop_signature, prev_hash, entry_hash
		FROM ledger_buckets
		WHERE project_id = ?
		ORDER BY seq ASC`,
		projectID,
	)
	if err != nil {
		return nil, "", 0, fmt.Errorf("daemon: query ledger for export: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var buf bytes.Buffer
	for rows.Next() {
		b, err := scanBucketRow(rows)
		if err != nil {
			return nil, "", 0, err
		}
		if projectName == "" {
			projectName = b.ProjectName
		}
		line, err := json.Marshal(b)
		if err != nil {
			return nil, "", 0, fmt.Errorf("daemon: marshal ledger row: %w", err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
		count++
	}
	if err := rows.Err(); err != nil {
		return nil, "", 0, fmt.Errorf("daemon: iterate ledger for export: %w", err)
	}
	return buf.Bytes(), projectName, count, nil
}

func (v *Vault) buildRawTraceJSONL(projectID string, redactPrompts bool) (gitData []byte, gitCount int, traceData []byte, traceCount int, err error) {
	rows, err := v.db.Query(
		`SELECT id, timestamp, bucket_ts, event_type, project_id, file_path,
			diff_hash, exit_code, prompt_length, output_length, model_name,
			harness_name, raw_prompt, raw_output, raw_prompt_sha256,
			raw_output_sha256, input_entropy, focus_target, duration_seconds,
			command_digest, commit_hash, diff_stats
		FROM raw_events
		WHERE project_id = ?
		ORDER BY timestamp ASC, id ASC`,
		projectID,
	)
	if err != nil {
		return nil, 0, nil, 0, fmt.Errorf("daemon: query raw_events for export: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var gitBuf, traceBuf bytes.Buffer
	for rows.Next() {
		var (
			id, promptLen, outputLen, entropy int64
			exitCode                          int
			durationSecs                      float64
			tsStr, bucketTS, eventType        string
			projID, filePath, diffHash        string
			modelName, harnessName            string
			rawPrompt, rawOutput              string
			promptSHA, outputSHA              string
			focusTarget, cmdDigest            string
			commitHash, diffStats             string
		)
		if err := rows.Scan(
			&id, &tsStr, &bucketTS, &eventType, &projID, &filePath,
			&diffHash, &exitCode, &promptLen, &outputLen, &modelName,
			&harnessName, &rawPrompt, &rawOutput, &promptSHA,
			&outputSHA, &entropy, &focusTarget, &durationSecs,
			&cmdDigest, &commitHash, &diffStats,
		); err != nil {
			return nil, 0, nil, 0, fmt.Errorf("daemon: scan raw_event for export: %w", err)
		}

		if eventType == protocol.EventGitCommit {
			entry := AuditGitCommit{
				ID:         id,
				Timestamp:  tsStr,
				ProjectID:  projID,
				CommitHash: commitHash,
				DiffHash:   diffHash,
				DiffStats:  diffStats,
				FilePath:   filePath,
			}
			line, err := json.Marshal(entry)
			if err != nil {
				return nil, 0, nil, 0, fmt.Errorf("daemon: marshal git_commit: %w", err)
			}
			gitBuf.Write(line)
			gitBuf.WriteByte('\n')
			gitCount++
			continue
		}

		if redactPrompts {
			if rawPrompt != "" {
				rawPrompt = RedactedPlaceholder
			}
			if rawOutput != "" {
				rawOutput = RedactedPlaceholder
			}
		}

		trace := AuditHarnessTrace{
			ID:              id,
			Timestamp:       tsStr,
			BucketTS:        bucketTS,
			EventType:       eventType,
			ProjectID:       projID,
			FilePath:        filePath,
			DiffHash:        diffHash,
			ExitCode:        exitCode,
			PromptLength:    int(promptLen),
			OutputLength:    int(outputLen),
			PromptSHA256:    promptSHA,
			OutputSHA256:    outputSHA,
			ModelName:       modelName,
			HarnessName:     harnessName,
			RawPrompt:       rawPrompt,
			RawOutput:       rawOutput,
			InputEntropy:    int(entropy),
			FocusTarget:     focusTarget,
			DurationSeconds: durationSecs,
			CommandDigest:   cmdDigest,
		}
		line, err := json.Marshal(trace)
		if err != nil {
			return nil, 0, nil, 0, fmt.Errorf("daemon: marshal harness_trace: %w", err)
		}
		traceBuf.Write(line)
		traceBuf.WriteByte('\n')
		traceCount++
	}
	if err := rows.Err(); err != nil {
		return nil, 0, nil, 0, fmt.Errorf("daemon: iterate raw_events for export: %w", err)
	}
	return gitBuf.Bytes(), gitCount, traceBuf.Bytes(), traceCount, nil
}

func scanBucketRow(rows *sql.Rows) (protocol.ScoredBucket, error) {
	var (
		tsStr      string
		oneshotInt int
		flagsJSON  string
		b          protocol.ScoredBucket
	)
	if err := rows.Scan(
		&tsStr, &b.ProjectID, &b.ProjectName, &b.EffectiveSeconds, &b.Multiplier,
		&b.Category, &b.EditCount, &b.FilesTouched, &b.AICalls, &b.CmdRuns,
		&b.ExitCodeTransitions, &b.DiffHashDigest, &oneshotInt,
		&flagsJSON, &b.LoopSignature, &b.PrevHash, &b.EntryHash,
	); err != nil {
		return protocol.ScoredBucket{}, fmt.Errorf("daemon: scan bucket row: %w", err)
	}
	ts, err := protocol.ParseTS(tsStr)
	if err != nil {
		return protocol.ScoredBucket{}, fmt.Errorf("daemon: parse bucket_ts %q: %w", tsStr, err)
	}
	b.BucketTS = ts
	b.IsOneshotFlagged = oneshotInt != 0
	if err := json.Unmarshal([]byte(flagsJSON), &b.TrustFlags); err != nil {
		return protocol.ScoredBucket{}, fmt.Errorf("daemon: unmarshal trust_flags: %w", err)
	}
	return b, nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
