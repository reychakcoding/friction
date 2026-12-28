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

// Package protocol defines the strongly-typed wire schema shared by the
// Struggle Tracker client daemon and the central server.
//
// Privacy contract (AGENTS.md rule 4):
//   - RawEvent.RawPrompt and RawEvent.RawOutput are LOCAL VAULT ONLY. They are
//     persisted in the local SQLite vault and may appear in an explicit
//     `struggle export` audit bundle, but they are never part of a
//     HeartbeatBatch.
//   - HeartbeatBatch carries ONLY ScoredBucket rows (aggregated 60-second UTC
//     bucket summaries) plus client version and HMAC/signature metadata.
//   - Only anonymized/hashed digests (diff hashes, command digests, salted
//     project IDs) ever cross the wire.
package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Event types emitted by the capture layer.
const (
	EventFileEdit       = "file_edit"
	EventFileRead       = "file_read"
	EventAIPrompt       = "ai_prompt"
	EventAIToolCall     = "ai_tool_call"
	EventAIResponse     = "ai_response"
	EventTerminalCmd    = "terminal_cmd"
	EventFocusChange    = "focus_change"
	EventGitCommit      = "git_commit"
	EventBrowserPreview = "browser_preview"
)

// ExitCodeNone marks events that carry no process exit code (e.g. file edits).
const ExitCodeNone = -1

// Focus targets reported by focus_change events. Only the target class is
// captured — never window titles, URLs, or document contents.
const (
	FocusIDE            = "ide"
	FocusTerminal       = "terminal"
	FocusBrowserPreview = "browser_preview"
	FocusDocs           = "docs"
	FocusSyntheticPing  = "synthetic_ping"
)

// IsDevFocusTarget reports whether a focus target counts as development-
// focused (IDE, terminal, localhost preview, or documentation). Everything
// else (chat apps, generic browsers, media, ...) is treated as unfocused for
// the AFK filter.
func IsDevFocusTarget(target string) bool {
	switch target {
	case FocusIDE, FocusTerminal, FocusBrowserPreview, FocusDocs:
		return true
	}
	return false
}

// Scored bucket categories.
const (
	CategoryManualCoding          = "manual_coding"
	CategoryAIOrchestration       = "ai_orchestration"
	CategoryDebuggingVerification = "debugging_verification"
	CategoryFilteredIdle          = "filtered_idle"
	CategoryFilteredDarkFlow      = "filtered_dark_flow"
	CategoryFilteredJiggler       = "filtered_jiggler"
	CategoryFilteredOneshot       = "filtered_oneshot"
)

// Trust flags attached to buckets. Flags are machine-readable and deterministic;
// they drive cross-window state (loop streaks, orchestration caps, clock
// integrity) without ever carrying raw content.
const (
	TrustClockRollback       = "clock_rollback_detected"
	TrustFocusPing           = "focus_ping"
	TrustUnfocused           = "unfocused"
	TrustFailExit            = "fail_exit"
	TrustDiffOscillation     = "diff_oscillation"
	TrustLoopRepeat          = "loop_repeat"
	TrustOrchestrationCapped = "orchestration_cap_exceeded"
	TrustUnattendedAI        = "unattended_ai"
)

// IterationCyclesFlagPrefix prefixes the trust flag that records how many
// prompt -> inspect -> refine iteration cycles a window contained. The flag
// value is machine-readable ("iteration_cycles:N") and is summed across a
// session for one-shot detection.
const IterationCyclesFlagPrefix = "iteration_cycles:"

// RawEvent is a single locally-captured activity event. It lives in the local
// SQLite vault; it is never serialized into a HeartbeatBatch.
type RawEvent struct {
	// ID is the optional event identifier assigned by the local vault or
	// capturing plugin.
	ID string `json:"id,omitempty"`
	// Timestamp is the capture time in UTC.
	Timestamp time.Time `json:"timestamp"`
	// EventType is one of the Event* constants.
	EventType string `json:"event_type"`
	// ProjectPath is the canonical repository root resolved by the daemon
	// (absolute local path; never synced).
	ProjectPath string `json:"project_path"`
	// FilePath is the path of the file the event concerns (relative or
	// absolute local path; never synced).
	FilePath string `json:"file_path"`
	// DiffHash is the SHA-256 of the event's content diff (anonymized digest).
	DiffHash string `json:"diff_hash"`
	// ExitCode is the process exit code for terminal_cmd events, or
	// ExitCodeNone when the event has no exit code.
	ExitCode int `json:"exit_code"`
	// PromptLength is the exact byte length of the raw prompt (kept even when
	// redacted, so audits can verify content without exposing it).
	PromptLength int `json:"prompt_length"`
	// ModelName is the AI model identifier (e.g. "gpt-5", "claude-sonnet").
	ModelName string `json:"model_name,omitempty"`
	// HarnessName is the AI harness driving tool calls (e.g. "claude-code").
	// Empty means the event was produced by a human, not an agent.
	HarnessName string `json:"harness_name,omitempty"`
	// RawPrompt is the full prompt text. LOCAL VAULT ONLY — never serialized
	// onto the wire or emitted by accidental json.Marshal calls.
	RawPrompt string `json:"-"`
	// RawOutput is the full model/tool output text. LOCAL VAULT ONLY — never
	// serialized onto the wire or emitted by accidental json.Marshal calls.
	RawOutput string `json:"-"`
	// InputEntropy is a variance count of keystrokes/scroll/command activity
	// for the window segment (never keystroke content). Zero means no human
	// input variance was observed.
	InputEntropy int `json:"input_entropy"`
	// FocusTarget is the application focus class for focus_change events.
	FocusTarget string `json:"focus_target,omitempty"`
	// DurationSeconds is the seconds attributed to the focus target for
	// focus_change events (used by the AFK filter).
	DurationSeconds float64 `json:"duration_seconds,omitempty"`
	// CommandDigest is the SHA-256 of the terminal command line (anonymized;
	// the raw command text never leaves the vault). Used for loop detection.
	CommandDigest string `json:"command_digest,omitempty"`
	// CommitHash is the git commit object hash for git_commit events.
	CommitHash string `json:"commit_hash,omitempty"`
	// DiffStats is the human-readable diffstat line for git_commit events
	// (e.g. "3 files changed, 42 insertions(+), 7 deletions(-)").
	DiffStats string `json:"diff_stats,omitempty"`
}

// ScoredBucket is the aggregated 60-second UTC scoring summary. This is the
// ONLY activity payload that syncs to the central server (wrapped in a
// HeartbeatBatch) and the row shape stored in the tamper-evident ledger.
type ScoredBucket struct {
	// BucketTS is the 60-second-aligned UTC start of the window.
	BucketTS time.Time `json:"bucket_ts"`
	// ProjectID is the salted SHA-256 of the canonical repo root
	// (SHA256(machine_salt + ":" + canonical_repo_path)), hex-encoded.
	ProjectID string `json:"project_id"`
	// ProjectName is the sanitized repo basename.
	ProjectName string `json:"project_name"`
	// EffectiveSeconds is the credited time for the window, 0..60.
	EffectiveSeconds float64 `json:"effective_seconds"`
	// Multiplier is the scoring multiplier: 1.0, 0.4, or 0.0.
	Multiplier float64 `json:"multiplier"`
	// Category is one of the Category* constants.
	Category string `json:"category"`
	// EditCount is the number of human (non-harness) file edits.
	EditCount int `json:"edit_count"`
	// FilesTouched is the number of distinct files read or edited.
	FilesTouched int `json:"files_touched"`
	// AICalls is the number of AI prompt/tool-call/response events.
	AICalls int `json:"ai_calls"`
	// CmdRuns is the number of terminal command runs.
	CmdRuns int `json:"cmd_runs"`
	// ExitCodeTransitions counts non-zero -> 0 exit code transitions within
	// the window (chronological order).
	ExitCodeTransitions int `json:"exit_code_transitions"`
	// DiffHashDigest is the comma-joined, sorted set of distinct diff hashes
	// observed in the window (empty when no diffs occurred).
	DiffHashDigest string `json:"diff_hash_digest"`
	// IsOneshotFlagged marks trivial one-shot sessions (< 3 iteration cycles
	// and < 5 minutes total active time).
	IsOneshotFlagged bool `json:"is_oneshot_flagged"`
	// TrustFlags is the deterministic list of machine-readable trust flags.
	TrustFlags []string `json:"trust_flags"`
	// LoopSignature is an anonymized digest of (command digests + exit codes)
	// used exclusively for consecutive-window loop detection. Empty when the
	// window ran no terminal commands.
	LoopSignature string `json:"loop_signature,omitempty"`
	// PrevHash is the entry hash of the preceding ledger row (chain link).
	// Populated by the vault; zero value for in-memory scoring.
	PrevHash string `json:"prev_hash,omitempty"`
	// EntryHash is this row's tamper-evident hash. Populated by the vault.
	EntryHash string `json:"entry_hash,omitempty"`
}

// HeartbeatBatch is the wire payload sent to the central server. It contains
// ONLY ScoredBucket rows — strictly excluding raw_prompt, raw_output, file
// contents, and absolute local paths — plus client version and signature
// metadata.
type HeartbeatBatch struct {
	// ClientVersion is the daemon version that produced the batch.
	ClientVersion string `json:"client_version"`
	// GeneratedAt is the UTC time the batch was assembled.
	GeneratedAt time.Time `json:"generated_at"`
	// Nonce is a unique per-batch random value used for replay protection.
	Nonce string `json:"nonce,omitempty"`
	// Buckets holds the scored bucket summaries for this batch.
	Buckets []ScoredBucket `json:"buckets"`
	// Signature is the HMAC-SHA256 (or Ed25519) signature over the canonical
	// serialization of Buckets.
	Signature string `json:"signature"`
	// SignatureAlgo names the signing algorithm ("HMAC-SHA256" or "Ed25519").
	SignatureAlgo string `json:"signature_algo"`
	// KeyFingerprint is the SHA-256 (first 16 bytes, hex) of the signing key,
	// used by the server to select the verification key without exposing it.
	KeyFingerprint string `json:"key_fingerprint"`
	// PayloadDigest is the SHA-256 of the canonical serialization of Buckets
	// (the exact bytes the signature covers).
	PayloadDigest string `json:"payload_digest"`
}

// AlignBucket truncates t to its 60-second-aligned UTC bucket start.
func AlignBucket(t time.Time) time.Time {
	return t.UTC().Truncate(time.Minute)
}

// FormatTS renders a bucket timestamp in the canonical ledger format.
func FormatTS(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

// ParseTS parses a canonical ledger timestamp.
func ParseTS(s string) (time.Time, error) {
	return time.Parse("2006-01-02T15:04:05Z", s)
}

// FormatEff renders an effective-seconds / multiplier value deterministically
// for hashing (fixed 2-decimal formatting, so 0.4*60 always hashes as "24.00").
func FormatEff(f float64) string {
	return strconv.FormatFloat(f, 'f', 2, 64)
}

// EventDigest computes the deterministic SHA-256 digest over all content
// fields of a bucket (excluding the chain fields PrevHash/EntryHash). The
// vault stores this as `event_digest`; chain verification recomputes it from
// the row columns so that tampering with ANY content field is detected.
func EventDigest(b ScoredBucket) string {
	flags := strings.Join(b.TrustFlags, ",")
	canonical := strings.Join([]string{
		FormatTS(b.BucketTS),
		b.ProjectID,
		b.ProjectName,
		FormatEff(b.EffectiveSeconds),
		FormatEff(b.Multiplier),
		b.Category,
		strconv.Itoa(b.EditCount),
		strconv.Itoa(b.FilesTouched),
		strconv.Itoa(b.AICalls),
		strconv.Itoa(b.CmdRuns),
		strconv.Itoa(b.ExitCodeTransitions),
		b.DiffHashDigest,
		boolByte(b.IsOneshotFlagged),
		flags,
		b.LoopSignature,
	}, "|")
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// EntryHash computes the tamper-evident ledger hash for a bucket row:
//
//	SHA256(prev_hash + "|" + bucket_ts + "|" + project_id
//	       + "|" + effective_seconds + "|" + event_digest + "|" + machine_salt)
func EntryHash(prevHash string, b ScoredBucket, eventDigest, machineSalt string) string {
	canonical := strings.Join([]string{
		prevHash,
		FormatTS(b.BucketTS),
		b.ProjectID,
		FormatEff(b.EffectiveSeconds),
		eventDigest,
		machineSalt,
	}, "|")
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// PayloadDigest computes the SHA-256 over the canonical JSON serialization of
// the bucket slice — the exact bytes a HeartbeatBatch signature covers.
func PayloadDigest(buckets []ScoredBucket) (string, error) {
	canonical, err := canonicalBucketsJSON(buckets)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// canonicalBucketsJSON marshals buckets with sorted trust flags so the digest
// is deterministic regardless of in-memory slice ordering.
func canonicalBucketsJSON(buckets []ScoredBucket) ([]byte, error) {
	cloned := make([]ScoredBucket, len(buckets))
	copy(cloned, buckets)
	for i := range cloned {
		if len(cloned[i].TrustFlags) > 0 {
			sorted := append([]string(nil), cloned[i].TrustFlags...)
			sort.Strings(sorted)
			cloned[i].TrustFlags = sorted
		}
	}
	return marshalJSON(cloned)
}

// KeyFingerprint derives a non-secret fingerprint of a signing key.
func KeyFingerprint(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:16])
}

func boolByte(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func marshalJSON(v any) ([]byte, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("protocol: marshal: %w", err)
	}
	return data, nil
}
