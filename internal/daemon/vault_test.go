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
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/hackclub/struggle-tracker/internal/protocol"
)

func openTestVault(t *testing.T) *Vault {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "vault.db")
	v, err := OpenVault(dbPath)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	t.Cleanup(func() { _ = v.Close() })
	return v
}

func makeBucket(v *Vault, ts time.Time, projName string, eff float64, cat string) protocol.ScoredBucket {
	projID := ComputeProjectID([]byte(v.MachineSalt()), filepath.Join("D:/repos", projName))
	mult := eff / 60.0
	return protocol.ScoredBucket{
		BucketTS:         protocol.AlignBucket(ts),
		ProjectID:        projID,
		ProjectName:      projName,
		EffectiveSeconds: eff,
		Multiplier:       mult,
		Category:         cat,
		EditCount:        3,
		FilesTouched:     2,
		AICalls:          1,
		CmdRuns:          1,
		DiffHashDigest:   "sha256:abc123",
		TrustFlags:       []string{},
	}
}

func TestVault_SaltPersistenceAndChainIntegrity(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vault.db")

	v, err := OpenVault(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	salt1 := v.MachineSalt()
	if len(salt1) != 64 {
		t.Fatalf("expected 64-char hex salt (32 bytes), got len=%d", len(salt1))
	}

	t0 := baseTestTime()
	for i := 0; i < 4; i++ {
		b := makeBucket(v, t0.Add(time.Duration(i)*time.Minute), "alpha", 60, protocol.CategoryManualCoding)
		appended, err := v.AppendBucket(b)
		if err != nil {
			t.Fatalf("AppendBucket %d: %v", i, err)
		}
		if i == 0 && appended.PrevHash != GenesisPrevHash {
			t.Fatalf("row 0 must link to GenesisPrevHash, got %s", appended.PrevHash)
		}
	}
	ok, err := v.VerifyChain()
	if !ok || err != nil {
		t.Fatalf("expected intact chain, got ok=%v err=%v", ok, err)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}

	// Re-opening must preserve the exact same salt and pass verification.
	v2, err := OpenVault(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = v2.Close() }()
	if v2.MachineSalt() != salt1 {
		t.Fatalf("salt changed across reopen: %s != %s", v2.MachineSalt(), salt1)
	}
	ok, err = v2.VerifyChain()
	if !ok || err != nil {
		t.Fatalf("expected intact chain after reopen, got ok=%v err=%v", ok, err)
	}
}

func TestVault_ManualTamperingCaughtByVerifyChain(t *testing.T) {
	t.Run("modified_effective_seconds", func(t *testing.T) {
		v := openTestVault(t)
		t0 := baseTestTime()
		for i := 0; i < 3; i++ {
			if _, err := v.AppendBucket(makeBucket(v, t0.Add(time.Duration(i)*time.Minute), "proj", 24, protocol.CategoryAIOrchestration)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := v.DB().Exec(`UPDATE ledger_buckets SET effective_seconds = 60 WHERE seq = 2`); err != nil {
			t.Fatal(err)
		}
		ok, err := v.VerifyChain()
		if ok || err == nil {
			t.Fatalf("expected VerifyChain to catch modified effective_seconds")
		}
	})

	t.Run("deleted_middle_row", func(t *testing.T) {
		v := openTestVault(t)
		t0 := baseTestTime()
		for i := 0; i < 3; i++ {
			if _, err := v.AppendBucket(makeBucket(v, t0.Add(time.Duration(i)*time.Minute), "proj", 60, protocol.CategoryManualCoding)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := v.DB().Exec(`DELETE FROM ledger_buckets WHERE seq = 2`); err != nil {
			t.Fatal(err)
		}
		ok, err := v.VerifyChain()
		if ok || err == nil {
			t.Fatalf("expected VerifyChain to catch deleted middle row")
		}
	})

	t.Run("deleted_tail_row", func(t *testing.T) {
		v := openTestVault(t)
		t0 := baseTestTime()
		for i := 0; i < 3; i++ {
			if _, err := v.AppendBucket(makeBucket(v, t0.Add(time.Duration(i)*time.Minute), "proj", 60, protocol.CategoryManualCoding)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := v.DB().Exec(`DELETE FROM ledger_buckets WHERE seq = 3`); err != nil {
			t.Fatal(err)
		}
		ok, err := v.VerifyChain()
		if ok || err == nil {
			t.Fatalf("expected VerifyChain to catch tail truncation")
		}
	})

	t.Run("forged_entry_hash", func(t *testing.T) {
		v := openTestVault(t)
		t0 := baseTestTime()
		if _, err := v.AppendBucket(makeBucket(v, t0, "proj", 60, protocol.CategoryManualCoding)); err != nil {
			t.Fatal(err)
		}
		if _, err := v.DB().Exec(`UPDATE ledger_buckets SET entry_hash = ? WHERE seq = 1`, strings.Repeat("f", 64)); err != nil {
			t.Fatal(err)
		}
		ok, err := v.VerifyChain()
		if ok || err == nil {
			t.Fatalf("expected VerifyChain to catch forged entry_hash")
		}
	})
}

func TestVault_ClockBackdatingRejected(t *testing.T) {
	v := openTestVault(t)
	t0 := baseTestTime()

	if _, err := v.AppendBucket(makeBucket(v, t0.Add(10*time.Minute), "clock", 60, protocol.CategoryManualCoding)); err != nil {
		t.Fatal(err)
	}

	// Within 60s tolerance is accepted (minor NTP slew).
	if _, err := v.AppendBucket(makeBucket(v, t0.Add(9*time.Minute), "clock", 60, protocol.CategoryManualCoding)); err != nil {
		t.Fatalf("expected 60s skew to be tolerated, got %v", err)
	}

	// Backdating older than latest - 60s must be rejected and logged.
	_, err := v.AppendBucket(makeBucket(v, t0.Add(5*time.Minute), "clock", 60, protocol.CategoryManualCoding))
	if !errors.Is(err, ErrClockRollback) {
		t.Fatalf("expected ErrClockRollback, got %v", err)
	}

	secEvents, err := v.SecurityEvents()
	if err != nil {
		t.Fatal(err)
	}
	if len(secEvents) != 1 || secEvents[0].EventType != protocol.TrustClockRollback {
		t.Fatalf("expected 1 %s security event, got %+v", protocol.TrustClockRollback, secEvents)
	}

	// Ledger chain remains completely intact after rejected append.
	if ok, err := v.VerifyChain(); !ok || err != nil {
		t.Fatalf("chain broken after rejected rollback: ok=%v err=%v", ok, err)
	}
}

func extractTarZst(t *testing.T, archivePath string) map[string][]byte {
	t.Helper()
	f, err := os.Open(archivePath)
	if err != nil {
		t.Fatalf("open bundle: %v", err)
	}
	defer func() { _ = f.Close() }()

	zr, err := zstd.NewReader(f)
	if err != nil {
		t.Fatalf("zstd reader: %v", err)
	}
	defer zr.Close()

	tr := tar.NewReader(zr)
	files := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("tar next: %v", err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read %s: %v", hdr.Name, err)
		}
		files[hdr.Name] = data
	}
	return files
}

func TestVault_ExportAuditBundleWithAndWithoutRedaction(t *testing.T) {
	v := openTestVault(t)
	t0 := baseTestTime()
	repo := filepath.Join(t.TempDir(), "audit-proj")
	projID := ComputeProjectID([]byte(v.MachineSalt()), repo)

	secretPrompt := "Fix the race condition in internal/daemon/syncer.go without breaking offline retries."
	secretOutput := "Applied mutex guard around queue flush and added backoff jitter."
	promptSum := sha256.Sum256([]byte(secretPrompt))
	outputSum := sha256.Sum256([]byte(secretOutput))

	if err := v.RecordRawEvent(protocol.RawEvent{
		Timestamp:    t0.Add(5 * time.Second),
		EventType:    protocol.EventAIPrompt,
		ProjectPath:  repo,
		HarnessName:  "claude-code",
		ModelName:    "claude-sonnet",
		RawPrompt:    secretPrompt,
		RawOutput:    secretOutput,
		PromptLength: len(secretPrompt),
		ExitCode:     protocol.ExitCodeNone,
	}); err != nil {
		t.Fatal(err)
	}
	if err := v.RecordRawEvent(protocol.RawEvent{
		Timestamp:   t0.Add(45 * time.Second),
		EventType:   protocol.EventGitCommit,
		ProjectPath: repo,
		CommitHash:  "deadbeefcafebabe",
		DiffHash:    "sha256:commitdiff",
		DiffStats:   "2 files changed, 18 insertions(+), 4 deletions(-)",
		ExitCode:    protocol.ExitCodeNone,
	}); err != nil {
		t.Fatal(err)
	}

	b := protocol.ScoredBucket{
		BucketTS:         t0,
		ProjectID:        projID,
		ProjectName:      "audit-proj",
		EffectiveSeconds: 60,
		Multiplier:       1.0,
		Category:         protocol.CategoryDebuggingVerification,
		EditCount:        2,
		FilesTouched:     2,
		AICalls:          1,
		CmdRuns:          2,
		TrustFlags:       []string{},
	}
	if _, err := v.AppendBucket(b); err != nil {
		t.Fatal(err)
	}

	// 1. Redacted export (--redact-prompts)
	redactedPath := filepath.Join(t.TempDir(), "audit-redacted.tar.zst")
	if err := v.ExportAuditBundle(projID, redactedPath, true); err != nil {
		t.Fatalf("ExportAuditBundle redacted: %v", err)
	}
	files := extractTarZst(t, redactedPath)
	for _, want := range []string{"manifest.json", "ledger.jsonl", "git_progression.jsonl", "harness_trace.jsonl"} {
		if _, ok := files[want]; !ok {
			t.Fatalf("missing %s in audit bundle", want)
		}
	}

	var manifest AuditManifest
	if err := json.Unmarshal(files["manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	if !manifest.Redacted || !manifest.ChainVerified {
		t.Fatalf("unexpected manifest flags: %+v", manifest)
	}
	if manifest.LedgerBucketCount != 1 || manifest.GitCommitCount != 1 || manifest.HarnessTraceCount != 1 {
		t.Fatalf("unexpected manifest counts: %+v", manifest)
	}
	for name, wantHash := range manifest.Files {
		sum := sha256.Sum256(files[name])
		if got := hex.EncodeToString(sum[:]); got != wantHash {
			t.Fatalf("manifest hash mismatch for %s: got %s want %s", name, got, wantHash)
		}
	}

	traceRaw := string(files["harness_trace.jsonl"])
	if strings.Contains(traceRaw, secretPrompt) || strings.Contains(traceRaw, secretOutput) {
		t.Fatalf("redacted harness_trace.jsonl leaked raw prompt/output!")
	}
	var trace AuditHarnessTrace
	scanner := bufio.NewScanner(bytes.NewReader(files["harness_trace.jsonl"]))
	if !scanner.Scan() {
		t.Fatal("expected 1 line in harness_trace.jsonl")
	}
	if err := json.Unmarshal(scanner.Bytes(), &trace); err != nil {
		t.Fatal(err)
	}
	if trace.RawPrompt != RedactedPlaceholder || trace.RawOutput != RedactedPlaceholder {
		t.Fatalf("expected [REDACTED], got prompt=%q output=%q", trace.RawPrompt, trace.RawOutput)
	}
	if trace.PromptLength != len(secretPrompt) || trace.OutputLength != len(secretOutput) {
		t.Fatalf("redacted lengths lost: got %d/%d want %d/%d", trace.PromptLength, trace.OutputLength, len(secretPrompt), len(secretOutput))
	}
	if trace.PromptSHA256 != hex.EncodeToString(promptSum[:]) || trace.OutputSHA256 != hex.EncodeToString(outputSum[:]) {
		t.Fatalf("redacted SHA-256 digests mismatch")
	}
	if trace.ModelName != "claude-sonnet" || trace.HarnessName != "claude-code" {
		t.Fatalf("redacted metadata lost: model=%q harness=%q", trace.ModelName, trace.HarnessName)
	}

	// 2. Unredacted export preserves full text for explicit local audit.
	fullPath := filepath.Join(t.TempDir(), "audit-full.tar.zst")
	if err := v.ExportAuditBundle(projID, fullPath, false); err != nil {
		t.Fatalf("ExportAuditBundle full: %v", err)
	}
	fullFiles := extractTarZst(t, fullPath)
	if !strings.Contains(string(fullFiles["harness_trace.jsonl"]), secretPrompt) {
		t.Fatalf("unredacted export missing raw_prompt")
	}
	if !strings.Contains(string(fullFiles["git_progression.jsonl"]), "deadbeefcafebabe") {
		t.Fatalf("export missing git commit hash in git_progression.jsonl")
	}
}
