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

package api

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"

	"github.com/klauspost/compress/zstd"

	"github.com/hackclub/struggle-tracker/internal/daemon"
	"github.com/hackclub/struggle-tracker/internal/protocol"
	"github.com/hackclub/struggle-tracker/internal/server/db"
)

const (
	maxAuditUploadBytes       = 50 * 1024 * 1024
	maxAuditMemberBytes       = 25 * 1024 * 1024
	maxAuditTotalUncompressed = 100 * 1024 * 1024
	maxAuditTarMembers        = 10
)

var allowedAuditFiles = map[string]struct{}{
	"manifest.json":         {},
	"ledger.jsonl":          {},
	"git_progression.jsonl": {},
	"harness_trace.jsonl":   {},
}

// InspectedAudit holds parsed archive data rendered on /audits/{audit_id}.
type InspectedAudit struct {
	Meta         db.AuditBundle
	Manifest     daemon.AuditManifest
	LedgerRows   []protocol.ScoredBucket
	GitCommits   []daemon.AuditGitCommit
	HarnessTrace []daemon.AuditHarnessTrace
	ManualSecs   float64
	OrchSecs     float64
	DebugSecs    float64
	ReceiptMD    string
}

func (s *Server) handleAuditUpload(w http.ResponseWriter, r *http.Request) {
	u := s.CurrentUser(r)
	if u == nil {
		// Also accept Bearer API token for CLI uploads.
		authHeader := r.Header.Get("Authorization")
		if strings.HasPrefix(authHeader, "Bearer ") {
			tokenSecret := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
			if _, tokUser, err := s.store.GetAPITokenBySecret(r.Context(), tokenSecret); err == nil {
				u = &tokUser
			}
		}
	}
	if u == nil && s.cfg.DevAuth {
		// Allow anonymous reviewer uploads on local dev sandboxes.
		devUser, err := s.store.UpsertUser(r.Context(), db.User{
			ID:          "usr_dev_auditor",
			Username:    "dev_auditor",
			DisplayName: "Local Reviewer",
		})
		if err == nil {
			u = &devUser
		}
	}
	if u == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "sign in or provide Bearer token to upload audits"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxAuditUploadBytes)
	if err := r.ParseMultipartForm(maxAuditUploadBytes); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expected multipart/form-data upload: " + err.Error()})
		return
	}
	file, _, err := r.FormFile("bundle")
	if err != nil {
		file, _, err = r.FormFile("file")
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "multipart field 'bundle' (or 'file') is required"})
			return
		}
	}
	defer func() { _ = file.Close() }()

	data, err := io.ReadAll(io.LimitReader(file, maxAuditUploadBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed reading bundle"})
		return
	}
	if len(data) > maxAuditUploadBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "audit bundle exceeds 50MB"})
		return
	}

	projectHash := strings.TrimSpace(r.FormValue("project_hash"))
	projectName := strings.TrimSpace(r.FormValue("project_name"))

	bundle, err := s.processAndStoreAudit(r.Context(), *u, data, projectHash, projectName)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	inspectorURL := "/audits/" + bundle.ID
	if strings.Contains(r.Header.Get("Accept"), "text/html") && !strings.Contains(r.Header.Get("Accept"), "application/json") {
		http.Redirect(w, r, inspectorURL, http.StatusSeeOther)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"audit_id":          bundle.ID,
		"chain_verified":    bundle.ChainVerified,
		"redacted":          bundle.Redacted,
		"trust_score":       bundle.TrustScore,
		"verification_note": bundle.VerificationNote,
		"storage_backend":   bundle.StorageBackend,
		"inspector_url":     inspectorURL,
	})
}

func (s *Server) processAndStoreAudit(ctx context.Context, u db.User, data []byte, overrideHash, overrideName string) (db.AuditBundle, error) {
	parsed, chainOK, note, err := parseAndVerifyBundle(data)
	if err != nil {
		return db.AuditBundle{}, err
	}

	projHash := overrideHash
	if projHash == "" {
		projHash = parsed.Manifest.ProjectID
	}
	projName := overrideName
	if projName == "" {
		projName = parsed.Manifest.ProjectName
	}
	if projName == "" {
		projName = "unnamed-project"
	}

	auditID := "aud_" + randomHex(16)
	storageKey := auditID + ".tar.zst"
	backend, err := s.storage.Put(ctx, storageKey, data)
	if err != nil {
		return db.AuditBundle{}, err
	}

	var manual, orch, debug, filtered float64
	var anyOneshot bool
	for _, row := range parsed.LedgerRows {
		if row.IsOneshotFlagged {
			anyOneshot = true
		}
		switch row.Category {
		case protocol.CategoryManualCoding:
			manual += row.EffectiveSeconds
		case protocol.CategoryAIOrchestration:
			orch += row.EffectiveSeconds
		case protocol.CategoryDebuggingVerification:
			debug += row.EffectiveSeconds
		default:
			if row.Category == protocol.CategoryFilteredIdle ||
				row.Category == protocol.CategoryFilteredDarkFlow ||
				row.Category == protocol.CategoryFilteredJiggler ||
				row.Category == protocol.CategoryFilteredOneshot {
				filtered += 60
			}
		}
	}

	trust := db.ComputeTrustScore(len(parsed.LedgerRows), manual, orch, debug, filtered, anyOneshot, !chainOK)

	bundle := db.AuditBundle{
		ID:                auditID,
		UserID:            u.ID,
		Username:          u.Username,
		ProjectHash:       projHash,
		ProjectName:       projName,
		StorageKey:        storageKey,
		StorageBackend:    backend,
		SizeBytes:         int64(len(data)),
		BundleSHA256:      sha256HexBytes(data),
		Redacted:          parsed.Manifest.Redacted,
		ChainVerified:     chainOK,
		VerificationNote:  note,
		TrustScore:        trust,
		IsOneshotFlagged:  anyOneshot,
		LedgerBucketCount: len(parsed.LedgerRows),
		GitCommitCount:    len(parsed.GitCommits),
		HarnessTraceCount: len(parsed.HarnessTrace),
		WeightedSecs:      manual + orch + debug,
		FilteredSecs:      filtered,
	}
	if err := s.store.CreateAuditBundle(ctx, bundle); err != nil {
		return db.AuditBundle{}, err
	}
	return bundle, nil
}

// InspectAudit loads and parses a stored .tar.zst audit bundle for the Fraud
// Squad Inspector page.
func (s *Server) InspectAudit(ctx context.Context, auditID string) (InspectedAudit, error) {
	meta, err := s.store.GetAuditBundle(ctx, auditID)
	if err != nil {
		return InspectedAudit{}, err
	}
	data, err := s.storage.Get(ctx, meta.StorageBackend, meta.StorageKey)
	if err != nil {
		return InspectedAudit{}, err
	}
	parsed, chainOK, note, err := parseAndVerifyBundle(data)
	if err != nil {
		return InspectedAudit{}, err
	}
	meta.ChainVerified = chainOK
	meta.VerificationNote = note
	parsed.Meta = meta
	for _, row := range parsed.LedgerRows {
		switch row.Category {
		case protocol.CategoryManualCoding:
			parsed.ManualSecs += row.EffectiveSeconds
		case protocol.CategoryAIOrchestration:
			parsed.OrchSecs += row.EffectiveSeconds
		case protocol.CategoryDebuggingVerification:
			parsed.DebugSecs += row.EffectiveSeconds
		}
	}
	chainLabel := "VERIFIED"
	if !meta.ChainVerified {
		chainLabel = "TAMPERED"
	}
	redactLabel := "Full Trace"
	if meta.Redacted {
		redactLabel = "Prompts Redacted (Lengths & SHA-256 Preserved)"
	}
	shortSHA := meta.BundleSHA256
	if len(shortSHA) > 16 {
		shortSHA = shortSHA[:16] + "..."
	}
	parsed.ReceiptMD = fmt.Sprintf(
		"### Struggle Tracker YSWS Verification Receipt\n"+
			"- **Audit ID:** `%s`\n"+
			"- **Builder:** `@%s` | **Project:** `%s`\n"+
			"- **Chain Integrity:** **%s** (`%s`)\n"+
			"- **Redaction:** %s\n"+
			"- **Verified Productive Time:** **%.2f h** (Filtered Noise: %.2f h)\n"+
			"- **Trust Score:** **%d / 100** | **One-Shot Flagged:** `%v`\n"+
			"- **Bundle SHA-256:** `%s`\n"+
			"- **Inspector Link:** %s/audits/%s",
		meta.ID, meta.Username, meta.ProjectName, chainLabel, meta.VerificationNote,
		redactLabel, meta.WeightedSecs/3600.0, meta.FilteredSecs/3600.0,
		meta.TrustScore, meta.IsOneshotFlagged, shortSHA,
		strings.TrimRight(s.cfg.PublicBaseURL, "/"), meta.ID,
	)
	return parsed, nil
}

// parseAndVerifyBundle streams a .tar.zst audit archive in memory with strict
// zip-bomb and path-traversal guards and verifies:
//  1. Exact 4 allowlisted files (manifest.json, ledger.jsonl, git_progression.jsonl, harness_trace.jsonl)
//  2. Non-empty manifest.Files with matching SHA-256 digests for every required data file
//  3. Non-empty ledger.jsonl with contiguous PrevHash -> EntryHash linkage from genesis
func parseAndVerifyBundle(data []byte) (InspectedAudit, bool, string, error) {
	zr, err := zstd.NewReader(
		bytes.NewReader(data),
		zstd.WithDecoderMaxMemory(64<<20),
		zstd.WithDecoderMaxWindow(32<<20),
	)
	if err != nil {
		return InspectedAudit{}, false, "", fmt.Errorf("invalid zstd archive: %w", err)
	}
	defer zr.Close()

	tr := tar.NewReader(zr)
	files := make(map[string][]byte, len(allowedAuditFiles))
	var totalBytes int64
	memberCount := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return InspectedAudit{}, false, "", fmt.Errorf("invalid tar stream: %w", err)
		}
		memberCount++
		if memberCount > maxAuditTarMembers {
			return InspectedAudit{}, false, "", fmt.Errorf("audit bundle exceeds max %d tar members", maxAuditTarMembers)
		}
		rawName := strings.ReplaceAll(hdr.Name, "\\", "/")
		if strings.HasPrefix(rawName, "/") || strings.Contains(rawName, "..") || path.Clean(rawName) != rawName {
			return InspectedAudit{}, false, "", fmt.Errorf("audit bundle contains invalid path %q", hdr.Name)
		}
		if _, allowed := allowedAuditFiles[rawName]; !allowed {
			return InspectedAudit{}, false, "", fmt.Errorf("audit bundle contains disallowed file %q", hdr.Name)
		}
		if _, dup := files[rawName]; dup {
			return InspectedAudit{}, false, "", fmt.Errorf("audit bundle contains duplicate entry %q", rawName)
		}
		content, err := io.ReadAll(io.LimitReader(tr, maxAuditMemberBytes+1))
		if err != nil {
			return InspectedAudit{}, false, "", fmt.Errorf("read %s: %w", rawName, err)
		}
		if len(content) > maxAuditMemberBytes {
			return InspectedAudit{}, false, "", fmt.Errorf("audit bundle member %q exceeds %d bytes", rawName, maxAuditMemberBytes)
		}
		totalBytes += int64(len(content))
		if totalBytes > maxAuditTotalUncompressed {
			return InspectedAudit{}, false, "", fmt.Errorf("audit bundle exceeds %d total uncompressed bytes", maxAuditTotalUncompressed)
		}
		files[rawName] = content
	}

	required := []string{"manifest.json", "ledger.jsonl", "git_progression.jsonl", "harness_trace.jsonl"}
	for _, name := range required {
		if _, ok := files[name]; !ok {
			return InspectedAudit{}, false, "", fmt.Errorf("audit bundle missing required file %q", name)
		}
	}

	var manifest daemon.AuditManifest
	if err := json.Unmarshal(files["manifest.json"], &manifest); err != nil {
		return InspectedAudit{}, false, "", fmt.Errorf("invalid manifest.json: %w", err)
	}

	// Parse ledger rows.
	var ledger []protocol.ScoredBucket
	scanLedger := bufio.NewScanner(bytes.NewReader(files["ledger.jsonl"]))
	scanLedger.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanLedger.Scan() {
		line := bytes.TrimSpace(scanLedger.Bytes())
		if len(line) == 0 {
			continue
		}
		var b protocol.ScoredBucket
		if err := json.Unmarshal(line, &b); err != nil {
			return InspectedAudit{}, false, "", fmt.Errorf("invalid ledger.jsonl row: %w", err)
		}
		ledger = append(ledger, b)
	}
	if err := scanLedger.Err(); err != nil {
		return InspectedAudit{}, false, "", fmt.Errorf("scan ledger.jsonl: %w", err)
	}

	// Parse git progression.
	var commits []daemon.AuditGitCommit
	scanGit := bufio.NewScanner(bytes.NewReader(files["git_progression.jsonl"]))
	scanGit.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanGit.Scan() {
		line := bytes.TrimSpace(scanGit.Bytes())
		if len(line) == 0 {
			continue
		}
		var gc daemon.AuditGitCommit
		if err := json.Unmarshal(line, &gc); err == nil {
			commits = append(commits, gc)
		}
	}
	if err := scanGit.Err(); err != nil {
		return InspectedAudit{}, false, "", fmt.Errorf("scan git_progression.jsonl: %w", err)
	}

	// Parse harness traces.
	var traces []daemon.AuditHarnessTrace
	scanTrace := bufio.NewScanner(bytes.NewReader(files["harness_trace.jsonl"]))
	scanTrace.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanTrace.Scan() {
		line := bytes.TrimSpace(scanTrace.Bytes())
		if len(line) == 0 {
			continue
		}
		var trItem daemon.AuditHarnessTrace
		if err := json.Unmarshal(line, &trItem); err == nil {
			traces = append(traces, trItem)
		}
	}
	if err := scanTrace.Err(); err != nil {
		return InspectedAudit{}, false, "", fmt.Errorf("scan harness_trace.jsonl: %w", err)
	}

	out := InspectedAudit{
		Manifest:     manifest,
		LedgerRows:   ledger,
		GitCommits:   commits,
		HarnessTrace: traces,
	}

	// Fail closed on empty manifest.Files.
	if len(manifest.Files) == 0 {
		return out, false, "manifest.files is empty — cannot verify checksums", nil
	}

	// Verify all declared manifest SHA-256 digests and ensure every data file is covered.
	for _, dataFile := range []string{"ledger.jsonl", "git_progression.jsonl", "harness_trace.jsonl"} {
		if _, ok := manifest.Files[dataFile]; !ok {
			return out, false, fmt.Sprintf("manifest.files missing checksum for %s", dataFile), nil
		}
	}
	for name, wantHash := range manifest.Files {
		dataBytes, exists := files[name]
		if !exists {
			return out, false, fmt.Sprintf("missing file %s listed in manifest", name), nil
		}
		sum := sha256.Sum256(dataBytes)
		gotHash := hex.EncodeToString(sum[:])
		if gotHash != wantHash {
			return out, false, fmt.Sprintf("SHA-256 mismatch on %s (manifest tampered)", name), nil
		}
	}

	// Never trust manifest.ChainVerified as the verdict; independently verify ledger linkage.
	if len(ledger) == 0 {
		return out, false, "ledger.jsonl is empty — cannot verify hash chain", nil
	}
	firstPrev := ledger[0].PrevHash
	if firstPrev != "" && firstPrev != "genesis" && firstPrev != daemon.GenesisPrevHash {
		return out, false, "ledger row 0 does not anchor to genesis prev_hash", nil
	}
	if ledger[0].EntryHash == "" {
		return out, false, "ledger row 0 missing entry_hash", nil
	}
	for i := 1; i < len(ledger); i++ {
		if ledger[i].PrevHash == "" || ledger[i].EntryHash == "" {
			return out, false, fmt.Sprintf("ledger row %d missing hash chain link", i), nil
		}
		if ledger[i].PrevHash != ledger[i-1].EntryHash {
			return out, false, fmt.Sprintf("broken prev_hash link at row %d", i), nil
		}
	}

	return out, true, "All manifest SHA-256 digests and ledger hash-chain links verified", nil
}
