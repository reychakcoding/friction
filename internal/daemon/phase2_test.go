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
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hackclub/struggle-tracker/internal/protocol"
)

func TestClassifyFocusTarget(t *testing.T) {
	cases := []struct {
		proc  string
		title string
		want  string
	}{
		{"C:\\Program Files\\Cursor\\Cursor.exe", "main.go - struggle-tracker", protocol.FocusIDE},
		{"Code.exe", "vault.go", protocol.FocusIDE},
		{"/usr/bin/nvim", "", protocol.FocusIDE},
		{"WindowsTerminal.exe", "PowerShell", protocol.FocusTerminal},
		{"alacritty", "zsh", protocol.FocusTerminal},
		{"chrome.exe", "http://localhost:3000 - My App - Google Chrome", protocol.FocusBrowserPreview},
		{"firefox", "127.0.0.1:5173 Vite App", protocol.FocusBrowserPreview},
		{"msedge.exe", "pkg.go.dev - net/http documentation", protocol.FocusDocs},
		{"chrome.exe", "YouTube - Cat Compilation", "browser_non_dev"},
		{"Obsidian.exe", "Architecture Notes", protocol.FocusDocs},
		{"spotify.exe", "Lo-fi Beats", "non_dev"},
		{"", "", "unknown"},
	}
	for _, tc := range cases {
		if got := ClassifyFocusTarget(tc.proc, tc.title); got != tc.want {
			t.Errorf("ClassifyFocusTarget(%q, %q) = %q, want %q", tc.proc, tc.title, got, tc.want)
		}
	}
}

func TestWatcher_IgnoresVendorAndTracksEditAndGitCommit(t *testing.T) {
	repo := t.TempDir()
	for _, dir := range []string{
		"src",
		"node_modules/pkg",
		"vendor/lib",
		"dist",
		"target",
		".git/objects/ab",
		".git/logs",
	} {
		if err := os.MkdirAll(filepath.Join(repo, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	if !ShouldIgnorePath(filepath.Join(repo, "node_modules/pkg/index.js")) {
		t.Fatal("expected node_modules to be ignored")
	}
	if !ShouldIgnorePath(filepath.Join(repo, "vendor/lib/a.go")) {
		t.Fatal("expected vendor to be ignored")
	}
	if !ShouldIgnorePath(filepath.Join(repo, "dist/bundle.js")) {
		t.Fatal("expected dist to be ignored")
	}
	if !ShouldIgnorePath(filepath.Join(repo, "target/release/app")) {
		t.Fatal("expected target to be ignored")
	}
	if !ShouldIgnorePath(filepath.Join(repo, ".git/objects/ab/cdef")) {
		t.Fatal("expected .git/objects to be ignored")
	}
	if ShouldIgnorePath(filepath.Join(repo, ".git/logs/HEAD")) {
		t.Fatal("expected .git/logs/HEAD to NOT be ignored")
	}

	var mu sync.Mutex
	var events []protocol.RawEvent
	resolver := NewResolver([]byte(strings.Repeat("a", 64)))
	w, err := NewWatcher(resolver, func(ev protocol.RawEvent) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.AddRoot(repo); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = w.Run(ctx)
	}()

	// Write ignored files — must NOT generate events.
	_ = os.WriteFile(filepath.Join(repo, "node_modules/pkg/index.js"), []byte("ignored"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "vendor/lib/a.go"), []byte("package lib"), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "dist/out.js"), []byte("minified"), 0o644)

	// Write a real source edit and a git reflog commit.
	srcFile := filepath.Join(repo, "src", "main.go")
	if err := os.WriteFile(srcFile, []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	commitHash := "1234567890abcdef1234567890abcdef12345678"
	logLine := "0000000000000000000000000000000000000000 " + commitHash + " Dev <dev@example.com> 1700000000 +0000\tcommit: initial\n"
	if err := os.WriteFile(filepath.Join(repo, ".git", "logs", "HEAD"), []byte(logLine), 0o644); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(4 * time.Second)
	var sawEdit, sawCommit bool
	for time.Now().Before(deadline) {
		mu.Lock()
		for _, ev := range events {
			if strings.Contains(ev.FilePath, "node_modules") || strings.Contains(ev.FilePath, "vendor") || strings.Contains(ev.FilePath, "dist") {
				mu.Unlock()
				t.Fatalf("watcher emitted event for ignored path: %s", ev.FilePath)
			}
			if ev.EventType == protocol.EventFileEdit && filepath.Clean(ev.FilePath) == filepath.Clean(srcFile) && strings.HasPrefix(ev.DiffHash, "sha256:") {
				sawEdit = true
			}
			if ev.EventType == protocol.EventGitCommit && ev.CommitHash == commitHash {
				sawCommit = true
			}
		}
		mu.Unlock()
		if sawEdit && sawCommit {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done

	if !sawEdit {
		t.Fatal("expected watcher to emit file_edit with sha256 diff_hash for src/main.go")
	}
	if !sawCommit {
		t.Fatalf("expected watcher to emit git_commit for hash %s", commitHash)
	}
}

func TestLocalServer_EventsWakaTimeAndStatus(t *testing.T) {
	v := openTestVault(t)
	engine := NewEngine(v, nil, nil)
	srv := NewLocalServer(engine, "127.0.0.1:0", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Minute)
	secretPrompt := "SENSITIVE_LOCAL_ONLY_PROMPT_XYZ"

	// 1. POST /api/v1/events (batch with raw_prompt and raw command).
	exit1 := 1
	exit0 := 0
	batchPayload := []map[string]any{
		{
			"timestamp":    now.Add(2 * time.Second).Format(time.RFC3339),
			"event_type":   protocol.EventAIPrompt,
			"project_path": repo,
			"harness_name": "claude-code",
			"model_name":   "claude-sonnet",
			"raw_prompt":   secretPrompt,
		},
		{
			"timestamp":     now.Add(10 * time.Second).Format(time.RFC3339),
			"event_type":    protocol.EventTerminalCmd,
			"project_path":  repo,
			"command":       "go test ./... --secret-env=abc",
			"exit_code":     exit1,
			"input_entropy": 5,
		},
		{
			"timestamp":     now.Add(20 * time.Second).Format(time.RFC3339),
			"event_type":    protocol.EventTerminalCmd,
			"project_path":  repo,
			"command":       "go test ./... --secret-env=abc",
			"exit_code":     exit0,
			"input_entropy": 5,
		},
	}
	body, _ := json.Marshal(batchPayload)
	resp, err := http.Post(ts.URL+"/api/v1/events", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST /api/v1/events status=%d, want 202", resp.StatusCode)
	}

	// Verify raw prompt stayed in local SQLite vault and raw command was hashed.
	projID := ComputeProjectID([]byte(v.MachineSalt()), repo)
	rawEvs, err := v.RawEventsForBucket(projID, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(rawEvs) != 3 {
		t.Fatalf("expected 3 raw events stored, got %d", len(rawEvs))
	}
	if rawEvs[0].RawPrompt != secretPrompt || rawEvs[0].PromptLength != len(secretPrompt) {
		t.Fatalf("local vault did not preserve raw_prompt/length properly")
	}
	if !strings.HasPrefix(rawEvs[1].CommandDigest, "sha256:") {
		t.Fatalf("expected raw command to be hashed to sha256:, got %q", rawEvs[1].CommandDigest)
	}

	// 2. WakaTime single heartbeat.
	wtSingle := map[string]any{
		"entity":            filepath.Join(repo, "main.go"),
		"type":              "file",
		"category":          "coding",
		"time":              float64(now.Add(30 * time.Second).Unix()),
		"project_root_path": repo,
		"is_write":          true,
		"lines":             42,
	}
	wtBody, _ := json.Marshal(wtSingle)
	resp, err = http.Post(ts.URL+"/api/v1/users/current/heartbeats", "application/json", bytes.NewReader(wtBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("WakaTime single status=%d, want 201", resp.StatusCode)
	}

	// 3. WakaTime bulk heartbeats ({ "data": [...] } form).
	wtBulk := map[string]any{
		"data": []map[string]any{
			{
				"entity":            filepath.Join(repo, "a.go"),
				"type":              "file",
				"time":              float64(now.Add(35 * time.Second).Unix()),
				"project_root_path": repo,
				"is_write":          false,
			},
			{
				"entity":            filepath.Join(repo, "b.go"),
				"type":              "file",
				"time":              float64(now.Add(40 * time.Second).Unix()),
				"project_root_path": repo,
				"is_write":          true,
			},
		},
	}
	bulkBody, _ := json.Marshal(wtBulk)
	resp, err = http.Post(ts.URL+"/api/v1/users/current/heartbeats.bulk", "application/json", bytes.NewReader(bulkBody))
	if err != nil {
		t.Fatal(err)
	}
	var bulkResp struct {
		Responses []any `json:"responses"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&bulkResp); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted || len(bulkResp.Responses) != 2 {
		t.Fatalf("WakaTime bulk status=%d len=%d, want 202 / 2", resp.StatusCode, len(bulkResp.Responses))
	}

	// 4. Flush the completed bucket and verify GET /api/v1/status.
	flushed, err := engine.FlushCompletedBuckets(now.Add(time.Minute), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(flushed) != 1 {
		t.Fatalf("expected 1 flushed bucket, got %d", len(flushed))
	}
	if flushed[0].Multiplier != 1.0 || flushed[0].Category != protocol.CategoryDebuggingVerification {
		t.Fatalf("unexpected flushed bucket: %+v", flushed[0])
	}

	resp, err = http.Get(ts.URL + "/api/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	statusBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/status status=%d", resp.StatusCode)
	}
	if strings.Contains(string(statusBytes), secretPrompt) {
		t.Fatalf("GET /api/v1/status leaked raw_prompt!")
	}
	var snap StatusSnapshot
	if err := json.Unmarshal(statusBytes, &snap); err != nil {
		t.Fatal(err)
	}
	if !snap.ChainOK {
		t.Fatalf("expected chain_ok=true, got err=%s", snap.ChainError)
	}
	if snap.TodayEffectiveSecs != 60 {
		t.Fatalf("expected 60s effective today, got %v", snap.TodayEffectiveSecs)
	}
	if snap.UnsyncedBuckets != 1 {
		t.Fatalf("expected 1 unsynced bucket, got %d", snap.UnsyncedBuckets)
	}
	if snap.StreakDays != 1 {
		t.Fatalf("expected streak_days=1, got %d", snap.StreakDays)
	}
}

func TestSyncer_HMACNonceOfflineBackoffAndZeroLeakage(t *testing.T) {
	v := openTestVault(t)
	token := "stk_test_secret_token_1234567890"
	repo := filepath.Join(t.TempDir(), "super-private-local-dir")
	secretPrompt := "MY_NEVER_SYNC_PROMPT"

	t0 := time.Now().UTC().Truncate(time.Minute)
	if err := v.RecordRawEvent(protocol.RawEvent{
		Timestamp:   t0.Add(5 * time.Second),
		EventType:   protocol.EventAIPrompt,
		ProjectPath: repo,
		RawPrompt:   secretPrompt,
		RawOutput:   "MY_NEVER_SYNC_OUTPUT",
		ExitCode:    protocol.ExitCodeNone,
	}); err != nil {
		t.Fatal(err)
	}

	b := makeBucket(v, t0, "super-private-local-dir", 60, protocol.CategoryDebuggingVerification)
	if _, err := v.AppendBucket(b); err != nil {
		t.Fatal(err)
	}

	var attempts atomic.Int32
	var receivedBody []byte
	var receivedSig, receivedNonce string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		receivedBody, _ = io.ReadAll(r.Body)
		receivedSig = r.Header.Get("X-Struggle-Signature")
		receivedNonce = r.Header.Get("X-Struggle-Nonce")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	syncer := NewSyncer(v, SyncerOptions{
		ServerURL:  srv.URL,
		APIToken:   token,
		MinBackoff: 100 * time.Millisecond,
		MaxBackoff: 1 * time.Second,
	})

	// Attempt 1 fails -> backoff = 100ms, still unsynced.
	if n, err := syncer.SyncOnce(context.Background()); err == nil || n != 0 {
		t.Fatalf("attempt 1 expected error/0, got n=%d err=%v", n, err)
	}
	if syncer.CurrentBackoff() != 100*time.Millisecond {
		t.Fatalf("expected 100ms backoff, got %v", syncer.CurrentBackoff())
	}
	if v.CountUnsynced() != 1 {
		t.Fatalf("offline failure must retain unsynced bucket")
	}

	// Attempt 2 fails -> backoff doubles to 200ms.
	if _, err := syncer.SyncOnce(context.Background()); err == nil {
		t.Fatal("attempt 2 expected error")
	}
	if syncer.CurrentBackoff() != 200*time.Millisecond {
		t.Fatalf("expected 200ms backoff, got %v", syncer.CurrentBackoff())
	}

	// Attempt 3 succeeds -> backoff resets, HMAC matches, zero raw leakage.
	synced, err := syncer.SyncOnce(context.Background())
	if err != nil || synced != 1 {
		t.Fatalf("attempt 3 expected 1 synced / nil err, got %d / %v", synced, err)
	}
	if syncer.CurrentBackoff() != 0 {
		t.Fatalf("expected backoff reset to 0 after success, got %v", syncer.CurrentBackoff())
	}
	if v.CountUnsynced() != 0 {
		t.Fatalf("expected 0 unsynced buckets after successful sync")
	}

	raw := string(receivedBody)
	if strings.Contains(raw, secretPrompt) || strings.Contains(raw, "MY_NEVER_SYNC_OUTPUT") || strings.Contains(raw, filepath.Dir(repo)) {
		t.Fatalf("wire HeartbeatBatch leaked private local data: %s", raw)
	}

	var batch protocol.HeartbeatBatch
	if err := json.Unmarshal(receivedBody, &batch); err != nil {
		t.Fatal(err)
	}
	if batch.Nonce == "" || batch.Nonce != receivedNonce || len(batch.Nonce) != 32 {
		t.Fatalf("invalid nonce: body=%q header=%q", batch.Nonce, receivedNonce)
	}
	digest, err := protocol.PayloadDigest(batch.Buckets)
	if err != nil {
		t.Fatal(err)
	}
	expectedSig := SignHeartbeatBatch([]byte(token), batch.Nonce, batch.GeneratedAt, digest)
	if !hmac.Equal([]byte(receivedSig), []byte(expectedSig)) || batch.Signature != expectedSig {
		sum := sha256.Sum256([]byte(expectedSig))
		t.Fatalf("HMAC mismatch: got=%s want_sha=%s", receivedSig, hex.EncodeToString(sum[:8]))
	}
}

func TestConfig_SaveAndLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "config.json")
	want := Config{
		ServerURL:  "https://struggle.hackclub.com",
		APIToken:   "stk_abc123",
		ListenAddr: DefaultListenAddr,
		DBPath:     DefaultDBPath(),
		SocketPath: DefaultSocketPath(),
	}
	if err := SaveConfig(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.ServerURL != want.ServerURL || got.APIToken != want.APIToken {
		t.Fatalf("config round-trip mismatch: got %+v want %+v", got, want)
	}
}
