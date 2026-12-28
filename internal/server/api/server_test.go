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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/hackclub/struggle-tracker/internal/daemon"
	"github.com/hackclub/struggle-tracker/internal/protocol"
	"github.com/hackclub/struggle-tracker/internal/server/db"
)

func newTestServer(t *testing.T, webhookSecret string) (*Server, db.Store, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	store, err := db.OpenSQLite(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	storage, err := NewAuditStorage(S3Config{LocalDir: filepath.Join(dir, "audits")})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(Config{
		PublicBaseURL:        "http://localhost:8080",
		SessionSecret:        "test-session-secret-0123456789abcdef",
		UnifiedWebhookSecret: webhookSecret,
		DevAuth:              true,
	}, store, storage)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, store, ts
}

func seedUserAndToken(t *testing.T, store db.Store, username string) (db.User, string) {
	t.Helper()
	u, err := store.UpsertUser(context.Background(), db.User{
		ID:          "usr_" + username,
		Username:    username,
		DisplayName: username,
	})
	if err != nil {
		t.Fatal(err)
	}
	secret := "stk_test_" + username + "_secret"
	if err := store.CreateAPIToken(context.Background(), db.APIToken{
		ID:             "tok_" + username,
		UserID:         u.ID,
		Label:          "test",
		TokenSecret:    secret,
		KeyFingerprint: protocol.KeyFingerprint([]byte(secret)),
	}); err != nil {
		t.Fatal(err)
	}
	return u, secret
}

func postBatch(t *testing.T, baseURL, token string, batch protocol.HeartbeatBatch) *http.Response {
	t.Helper()
	body, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/heartbeats", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestIngest_HMACReplayClockSkewAndSSE(t *testing.T) {
	_, store, ts := newTestServer(t, "test-webhook-secret")
	_, token := seedUserAndToken(t, store, "alice")

	// Start SSE subscriber before posting heartbeat.
	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/v1/stream/alice", nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	scanner := bufio.NewScanner(sseResp.Body)
	// Read initial connected event.
	for scanner.Scan() {
		if strings.Contains(scanner.Text(), "connected") {
			break
		}
	}

	now := time.Now().UTC().Truncate(time.Minute)
	projHash := strings.Repeat("a", 64)
	buckets := []protocol.ScoredBucket{
		{
			BucketTS:            now.Add(-2 * time.Minute),
			ProjectID:           projHash,
			ProjectName:         "synth-app",
			EffectiveSeconds:    60,
			Multiplier:          1.0,
			Category:            protocol.CategoryDebuggingVerification,
			EditCount:           4,
			FilesTouched:        2,
			AICalls:             2,
			CmdRuns:             2,
			ExitCodeTransitions: 1,
			TrustFlags:          []string{},
		},
	}

	// 1. Valid HMAC batch -> 202 Accepted.
	batch, err := daemon.BuildSignedBatch(buckets, token, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	resp := postBatch(t, ts.URL, token, batch)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 on valid batch, got %d", resp.StatusCode)
	}

	// Verify SSE delivered live stats event.
	sawStats := false
	done := make(chan struct{})
	go func() {
		defer close(done)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.Contains(line, `"total_effective_seconds":60`) {
				sawStats = true
				return
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
	sseCancel()
	if !sawStats {
		t.Fatal("expected SSE stream to deliver live stats update")
	}

	// 2. Replay attack (same nonce) -> 409 Conflict.
	replayResp := postBatch(t, ts.URL, token, batch)
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on replayed nonce, got %d", replayResp.StatusCode)
	}

	// 3. Invalid HMAC signature -> 401 Unauthorized.
	badSigBatch, _ := daemon.BuildSignedBatch(buckets, token, time.Now().UTC())
	badSigBatch.Signature = strings.Repeat("0", 64)
	badResp := postBatch(t, ts.URL, token, badSigBatch)
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on invalid HMAC, got %d", badResp.StatusCode)
	}

	// 4. Future clock skew (+10m) -> 400 Bad Request.
	futureBatch, _ := daemon.BuildSignedBatch(buckets, token, time.Now().UTC().Add(10*time.Minute))
	skewResp := postBatch(t, ts.URL, token, futureBatch)
	_ = skewResp.Body.Close()
	if skewResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on +10m future clock skew, got %d", skewResp.StatusCode)
	}
}

func TestHackatimeUnifiedDBBadgesAndWebhooks(t *testing.T) {
	whSecret := "wh_secret_verify_me"
	_, store, ts := newTestServer(t, whSecret)
	_, token := seedUserAndToken(t, store, "bob")

	var whHits atomic.Int32
	var whSig string
	var whBody []byte
	whDone := make(chan struct{}, 1)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		whSig = r.Header.Get("X-Struggle-Signature")
		whBody, _ = io.ReadAll(r.Body)
		whHits.Add(1)
		select {
		case whDone <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	// Register webhook.
	regBody, _ := json.Marshal(map[string]string{"target_url": whSrv.URL})
	regResp, err := http.Post(ts.URL+"/api/v1/unified-projects/webhooks", "application/json", bytes.NewReader(regBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = regResp.Body.Close()
	if regResp.StatusCode != http.StatusCreated {
		t.Fatalf("register webhook status=%d", regResp.StatusCode)
	}

	projHash := strings.Repeat("b", 64)
	now := time.Now().UTC().Truncate(time.Minute)
	batch, _ := daemon.BuildSignedBatch([]protocol.ScoredBucket{
		{
			BucketTS:         now.Add(-5 * time.Minute),
			ProjectID:        projHash,
			ProjectName:      "orbit-os",
			EffectiveSeconds: 60,
			Multiplier:       1.0,
			Category:         protocol.CategoryManualCoding,
			EditCount:        5,
			FilesTouched:     3,
			TrustFlags:       []string{},
		},
		{
			BucketTS:         now.Add(-4 * time.Minute),
			ProjectID:        projHash,
			ProjectName:      "orbit-os",
			EffectiveSeconds: 24,
			Multiplier:       0.4,
			Category:         protocol.CategoryAIOrchestration,
			AICalls:          2,
			TrustFlags:       []string{},
		},
	}, token, time.Now().UTC())
	resp := postBatch(t, ts.URL, token, batch)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("ingest status=%d", resp.StatusCode)
	}

	// Wait for async webhook delivery and verify HMAC.
	select {
	case <-whDone:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Unified DB webhook")
	}
	mac := hmac.New(sha256.New, []byte(whSecret))
	mac.Write(whBody)
	if hex.EncodeToString(mac.Sum(nil)) != whSig {
		t.Fatal("Unified DB webhook HMAC mismatch")
	}

	// Hackatime stats endpoint.
	stResp, err := http.Get(ts.URL + "/api/v1/users/bob/stats")
	if err != nil {
		t.Fatal(err)
	}
	var htStats struct {
		Data struct {
			Username     string  `json:"username"`
			TotalSeconds float64 `json:"total_seconds"`
		} `json:"data"`
	}
	if err := json.NewDecoder(stResp.Body).Decode(&htStats); err != nil {
		t.Fatal(err)
	}
	_ = stResp.Body.Close()
	if stResp.StatusCode != http.StatusOK || htStats.Data.TotalSeconds != 84 {
		t.Fatalf("unexpected Hackatime stats: status=%d total=%v", stResp.StatusCode, htStats.Data.TotalSeconds)
	}

	// Unified Projects DB endpoint.
	upResp, err := http.Get(ts.URL + "/api/v1/unified-projects/" + projHash)
	if err != nil {
		t.Fatal(err)
	}
	var up UnifiedProjectPayload
	if err := json.NewDecoder(upResp.Body).Decode(&up); err != nil {
		t.Fatal(err)
	}
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusOK || up.ProjectHash != projHash || up.Signature == "" || up.TrustScore <= 0 {
		t.Fatalf("unexpected Unified DB payload: %+v", up)
	}

	// SVG badges (user & project).
	for _, badgePath := range []string{"/badge/bob.svg", "/badge/bob/" + projHash + ".svg"} {
		br, err := http.Get(ts.URL + badgePath)
		if err != nil {
			t.Fatal(err)
		}
		svg, _ := io.ReadAll(br.Body)
		_ = br.Body.Close()
		if br.StatusCode != http.StatusOK || !strings.Contains(br.Header.Get("Content-Type"), "image/svg+xml") || !strings.Contains(string(svg), "<svg") {
			t.Fatalf("invalid SVG badge %s: status=%d ct=%s", badgePath, br.StatusCode, br.Header.Get("Content-Type"))
		}
	}
}

func TestAuditUploadVerifyTamperAndSeedDemoHTML(t *testing.T) {
	_, store, ts := newTestServer(t, "audit-wh-secret")
	_, token := seedUserAndToken(t, store, "carol")

	// Build a genuine redacted .tar.zst audit bundle using Phase 1 Vault.
	tmp := t.TempDir()
	v, err := daemon.OpenVault(filepath.Join(tmp, "carol.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = v.Close() }()
	repo := filepath.Join(tmp, "synth-project")
	projID := daemon.ComputeProjectID([]byte(v.MachineSalt()), repo)
	t0 := time.Now().UTC().Truncate(time.Minute).Add(-10 * time.Minute)
	_ = v.RecordRawEvent(protocol.RawEvent{
		Timestamp:   t0.Add(5 * time.Second),
		EventType:   protocol.EventAIPrompt,
		ProjectPath: repo,
		HarnessName: "opencode",
		ModelName:   "claude-sonnet",
		RawPrompt:   "SECRET_CAROL_PROMPT",
		ExitCode:    protocol.ExitCodeNone,
	})
	for i := 0; i < 3; i++ {
		if _, err := v.AppendBucket(protocol.ScoredBucket{
			BucketTS:         t0.Add(time.Duration(i) * time.Minute),
			ProjectID:        projID,
			ProjectName:      "synth-project",
			EffectiveSeconds: 60,
			Multiplier:       1.0,
			Category:         protocol.CategoryDebuggingVerification,
			EditCount:        2,
			FilesTouched:     2,
			AICalls:          1,
			CmdRuns:          1,
			TrustFlags:       []string{},
		}); err != nil {
			t.Fatal(err)
		}
	}
	bundlePath := filepath.Join(tmp, "carol-audit.tar.zst")
	if err := v.ExportAuditBundle(projID, bundlePath, true); err != nil {
		t.Fatal(err)
	}
	bundleBytes, _ := os.ReadFile(bundlePath)

	// 1. Upload valid redacted bundle.
	upload := func(data []byte) map[string]any {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		fw, _ := mw.CreateFormFile("bundle", "audit.tar.zst")
		_, _ = fw.Write(data)
		_ = mw.Close()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/audits/upload", &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusCreated {
			raw, _ := io.ReadAll(resp.Body)
			t.Fatalf("upload failed status=%d body=%s", resp.StatusCode, string(raw))
		}
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out
	}

	res := upload(bundleBytes)
	if res["chain_verified"] != true || res["redacted"] != true {
		t.Fatalf("expected verified+redacted audit, got %+v", res)
	}

	// Render Fraud Squad inspector HTML and verify redacted prompt isn't leaked.
	inspResp, err := http.Get(ts.URL + res["inspector_url"].(string))
	if err != nil {
		t.Fatal(err)
	}
	inspHTML, _ := io.ReadAll(inspResp.Body)
	_ = inspResp.Body.Close()
	if inspResp.StatusCode != http.StatusOK || !strings.Contains(string(inspHTML), "CHAIN VERIFIED") || strings.Contains(string(inspHTML), "SECRET_CAROL_PROMPT") {
		t.Fatalf("unexpected inspector HTML status=%d", inspResp.StatusCode)
	}

	// 2. Upload tampered bundle (modify ledger.jsonl without updating manifest SHA-256).
	tampered := tamperBundle(t, bundleBytes)
	tamperRes := upload(tampered)
	if tamperRes["chain_verified"] != false {
		t.Fatalf("expected server to detect tampered bundle, got %+v", tamperRes)
	}

	// 3. Test 1-click Seed Demo endpoint and rendered HTML pages.
	seedReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/auth/seed-demo", nil)
	seedReq.Header.Set("Accept", "application/json")
	seedResp, err := http.DefaultClient.Do(seedReq)
	if err != nil {
		t.Fatal(err)
	}
	var seeded map[string]any
	_ = json.NewDecoder(seedResp.Body).Decode(&seeded)
	_ = seedResp.Body.Close()
	if seedResp.StatusCode != http.StatusOK {
		t.Fatalf("seed-demo status=%d", seedResp.StatusCode)
	}

	for _, page := range []string{"/", seeded["profile_url"].(string), seeded["audit_url"].(string), "/audits/upload"} {
		pr, err := http.Get(ts.URL + page)
		if err != nil {
			t.Fatal(err)
		}
		pb, _ := io.ReadAll(pr.Body)
		_ = pr.Body.Close()
		if pr.StatusCode != http.StatusOK || len(pb) < 200 {
			t.Fatalf("page %s failed: status=%d len=%d", page, pr.StatusCode, len(pb))
		}
	}
}

func tamperBundle(t *testing.T, orig []byte) []byte {
	t.Helper()
	zr, err := zstd.NewReader(bytes.NewReader(orig))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	tr := tar.NewReader(zr)

	var outBuf bytes.Buffer
	zw, _ := zstd.NewWriter(&outBuf)
	tw := tar.NewWriter(zw)

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(tr)
		if hdr.Name == "ledger.jsonl" {
			data = bytes.Replace(data, []byte(`"effective_seconds":60`), []byte(`"effective_seconds":99`), 1)
			hdr.Size = int64(len(data))
		}
		_ = tw.WriteHeader(hdr)
		_, _ = tw.Write(data)
	}
	_ = tw.Close()
	_ = zw.Close()
	_ = sha256.New()
	return outBuf.Bytes()
}
