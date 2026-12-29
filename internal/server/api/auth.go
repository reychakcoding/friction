// SPDX-FileCopyrightText: 2026 The friction Authors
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
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hackclub/friction/internal/daemon"
	"github.com/hackclub/friction/internal/protocol"
	"github.com/hackclub/friction/internal/server/db"
)

const sessionCookieName = "friction_session"

// CurrentUser resolves the signed-in user from the HMAC-signed session cookie.
func (s *Server) CurrentUser(r *http.Request) *db.User {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	parts := strings.SplitN(c.Value, ".", 2)
	if len(parts) != 2 {
		return nil
	}
	expected := signSessionPayload(s.cfg.SessionSecret, parts[0])
	if !hmac.Equal([]byte(parts[1]), []byte(expected)) {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil
	}
	var sess struct {
		UID string `json:"uid"`
		Exp int64  `json:"exp"`
	}
	if err := json.Unmarshal(raw, &sess); err != nil || sess.UID == "" || time.Now().Unix() > sess.Exp {
		return nil
	}
	u, err := s.store.GetUserByID(r.Context(), sess.UID)
	if err != nil {
		return nil
	}
	return &u
}

func (s *Server) setSessionCookie(w http.ResponseWriter, userID string) {
	payloadBytes, _ := json.Marshal(map[string]any{
		"uid": userID,
		"exp": time.Now().Add(7 * 24 * time.Hour).Unix(),
	})
	encoded := base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig := signSessionPayload(s.cfg.SessionSecret, encoded)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    encoded + "." + sig,
		Path:     "/",
		HttpOnly: true,
		Secure:   !s.cfg.DevAuth,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   7 * 24 * 3600,
	})
}

func signSessionPayload(secret, encoded string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(encoded))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) handleLogout(w http.ResponseWriter, _ *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   !s.cfg.DevAuth,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	w.Header().Set("Location", "/")
	w.WriteHeader(http.StatusFound)
}

func (s *Server) handleSlackLogin(w http.ResponseWriter, r *http.Request) {
	if s.cfg.SlackClientID == "" || s.cfg.SlackClientSecret == "" {
		if s.cfg.DevAuth {
			http.Redirect(w, r, "/auth/dev-login", http.StatusFound)
			return
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Slack OAuth is not configured"})
		return
	}
	state := randomHex(16)
	http.SetCookie(w, &http.Cookie{
		Name:     "slack_oauth_state",
		Value:    state,
		Path:     "/",
		HttpOnly: true,
		Secure:   !s.cfg.DevAuth,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   300,
	})
	q := url.Values{
		"client_id":    {s.cfg.SlackClientID},
		"scope":        {"openid profile email verification_status email"},
		"redirect_uri": {s.cfg.SlackRedirectURI},
		"state":        {state},
	}
	http.Redirect(w, r, "https://auth.hackclub.com/oauth/authorize?"+q.Encode(), http.StatusFound)
}

func (s *Server) handleSlackCallback(w http.ResponseWriter, r *http.Request) {
	// Clear the OAuth state cookie immediately on callback.
	http.SetCookie(w, &http.Cookie{
		Name:     "slack_oauth_state",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   !s.cfg.DevAuth,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})

	stateCookie, err := r.Cookie("slack_oauth_state")
	if err != nil || stateCookie.Value == "" || r.URL.Query().Get("state") != stateCookie.Value {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid OAuth state"})
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing OAuth code"})
		return
	}

	slackClient := &http.Client{Timeout: 10 * time.Second}
	form := url.Values{
		"code":          {code},
		"client_id":     {s.cfg.SlackClientID},
		"client_secret": {s.cfg.SlackClientSecret},
		"redirect_uri":  {s.cfg.SlackRedirectURI},
	}
	tokReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, "https://auth.hackclub.com/oauth/authorize/api/openid.connect.token", strings.NewReader(form.Encode()))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed building slack request"})
		return
	}
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := slackClient.Do(tokReq)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "slack token exchange failed"})
		return
	}
	defer func() { _ = resp.Body.Close() }()
	var tokResp struct {
		OK          bool   `json:"ok"`
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokResp); err != nil || !tokResp.OK {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "slack oauth rejected: " + tokResp.Error})
		return
	}

	req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, "https://auth.hackclub.com/oauth/authorize/api/openid.connect.userInfo", nil)
	req.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	infoResp, err := slackClient.Do(req)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "slack userinfo failed"})
		return
	}
	defer func() { _ = infoResp.Body.Close() }()
	var ui struct {
		OK      bool   `json:"ok"`
		Sub     string `json:"sub"`
		Name    string `json:"name"`
		Picture string `json:"picture"`
	}
	if err := json.NewDecoder(infoResp.Body).Decode(&ui); err != nil || ui.Sub == "" {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid slack userinfo"})
		return
	}

	username := sanitizeUsername(ui.Name)
	if username == "" {
		username = "hc_" + strings.ToLower(ui.Sub)
	}
	// Disambiguate colliding Slack display names with SlackID suffix.
	if existing, err := s.store.GetUserByUsername(r.Context(), username); err == nil && existing.SlackID != "" && existing.SlackID != ui.Sub {
		suffix := strings.ToLower(ui.Sub)
		if len(suffix) > 6 {
			suffix = suffix[len(suffix)-6:]
		}
		username = username + "_" + suffix
	}
	u, err := s.store.UpsertUser(r.Context(), db.User{
		ID:          "usr_" + randomHex(8),
		Username:    username,
		DisplayName: ui.Name,
		SlackID:     ui.Sub,
		AvatarURL:   ui.Picture,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_, _ = s.ensureDefaultToken(r.Context(), u.ID)
	s.setSessionCookie(w, u.ID)
	http.Redirect(w, r, "/u/"+u.Username, http.StatusFound)
}

func (s *Server) handleDevLogin(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.DevAuth {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "DEV_AUTH is disabled"})
		return
	}
	username := sanitizeUsername(r.URL.Query().Get("username"))
	if username == "" {
		username = "dev_builder"
	}
	u, err := s.store.UpsertUser(r.Context(), db.User{
		ID:          "usr_" + randomHex(8),
		Username:    username,
		DisplayName: username,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_, _ = s.ensureDefaultToken(r.Context(), u.ID)
	s.setSessionCookie(w, u.ID)
	http.Redirect(w, r, "/u/"+u.Username, http.StatusFound)
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	u := s.CurrentUser(r)
	if u == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	var body struct {
		Label string `json:"label"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.Label == "" {
		body.Label = "CLI daemon"
	}
	secret := "stk_" + randomHex(20)
	tok := db.APIToken{
		ID:             "tok_" + randomHex(8),
		UserID:         u.ID,
		Label:          body.Label,
		TokenSecret:    secret,
		KeyFingerprint: protocol.KeyFingerprint([]byte(secret)),
	}
	if err := s.store.CreateAPIToken(r.Context(), tok); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, tok)
}

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	u := s.CurrentUser(r)
	if u == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	tokens, err := s.store.ListTokensForUser(r.Context(), u.ID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	// Redact secrets in listing response.
	safe := make([]map[string]any, 0, len(tokens))
	for _, t := range tokens {
		safe = append(safe, map[string]any{
			"id":              t.ID,
			"label":           t.Label,
			"key_fingerprint": t.KeyFingerprint,
			"created_at":      t.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": safe})
}

// handleSeedDemo creates a realistic demo profile with 30 days of heatmap
// history, 3 active projects, and a cryptographically verified .tar.zst Fraud
// Squad audit bundle so reviewers can test every feature in 1 click.
func (s *Server) handleSeedDemo(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.DevAuth {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "DEV_AUTH is disabled"})
		return
	}
	ctx := r.Context()
	u, err := s.store.UpsertUser(ctx, db.User{
		ID:          "usr_demo_builder",
		Username:    "demo_builder",
		DisplayName: "Demo Builder (Hack Club)",
		SlackID:     "U0DEMO123",
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	tok, _ := s.ensureDefaultToken(ctx, u.ID)

	now := time.Now().UTC().Truncate(time.Minute)
	demoSalt := []byte(strings.Repeat("d", 64))
	projects := []struct {
		name string
		repo string
	}{
		{"synthwave-dsp", "https://github.com/hackclub/synthwave-dsp"},
		{"orbit-compiler", "https://github.com/hackclub/orbit-compiler"},
		{"mesh-chat-cli", "https://github.com/hackclub/mesh-chat-cli"},
	}

	var buckets []protocol.ScoredBucket
	primaryHash := ""
	for d := 29; d >= 0; d-- {
		dayBase := now.AddDate(0, 0, -d).Truncate(24 * time.Hour).Add(16 * time.Hour)
		projIdx := d % len(projects)
		proj := projects[projIdx]
		projHash := daemon.ComputeProjectID(demoSalt, "/demo/"+proj.name)
		if projIdx == 0 {
			primaryHash = projHash
		}
		// 10-22 realistic buckets per day across manual, debugging, 0.4x preview, and filtered noise.
		count := 10 + (d*7)%13
		for m := 0; m < count; m++ {
			cat := protocol.CategoryManualCoding
			mult := 1.0
			editCnt, aiCalls, cmdRuns, exitTrans := 3, 0, 1, 0
			var flags []string
			switch {
			case m%5 == 1:
				cat = protocol.CategoryDebuggingVerification
				aiCalls = 2
				cmdRuns = 2
				exitTrans = 1
			case m%7 == 2:
				cat = protocol.CategoryAIOrchestration
				mult = 0.4
				aiCalls = 2
				editCnt = 0
				cmdRuns = 0
			case m%11 == 3:
				cat = protocol.CategoryFilteredDarkFlow
				mult = 0.0
				flags = []string{protocol.TrustLoopRepeat}
			case m%13 == 4:
				cat = protocol.CategoryFilteredIdle
				mult = 0.0
				editCnt = 0
				cmdRuns = 0
				flags = []string{protocol.TrustUnfocused}
			}
			buckets = append(buckets, protocol.ScoredBucket{
				BucketTS:            dayBase.Add(time.Duration(m) * time.Minute),
				ProjectID:           projHash,
				ProjectName:         proj.name,
				EffectiveSeconds:    mult * 60,
				Multiplier:          mult,
				Category:            cat,
				EditCount:           editCnt,
				FilesTouched:        2,
				AICalls:             aiCalls,
				CmdRuns:             cmdRuns,
				ExitCodeTransitions: exitTrans,
				DiffHashDigest:      fmt.Sprintf("sha256:%04x%04x", d, m),
				TrustFlags:          flags,
			})
		}
	}

	_, _ = s.store.IngestBuckets(ctx, u.ID, buckets)
	for _, p := range projects {
		ph := daemon.ComputeProjectID(demoSalt, "/demo/"+p.name)
		_ = s.store.SetProjectRepoURL(ctx, ph, p.repo)
	}
	_, _ = s.store.RecomputeUserTotals(ctx, u.ID, now)

	// Build a genuine, cryptographically hash-chained .tar.zst audit bundle.
	auditID, err := s.createDemoAuditBundle(ctx, u, primaryHash, "synthwave-dsp")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "seed audit failed: " + err.Error()})
		return
	}

	s.setSessionCookie(w, u.ID)
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		writeJSON(w, http.StatusOK, map[string]any{
			"username":    u.Username,
			"profile_url": "/u/" + u.Username,
			"audit_url":   "/audits/" + auditID,
			"api_token":   tok.TokenSecret,
		})
		return
	}
	http.Redirect(w, r, "/u/"+u.Username, http.StatusFound)
}

func (s *Server) createDemoAuditBundle(ctx context.Context, u db.User, projHash, projName string) (string, error) {
	tmpDir, err := os.MkdirTemp("", "struggle-demo-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	v, err := daemon.OpenVault(filepath.Join(tmpDir, "demo.db"))
	if err != nil {
		return "", err
	}
	defer func() { _ = v.Close() }()

	t0 := time.Now().UTC().Truncate(time.Minute).Add(-30 * time.Minute)
	demoRepo := "/demo/" + projName
	for i := 0; i < 8; i++ {
		ts := t0.Add(time.Duration(i) * time.Minute)
		cat := protocol.CategoryManualCoding
		mult := 1.0
		exitCode := 0
		exitTrans := 0
		var flags []string
		switch i {
		case 2:
			cat = protocol.CategoryDebuggingVerification
			exitCode = 1
			exitTrans = 1
		case 4, 5:
			cat = protocol.CategoryAIOrchestration
			mult = 0.4
		case 6:
			cat = protocol.CategoryFilteredDarkFlow
			mult = 0.0
			flags = []string{protocol.TrustDiffOscillation}
		}
		_ = v.RecordRawEvent(protocol.RawEvent{
			Timestamp:    ts.Add(5 * time.Second),
			EventType:    protocol.EventAIPrompt,
			ProjectPath:  demoRepo,
			HarnessName:  "opencode",
			ModelName:    "claude-sonnet",
			RawPrompt:    fmt.Sprintf("Refine DSP filter stage %d and verify FFT output", i),
			RawOutput:    fmt.Sprintf("Adjusted biquad coefficients for stage %d", i),
			ExitCode:     protocol.ExitCodeNone,
			InputEntropy: 6,
		})
		_ = v.RecordRawEvent(protocol.RawEvent{
			Timestamp:     ts.Add(30 * time.Second),
			EventType:     protocol.EventTerminalCmd,
			ProjectPath:   demoRepo,
			CommandDigest: "sha256:gotest",
			ExitCode:      exitCode,
			InputEntropy:  4,
		})
		if i == 7 {
			_ = v.RecordRawEvent(protocol.RawEvent{
				Timestamp:   ts.Add(50 * time.Second),
				EventType:   protocol.EventGitCommit,
				ProjectPath: demoRepo,
				CommitHash:  "abcdef0123456789abcdef0123456789abcdef01",
				DiffHash:    "sha256:demo-commit",
				DiffStats:   "3 files changed, 64 insertions(+), 12 deletions(-)",
				ExitCode:    protocol.ExitCodeNone,
			})
		}
		_, err := v.AppendBucket(protocol.ScoredBucket{
			BucketTS:            ts,
			ProjectID:           daemon.ComputeProjectID([]byte(v.MachineSalt()), demoRepo),
			ProjectName:         projName,
			EffectiveSeconds:    mult * 60,
			Multiplier:          mult,
			Category:            cat,
			EditCount:           3,
			FilesTouched:        2,
			AICalls:             1,
			CmdRuns:             1,
			ExitCodeTransitions: exitTrans,
			DiffHashDigest:      fmt.Sprintf("sha256:demo%d", i),
			TrustFlags:          flags,
		})
		if err != nil {
			return "", err
		}
	}

	bundleProjID := daemon.ComputeProjectID([]byte(v.MachineSalt()), demoRepo)
	bundlePath := filepath.Join(tmpDir, "demo-audit.tar.zst")
	if err := v.ExportAuditBundle(bundleProjID, bundlePath, true); err != nil {
		return "", err
	}
	raw, err := os.ReadFile(bundlePath)
	if err != nil {
		return "", err
	}
	bundle, err := s.processAndStoreAudit(ctx, u, raw, projHash, projName)
	if err != nil {
		return "", err
	}
	return bundle.ID, nil
}

func (s *Server) ensureDefaultToken(ctx context.Context, userID string) (db.APIToken, error) {
	tokens, err := s.store.ListTokensForUser(ctx, userID)
	if err == nil && len(tokens) > 0 {
		return tokens[0], nil
	}
	secret := "stk_" + randomHex(20)
	tok := db.APIToken{
		ID:             "tok_" + randomHex(8),
		UserID:         userID,
		Label:          "Default CLI Token",
		TokenSecret:    secret,
		KeyFingerprint: protocol.KeyFingerprint([]byte(secret)),
	}
	if err := s.store.CreateAPIToken(ctx, tok); err != nil {
		return db.APIToken{}, err
	}
	return tok, nil
}

func sanitizeUsername(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else if r == ' ' {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return hex.EncodeToString(b)
}
