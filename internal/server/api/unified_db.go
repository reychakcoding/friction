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
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/hackclub/struggle-tracker/internal/server/db"
)

// UnifiedProjectPayload is the signed Hack Club Unified Projects DB contract.
type UnifiedProjectPayload struct {
	ProjectHash             string             `json:"project_hash"`
	ProjectName             string             `json:"project_name"`
	Username                string             `json:"username"`
	RepoURL                 string             `json:"repo_url,omitempty"`
	WeightedProductiveHours float64            `json:"weighted_productive_hours"`
	RawWallHours            float64            `json:"raw_wall_hours"`
	FilteredHours           float64            `json:"filtered_hours"`
	CategoryBreakdown       map[string]float64 `json:"category_breakdown"`
	TrustScore              int                `json:"trust_score"`
	IsOneshotFlagged        bool               `json:"is_oneshot_flagged"`
	LatestAuditID           string             `json:"latest_audit_id,omitempty"`
	AuditViewerURL          string             `json:"audit_viewer_url,omitempty"`
	GeneratedAt             string             `json:"generated_at"`
	Signature               string             `json:"signature"`
}

func (s *Server) buildUnifiedPayload(p db.Project, u db.User) UnifiedProjectPayload {
	auditURL := ""
	if p.LatestAuditID != "" {
		auditURL = strings.TrimRight(s.cfg.PublicBaseURL, "/") + "/audits/" + p.LatestAuditID
	}
	payload := UnifiedProjectPayload{
		ProjectHash:             p.ProjectHash,
		ProjectName:             p.ProjectName,
		Username:                u.Username,
		RepoURL:                 p.RepoURL,
		WeightedProductiveHours: round3(p.WeightedSecs / 3600.0),
		RawWallHours:            round3(p.RawWallSecs / 3600.0),
		FilteredHours:           round3(p.FilteredSecs / 3600.0),
		CategoryBreakdown: map[string]float64{
			"manual_coding":          round3(p.ManualSecs / 3600.0),
			"ai_orchestration":       round3(p.OrchSecs / 3600.0),
			"debugging_verification": round3(p.DebugSecs / 3600.0),
		},
		TrustScore:       p.TrustScore,
		IsOneshotFlagged: p.OneshotFlagged,
		LatestAuditID:    p.LatestAuditID,
		AuditViewerURL:   auditURL,
		GeneratedAt:      time.Now().UTC().Format(time.RFC3339),
	}
	raw := fmt.Sprintf("%s|%s|%.3f|%d|%v|%s",
		payload.ProjectHash, payload.Username, payload.WeightedProductiveHours,
		payload.TrustScore, payload.IsOneshotFlagged, payload.GeneratedAt)
	mac := hmac.New(sha256.New, []byte(s.cfg.UnifiedWebhookSecret))
	mac.Write([]byte(raw))
	payload.Signature = hex.EncodeToString(mac.Sum(nil))
	return payload
}

func (s *Server) handleUnifiedProject(w http.ResponseWriter, r *http.Request) {
	hash := r.PathValue("project_hash")
	if hash == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "project_hash required"})
		return
	}
	p, u, err := s.store.GetProjectByHash(r.Context(), hash)
	if errors.Is(err, db.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "project not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	payload := s.buildUnifiedPayload(p, u)
	w.Header().Set("X-Struggle-Signature", payload.Signature)
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleRegisterWebhook(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TargetURL string `json:"target_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || !strings.HasPrefix(body.TargetURL, "http") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid target_url required"})
		return
	}
	wh := db.UnifiedWebhook{
		ID:        "wh_" + randomHex(8),
		TargetURL: body.TargetURL,
		Enabled:   true,
	}
	if err := s.store.RegisterUnifiedWebhook(r.Context(), wh); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, wh)
}

func (s *Server) dispatchUnifiedWebhooks(ctx context.Context, projectHashes []string) {
	hooks, err := s.store.ListUnifiedWebhooks(ctx)
	if err != nil || len(hooks) == 0 {
		return
	}
	client := &http.Client{Timeout: 4 * time.Second}
	for _, hash := range projectHashes {
		p, u, err := s.store.GetProjectByHash(ctx, hash)
		if err != nil {
			continue
		}
		payload := s.buildUnifiedPayload(p, u)
		data, err := json.Marshal(payload)
		if err != nil {
			continue
		}
		mac := hmac.New(sha256.New, []byte(s.cfg.UnifiedWebhookSecret))
		mac.Write(data)
		sig := hex.EncodeToString(mac.Sum(nil))
		for _, wh := range hooks {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, wh.TargetURL, bytes.NewReader(data))
			if err != nil {
				continue
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Struggle-Signature", sig)
			if resp, err := client.Do(req); err == nil {
				_ = resp.Body.Close()
			}
		}
	}
}
