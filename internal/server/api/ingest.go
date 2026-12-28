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
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/hackclub/struggle-tracker/internal/daemon"
	"github.com/hackclub/struggle-tracker/internal/protocol"
	"github.com/hackclub/struggle-tracker/internal/server/db"
)

const (
	maxHeartbeatBodyBytes = 2 * 1024 * 1024
	maxFutureClockSkew    = 2 * time.Minute
	maxPastBatchAge       = 30 * 24 * time.Hour
)

func (s *Server) handleIngestHeartbeats(w http.ResponseWriter, r *http.Request) {
	authHeader := r.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, "Bearer ") {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing Bearer token"})
		return
	}
	tokenSecret := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	if tokenSecret == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "empty Bearer token"})
		return
	}

	tok, user, err := s.store.GetAPITokenBySecret(r.Context(), tokenSecret)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid API token"})
		return
	}

	defer func() { _ = r.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(r.Body, maxHeartbeatBodyBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read body failed"})
		return
	}
	if len(body) > maxHeartbeatBodyBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "payload exceeds 2MB"})
		return
	}

	var batch protocol.HeartbeatBatch
	if err := json.Unmarshal(body, &batch); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid HeartbeatBatch JSON: " + err.Error()})
		return
	}

	if batch.Nonce == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "nonce is required"})
		return
	}
	if batch.GeneratedAt.IsZero() {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "generated_at is required"})
		return
	}

	now := time.Now().UTC()
	if batch.GeneratedAt.After(now.Add(maxFutureClockSkew)) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "generated_at exceeds future clock skew tolerance (2m)"})
		return
	}
	if batch.GeneratedAt.Before(now.Add(-maxPastBatchAge)) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "generated_at is too old"})
		return
	}

	// Verify canonical payload digest & HMAC-SHA256 signature.
	digest, err := protocol.PayloadDigest(batch.Buckets)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid buckets"})
		return
	}
	if batch.PayloadDigest != "" && batch.PayloadDigest != digest {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "payload_digest mismatch"})
		return
	}
	expectedSig := daemon.SignHeartbeatBatch([]byte(tok.TokenSecret), batch.Nonce, batch.GeneratedAt, digest)
	if !hmac.Equal([]byte(batch.Signature), []byte(expectedSig)) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid HMAC signature"})
		return
	}

	// Validate individual bucket timestamps against future skew.
	projSet := make(map[string]struct{})
	for _, b := range batch.Buckets {
		if b.BucketTS.After(now.Add(maxFutureClockSkew)) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bucket_ts exceeds future clock skew tolerance (2m)"})
			return
		}
		if b.ProjectID != "" {
			projSet[b.ProjectID] = struct{}{}
		}
	}

	// Replay protection: nonce must be unique per user.
	if err := s.store.RecordNonce(r.Context(), user.ID, batch.Nonce, now); err != nil {
		if errors.Is(err, db.ErrDuplicateNonce) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "duplicate nonce (replay attack rejected)"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	inserted, err := s.store.IngestBuckets(r.Context(), user.ID, batch.Buckets)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	updatedUser, _ := s.store.RecomputeUserTotals(r.Context(), user.ID, now)

	// Publish real-time SSE update for open profile pages.
	ssePayload, _ := json.Marshal(map[string]any{
		"username":                user.Username,
		"inserted_buckets":        inserted,
		"total_effective_seconds": updatedUser.TotalEffSecs,
		"total_effective_hours":   round2(updatedUser.TotalEffSecs / 3600.0),
		"streak_days":             updatedUser.StreakDays,
		"updated_at":              now.Format(time.RFC3339),
	})
	s.sse.Publish(user.Username, ssePayload)

var webhookSem = make(chan struct{}, 16)

	// Dispatch signed Unified Projects DB webhooks asynchronously with bounded concurrency.
	if len(projSet) > 0 {
		hashes := make([]string, 0, len(projSet))
		for h := range projSet {
			hashes = append(hashes, h)
		}
		select {
		case webhookSem <- struct{}{}:
			go func() {
				defer func() { <-webhookSem }()
				whCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				s.dispatchUnifiedWebhooks(whCtx, hashes)
			}()
		default:
			// Drop webhook dispatch when all 16 slots are saturated to protect server memory.
		}
	}

	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":   "accepted",
		"inserted": inserted,
		"received": len(batch.Buckets),
	})
}

func (s *Server) handleSSEStream(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	if username == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username required"})
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, cancel := s.sse.Subscribe(username)
	defer cancel()

	// Send initial snapshot ping immediately so browsers confirm connectivity.
	_, _ = fmt.Fprintf(w, "event: connected\ndata: {\"username\":%q}\n\n", username)
	flusher.Flush()

	keepalive := time.NewTicker(25 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case payload, ok := <-ch:
			if !ok {
				return
			}
			_, _ = fmt.Fprintf(w, "event: stats\ndata: %s\n\n", payload)
			flusher.Flush()
		case <-keepalive.C:
			_, _ = fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

// handleHackatimeStats returns weighted productive struggle hours in a
// Hackatime-compatible public JSON schema for YSWS dashboards.
func (s *Server) handleHackatimeStats(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	stats, err := s.store.GetUserStats(r.Context(), username, time.Now().UTC())
	if errors.Is(err, db.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	projItems := make([]map[string]any, 0, len(stats.Projects))
	for _, p := range stats.Projects {
		pct := 0.0
		if stats.TotalEffSecs > 0 {
			pct = round2((p.WeightedSecs / stats.TotalEffSecs) * 100)
		}
		projItems = append(projItems, map[string]any{
			"name":          p.ProjectName,
			"project_hash":  p.ProjectHash,
			"total_seconds": round2(p.WeightedSecs),
			"hours":         round2(p.WeightedSecs / 3600.0),
			"percent":       pct,
			"trust_score":   p.TrustScore,
			"digital":       formatHHMM(p.WeightedSecs),
			"text":          formatHumanDuration(p.WeightedSecs),
		})
	}

	catItems := []map[string]any{
		{"name": "Manual Coding", "total_seconds": round2(stats.ByCategory[protocol.CategoryManualCoding])},
		{"name": "AI Orchestration", "total_seconds": round2(stats.ByCategory[protocol.CategoryAIOrchestration])},
		{"name": "Debugging & Verification", "total_seconds": round2(stats.ByCategory[protocol.CategoryDebuggingVerification])},
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"data": map[string]any{
			"username":                                    stats.User.Username,
			"total_seconds":                               round2(stats.TotalEffSecs),
			"total_hours":                                 round2(stats.TotalEffSecs / 3600.0),
			"human_readable_total":                        formatHumanDuration(stats.TotalEffSecs),
			"human_readable_total_including_other_language": formatHumanDuration(stats.TotalEffSecs),
			"raw_wall_seconds":                            round2(stats.TotalRawSecs),
			"filtered_seconds":                            round2(stats.FilteredSecs),
			"streak_days":                                 stats.User.StreakDays,
			"trust_score":                                 stats.TrustScore,
			"range":                                       "all_time",
			"projects":                                    projItems,
			"categories":                                  catItems,
		},
	})
}

// handleHackatimeHeartbeats exposes anonymized scored buckets in Hackatime's
// public read format (never exposing raw prompts, code, or local paths).
func (s *Server) handleHackatimeHeartbeats(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	buckets, err := s.store.GetUserHeartbeats(r.Context(), username, limit)
	if errors.Is(err, db.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	data := make([]map[string]any, 0, len(buckets))
	for _, b := range buckets {
		data = append(data, map[string]any{
			"time":              float64(b.BucketTS.Unix()),
			"timestamp":         protocol.FormatTS(b.BucketTS),
			"project":           b.ProjectName,
			"project_hash":      b.ProjectID,
			"category":          b.Category,
			"effective_seconds": b.EffectiveSeconds,
			"multiplier":        b.Multiplier,
			"ai_calls":          b.AICalls,
			"cmd_runs":          b.CmdRuns,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": data})
}

func (s *Server) handleUserBadgeSVG(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSuffix(r.PathValue("username"), ".svg")
	stats, err := s.store.GetUserStats(r.Context(), username, time.Now().UTC())
	if err != nil {
		renderBadgeSVG(w, "struggle", "unknown", "#64748b")
		return
	}
	label := fmt.Sprintf("%.1fh verified | trust %d/100", stats.TotalEffSecs/3600.0, stats.TrustScore)
	color := trustColor(stats.TrustScore)
	renderBadgeSVG(w, "struggle tracker", label, color)
}

func (s *Server) handleProjectBadgeSVG(w http.ResponseWriter, r *http.Request) {
	projHash := strings.TrimSuffix(r.PathValue("project_hash"), ".svg")
	p, _, err := s.store.GetProjectByHash(r.Context(), projHash)
	if err != nil {
		renderBadgeSVG(w, "struggle", "not found", "#64748b")
		return
	}
	label := fmt.Sprintf("%.1fh verified | trust %d/100", p.WeightedSecs/3600.0, p.TrustScore)
	color := trustColor(p.TrustScore)
	renderBadgeSVG(w, p.ProjectName, label, color)
}

func renderBadgeSVG(w http.ResponseWriter, left, right, rightColor string) {
	left = xmlEscape(left)
	right = xmlEscape(right)
	leftW := 18.0 + float64(len(left))*6.4
	rightW := 18.0 + float64(len(right))*6.4
	totalW := leftW + rightW

	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=120")
	_, _ = fmt.Fprintf(w,
		`<svg xmlns="http://www.w3.org/2000/svg" width="%.0f" height="20" role="img" aria-label="%s: %s">
  <linearGradient id="g" x2="0" y2="100%%">
    <stop offset="0" stop-color="#fff" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="c"><rect width="%.0f" height="20" rx="4" fill="#fff"/></clipPath>
  <g clip-path="url(#c)">
    <rect width="%.0f" height="20" fill="#1e293b"/>
    <rect x="%.0f" width="%.0f" height="20" fill="%s"/>
    <rect width="%.0f" height="20" fill="url(#g)"/>
  </g>
  <g fill="#f8fafc" text-anchor="middle" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11">
    <text x="%.1f" y="14">%s</text>
    <text x="%.1f" y="14" font-weight="600">%s</text>
  </g>
</svg>`,
		totalW, left, right, totalW, leftW, leftW, rightW, rightColor, totalW,
		leftW/2, left, leftW+rightW/2, right,
	)
}

func trustColor(score int) string {
	switch {
	case score >= 80:
		return "#10b981"
	case score >= 55:
		return "#f59e0b"
	default:
		return "#ef4444"
	}
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}

func formatHHMM(seconds float64) string {
	total := int(seconds + 0.5)
	return fmt.Sprintf("%d:%02d", total/3600, (total%3600)/60)
}

func formatHumanDuration(seconds float64) string {
	total := int(seconds + 0.5)
	h := total / 3600
	m := (total % 3600) / 60
	if h > 0 {
		return fmt.Sprintf("%d hrs %d mins", h, m)
	}
	return fmt.Sprintf("%d mins", m)
}

func round2(f float64) float64 { return math.Round(f*100) / 100 }
func round3(f float64) float64 { return math.Round(f*1000) / 1000 }
