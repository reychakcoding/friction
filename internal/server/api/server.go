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
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/hackclub/struggle-tracker/internal/protocol"
	"github.com/hackclub/struggle-tracker/internal/server/db"
	"github.com/hackclub/struggle-tracker/internal/server/web"
)

// Config configures the central HTTP server.
type Config struct {
	PublicBaseURL        string
	SessionSecret        string
	UnifiedWebhookSecret string
	SlackClientID        string
	SlackClientSecret    string
	SlackRedirectURI     string
	DevAuth              bool
}

// Server serves both the REST/SSE APIs and embedded HTMX/Tailwind web UI.
type Server struct {
	cfg     Config
	store   db.Store
	storage *AuditStorage
	sse     *SSEHub
	pages   map[string]*template.Template
}

// NewServer constructs a fully wired central server.
func NewServer(cfg Config, store db.Store, storage *AuditStorage) (*Server, error) {
	if cfg.PublicBaseURL == "" {
		cfg.PublicBaseURL = "http://localhost:8080"
	}
	if cfg.SessionSecret == "" {
		cfg.SessionSecret = "dev-ephemeral-" + randomHex(16)
	}
	if cfg.UnifiedWebhookSecret == "" {
		cfg.UnifiedWebhookSecret = "dev-webhook-" + randomHex(16)
	}

	pages, err := web.ParsePages()
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg:     cfg,
		store:   store,
		storage: storage,
		sse:     NewSSEHub(),
		pages:   pages,
	}, nil
}

// Handler returns the root http.Handler mux.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Health
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{
			"status":  "ok",
			"backend": s.store.BackendName(),
		})
	})

	// Auth & tokens
	mux.HandleFunc("GET /auth/slack/login", s.handleSlackLogin)
	mux.HandleFunc("GET /auth/slack/callback", s.handleSlackCallback)
	mux.HandleFunc("GET /auth/dev-login", s.handleDevLogin)
	mux.HandleFunc("POST /auth/logout", s.handleLogout)
	mux.HandleFunc("POST /auth/seed-demo", s.handleSeedDemo)
	mux.HandleFunc("POST /api/v1/tokens", s.handleCreateToken)
	mux.HandleFunc("GET /api/v1/tokens", s.handleListTokens)

	// Ingest & real-time SSE
	mux.HandleFunc("POST /api/v1/heartbeats", s.handleIngestHeartbeats)
	mux.HandleFunc("GET /api/v1/stream/{username}", s.handleSSEStream)

	// Hackatime-compatible public read API
	mux.HandleFunc("GET /api/v1/users/{username}/stats", s.handleHackatimeStats)
	mux.HandleFunc("GET /api/v1/users/{username}/heartbeats", s.handleHackatimeHeartbeats)

	// Embeddable SVG badges
	mux.HandleFunc("GET /badge/{username}/{project_hash}", s.handleProjectBadgeSVG)
	mux.HandleFunc("GET /badge/{username}", s.handleUserBadgeSVG)

	// Unified Projects DB integration
	mux.HandleFunc("GET /api/v1/unified-projects/{project_hash}", s.handleUnifiedProject)
	mux.HandleFunc("POST /api/v1/unified-projects/webhooks", s.handleRegisterWebhook)

	// Audit bundles
	mux.HandleFunc("POST /api/v1/audits/upload", s.handleAuditUpload)

	// Web UI pages
	mux.HandleFunc("GET /{$}", s.handleHomePage)
	mux.HandleFunc("GET /u/{username}", s.handleProfilePage)
	mux.HandleFunc("GET /audits/upload", s.handleAuditUploadPage)
	mux.HandleFunc("GET /audits/{audit_id}", s.handleAuditInspectorPage)

	return mux
}

func (s *Server) handleHomePage(w http.ResponseWriter, r *http.Request) {
	pstats, _ := s.store.GetPlatformStats(r.Context())
	users, _ := s.store.ListRecentUsers(r.Context(), 10)
	s.renderPage(w, "home", map[string]any{
		"Title":       "Struggle Tracker — AI-Native Time Verification",
		"CurrentUser": s.CurrentUser(r),
		"DevAuth":     s.cfg.DevAuth,
		"Backend":     s.store.BackendName(),
		"Stats":       pstats,
		"RecentUsers": users,
		"BaseURL":     strings.TrimRight(s.cfg.PublicBaseURL, "/"),
	})
}

func (s *Server) handleProfilePage(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	stats, err := s.store.GetUserStats(r.Context(), username, time.Now().UTC())
	if errors.Is(err, db.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// Build 365-day heatmap grid cells (UTC).
	dayMap := make(map[string]float64, len(stats.Heatmap))
	for _, h := range stats.Heatmap {
		dayMap[h.Day] = h.EffectiveSec
	}
	now := time.Now().UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	type heatCell struct {
		Day   string
		Hours float64
		Level int
	}
	cells := make([]heatCell, 0, 365)
	for i := 364; i >= 0; i-- {
		d := today.AddDate(0, 0, -i).Format("2006-01-02")
		secs := dayMap[d]
		lvl := 0
		switch {
		case secs >= 7200:
			lvl = 4
		case secs >= 3600:
			lvl = 3
		case secs >= 1200:
			lvl = 2
		case secs > 0:
			lvl = 1
		}
		cells = append(cells, heatCell{Day: d, Hours: round2(secs / 3600.0), Level: lvl})
	}

	manual := stats.ByCategory[protocol.CategoryManualCoding]
	orch := stats.ByCategory[protocol.CategoryAIOrchestration]
	debug := stats.ByCategory[protocol.CategoryDebuggingVerification]
	denom := manual + orch + debug
	pct := func(v float64) float64 {
		if denom <= 0 {
			return 0
		}
		return round2((v / denom) * 100)
	}

	var milestones []string
	hours := stats.TotalEffSecs / 3600.0
	if hours >= 1 {
		milestones = append(milestones, "First Verified Hour")
	}
	if hours >= 10 {
		milestones = append(milestones, "10h Deep Struggle")
	}
	if stats.User.StreakDays >= 7 {
		milestones = append(milestones, "7-Day Streak")
	}
	if stats.User.StreakDays >= 30 {
		milestones = append(milestones, "30-Day Builder")
	}
	if len(stats.Audits) > 0 {
		milestones = append(milestones, "Audit-Verified")
	}
	if stats.TrustScore >= 85 {
		milestones = append(milestones, "High Trust (85+)")
	}

	baseURL := strings.TrimRight(s.cfg.PublicBaseURL, "/")
	s.renderPage(w, "profile", map[string]any{
		"Title":         "@" + stats.User.Username + " — Struggle Tracker",
		"CurrentUser":   s.CurrentUser(r),
		"DevAuth":       s.cfg.DevAuth,
		"Backend":       s.store.BackendName(),
		"Profile":       stats,
		"Hours":         round2(hours),
		"RawHours":      round2(stats.TotalRawSecs / 3600.0),
		"FilteredHours": round2(stats.FilteredSecs / 3600.0),
		"ManualHours":   round2(manual / 3600.0),
		"OrchHours":     round2(orch / 3600.0),
		"DebugHours":    round2(debug / 3600.0),
		"ManualPct":     pct(manual),
		"OrchPct":       pct(orch),
		"DebugPct":      pct(debug),
		"HeatmapCells":  cells,
		"Milestones":    milestones,
		"BadgeMarkdown": "[![Struggle Tracker](" + baseURL + "/badge/" + stats.User.Username + ".svg)](" + baseURL + "/u/" + stats.User.Username + ")",
		"BaseURL":       baseURL,
	})
}

func (s *Server) handleAuditUploadPage(w http.ResponseWriter, r *http.Request) {
	s.renderPage(w, "audit", map[string]any{
		"Title":       "Upload Fraud Squad Audit Bundle — Struggle Tracker",
		"CurrentUser": s.CurrentUser(r),
		"DevAuth":     s.cfg.DevAuth,
		"Backend":     s.store.BackendName(),
		"UploadMode":  true,
	})
}

func (s *Server) handleAuditInspectorPage(w http.ResponseWriter, r *http.Request) {
	auditID := r.PathValue("audit_id")
	inspected, err := s.InspectAudit(r.Context(), auditID)
	if errors.Is(err, db.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.renderPage(w, "audit", map[string]any{
		"Title":       "Fraud Squad Audit " + auditID + " — Struggle Tracker",
		"CurrentUser": s.CurrentUser(r),
		"DevAuth":     s.cfg.DevAuth,
		"Backend":     s.store.BackendName(),
		"UploadMode":  false,
		"Audit":       inspected,
	})
}

func (s *Server) renderPage(w http.ResponseWriter, name string, data any) {
	tmpl, ok := s.pages[name]
	if !ok {
		http.Error(w, "template not found: "+name, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "layout.html", data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
