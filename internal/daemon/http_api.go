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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/hackclub/struggle-tracker/internal/protocol"
)

const maxLocalRequestBytes = 4 * 1024 * 1024

// localIngestEvent mirrors protocol.RawEvent while accepting local-only
// raw_prompt / raw_output fields from local AI harness plugins over loopback
// HTTP or Unix domain socket. Those fields stay strictly inside the local
// SQLite vault and are never forwarded to the central server.
type localIngestEvent struct {
	ID              string  `json:"id,omitempty"`
	Timestamp       string  `json:"timestamp,omitempty"`
	EventType       string  `json:"event_type"`
	ProjectPath     string  `json:"project_path,omitempty"`
	FilePath        string  `json:"file_path,omitempty"`
	DiffHash        string  `json:"diff_hash,omitempty"`
	ExitCode        *int    `json:"exit_code,omitempty"`
	PromptLength    int     `json:"prompt_length,omitempty"`
	ModelName       string  `json:"model_name,omitempty"`
	HarnessName     string  `json:"harness_name,omitempty"`
	RawPrompt       string  `json:"raw_prompt,omitempty"`
	RawOutput       string  `json:"raw_output,omitempty"`
	InputEntropy    int     `json:"input_entropy,omitempty"`
	FocusTarget     string  `json:"focus_target,omitempty"`
	DurationSeconds float64 `json:"duration_seconds,omitempty"`
	CommandDigest   string  `json:"command_digest,omitempty"`
	Command         string  `json:"command,omitempty"`
	CommitHash      string  `json:"commit_hash,omitempty"`
	DiffStats       string  `json:"diff_stats,omitempty"`
}

func (e localIngestEvent) toRawEvent() (protocol.RawEvent, error) {
	if e.EventType == "" {
		return protocol.RawEvent{}, errors.New("event_type is required")
	}
	ts := time.Now().UTC()
	if e.Timestamp != "" {
		parsed, err := parseFlexibleTime(e.Timestamp)
		if err != nil {
			return protocol.RawEvent{}, fmt.Errorf("invalid timestamp %q: %w", e.Timestamp, err)
		}
		ts = parsed
	}
	exitCode := protocol.ExitCodeNone
	if e.ExitCode != nil {
		exitCode = *e.ExitCode
	}
	cmdDigest := e.CommandDigest
	if cmdDigest == "" && e.Command != "" {
		// Never store raw command line — hash immediately to anonymized digest.
		sum := sha256.Sum256([]byte(e.Command))
		cmdDigest = "sha256:" + hex.EncodeToString(sum[:])
	}
	promptLen := e.PromptLength
	if promptLen == 0 && len(e.RawPrompt) > 0 {
		promptLen = len(e.RawPrompt)
	}
	return protocol.RawEvent{
		ID:              e.ID,
		Timestamp:       ts,
		EventType:       e.EventType,
		ProjectPath:     e.ProjectPath,
		FilePath:        e.FilePath,
		DiffHash:        e.DiffHash,
		ExitCode:        exitCode,
		PromptLength:    promptLen,
		ModelName:       e.ModelName,
		HarnessName:     e.HarnessName,
		RawPrompt:       e.RawPrompt,
		RawOutput:       e.RawOutput,
		InputEntropy:    e.InputEntropy,
		FocusTarget:     e.FocusTarget,
		DurationSeconds: e.DurationSeconds,
		CommandDigest:   cmdDigest,
		CommitHash:      e.CommitHash,
		DiffStats:       e.DiffStats,
	}, nil
}

// wakatimeHeartbeat models the subset of WakaTime's heartbeat JSON emitted by
// existing editor plugins (VS Code, JetBrains, Neovim, etc.).
type wakatimeHeartbeat struct {
	Entity          string  `json:"entity"`
	Type            string  `json:"type"`
	Category        string  `json:"category"`
	Time            float64 `json:"time"`
	Project         string  `json:"project"`
	ProjectRootPath string  `json:"project_root_path"`
	Branch          string  `json:"branch"`
	Language        string  `json:"language"`
	IsWrite         bool    `json:"is_write"`
	CursorPos       int     `json:"cursorpos"`
	Lines           int     `json:"lines"`
}

func (hb wakatimeHeartbeat) toRawEvent() protocol.RawEvent {
	ts := time.Now().UTC()
	if hb.Time > 0 {
		sec, frac := math.Modf(hb.Time)
		ts = time.Unix(int64(sec), int64(frac*1e9)).UTC()
	}
	evType := protocol.EventFileRead
	entropy := 1
	if hb.IsWrite {
		evType = protocol.EventFileEdit
		entropy = 4
	}
	if strings.EqualFold(hb.Category, "debugging") || strings.EqualFold(hb.Category, "building") || strings.EqualFold(hb.Category, "running tests") {
		evType = protocol.EventTerminalCmd
	}

	projPath := hb.ProjectRootPath
	filePath := hb.Entity
	if projPath == "" && hb.Type == "app" && hb.Project != "" {
		projPath = hb.Project
	}

	diffHash := ""
	if hb.IsWrite && hb.Entity != "" {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%d|%.3f", hb.Entity, hb.Lines, hb.CursorPos, hb.Time)))
		diffHash = "sha256:" + hex.EncodeToString(sum[:])
	}

	exitCode := protocol.ExitCodeNone
	if evType == protocol.EventTerminalCmd {
		exitCode = 0
	}

	return protocol.RawEvent{
		Timestamp:    ts,
		EventType:    evType,
		ProjectPath:  projPath,
		FilePath:     filePath,
		DiffHash:     diffHash,
		ExitCode:     exitCode,
		InputEntropy: entropy,
	}
}

// LocalServer serves the local plugin HTTP API on loopback TCP and (on
// macOS/Linux) a Unix domain socket.
type LocalServer struct {
	engine     *Engine
	listenAddr string
	socketPath string
	httpServer *http.Server
	tcpLn      net.Listener
	unixLn     net.Listener
}

// NewLocalServer constructs a LocalServer backed by engine.
func NewLocalServer(engine *Engine, listenAddr, socketPath string) *LocalServer {
	if listenAddr == "" {
		listenAddr = DefaultListenAddr
	}
	s := &LocalServer{
		engine:     engine,
		listenAddr: listenAddr,
		socketPath: socketPath,
	}
	s.httpServer = &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	return s
}

// Handler returns the HTTP mux for direct testing via httptest.
func (s *LocalServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/events", s.handleEvents)
	mux.HandleFunc("POST /api/v1/users/current/heartbeats", s.handleWakaTimeSingle)
	mux.HandleFunc("POST /api/v1/users/current/heartbeats.bulk", s.handleWakaTimeBulk)
	mux.HandleFunc("GET /api/v1/status", s.handleStatus)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	return loopbackCORS(mux)
}

// Start binds the loopback TCP listener (and Unix socket on Darwin/Linux) and
// serves requests until ctx is canceled.
func (s *LocalServer) Start(ctx context.Context) error {
	tcpLn, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return fmt.Errorf("daemon: listen %q: %w", s.listenAddr, err)
	}
	s.tcpLn = tcpLn

	unixLn, err := listenUnixSocket(s.socketPath)
	if err != nil {
		_ = tcpLn.Close()
		return err
	}
	s.unixLn = unixLn

	errCh := make(chan error, 2)
	go func() {
		if err := s.httpServer.Serve(tcpLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	if unixLn != nil {
		go func() {
			if err := s.httpServer.Serve(unixLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- err
			}
		}()
	}

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		err := s.httpServer.Shutdown(shutCtx)
		if s.unixLn != nil && s.socketPath != "" {
			_ = os.Remove(s.socketPath)
		}
		return err
	case err := <-errCh:
		return err
	}
}

// Addr returns the bound TCP address (useful in tests using port 0).
func (s *LocalServer) Addr() string {
	if s.tcpLn == nil {
		return s.listenAddr
	}
	return s.tcpLn.Addr().String()
}

func (s *LocalServer) handleEvents(w http.ResponseWriter, r *http.Request) {
	body, err := readLimitedBody(r)
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
		return
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "empty request body"})
		return
	}

	var incoming []localIngestEvent
	if body[0] == '[' {
		if err := json.Unmarshal(body, &incoming); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid events array: " + err.Error()})
			return
		}
	} else {
		var single localIngestEvent
		if err := json.Unmarshal(body, &single); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid event JSON: " + err.Error()})
			return
		}
		incoming = []localIngestEvent{single}
	}

	accepted := 0
	for i, item := range incoming {
		ev, err := item.toRawEvent()
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("event[%d]: %s", i, err.Error())})
			return
		}
		if err := s.engine.IngestEvent(ev); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		accepted++
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":   "accepted",
		"accepted": accepted,
	})
}

func (s *LocalServer) handleWakaTimeSingle(w http.ResponseWriter, r *http.Request) {
	body, err := readLimitedBody(r)
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
		return
	}
	var hb wakatimeHeartbeat
	if err := json.Unmarshal(body, &hb); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid heartbeat JSON: " + err.Error()})
		return
	}
	ev := hb.toRawEvent()
	if err := s.engine.IngestEvent(ev); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"data": map[string]any{
			"entity":   hb.Entity,
			"type":     hb.Type,
			"time":     float64(ev.Timestamp.UnixNano()) / 1e9,
			"is_write": hb.IsWrite,
		},
	})
}

func (s *LocalServer) handleWakaTimeBulk(w http.ResponseWriter, r *http.Request) {
	body, err := readLimitedBody(r)
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
		return
	}
	body = bytes.TrimSpace(body)

	var heartbeats []wakatimeHeartbeat
	if len(body) > 0 && body[0] == '{' {
		var wrapper struct {
			Data []wakatimeHeartbeat `json:"data"`
		}
		if err := json.Unmarshal(body, &wrapper); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid bulk heartbeats wrapper: " + err.Error()})
			return
		}
		heartbeats = wrapper.Data
	} else {
		if err := json.Unmarshal(body, &heartbeats); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid bulk heartbeats array: " + err.Error()})
			return
		}
	}

	responses := make([]any, 0, len(heartbeats))
	for _, hb := range heartbeats {
		ev := hb.toRawEvent()
		if err := s.engine.IngestEvent(ev); err != nil {
			responses = append(responses, []any{map[string]string{"error": err.Error()}, http.StatusInternalServerError})
			continue
		}
		responses = append(responses, []any{
			map[string]any{
				"data": map[string]any{
					"entity":   hb.Entity,
					"type":     hb.Type,
					"time":     float64(ev.Timestamp.UnixNano()) / 1e9,
					"is_write": hb.IsWrite,
				},
			},
			http.StatusCreated,
		})
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"responses": responses,
	})
}

func (s *LocalServer) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.engine.StatusSnapshot())
}

func readLimitedBody(r *http.Request) ([]byte, error) {
	defer func() { _ = r.Body.Close() }()
	limited := io.LimitReader(r.Body, maxLocalRequestBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(data) > maxLocalRequestBytes {
		return nil, errors.New("request body exceeds 4MB limit")
	}
	return data, nil
}

func parseFlexibleTime(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	return protocol.ParseTS(s)
}

func loopbackCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" || strings.HasPrefix(origin, "http://127.0.0.1") || strings.HasPrefix(origin, "http://localhost") || strings.HasPrefix(origin, "vscode-webview://") {
			if origin != "" {
				w.Header().Set("Access-Control-Allow-Origin", origin)
			}
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
