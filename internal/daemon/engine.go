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
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/hackclub/struggle-tracker/internal/protocol"
)

// ClientVersion is reported in HeartbeatBatch and GET /api/v1/status.
const ClientVersion = "0.1.0"

// DefaultListenAddr is the strictly-loopback default HTTP API address.
const DefaultListenAddr = "127.0.0.1:19847"

// Config holds persisted client daemon configuration (~/.struggle/config.json).
type Config struct {
	ServerURL  string `json:"server_url,omitempty"`
	APIToken   string `json:"api_token,omitempty"`
	ListenAddr string `json:"listen_addr,omitempty"`
	SocketPath string `json:"socket_path,omitempty"`
	DBPath     string `json:"db_path,omitempty"`
}

// DefaultHomeDir returns ~/.struggle (or current dir fallback).
func DefaultHomeDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".struggle"
	}
	return filepath.Join(home, ".struggle")
}

// DefaultConfigPath returns ~/.struggle/config.json.
func DefaultConfigPath() string {
	return filepath.Join(DefaultHomeDir(), "config.json")
}

// DefaultDBPath returns ~/.struggle/vault.db.
func DefaultDBPath() string {
	return filepath.Join(DefaultHomeDir(), "vault.db")
}

// DefaultSocketPath returns ~/.struggle/struggle.sock (used on macOS/Linux).
func DefaultSocketPath() string {
	return filepath.Join(DefaultHomeDir(), "struggle.sock")
}

// LoadConfig reads Config from path, returning sensible defaults if absent.
func LoadConfig(path string) (Config, error) {
	cfg := Config{
		ListenAddr: DefaultListenAddr,
		SocketPath: DefaultSocketPath(),
		DBPath:     DefaultDBPath(),
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, fmt.Errorf("daemon: read config %q: %w", path, err)
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("daemon: parse config %q: %w", path, err)
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = DefaultListenAddr
	}
	if cfg.DBPath == "" {
		cfg.DBPath = DefaultDBPath()
	}
	if cfg.SocketPath == "" {
		cfg.SocketPath = DefaultSocketPath()
	}
	return cfg, nil
}

// SaveConfig writes Config atomically with mode 0600 permissions.
func SaveConfig(path string, cfg Config) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("daemon: create config dir: %w", err)
		}
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("daemon: marshal config: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("daemon: write config %q: %w", path, err)
	}
	return nil
}

// StatusSnapshot is returned by GET /api/v1/status and `struggle status`.
type StatusSnapshot struct {
	ClientVersion       string             `json:"client_version"`
	GeneratedAt         string             `json:"generated_at"`
	UptimeSeconds       int64              `json:"uptime_seconds"`
	ActiveProjectID     string             `json:"active_project_id,omitempty"`
	ActiveProjectName   string             `json:"active_project_name,omitempty"`
	CurrentBucketTS     string             `json:"current_bucket_ts,omitempty"`
	CurrentBucketScore  float64            `json:"current_bucket_score"`
	CurrentBucketMult   float64            `json:"current_bucket_multiplier"`
	CurrentCategory     string             `json:"current_category,omitempty"`
	TodayEffectiveSecs  float64            `json:"today_effective_seconds"`
	TodayByCategory     map[string]float64 `json:"today_by_category"`
	StreakDays          int                `json:"streak_days"`
	ChainOK             bool               `json:"chain_ok"`
	ChainError          string             `json:"chain_error,omitempty"`
	UnsyncedBuckets     int                `json:"unsynced_buckets"`
	TotalPendingEvents  int                `json:"total_pending_events"`
}

// bucketKey uniquely identifies a 60s window for one project.
type bucketKey struct {
	bucketTS  time.Time
	projectID string
}

// Engine coordinates the local vault, project resolver, 1 Hz focus monitor,
// recursive workspace watcher, and 60s window scoring flusher.
type Engine struct {
	vault    *Vault
	focus    FocusMonitor
	watcher  *Watcher
	syncer   *Syncer
	notifier *Notifier

	startedAt time.Time

	mu            sync.Mutex
	pending       map[bucketKey][]protocol.RawEvent
	activeProjID  string
	activeProj    string
	activeRoot    string
	lastSample    FocusSample
	lastBucket    *protocol.ScoredBucket
	maxPendingLen int
}

// NewEngine wires a Vault, optional FocusMonitor, optional Watcher, and
// optional Syncer into a cohesive low-memory daemon engine.
func NewEngine(vault *Vault, focus FocusMonitor, syncer *Syncer) *Engine {
	e := &Engine{
		vault:         vault,
		focus:         focus,
		syncer:        syncer,
		startedAt:     time.Now().UTC(),
		pending:       make(map[bucketKey][]protocol.RawEvent),
		maxPendingLen: 256,
	}
	return e
}

// AttachNotifier installs the optional non-blocking flow nudge notifier.
func (e *Engine) AttachNotifier(n *Notifier) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.notifier = n
}

// AttachWatcher installs the workspace watcher so incoming events can
// automatically register newly discovered repository roots.
func (e *Engine) AttachWatcher(w *Watcher) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.watcher = w
}

// IngestEvent resolves project context, persists the RawEvent locally inside
// SQLite, drops raw prompt/output text from the in-memory scoring slice, and
// queues the metadata event into the current 60s UTC bucket window.
func (e *Engine) IngestEvent(ev protocol.RawEvent) error {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	} else {
		ev.Timestamp = ev.Timestamp.UTC()
	}
	if ev.ExitCode == 0 && ev.EventType != protocol.EventTerminalCmd {
		ev.ExitCode = protocol.ExitCodeNone
	}

	// Resolve project path/ID passively.
	resolver := e.vault.Resolver()
	var projInfo ProjectInfo
	lookupPath := ev.FilePath
	if ev.ProjectPath != "" {
		lookupPath = ev.ProjectPath
	}
	if lookupPath != "" {
		if info, err := resolver.ResolveProject(lookupPath); err == nil {
			projInfo = info
			ev.ProjectPath = info.RepoRoot
		} else if ev.ProjectPath == "" {
			ev.ProjectPath = filepath.Dir(lookupPath)
			projInfo.RepoRoot = ev.ProjectPath
			projInfo.ProjectName = baseName(ev.ProjectPath)
			projInfo.ProjectID = ComputeProjectID([]byte(e.vault.MachineSalt()), ev.ProjectPath)
		}
	}

	// Compute prompt_length before stripping raw fields from memory.
	if ev.PromptLength == 0 && len(ev.RawPrompt) > 0 {
		ev.PromptLength = len(ev.RawPrompt)
	}

	// Persist full event (including local-only RawPrompt/RawOutput) to SQLite vault.
	if err := e.vault.RecordRawEvent(ev); err != nil {
		return err
	}

	// Strip local-only text immediately so RAM stays < 20MB RSS.
	ev.RawPrompt = ""
	ev.RawOutput = ""

	if projInfo.ProjectID == "" {
		// No project path on this event (e.g., idle focus sample). Attribute to
		// the currently active project if one exists.
		e.mu.Lock()
		projInfo.ProjectID = e.activeProjID
		projInfo.ProjectName = e.activeProj
		projInfo.RepoRoot = e.activeRoot
		e.mu.Unlock()
		if projInfo.ProjectID == "" {
			return nil
		}
		ev.ProjectPath = projInfo.RepoRoot
	}

	key := bucketKey{
		bucketTS:  protocol.AlignBucket(ev.Timestamp),
		projectID: projInfo.ProjectID,
	}

	e.mu.Lock()
	if projInfo.ProjectID != "" && ev.EventType != protocol.EventFocusChange {
		e.activeProjID = projInfo.ProjectID
		e.activeProj = projInfo.ProjectName
		e.activeRoot = projInfo.RepoRoot
	}
	slice := e.pending[key]
	if len(slice) < e.maxPendingLen {
		e.pending[key] = append(slice, ev)
	}
	w := e.watcher
	e.mu.Unlock()

	// Dynamically register new repo roots with the fsnotify watcher.
	if w != nil && projInfo.RepoRoot != "" && ev.EventType != protocol.EventFocusChange {
		go func(root string) { _ = w.AddRoot(root) }(projInfo.RepoRoot)
	}
	return nil
}

// FlushCompletedBuckets scores and persists every pending bucket whose UTC
// minute is strictly earlier than now. Passing forceAll=true flushes the
// current in-progress bucket as well (used on graceful shutdown).
func (e *Engine) FlushCompletedBuckets(now time.Time, forceAll bool) ([]protocol.ScoredBucket, error) {
	cutoff := protocol.AlignBucket(now)

	e.mu.Lock()
	var keys []bucketKey
	for k := range e.pending {
		if forceAll || k.bucketTS.Before(cutoff) {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if !keys[i].bucketTS.Equal(keys[j].bucketTS) {
			return keys[i].bucketTS.Before(keys[j].bucketTS)
		}
		return keys[i].projectID < keys[j].projectID
	})
	drained := make(map[bucketKey][]protocol.RawEvent, len(keys))
	for _, k := range keys {
		drained[k] = e.pending[k]
		delete(e.pending, k)
	}
	e.mu.Unlock()

	var flushed []protocol.ScoredBucket
	for _, k := range keys {
		events := drained[k]
		if len(events) == 0 {
			continue
		}
		history, err := e.vault.HistoryForProject(k.projectID, 60)
		if err != nil {
			return flushed, err
		}
		scored := ScoreWindow(k.bucketTS, events, history)
		if scored.ProjectID == "" {
			scored.ProjectID = k.projectID
		}
		appended, err := e.vault.AppendBucket(scored)
		if err != nil {
			// Skip clock rollback cleanly without halting future buckets.
			continue
		}
		e.mu.Lock()
		copied := appended
		e.lastBucket = &copied
		notifier := e.notifier
		e.mu.Unlock()
		if notifier != nil {
			notifier.Observe(appended, now)
		}
		flushed = append(flushed, appended)
	}
	return flushed, nil
}

// RunFocusAndFlush runs the strictly 1 Hz focus polling loop and flushes
// completed 60-second UTC buckets until ctx is canceled.
func (e *Engine) RunFocusAndFlush(ctx context.Context) error {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	lastMinute := protocol.AlignBucket(time.Now().UTC())
	for {
		select {
		case <-ctx.Done():
			_, _ = e.FlushCompletedBuckets(time.Now().UTC(), true)
			return nil
		case now := <-ticker.C:
			now = now.UTC()
			if e.focus != nil {
				if sample, err := e.focus.Sample(); err == nil {
					e.mu.Lock()
					e.lastSample = sample
					hasActive := e.activeProjID != ""
					e.mu.Unlock()
					if hasActive {
						_ = e.IngestEvent(protocol.RawEvent{
							Timestamp:       sample.Timestamp,
							EventType:       protocol.EventFocusChange,
							FocusTarget:     sample.FocusTarget,
							DurationSeconds: 1.0,
							ExitCode:        protocol.ExitCodeNone,
						})
					}
				}
			}
			curMinute := protocol.AlignBucket(now)
			if curMinute.After(lastMinute) {
				lastMinute = curMinute
				_, _ = e.FlushCompletedBuckets(now, false)
			}
		}
	}
}

// StatusSnapshot computes the live status summary from in-memory state and the
// local SQLite ledger.
func (e *Engine) StatusSnapshot() StatusSnapshot {
	now := time.Now().UTC()
	snap := ComputeVaultStatus(e.vault, now)
	snap.UptimeSeconds = int64(now.Sub(e.startedAt).Seconds())

	e.mu.Lock()
	if e.activeProjID != "" {
		snap.ActiveProjectID = e.activeProjID
		snap.ActiveProjectName = e.activeProj
	}
	pendingCount := 0
	for _, list := range e.pending {
		pendingCount += len(list)
	}
	snap.TotalPendingEvents = pendingCount
	if e.lastBucket != nil {
		snap.CurrentBucketTS = protocol.FormatTS(e.lastBucket.BucketTS)
		snap.CurrentBucketScore = e.lastBucket.EffectiveSeconds
		snap.CurrentBucketMult = e.lastBucket.Multiplier
		snap.CurrentCategory = e.lastBucket.Category
	}
	e.mu.Unlock()
	return snap
}

// ComputeVaultStatus calculates today's Productive Struggle breakdown, streak,
// unsynced count, and chain verification status directly from a Vault.
func ComputeVaultStatus(v *Vault, now time.Time) StatusSnapshot {
	now = now.UTC()
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)

	chainOK, chainErr := v.VerifyChain()
	errText := ""
	if chainErr != nil {
		errText = chainErr.Error()
	}

	byCat := map[string]float64{
		protocol.CategoryManualCoding:          0,
		protocol.CategoryAIOrchestration:       0,
		protocol.CategoryDebuggingVerification: 0,
		protocol.CategoryFilteredIdle:          0,
		protocol.CategoryFilteredDarkFlow:      0,
		protocol.CategoryFilteredJiggler:       0,
		protocol.CategoryFilteredOneshot:       0,
	}

	todayEff := 0.0
	var activeProjID, activeProjName string
	var lastBucket *protocol.ScoredBucket

	rows, err := v.AllBucketsSince(dayStart)
	if err == nil {
		for i := range rows {
			b := rows[i]
			byCat[b.Category] += b.EffectiveSeconds
			todayEff += b.EffectiveSeconds
			activeProjID = b.ProjectID
			activeProjName = b.ProjectName
			lastBucket = &rows[i]
		}
	}

	streak := v.ComputeStreakDays(now)
	unsynced := v.CountUnsynced()

	snap := StatusSnapshot{
		ClientVersion:      ClientVersion,
		GeneratedAt:        now.Format(time.RFC3339),
		ActiveProjectID:    activeProjID,
		ActiveProjectName:  activeProjName,
		TodayEffectiveSecs: todayEff,
		TodayByCategory:    byCat,
		StreakDays:         streak,
		ChainOK:            chainOK,
		ChainError:         errText,
		UnsyncedBuckets:    unsynced,
	}
	if lastBucket != nil {
		snap.CurrentBucketTS = protocol.FormatTS(lastBucket.BucketTS)
		snap.CurrentBucketScore = lastBucket.EffectiveSeconds
		snap.CurrentBucketMult = lastBucket.Multiplier
		snap.CurrentCategory = lastBucket.Category
	}
	return snap
}
