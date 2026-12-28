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

package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/hackclub/struggle-tracker/internal/protocol"
)

// SQLiteStore implements Store using pure-Go modernc.org/sqlite in WAL mode
// so struggle-server runs locally with zero external dependencies.
type SQLiteStore struct {
	mu sync.Mutex
	db *sql.DB
}

// OpenSQLite opens (or creates) the embedded server SQLite database.
func OpenSQLite(path string) (*SQLiteStore, error) {
	if path == "" {
		path = "./data/server.db"
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("db: create sqlite dir: %w", err)
		}
	}
	sqlDB, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("db: open sqlite: %w", err)
	}
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)

	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
	} {
		if _, err := sqlDB.Exec(pragma); err != nil {
			_ = sqlDB.Close()
			return nil, fmt.Errorf("db: sqlite pragma %q: %w", pragma, err)
		}
	}

	if err := initSQLiteSchema(sqlDB); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}
	return &SQLiteStore{db: sqlDB}, nil
}

func initSQLiteSchema(sqlDB *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id TEXT PRIMARY KEY,
			username TEXT UNIQUE NOT NULL,
			display_name TEXT NOT NULL,
			slack_id TEXT NOT NULL DEFAULT '',
			avatar_url TEXT NOT NULL DEFAULT '',
			streak_days INTEGER NOT NULL DEFAULT 0,
			total_effective_seconds REAL NOT NULL DEFAULT 0,
			total_raw_seconds REAL NOT NULL DEFAULT 0,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS api_tokens (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL,
			label TEXT NOT NULL,
			token_secret TEXT UNIQUE NOT NULL,
			key_fingerprint TEXT NOT NULL,
			created_at TEXT NOT NULL,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		);`,
		`CREATE TABLE IF NOT EXISTS projects (
			project_hash TEXT PRIMARY KEY,
			user_id TEXT NOT NULL,
			project_name TEXT NOT NULL,
			repo_url TEXT NOT NULL DEFAULT '',
			weighted_seconds REAL NOT NULL DEFAULT 0,
			raw_wall_seconds REAL NOT NULL DEFAULT 0,
			filtered_seconds REAL NOT NULL DEFAULT 0,
			manual_seconds REAL NOT NULL DEFAULT 0,
			orchestration_seconds REAL NOT NULL DEFAULT 0,
			debugging_seconds REAL NOT NULL DEFAULT 0,
			total_buckets INTEGER NOT NULL DEFAULT 0,
			is_oneshot_flagged INTEGER NOT NULL DEFAULT 0,
			trust_score INTEGER NOT NULL DEFAULT 50,
			latest_audit_id TEXT NOT NULL DEFAULT '',
			last_bucket_ts TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		);`,
		`CREATE TABLE IF NOT EXISTS scored_buckets (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id TEXT NOT NULL,
			bucket_ts TEXT NOT NULL,
			project_id TEXT NOT NULL,
			project_name TEXT NOT NULL,
			effective_seconds REAL NOT NULL,
			multiplier REAL NOT NULL,
			category TEXT NOT NULL,
			edit_count INTEGER NOT NULL,
			files_touched INTEGER NOT NULL,
			ai_calls INTEGER NOT NULL,
			cmd_runs INTEGER NOT NULL,
			exit_code_transitions INTEGER NOT NULL,
			diff_hash_digest TEXT NOT NULL,
			is_oneshot_flagged INTEGER NOT NULL,
			trust_flags TEXT NOT NULL,
			prev_hash TEXT NOT NULL,
			entry_hash TEXT NOT NULL,
			UNIQUE(user_id, bucket_ts, project_id)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_srv_buckets_user_ts ON scored_buckets (user_id, bucket_ts DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_srv_buckets_proj ON scored_buckets (project_id, bucket_ts DESC);`,
		`CREATE TABLE IF NOT EXISTS audit_bundles (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL,
			username TEXT NOT NULL,
			project_hash TEXT NOT NULL,
			project_name TEXT NOT NULL,
			storage_key TEXT NOT NULL,
			storage_backend TEXT NOT NULL,
			size_bytes INTEGER NOT NULL,
			bundle_sha256 TEXT NOT NULL,
			redacted INTEGER NOT NULL,
			chain_verified INTEGER NOT NULL,
			verification_note TEXT NOT NULL,
			trust_score INTEGER NOT NULL,
			is_oneshot_flagged INTEGER NOT NULL,
			ledger_bucket_count INTEGER NOT NULL,
			git_commit_count INTEGER NOT NULL,
			harness_trace_count INTEGER NOT NULL,
			weighted_seconds REAL NOT NULL,
			filtered_seconds REAL NOT NULL,
			created_at TEXT NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS replay_nonces (
			user_id TEXT NOT NULL,
			nonce TEXT NOT NULL,
			seen_at TEXT NOT NULL,
			PRIMARY KEY (user_id, nonce)
		);`,
		`CREATE TABLE IF NOT EXISTS unified_project_webhooks (
			id TEXT PRIMARY KEY,
			target_url TEXT UNIQUE NOT NULL,
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at TEXT NOT NULL
		);`,
	}
	for _, s := range stmts {
		if _, err := sqlDB.Exec(s); err != nil {
			return fmt.Errorf("db: init sqlite schema: %w", err)
		}
	}
	return nil
}

func (s *SQLiteStore) BackendName() string { return "sqlite" }

func (s *SQLiteStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}

func (s *SQLiteStore) UpsertUser(ctx context.Context, u User) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	if u.CreatedAt.IsZero() {
		u.CreatedAt = now
	}
	u.UpdatedAt = now
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO users (id, username, display_name, slack_id, avatar_url, streak_days, total_effective_seconds, total_raw_seconds, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(username) DO UPDATE SET
			display_name = excluded.display_name,
			slack_id = CASE WHEN excluded.slack_id != '' THEN excluded.slack_id ELSE users.slack_id END,
			avatar_url = CASE WHEN excluded.avatar_url != '' THEN excluded.avatar_url ELSE users.avatar_url END,
			updated_at = excluded.updated_at`,
		u.ID, u.Username, u.DisplayName, u.SlackID, u.AvatarURL, u.StreakDays, u.TotalEffSecs, u.TotalRawSecs,
		u.CreatedAt.Format(time.RFC3339), u.UpdatedAt.Format(time.RFC3339),
	)
	if err != nil {
		return User{}, fmt.Errorf("db: upsert user: %w", err)
	}
	return s.getUserLocked(ctx, `username = ?`, u.Username)
}

func (s *SQLiteStore) GetUserByID(ctx context.Context, id string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getUserLocked(ctx, `id = ?`, id)
}

func (s *SQLiteStore) GetUserByUsername(ctx context.Context, username string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.getUserLocked(ctx, `username = ?`, username)
}

func (s *SQLiteStore) getUserLocked(ctx context.Context, where, arg string) (User, error) {
	var u User
	var created, updated string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, username, display_name, slack_id, avatar_url, streak_days, total_effective_seconds, total_raw_seconds, created_at, updated_at
		FROM users WHERE `+where, arg,
	).Scan(&u.ID, &u.Username, &u.DisplayName, &u.SlackID, &u.AvatarURL, &u.StreakDays, &u.TotalEffSecs, &u.TotalRawSecs, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("db: get user: %w", err)
	}
	u.CreatedAt, _ = time.Parse(time.RFC3339, created)
	u.UpdatedAt, _ = time.Parse(time.RFC3339, updated)
	return u, nil
}

func (s *SQLiteStore) ListRecentUsers(ctx context.Context, limit int) ([]User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, username, display_name, slack_id, avatar_url, streak_days, total_effective_seconds, total_raw_seconds, created_at, updated_at
		FROM users ORDER BY updated_at DESC LIMIT ?`, limit,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []User
	for rows.Next() {
		var u User
		var c, up string
		if err := rows.Scan(&u.ID, &u.Username, &u.DisplayName, &u.SlackID, &u.AvatarURL, &u.StreakDays, &u.TotalEffSecs, &u.TotalRawSecs, &c, &up); err != nil {
			return nil, err
		}
		u.CreatedAt, _ = time.Parse(time.RFC3339, c)
		u.UpdatedAt, _ = time.Parse(time.RFC3339, up)
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) CreateAPIToken(ctx context.Context, tok APIToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tok.CreatedAt.IsZero() {
		tok.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO api_tokens (id, user_id, label, token_secret, key_fingerprint, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		tok.ID, tok.UserID, tok.Label, tok.TokenSecret, tok.KeyFingerprint, tok.CreatedAt.Format(time.RFC3339),
	)
	return err
}

func (s *SQLiteStore) GetAPITokenBySecret(ctx context.Context, secret string) (APIToken, User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var tok APIToken
	var tc string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, user_id, label, token_secret, key_fingerprint, created_at FROM api_tokens WHERE token_secret = ?`, secret,
	).Scan(&tok.ID, &tok.UserID, &tok.Label, &tok.TokenSecret, &tok.KeyFingerprint, &tc)
	if errors.Is(err, sql.ErrNoRows) {
		return APIToken{}, User{}, ErrNotFound
	}
	if err != nil {
		return APIToken{}, User{}, err
	}
	tok.CreatedAt, _ = time.Parse(time.RFC3339, tc)
	u, err := s.getUserLocked(ctx, `id = ?`, tok.UserID)
	return tok, u, err
}

func (s *SQLiteStore) ListTokensForUser(ctx context.Context, userID string) ([]APIToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, user_id, label, token_secret, key_fingerprint, created_at FROM api_tokens WHERE user_id = ? ORDER BY created_at DESC`, userID,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []APIToken
	for rows.Next() {
		var tok APIToken
		var tc string
		if err := rows.Scan(&tok.ID, &tok.UserID, &tok.Label, &tok.TokenSecret, &tok.KeyFingerprint, &tc); err != nil {
			return nil, err
		}
		tok.CreatedAt, _ = time.Parse(time.RFC3339, tc)
		out = append(out, tok)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) RecordNonce(ctx context.Context, userID, nonce string, seenAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO replay_nonces (user_id, nonce, seen_at) VALUES (?, ?, ?)`,
		userID, nonce, seenAt.UTC().Format(time.RFC3339),
	)
	if err != nil {
		if strings.Contains(strings.ToUpper(err.Error()), "UNIQUE") || strings.Contains(strings.ToUpper(err.Error()), "PRIMARY KEY") {
			return ErrDuplicateNonce
		}
		return fmt.Errorf("db: record nonce: %w", err)
	}
	return nil
}

func (s *SQLiteStore) IngestBuckets(ctx context.Context, userID string, buckets []protocol.ScoredBucket) (int, error) {
	if len(buckets) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO scored_buckets (
			user_id, bucket_ts, project_id, project_name, effective_seconds, multiplier,
			category, edit_count, files_touched, ai_calls, cmd_runs, exit_code_transitions,
			diff_hash_digest, is_oneshot_flagged, trust_flags, prev_hash, entry_hash
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(user_id, bucket_ts, project_id) DO NOTHING`,
	)
	if err != nil {
		return 0, err
	}
	defer func() { _ = stmt.Close() }()

	inserted := 0
	touchedProjects := make(map[string]string)
	for _, b := range buckets {
		flagsJSON, _ := json.Marshal(b.TrustFlags)
		oneshot := 0
		if b.IsOneshotFlagged {
			oneshot = 1
		}
		res, err := stmt.ExecContext(ctx,
			userID, protocol.FormatTS(protocol.AlignBucket(b.BucketTS)), b.ProjectID, b.ProjectName,
			b.EffectiveSeconds, b.Multiplier, b.Category, b.EditCount, b.FilesTouched,
			b.AICalls, b.CmdRuns, b.ExitCodeTransitions, b.DiffHashDigest,
			oneshot, string(flagsJSON), b.PrevHash, b.EntryHash,
		)
		if err != nil {
			return inserted, fmt.Errorf("db: insert bucket: %w", err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			inserted++
		}
		if b.ProjectID != "" {
			touchedProjects[b.ProjectID] = b.ProjectName
		}
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	for projHash, projName := range touchedProjects {
		if err := recomputeSQLiteProjectTx(ctx, tx, userID, projHash, projName, nowStr); err != nil {
			return inserted, err
		}
	}
	if err := tx.Commit(); err != nil {
		return inserted, err
	}
	return inserted, nil
}

func recomputeSQLiteProjectTx(ctx context.Context, tx *sql.Tx, userID, projHash, projName, nowStr string) error {
	rows, err := tx.QueryContext(ctx,
		`SELECT bucket_ts, effective_seconds, category, is_oneshot_flagged
		FROM scored_buckets WHERE user_id = ? AND project_id = ?`,
		userID, projHash,
	)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()

	var totalBuckets int
	var manual, orch, debug, filtered float64
	var anyOneshot bool
	lastTS := nowStr
	for rows.Next() {
		var ts, cat string
		var eff float64
		var osFlag int
		if err := rows.Scan(&ts, &eff, &cat, &osFlag); err != nil {
			return err
		}
		totalBuckets++
		if ts > lastTS || totalBuckets == 1 {
			lastTS = ts
		}
		if osFlag != 0 {
			anyOneshot = true
		}
		switch cat {
		case protocol.CategoryManualCoding:
			manual += eff
		case protocol.CategoryAIOrchestration:
			orch += eff
		case protocol.CategoryDebuggingVerification:
			debug += eff
		default:
			if isFilteredCategory(cat) {
				filtered += 60
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	weighted := manual + orch + debug
	rawWall := float64(totalBuckets * 60)
	trust := ComputeTrustScore(totalBuckets, manual, orch, debug, filtered, anyOneshot, false)
	osInt := 0
	if anyOneshot {
		osInt = 1
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO projects (
			project_hash, user_id, project_name, weighted_seconds, raw_wall_seconds,
			filtered_seconds, manual_seconds, orchestration_seconds, debugging_seconds,
			total_buckets, is_oneshot_flagged, trust_score, last_bucket_ts, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(project_hash) DO UPDATE SET
			project_name = CASE WHEN excluded.project_name != '' THEN excluded.project_name ELSE projects.project_name END,
			weighted_seconds = excluded.weighted_seconds,
			raw_wall_seconds = excluded.raw_wall_seconds,
			filtered_seconds = excluded.filtered_seconds,
			manual_seconds = excluded.manual_seconds,
			orchestration_seconds = excluded.orchestration_seconds,
			debugging_seconds = excluded.debugging_seconds,
			total_buckets = excluded.total_buckets,
			is_oneshot_flagged = excluded.is_oneshot_flagged,
			trust_score = excluded.trust_score,
			last_bucket_ts = excluded.last_bucket_ts,
			updated_at = excluded.updated_at`,
		projHash, userID, projName, weighted, rawWall, filtered, manual, orch, debug,
		totalBuckets, osInt, trust, lastTS, nowStr,
	)
	return err
}

func (s *SQLiteStore) RecomputeUserTotals(ctx context.Context, userID string, now time.Time) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var eff, raw float64
	_ = s.db.QueryRowContext(ctx,
		`SELECT COALESCE(SUM(effective_seconds), 0), COUNT(*) * 60.0 FROM scored_buckets WHERE user_id = ?`, userID,
	).Scan(&eff, &raw)

	rows, err := s.db.QueryContext(ctx,
		`SELECT substr(bucket_ts, 1, 10) AS day FROM scored_buckets WHERE user_id = ? AND effective_seconds > 0 GROUP BY day`, userID,
	)
	days := make(map[string]struct{})
	if err == nil {
		for rows.Next() {
			var d string
			if rows.Scan(&d) == nil {
				days[d] = struct{}{}
			}
		}
		_ = rows.Close()
	}
	streak := computeStreakFromSet(days, now)
	_, err = s.db.ExecContext(ctx,
		`UPDATE users SET streak_days = ?, total_effective_seconds = ?, total_raw_seconds = ?, updated_at = ? WHERE id = ?`,
		streak, eff, raw, now.UTC().Format(time.RFC3339), userID,
	)
	if err != nil {
		return User{}, err
	}
	return s.getUserLocked(ctx, `id = ?`, userID)
}

func (s *SQLiteStore) GetUserStats(ctx context.Context, username string, now time.Time) (UserStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	u, err := s.getUserLocked(ctx, `username = ?`, username)
	if err != nil {
		return UserStats{}, err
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

	var totalEff, filteredSecs float64
	var totalBuckets int
	var anyOneshot bool
	rows, err := s.db.QueryContext(ctx,
		`SELECT category, effective_seconds, is_oneshot_flagged FROM scored_buckets WHERE user_id = ?`, u.ID,
	)
	if err != nil {
		return UserStats{}, err
	}
	for rows.Next() {
		var cat string
		var eff float64
		var osFlag int
		if rows.Scan(&cat, &eff, &osFlag) == nil {
			totalBuckets++
			if osFlag != 0 {
				anyOneshot = true
			}
			if isFilteredCategory(cat) {
				byCat[cat] += 60
				filteredSecs += 60
			} else {
				byCat[cat] += eff
				totalEff += eff
			}
		}
	}
	_ = rows.Close()

	// Heatmap (last 365 days).
	since := now.UTC().AddDate(0, 0, -365).Format("2006-01-02")
	hRows, err := s.db.QueryContext(ctx,
		`SELECT substr(bucket_ts, 1, 10) AS day, SUM(effective_seconds), COUNT(*)
		FROM scored_buckets WHERE user_id = ? AND substr(bucket_ts, 1, 10) >= ?
		GROUP BY day ORDER BY day ASC`,
		u.ID, since,
	)
	var heatmap []DayTotal
	if err == nil {
		for hRows.Next() {
			var dt DayTotal
			if hRows.Scan(&dt.Day, &dt.EffectiveSec, &dt.BucketCount) == nil {
				heatmap = append(heatmap, dt)
			}
		}
		_ = hRows.Close()
	}

	// Projects.
	pRows, err := s.db.QueryContext(ctx,
		`SELECT project_hash, user_id, project_name, repo_url, weighted_seconds, raw_wall_seconds,
			filtered_seconds, manual_seconds, orchestration_seconds, debugging_seconds,
			total_buckets, is_oneshot_flagged, trust_score, latest_audit_id, last_bucket_ts, updated_at
		FROM projects WHERE user_id = ? ORDER BY weighted_seconds DESC`, u.ID,
	)
	var projects []Project
	if err == nil {
		for pRows.Next() {
			var p Project
			var osInt int
			var lastTS, upd string
			if pRows.Scan(&p.ProjectHash, &p.UserID, &p.ProjectName, &p.RepoURL, &p.WeightedSecs, &p.RawWallSecs,
				&p.FilteredSecs, &p.ManualSecs, &p.OrchSecs, &p.DebugSecs, &p.TotalBuckets, &osInt,
				&p.TrustScore, &p.LatestAuditID, &lastTS, &upd) == nil {
				p.OneshotFlagged = osInt != 0
				p.LastBucketTS, _ = protocol.ParseTS(lastTS)
				p.UpdatedAt, _ = time.Parse(time.RFC3339, upd)
				projects = append(projects, p)
			}
		}
		_ = pRows.Close()
	}

	// Audits.
	audits, _ := s.listAuditsLocked(ctx, u.ID, 20)

	// Recent buckets.
	recent, _ := s.getRecentBucketsLocked(ctx, u.ID, 30)

	trust := ComputeTrustScore(totalBuckets,
		byCat[protocol.CategoryManualCoding],
		byCat[protocol.CategoryAIOrchestration],
		byCat[protocol.CategoryDebuggingVerification],
		filteredSecs, anyOneshot, false)

	return UserStats{
		User:          u,
		TotalEffSecs:  totalEff,
		TotalRawSecs:  float64(totalBuckets * 60),
		FilteredSecs:  filteredSecs,
		ByCategory:    byCat,
		Projects:      projects,
		Heatmap:       heatmap,
		Audits:        audits,
		RecentBuckets: recent,
		TrustScore:    trust,
	}, nil
}

func (s *SQLiteStore) GetUserHeartbeats(ctx context.Context, username string, limit int) ([]protocol.ScoredBucket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.getUserLocked(ctx, `username = ?`, username)
	if err != nil {
		return nil, err
	}
	return s.getRecentBucketsLocked(ctx, u.ID, limit)
}

func (s *SQLiteStore) getRecentBucketsLocked(ctx context.Context, userID string, limit int) ([]protocol.ScoredBucket, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT bucket_ts, project_id, project_name, effective_seconds, multiplier, category,
			edit_count, files_touched, ai_calls, cmd_runs, exit_code_transitions,
			diff_hash_digest, is_oneshot_flagged, trust_flags, prev_hash, entry_hash
		FROM scored_buckets WHERE user_id = ? ORDER BY bucket_ts DESC LIMIT ?`,
		userID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []protocol.ScoredBucket
	for rows.Next() {
		var b protocol.ScoredBucket
		var ts, flags string
		var osInt int
		if err := rows.Scan(&ts, &b.ProjectID, &b.ProjectName, &b.EffectiveSeconds, &b.Multiplier,
			&b.Category, &b.EditCount, &b.FilesTouched, &b.AICalls, &b.CmdRuns,
			&b.ExitCodeTransitions, &b.DiffHashDigest, &osInt, &flags, &b.PrevHash, &b.EntryHash); err != nil {
			return nil, err
		}
		b.BucketTS, _ = protocol.ParseTS(ts)
		b.IsOneshotFlagged = osInt != 0
		_ = json.Unmarshal([]byte(flags), &b.TrustFlags)
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) GetProjectByHash(ctx context.Context, projectHash string) (Project, User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var p Project
	var osInt int
	var lastTS, upd string
	err := s.db.QueryRowContext(ctx,
		`SELECT project_hash, user_id, project_name, repo_url, weighted_seconds, raw_wall_seconds,
			filtered_seconds, manual_seconds, orchestration_seconds, debugging_seconds,
			total_buckets, is_oneshot_flagged, trust_score, latest_audit_id, last_bucket_ts, updated_at
		FROM projects WHERE project_hash = ?`, projectHash,
	).Scan(&p.ProjectHash, &p.UserID, &p.ProjectName, &p.RepoURL, &p.WeightedSecs, &p.RawWallSecs,
		&p.FilteredSecs, &p.ManualSecs, &p.OrchSecs, &p.DebugSecs, &p.TotalBuckets, &osInt,
		&p.TrustScore, &p.LatestAuditID, &lastTS, &upd)
	if errors.Is(err, sql.ErrNoRows) {
		return Project{}, User{}, ErrNotFound
	}
	if err != nil {
		return Project{}, User{}, err
	}
	p.OneshotFlagged = osInt != 0
	p.LastBucketTS, _ = protocol.ParseTS(lastTS)
	p.UpdatedAt, _ = time.Parse(time.RFC3339, upd)
	u, err := s.getUserLocked(ctx, `id = ?`, p.UserID)
	return p, u, err
}

func (s *SQLiteStore) SetProjectRepoURL(ctx context.Context, projectHash, repoURL string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.ExecContext(ctx, `UPDATE projects SET repo_url = ? WHERE project_hash = ?`, repoURL, projectHash)
	return err
}

func (s *SQLiteStore) CreateAuditBundle(ctx context.Context, b AuditBundle) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b.CreatedAt.IsZero() {
		b.CreatedAt = time.Now().UTC()
	}
	redInt, verInt, osInt := boolInt(b.Redacted), boolInt(b.ChainVerified), boolInt(b.IsOneshotFlagged)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_bundles (
			id, user_id, username, project_hash, project_name, storage_key, storage_backend,
			size_bytes, bundle_sha256, redacted, chain_verified, verification_note, trust_score,
			is_oneshot_flagged, ledger_bucket_count, git_commit_count, harness_trace_count,
			weighted_seconds, filtered_seconds, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		b.ID, b.UserID, b.Username, b.ProjectHash, b.ProjectName, b.StorageKey, b.StorageBackend,
		b.SizeBytes, b.BundleSHA256, redInt, verInt, b.VerificationNote, b.TrustScore,
		osInt, b.LedgerBucketCount, b.GitCommitCount, b.HarnessTraceCount,
		b.WeightedSecs, b.FilteredSecs, b.CreatedAt.Format(time.RFC3339),
	)
	if err != nil {
		return err
	}
	_, _ = s.db.ExecContext(ctx,
		`UPDATE projects SET latest_audit_id = ?, trust_score = ? WHERE project_hash = ?`,
		b.ID, b.TrustScore, b.ProjectHash,
	)
	return nil
}

func (s *SQLiteStore) GetAuditBundle(ctx context.Context, auditID string) (AuditBundle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b AuditBundle
	var redInt, verInt, osInt int
	var created string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, user_id, username, project_hash, project_name, storage_key, storage_backend,
			size_bytes, bundle_sha256, redacted, chain_verified, verification_note, trust_score,
			is_oneshot_flagged, ledger_bucket_count, git_commit_count, harness_trace_count,
			weighted_seconds, filtered_seconds, created_at
		FROM audit_bundles WHERE id = ?`, auditID,
	).Scan(&b.ID, &b.UserID, &b.Username, &b.ProjectHash, &b.ProjectName, &b.StorageKey, &b.StorageBackend,
		&b.SizeBytes, &b.BundleSHA256, &redInt, &verInt, &b.VerificationNote, &b.TrustScore,
		&osInt, &b.LedgerBucketCount, &b.GitCommitCount, &b.HarnessTraceCount,
		&b.WeightedSecs, &b.FilteredSecs, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return AuditBundle{}, ErrNotFound
	}
	if err != nil {
		return AuditBundle{}, err
	}
	b.Redacted = redInt != 0
	b.ChainVerified = verInt != 0
	b.IsOneshotFlagged = osInt != 0
	b.CreatedAt, _ = time.Parse(time.RFC3339, created)
	return b, nil
}

func (s *SQLiteStore) ListAuditsForUser(ctx context.Context, userID string, limit int) ([]AuditBundle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listAuditsLocked(ctx, userID, limit)
}

func (s *SQLiteStore) listAuditsLocked(ctx context.Context, userID string, limit int) ([]AuditBundle, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, user_id, username, project_hash, project_name, storage_key, storage_backend,
			size_bytes, bundle_sha256, redacted, chain_verified, verification_note, trust_score,
			is_oneshot_flagged, ledger_bucket_count, git_commit_count, harness_trace_count,
			weighted_seconds, filtered_seconds, created_at
		FROM audit_bundles WHERE user_id = ? ORDER BY created_at DESC LIMIT ?`, userID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []AuditBundle
	for rows.Next() {
		var b AuditBundle
		var redInt, verInt, osInt int
		var created string
		if rows.Scan(&b.ID, &b.UserID, &b.Username, &b.ProjectHash, &b.ProjectName, &b.StorageKey, &b.StorageBackend,
			&b.SizeBytes, &b.BundleSHA256, &redInt, &verInt, &b.VerificationNote, &b.TrustScore,
			&osInt, &b.LedgerBucketCount, &b.GitCommitCount, &b.HarnessTraceCount,
			&b.WeightedSecs, &b.FilteredSecs, &created) == nil {
			b.Redacted = redInt != 0
			b.ChainVerified = verInt != 0
			b.IsOneshotFlagged = osInt != 0
			b.CreatedAt, _ = time.Parse(time.RFC3339, created)
			out = append(out, b)
		}
	}
	return out, rows.Err()
}

func (s *SQLiteStore) ListUnifiedWebhooks(ctx context.Context) ([]UnifiedWebhook, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.QueryContext(ctx, `SELECT id, target_url, enabled, created_at FROM unified_project_webhooks WHERE enabled = 1`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []UnifiedWebhook
	for rows.Next() {
		var wh UnifiedWebhook
		var en int
		var c string
		if rows.Scan(&wh.ID, &wh.TargetURL, &en, &c) == nil {
			wh.Enabled = en != 0
			wh.CreatedAt, _ = time.Parse(time.RFC3339, c)
			out = append(out, wh)
		}
	}
	return out, rows.Err()
}

func (s *SQLiteStore) RegisterUnifiedWebhook(ctx context.Context, wh UnifiedWebhook) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if wh.CreatedAt.IsZero() {
		wh.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO unified_project_webhooks (id, target_url, enabled, created_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(target_url) DO UPDATE SET enabled = excluded.enabled`,
		wh.ID, wh.TargetURL, boolInt(wh.Enabled), wh.CreatedAt.Format(time.RFC3339),
	)
	return err
}

func (s *SQLiteStore) GetPlatformStats(ctx context.Context) (PlatformStats, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var st PlatformStats
	var effSecs, filtSecs float64
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&st.UsersCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM projects`).Scan(&st.ProjectsCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_bundles`).Scan(&st.AuditsCount)
	_ = s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(effective_seconds), 0) FROM scored_buckets`).Scan(&effSecs)
	_ = s.db.QueryRowContext(ctx,
		`SELECT COALESCE(COUNT(*) * 60.0, 0) FROM scored_buckets WHERE category IN ('filtered_idle','filtered_dark_flow','filtered_jiggler','filtered_oneshot')`,
	).Scan(&filtSecs)
	st.TotalProductiveH = effSecs / 3600.0
	st.TotalFilteredH = filtSecs / 3600.0
	return st, nil
}

func computeStreakFromSet(days map[string]struct{}, now time.Time) int {
	if len(days) == 0 {
		return 0
	}
	cur := time.Date(now.UTC().Year(), now.UTC().Month(), now.UTC().Day(), 0, 0, 0, 0, time.UTC)
	if _, ok := days[cur.Format("2006-01-02")]; !ok {
		cur = cur.AddDate(0, 0, -1)
	}
	streak := 0
	for {
		if _, ok := days[cur.Format("2006-01-02")]; !ok {
			break
		}
		streak++
		cur = cur.AddDate(0, 0, -1)
	}
	return streak
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
