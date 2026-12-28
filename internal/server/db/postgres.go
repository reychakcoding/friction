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
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hackclub/struggle-tracker/internal/protocol"
)

// PostgresStore implements Store on PostgreSQL 16 with monthly range-partitioned
// scored_buckets tables and bounded connection pooling tuned for 15,488+ MAU on
// a single <$50/month VPS.
type PostgresStore struct {
	pool *pgxpool.Pool
}

// OpenPostgres connects to PostgreSQL 16, applies bounded pooling parameters,
// and ensures the schema and current/next monthly partitions exist.
func OpenPostgres(ctx context.Context, databaseURL string) (*PostgresStore, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("db: parse postgres url: %w", err)
	}
	// Tuned for low-cost single VPS (2-4 vCPU, 4GB RAM) handling 50+ req/sec.
	cfg.MaxConns = 24
	cfg.MinConns = 4
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("db: connect postgres: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("db: ping postgres: %w", err)
	}

	s := &PostgresStore{pool: pool}
	if err := s.initSchema(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

func (s *PostgresStore) initSchema(ctx context.Context) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id TEXT PRIMARY KEY,
			username TEXT UNIQUE NOT NULL,
			display_name TEXT NOT NULL,
			slack_id TEXT NOT NULL DEFAULT '',
			avatar_url TEXT NOT NULL DEFAULT '',
			streak_days INTEGER NOT NULL DEFAULT 0,
			total_effective_seconds DOUBLE PRECISION NOT NULL DEFAULT 0,
			total_raw_seconds DOUBLE PRECISION NOT NULL DEFAULT 0,
			created_at TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS api_tokens (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			label TEXT NOT NULL,
			token_secret TEXT UNIQUE NOT NULL,
			key_fingerprint TEXT NOT NULL,
			created_at TIMESTAMPTZ NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS projects (
			project_hash TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			project_name TEXT NOT NULL,
			repo_url TEXT NOT NULL DEFAULT '',
			weighted_seconds DOUBLE PRECISION NOT NULL DEFAULT 0,
			raw_wall_seconds DOUBLE PRECISION NOT NULL DEFAULT 0,
			filtered_seconds DOUBLE PRECISION NOT NULL DEFAULT 0,
			manual_seconds DOUBLE PRECISION NOT NULL DEFAULT 0,
			orchestration_seconds DOUBLE PRECISION NOT NULL DEFAULT 0,
			debugging_seconds DOUBLE PRECISION NOT NULL DEFAULT 0,
			total_buckets INTEGER NOT NULL DEFAULT 0,
			is_oneshot_flagged BOOLEAN NOT NULL DEFAULT FALSE,
			trust_score INTEGER NOT NULL DEFAULT 50,
			latest_audit_id TEXT NOT NULL DEFAULT '',
			last_bucket_ts TIMESTAMPTZ NOT NULL,
			updated_at TIMESTAMPTZ NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS scored_buckets (
			user_id TEXT NOT NULL,
			bucket_ts TIMESTAMPTZ NOT NULL,
			project_id TEXT NOT NULL,
			project_name TEXT NOT NULL,
			effective_seconds DOUBLE PRECISION NOT NULL,
			multiplier DOUBLE PRECISION NOT NULL,
			category TEXT NOT NULL,
			edit_count INTEGER NOT NULL,
			files_touched INTEGER NOT NULL,
			ai_calls INTEGER NOT NULL,
			cmd_runs INTEGER NOT NULL,
			exit_code_transitions INTEGER NOT NULL,
			diff_hash_digest TEXT NOT NULL,
			is_oneshot_flagged BOOLEAN NOT NULL,
			trust_flags JSONB NOT NULL DEFAULT '[]'::jsonb,
			prev_hash TEXT NOT NULL,
			entry_hash TEXT NOT NULL,
			PRIMARY KEY (user_id, bucket_ts, project_id)
		) PARTITION BY RANGE (bucket_ts);`,
		`CREATE INDEX IF NOT EXISTS idx_pg_buckets_proj ON scored_buckets (project_id, bucket_ts DESC);`,
		`CREATE TABLE IF NOT EXISTS audit_bundles (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL,
			username TEXT NOT NULL,
			project_hash TEXT NOT NULL,
			project_name TEXT NOT NULL,
			storage_key TEXT NOT NULL,
			storage_backend TEXT NOT NULL,
			size_bytes BIGINT NOT NULL,
			bundle_sha256 TEXT NOT NULL,
			redacted BOOLEAN NOT NULL,
			chain_verified BOOLEAN NOT NULL,
			verification_note TEXT NOT NULL,
			trust_score INTEGER NOT NULL,
			is_oneshot_flagged BOOLEAN NOT NULL,
			ledger_bucket_count INTEGER NOT NULL,
			git_commit_count INTEGER NOT NULL,
			harness_trace_count INTEGER NOT NULL,
			weighted_seconds DOUBLE PRECISION NOT NULL,
			filtered_seconds DOUBLE PRECISION NOT NULL,
			created_at TIMESTAMPTZ NOT NULL
		);`,
		`CREATE TABLE IF NOT EXISTS replay_nonces (
			user_id TEXT NOT NULL,
			nonce TEXT NOT NULL,
			seen_at TIMESTAMPTZ NOT NULL,
			PRIMARY KEY (user_id, nonce)
		);`,
		`CREATE TABLE IF NOT EXISTS unified_project_webhooks (
			id TEXT PRIMARY KEY,
			target_url TEXT UNIQUE NOT NULL,
			enabled BOOLEAN NOT NULL DEFAULT TRUE,
			created_at TIMESTAMPTZ NOT NULL
		);`,
	}
	for _, stmt := range stmts {
		if _, err := s.pool.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("db: init postgres schema: %w", err)
		}
	}

	// Ensure monthly partitions exist for previous, current, and next 3 months.
	now := time.Now().UTC()
	baseMonth := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	for offset := -1; offset <= 3; offset++ {
		if err := s.ensureMonthPartition(ctx, baseMonth.AddDate(0, offset, 0)); err != nil {
			return err
		}
	}
	return nil
}

func (s *PostgresStore) ensureMonthPartition(ctx context.Context, monthStart time.Time) error {
	start := time.Date(monthStart.Year(), monthStart.Month(), 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 1, 0)
	name := fmt.Sprintf("scored_buckets_%04d_%02d", start.Year(), start.Month())
	sql := fmt.Sprintf(
		`CREATE TABLE IF NOT EXISTS %s PARTITION OF scored_buckets FOR VALUES FROM ('%s') TO ('%s')`,
		name, start.Format(time.RFC3339), end.Format(time.RFC3339),
	)
	if _, err := s.pool.Exec(ctx, sql); err != nil {
		return fmt.Errorf("db: create partition %s: %w", name, err)
	}
	return nil
}

func (s *PostgresStore) BackendName() string { return "postgres" }

func (s *PostgresStore) Close() error {
	s.pool.Close()
	return nil
}

func (s *PostgresStore) UpsertUser(ctx context.Context, u User) (User, error) {
	now := time.Now().UTC()
	if u.CreatedAt.IsZero() {
		u.CreatedAt = now
	}
	u.UpdatedAt = now
	_, err := s.pool.Exec(ctx,
		`INSERT INTO users (id, username, display_name, slack_id, avatar_url, streak_days, total_effective_seconds, total_raw_seconds, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		ON CONFLICT (username) DO UPDATE SET
			display_name = EXCLUDED.display_name,
			slack_id = CASE WHEN EXCLUDED.slack_id <> '' THEN EXCLUDED.slack_id ELSE users.slack_id END,
			avatar_url = CASE WHEN EXCLUDED.avatar_url <> '' THEN EXCLUDED.avatar_url ELSE users.avatar_url END,
			updated_at = EXCLUDED.updated_at`,
		u.ID, u.Username, u.DisplayName, u.SlackID, u.AvatarURL, u.StreakDays, u.TotalEffSecs, u.TotalRawSecs, u.CreatedAt, u.UpdatedAt,
	)
	if err != nil {
		return User{}, fmt.Errorf("db: pg upsert user: %w", err)
	}
	return s.GetUserByUsername(ctx, u.Username)
}

func (s *PostgresStore) GetUserByID(ctx context.Context, id string) (User, error) {
	return s.scanUser(ctx, `SELECT id, username, display_name, slack_id, avatar_url, streak_days, total_effective_seconds, total_raw_seconds, created_at, updated_at FROM users WHERE id = $1`, id)
}

func (s *PostgresStore) GetUserByUsername(ctx context.Context, username string) (User, error) {
	return s.scanUser(ctx, `SELECT id, username, display_name, slack_id, avatar_url, streak_days, total_effective_seconds, total_raw_seconds, created_at, updated_at FROM users WHERE username = $1`, username)
}

func (s *PostgresStore) scanUser(ctx context.Context, query, arg string) (User, error) {
	var u User
	err := s.pool.QueryRow(ctx, query, arg).Scan(
		&u.ID, &u.Username, &u.DisplayName, &u.SlackID, &u.AvatarURL,
		&u.StreakDays, &u.TotalEffSecs, &u.TotalRawSecs, &u.CreatedAt, &u.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return User{}, ErrNotFound
	}
	return u, err
}

func (s *PostgresStore) ListRecentUsers(ctx context.Context, limit int) ([]User, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.pool.Query(ctx,
		`SELECT id, username, display_name, slack_id, avatar_url, streak_days, total_effective_seconds, total_raw_seconds, created_at, updated_at
		FROM users ORDER BY updated_at DESC LIMIT $1`, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.DisplayName, &u.SlackID, &u.AvatarURL,
			&u.StreakDays, &u.TotalEffSecs, &u.TotalRawSecs, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *PostgresStore) CreateAPIToken(ctx context.Context, tok APIToken) error {
	if tok.CreatedAt.IsZero() {
		tok.CreatedAt = time.Now().UTC()
	}
	_, err := s.pool.Exec(ctx,
		`INSERT INTO api_tokens (id, user_id, label, token_secret, key_fingerprint, created_at) VALUES ($1,$2,$3,$4,$5,$6)`,
		tok.ID, tok.UserID, tok.Label, tok.TokenSecret, tok.KeyFingerprint, tok.CreatedAt,
	)
	return err
}

func (s *PostgresStore) GetAPITokenBySecret(ctx context.Context, secret string) (APIToken, User, error) {
	var tok APIToken
	err := s.pool.QueryRow(ctx,
		`SELECT id, user_id, label, token_secret, key_fingerprint, created_at FROM api_tokens WHERE token_secret = $1`, secret,
	).Scan(&tok.ID, &tok.UserID, &tok.Label, &tok.TokenSecret, &tok.KeyFingerprint, &tok.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return APIToken{}, User{}, ErrNotFound
	}
	if err != nil {
		return APIToken{}, User{}, err
	}
	u, err := s.GetUserByID(ctx, tok.UserID)
	return tok, u, err
}

func (s *PostgresStore) ListTokensForUser(ctx context.Context, userID string) ([]APIToken, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, user_id, label, token_secret, key_fingerprint, created_at FROM api_tokens WHERE user_id = $1 ORDER BY created_at DESC`, userID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		var tok APIToken
		if err := rows.Scan(&tok.ID, &tok.UserID, &tok.Label, &tok.TokenSecret, &tok.KeyFingerprint, &tok.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, tok)
	}
	return out, rows.Err()
}

func (s *PostgresStore) RecordNonce(ctx context.Context, userID, nonce string, seenAt time.Time) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO replay_nonces (user_id, nonce, seen_at) VALUES ($1, $2, $3)`,
		userID, nonce, seenAt.UTC(),
	)
	if err != nil {
		if strings.Contains(err.Error(), "23505") || strings.Contains(strings.ToLower(err.Error()), "duplicate key") {
			return ErrDuplicateNonce
		}
		return err
	}
	return nil
}

func (s *PostgresStore) IngestBuckets(ctx context.Context, userID string, buckets []protocol.ScoredBucket) (int, error) {
	if len(buckets) == 0 {
		return 0, nil
	}
	// Ensure target monthly partitions exist before batch insert.
	seenMonths := map[string]struct{}{}
	for _, b := range buckets {
		key := b.BucketTS.UTC().Format("2006-01")
		if _, ok := seenMonths[key]; !ok {
			seenMonths[key] = struct{}{}
			_ = s.ensureMonthPartition(ctx, b.BucketTS.UTC())
		}
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	inserted := 0
	touched := make(map[string]string)
	for _, b := range buckets {
		flagsJSON, _ := json.Marshal(b.TrustFlags)
		tag, err := tx.Exec(ctx,
			`INSERT INTO scored_buckets (
				user_id, bucket_ts, project_id, project_name, effective_seconds, multiplier,
				category, edit_count, files_touched, ai_calls, cmd_runs, exit_code_transitions,
				diff_hash_digest, is_oneshot_flagged, trust_flags, prev_hash, entry_hash
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
			ON CONFLICT (user_id, bucket_ts, project_id) DO NOTHING`,
			userID, protocol.AlignBucket(b.BucketTS), b.ProjectID, b.ProjectName,
			b.EffectiveSeconds, b.Multiplier, b.Category, b.EditCount, b.FilesTouched,
			b.AICalls, b.CmdRuns, b.ExitCodeTransitions, b.DiffHashDigest,
			b.IsOneshotFlagged, flagsJSON, b.PrevHash, b.EntryHash,
		)
		if err != nil {
			return inserted, fmt.Errorf("db: pg insert bucket: %w", err)
		}
		if tag.RowsAffected() > 0 {
			inserted++
		}
		if b.ProjectID != "" {
			touched[b.ProjectID] = b.ProjectName
		}
	}

	now := time.Now().UTC()
	for projHash, projName := range touched {
		if err := recomputePGProjectTx(ctx, tx, userID, projHash, projName, now); err != nil {
			return inserted, err
		}
	}
	return inserted, tx.Commit(ctx)
}

func recomputePGProjectTx(ctx context.Context, tx pgx.Tx, userID, projHash, projName string, now time.Time) error {
	var totalBuckets int
	var manual, orch, debug, filtered float64
	var anyOneshot bool
	var lastTS time.Time
	err := tx.QueryRow(ctx,
		`SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN category = 'manual_coding' THEN effective_seconds ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN category = 'ai_orchestration' THEN effective_seconds ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN category = 'debugging_verification' THEN effective_seconds ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN category IN ('filtered_idle','filtered_dark_flow','filtered_jiggler','filtered_oneshot') THEN 60 ELSE 0 END), 0),
			COALESCE(BOOL_OR(is_oneshot_flagged), FALSE),
			COALESCE(MAX(bucket_ts), $3)
		FROM scored_buckets WHERE user_id = $1 AND project_id = $2`,
		userID, projHash, now,
	).Scan(&totalBuckets, &manual, &orch, &debug, &filtered, &anyOneshot, &lastTS)
	if err != nil {
		return err
	}
	weighted := manual + orch + debug
	rawWall := float64(totalBuckets * 60)
	trust := ComputeTrustScore(totalBuckets, manual, orch, debug, filtered, anyOneshot, false)

	_, err = tx.Exec(ctx,
		`INSERT INTO projects (
			project_hash, user_id, project_name, weighted_seconds, raw_wall_seconds,
			filtered_seconds, manual_seconds, orchestration_seconds, debugging_seconds,
			total_buckets, is_oneshot_flagged, trust_score, last_bucket_ts, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
		ON CONFLICT (project_hash) DO UPDATE SET
			project_name = CASE WHEN EXCLUDED.project_name <> '' THEN EXCLUDED.project_name ELSE projects.project_name END,
			weighted_seconds = EXCLUDED.weighted_seconds,
			raw_wall_seconds = EXCLUDED.raw_wall_seconds,
			filtered_seconds = EXCLUDED.filtered_seconds,
			manual_seconds = EXCLUDED.manual_seconds,
			orchestration_seconds = EXCLUDED.orchestration_seconds,
			debugging_seconds = EXCLUDED.debugging_seconds,
			total_buckets = EXCLUDED.total_buckets,
			is_oneshot_flagged = EXCLUDED.is_oneshot_flagged,
			trust_score = EXCLUDED.trust_score,
			last_bucket_ts = EXCLUDED.last_bucket_ts,
			updated_at = EXCLUDED.updated_at`,
		projHash, userID, projName, weighted, rawWall, filtered, manual, orch, debug,
		totalBuckets, anyOneshot, trust, lastTS, now,
	)
	return err
}

func (s *PostgresStore) RecomputeUserTotals(ctx context.Context, userID string, now time.Time) (User, error) {
	var eff, raw float64
	_ = s.pool.QueryRow(ctx,
		`SELECT COALESCE(SUM(effective_seconds), 0), COUNT(*) * 60.0 FROM scored_buckets WHERE user_id = $1`, userID,
	).Scan(&eff, &raw)

	rows, err := s.pool.Query(ctx,
		`SELECT DISTINCT to_char(bucket_ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') FROM scored_buckets WHERE user_id = $1 AND effective_seconds > 0`, userID,
	)
	days := map[string]struct{}{}
	if err == nil {
		for rows.Next() {
			var d string
			if rows.Scan(&d) == nil {
				days[d] = struct{}{}
			}
		}
		rows.Close()
	}
	streak := computeStreakFromSet(days, now)
	if _, err := s.pool.Exec(ctx,
		`UPDATE users SET streak_days=$1, total_effective_seconds=$2, total_raw_seconds=$3, updated_at=$4 WHERE id=$5`,
		streak, eff, raw, now.UTC(), userID,
	); err != nil {
		return User{}, err
	}
	return s.GetUserByID(ctx, userID)
}

func (s *PostgresStore) GetUserStats(ctx context.Context, username string, now time.Time) (UserStats, error) {
	u, err := s.GetUserByUsername(ctx, username)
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
	rows, err := s.pool.Query(ctx,
		`SELECT category, effective_seconds, is_oneshot_flagged FROM scored_buckets WHERE user_id = $1`, u.ID,
	)
	if err == nil {
		for rows.Next() {
			var cat string
			var eff float64
			var osFlag bool
			if rows.Scan(&cat, &eff, &osFlag) == nil {
				totalBuckets++
				if osFlag {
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
		rows.Close()
	}

	since := now.UTC().AddDate(0, 0, -365)
	hRows, err := s.pool.Query(ctx,
		`SELECT to_char(bucket_ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day, SUM(effective_seconds), COUNT(*)
		FROM scored_buckets WHERE user_id = $1 AND bucket_ts >= $2
		GROUP BY day ORDER BY day ASC`, u.ID, since,
	)
	var heatmap []DayTotal
	if err == nil {
		for hRows.Next() {
			var dt DayTotal
			if hRows.Scan(&dt.Day, &dt.EffectiveSec, &dt.BucketCount) == nil {
				heatmap = append(heatmap, dt)
			}
		}
		hRows.Close()
	}

	pRows, err := s.pool.Query(ctx,
		`SELECT project_hash, user_id, project_name, repo_url, weighted_seconds, raw_wall_seconds,
			filtered_seconds, manual_seconds, orchestration_seconds, debugging_seconds,
			total_buckets, is_oneshot_flagged, trust_score, latest_audit_id, last_bucket_ts, updated_at
		FROM projects WHERE user_id = $1 ORDER BY weighted_seconds DESC`, u.ID,
	)
	var projects []Project
	if err == nil {
		for pRows.Next() {
			var p Project
			if pRows.Scan(&p.ProjectHash, &p.UserID, &p.ProjectName, &p.RepoURL, &p.WeightedSecs, &p.RawWallSecs,
				&p.FilteredSecs, &p.ManualSecs, &p.OrchSecs, &p.DebugSecs, &p.TotalBuckets, &p.OneshotFlagged,
				&p.TrustScore, &p.LatestAuditID, &p.LastBucketTS, &p.UpdatedAt) == nil {
				projects = append(projects, p)
			}
		}
		pRows.Close()
	}

	audits, _ := s.ListAuditsForUser(ctx, u.ID, 20)
	recent, _ := s.GetUserHeartbeats(ctx, username, 30)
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

func (s *PostgresStore) GetUserHeartbeats(ctx context.Context, username string, limit int) ([]protocol.ScoredBucket, error) {
	u, err := s.GetUserByUsername(ctx, username)
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx,
		`SELECT bucket_ts, project_id, project_name, effective_seconds, multiplier, category,
			edit_count, files_touched, ai_calls, cmd_runs, exit_code_transitions,
			diff_hash_digest, is_oneshot_flagged, trust_flags, prev_hash, entry_hash
		FROM scored_buckets WHERE user_id = $1 ORDER BY bucket_ts DESC LIMIT $2`, u.ID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []protocol.ScoredBucket
	for rows.Next() {
		var b protocol.ScoredBucket
		var flags []byte
		if err := rows.Scan(&b.BucketTS, &b.ProjectID, &b.ProjectName, &b.EffectiveSeconds, &b.Multiplier,
			&b.Category, &b.EditCount, &b.FilesTouched, &b.AICalls, &b.CmdRuns,
			&b.ExitCodeTransitions, &b.DiffHashDigest, &b.IsOneshotFlagged, &flags, &b.PrevHash, &b.EntryHash); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(flags, &b.TrustFlags)
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetProjectByHash(ctx context.Context, projectHash string) (Project, User, error) {
	var p Project
	err := s.pool.QueryRow(ctx,
		`SELECT project_hash, user_id, project_name, repo_url, weighted_seconds, raw_wall_seconds,
			filtered_seconds, manual_seconds, orchestration_seconds, debugging_seconds,
			total_buckets, is_oneshot_flagged, trust_score, latest_audit_id, last_bucket_ts, updated_at
		FROM projects WHERE project_hash = $1`, projectHash,
	).Scan(&p.ProjectHash, &p.UserID, &p.ProjectName, &p.RepoURL, &p.WeightedSecs, &p.RawWallSecs,
		&p.FilteredSecs, &p.ManualSecs, &p.OrchSecs, &p.DebugSecs, &p.TotalBuckets, &p.OneshotFlagged,
		&p.TrustScore, &p.LatestAuditID, &p.LastBucketTS, &p.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Project{}, User{}, ErrNotFound
	}
	if err != nil {
		return Project{}, User{}, err
	}
	u, err := s.GetUserByID(ctx, p.UserID)
	return p, u, err
}

func (s *PostgresStore) SetProjectRepoURL(ctx context.Context, projectHash, repoURL string) error {
	_, err := s.pool.Exec(ctx, `UPDATE projects SET repo_url=$1 WHERE project_hash=$2`, repoURL, projectHash)
	return err
}

func (s *PostgresStore) CreateAuditBundle(ctx context.Context, b AuditBundle) error {
	if b.CreatedAt.IsZero() {
		b.CreatedAt = time.Now().UTC()
	}
	_, err := s.pool.Exec(ctx,
		`INSERT INTO audit_bundles (
			id, user_id, username, project_hash, project_name, storage_key, storage_backend,
			size_bytes, bundle_sha256, redacted, chain_verified, verification_note, trust_score,
			is_oneshot_flagged, ledger_bucket_count, git_commit_count, harness_trace_count,
			weighted_seconds, filtered_seconds, created_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`,
		b.ID, b.UserID, b.Username, b.ProjectHash, b.ProjectName, b.StorageKey, b.StorageBackend,
		b.SizeBytes, b.BundleSHA256, b.Redacted, b.ChainVerified, b.VerificationNote, b.TrustScore,
		b.IsOneshotFlagged, b.LedgerBucketCount, b.GitCommitCount, b.HarnessTraceCount,
		b.WeightedSecs, b.FilteredSecs, b.CreatedAt,
	)
	if err != nil {
		return err
	}
	_, _ = s.pool.Exec(ctx, `UPDATE projects SET latest_audit_id=$1, trust_score=$2 WHERE project_hash=$3`, b.ID, b.TrustScore, b.ProjectHash)
	return nil
}

func (s *PostgresStore) GetAuditBundle(ctx context.Context, auditID string) (AuditBundle, error) {
	var b AuditBundle
	err := s.pool.QueryRow(ctx,
		`SELECT id, user_id, username, project_hash, project_name, storage_key, storage_backend,
			size_bytes, bundle_sha256, redacted, chain_verified, verification_note, trust_score,
			is_oneshot_flagged, ledger_bucket_count, git_commit_count, harness_trace_count,
			weighted_seconds, filtered_seconds, created_at
		FROM audit_bundles WHERE id = $1`, auditID,
	).Scan(&b.ID, &b.UserID, &b.Username, &b.ProjectHash, &b.ProjectName, &b.StorageKey, &b.StorageBackend,
		&b.SizeBytes, &b.BundleSHA256, &b.Redacted, &b.ChainVerified, &b.VerificationNote, &b.TrustScore,
		&b.IsOneshotFlagged, &b.LedgerBucketCount, &b.GitCommitCount, &b.HarnessTraceCount,
		&b.WeightedSecs, &b.FilteredSecs, &b.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return AuditBundle{}, ErrNotFound
	}
	return b, err
}

func (s *PostgresStore) ListAuditsForUser(ctx context.Context, userID string, limit int) ([]AuditBundle, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.pool.Query(ctx,
		`SELECT id, user_id, username, project_hash, project_name, storage_key, storage_backend,
			size_bytes, bundle_sha256, redacted, chain_verified, verification_note, trust_score,
			is_oneshot_flagged, ledger_bucket_count, git_commit_count, harness_trace_count,
			weighted_seconds, filtered_seconds, created_at
		FROM audit_bundles WHERE user_id = $1 ORDER BY created_at DESC LIMIT $2`, userID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditBundle
	for rows.Next() {
		var b AuditBundle
		if rows.Scan(&b.ID, &b.UserID, &b.Username, &b.ProjectHash, &b.ProjectName, &b.StorageKey, &b.StorageBackend,
			&b.SizeBytes, &b.BundleSHA256, &b.Redacted, &b.ChainVerified, &b.VerificationNote, &b.TrustScore,
			&b.IsOneshotFlagged, &b.LedgerBucketCount, &b.GitCommitCount, &b.HarnessTraceCount,
			&b.WeightedSecs, &b.FilteredSecs, &b.CreatedAt) == nil {
			out = append(out, b)
		}
	}
	return out, rows.Err()
}

func (s *PostgresStore) ListUnifiedWebhooks(ctx context.Context) ([]UnifiedWebhook, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, target_url, enabled, created_at FROM unified_project_webhooks WHERE enabled = TRUE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UnifiedWebhook
	for rows.Next() {
		var wh UnifiedWebhook
		if rows.Scan(&wh.ID, &wh.TargetURL, &wh.Enabled, &wh.CreatedAt) == nil {
			out = append(out, wh)
		}
	}
	return out, rows.Err()
}

func (s *PostgresStore) RegisterUnifiedWebhook(ctx context.Context, wh UnifiedWebhook) error {
	if wh.CreatedAt.IsZero() {
		wh.CreatedAt = time.Now().UTC()
	}
	_, err := s.pool.Exec(ctx,
		`INSERT INTO unified_project_webhooks (id, target_url, enabled, created_at) VALUES ($1,$2,$3,$4)
		ON CONFLICT (target_url) DO UPDATE SET enabled = EXCLUDED.enabled`,
		wh.ID, wh.TargetURL, wh.Enabled, wh.CreatedAt,
	)
	return err
}

func (s *PostgresStore) GetPlatformStats(ctx context.Context) (PlatformStats, error) {
	var st PlatformStats
	var effSecs, filtSecs float64
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&st.UsersCount)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM projects`).Scan(&st.ProjectsCount)
	_ = s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM audit_bundles`).Scan(&st.AuditsCount)
	_ = s.pool.QueryRow(ctx, `SELECT COALESCE(SUM(effective_seconds), 0) FROM scored_buckets`).Scan(&effSecs)
	_ = s.pool.QueryRow(ctx,
		`SELECT COALESCE(COUNT(*) * 60.0, 0) FROM scored_buckets WHERE category IN ('filtered_idle','filtered_dark_flow','filtered_jiggler','filtered_oneshot')`,
	).Scan(&filtSecs)
	st.TotalProductiveH = effSecs / 3600.0
	st.TotalFilteredH = filtSecs / 3600.0
	return st, nil
}
