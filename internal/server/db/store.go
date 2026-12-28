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
	"errors"
	"time"

	"github.com/hackclub/struggle-tracker/internal/protocol"
)

// Sentinel errors shared across PostgreSQL and SQLite backends.
var (
	ErrNotFound       = errors.New("db: record not found")
	ErrDuplicateNonce = errors.New("db: duplicate nonce (replay detected)")
)

// User represents a registered Struggle Tracker account.
type User struct {
	ID            string    `json:"id"`
	Username      string    `json:"username"`
	DisplayName   string    `json:"display_name"`
	SlackID       string    `json:"slack_id,omitempty"`
	AvatarURL     string    `json:"avatar_url,omitempty"`
	StreakDays    int       `json:"streak_days"`
	TotalEffSecs  float64   `json:"total_effective_seconds"`
	TotalRawSecs  float64   `json:"total_raw_seconds"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// APIToken binds a secret HMAC signing token to a user account.
type APIToken struct {
	ID             string    `json:"id"`
	UserID         string    `json:"user_id"`
	Label          string    `json:"label"`
	TokenSecret    string    `json:"token_secret"`
	KeyFingerprint string    `json:"key_fingerprint"`
	CreatedAt      time.Time `json:"created_at"`
}

// Project tracks aggregated metadata for a salted project_hash owned by a user.
type Project struct {
	ProjectHash     string    `json:"project_hash"`
	UserID          string    `json:"user_id"`
	ProjectName     string    `json:"project_name"`
	RepoURL         string    `json:"repo_url,omitempty"`
	WeightedSecs    float64   `json:"weighted_seconds"`
	RawWallSecs     float64   `json:"raw_wall_seconds"`
	FilteredSecs    float64   `json:"filtered_seconds"`
	ManualSecs      float64   `json:"manual_seconds"`
	OrchSecs        float64   `json:"orchestration_seconds"`
	DebugSecs       float64   `json:"debugging_seconds"`
	TotalBuckets    int       `json:"total_buckets"`
	OneshotFlagged  bool      `json:"is_oneshot_flagged"`
	TrustScore      int       `json:"trust_score"`
	LatestAuditID   string    `json:"latest_audit_id,omitempty"`
	LastBucketTS    time.Time `json:"last_bucket_ts"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// AuditBundle records an uploaded .tar.zst Fraud Squad audit bundle and its
// server-side cryptographic verification summary.
type AuditBundle struct {
	ID                string    `json:"id"`
	UserID            string    `json:"user_id"`
	Username          string    `json:"username"`
	ProjectHash       string    `json:"project_hash"`
	ProjectName       string    `json:"project_name"`
	StorageKey        string    `json:"storage_key"`
	StorageBackend    string    `json:"storage_backend"`
	SizeBytes         int64     `json:"size_bytes"`
	BundleSHA256      string    `json:"bundle_sha256"`
	Redacted          bool      `json:"redacted"`
	ChainVerified     bool      `json:"chain_verified"`
	VerificationNote  string    `json:"verification_note"`
	TrustScore        int       `json:"trust_score"`
	IsOneshotFlagged  bool      `json:"is_oneshot_flagged"`
	LedgerBucketCount int       `json:"ledger_bucket_count"`
	GitCommitCount    int       `json:"git_commit_count"`
	HarnessTraceCount int       `json:"harness_trace_count"`
	WeightedSecs      float64   `json:"weighted_seconds"`
	FilteredSecs      float64   `json:"filtered_seconds"`
	CreatedAt         time.Time `json:"created_at"`
}

// UnifiedWebhook registers an external Hack Club Unified Projects DB webhook target.
type UnifiedWebhook struct {
	ID        string    `json:"id"`
	TargetURL string    `json:"target_url"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
}

// DayTotal aggregates effective seconds for one UTC calendar day (heatmap).
type DayTotal struct {
	Day          string  `json:"day"`
	EffectiveSec float64 `json:"effective_seconds"`
	BucketCount  int     `json:"bucket_count"`
}

// PlatformStats powers the landing page summary counters.
type PlatformStats struct {
	UsersCount       int     `json:"users_count"`
	ProjectsCount    int     `json:"projects_count"`
	AuditsCount      int     `json:"audits_count"`
	TotalProductiveH float64 `json:"total_productive_hours"`
	TotalFilteredH   float64 `json:"total_filtered_hours"`
}

// UserStats holds full profile metrics for /u/{username} and Hackatime API.
type UserStats struct {
	User          User               `json:"user"`
	TotalEffSecs  float64            `json:"total_effective_seconds"`
	TotalRawSecs  float64            `json:"total_raw_seconds"`
	FilteredSecs  float64            `json:"filtered_seconds"`
	ByCategory    map[string]float64 `json:"by_category"`
	Projects      []Project          `json:"projects"`
	Heatmap       []DayTotal         `json:"heatmap"`
	Audits        []AuditBundle      `json:"audits"`
	RecentBuckets []protocol.ScoredBucket `json:"recent_buckets"`
	TrustScore    int                `json:"trust_score"`
}

// Store is the unified repository interface implemented by PostgreSQL 16 and
// embedded pure-Go SQLite.
type Store interface {
	BackendName() string
	Close() error

	UpsertUser(ctx context.Context, u User) (User, error)
	GetUserByID(ctx context.Context, id string) (User, error)
	GetUserByUsername(ctx context.Context, username string) (User, error)
	ListRecentUsers(ctx context.Context, limit int) ([]User, error)

	CreateAPIToken(ctx context.Context, tok APIToken) error
	GetAPITokenBySecret(ctx context.Context, secret string) (APIToken, User, error)
	ListTokensForUser(ctx context.Context, userID string) ([]APIToken, error)

	RecordNonce(ctx context.Context, userID, nonce string, seenAt time.Time) error
	IngestBuckets(ctx context.Context, userID string, buckets []protocol.ScoredBucket) (int, error)
	RecomputeUserTotals(ctx context.Context, userID string, now time.Time) (User, error)

	GetUserStats(ctx context.Context, username string, now time.Time) (UserStats, error)
	GetUserHeartbeats(ctx context.Context, username string, limit int) ([]protocol.ScoredBucket, error)
	GetProjectByHash(ctx context.Context, projectHash string) (Project, User, error)
	SetProjectRepoURL(ctx context.Context, projectHash, repoURL string) error

	CreateAuditBundle(ctx context.Context, b AuditBundle) error
	GetAuditBundle(ctx context.Context, auditID string) (AuditBundle, error)
	ListAuditsForUser(ctx context.Context, userID string, limit int) ([]AuditBundle, error)

	ListUnifiedWebhooks(ctx context.Context) ([]UnifiedWebhook, error)
	RegisterUnifiedWebhook(ctx context.Context, wh UnifiedWebhook) error

	GetPlatformStats(ctx context.Context) (PlatformStats, error)
}

// ComputeTrustScore calculates a deterministic 0–100 trust score from bucket
// ratios and flags. Pure function shared across both backends and audit viewer.
func ComputeTrustScore(totalBuckets int, manualSecs, orchSecs, debugSecs, filteredSecs float64, oneshotFlagged, chainBroken bool) int {
	if totalBuckets <= 0 {
		return 50
	}
	rawSecs := float64(totalBuckets * 60)
	if rawSecs <= 0 {
		return 50
	}
	effSecs := manualSecs + orchSecs + debugSecs
	ratio := effSecs / rawSecs
	score := 40.0 + ratio*55.0
	if debugSecs > 0 {
		score += 5.0
	}
	if oneshotFlagged {
		score -= 30.0
	}
	if chainBroken {
		score -= 50.0
	}
	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return int(score + 0.5)
}

func isFilteredCategory(cat string) bool {
	switch cat {
	case protocol.CategoryFilteredIdle,
		protocol.CategoryFilteredDarkFlow,
		protocol.CategoryFilteredJiggler,
		protocol.CategoryFilteredOneshot:
		return true
	}
	return false
}
