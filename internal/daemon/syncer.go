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
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hackclub/struggle-tracker/internal/protocol"
)

const (
	defaultSyncInterval = 30 * time.Second
	defaultSyncBatch    = 100
	defaultMinBackoff   = 5 * time.Second
	defaultMaxBackoff   = 5 * time.Minute
)

// SyncerOptions configures the background HeartbeatBatch sync worker.
type SyncerOptions struct {
	ServerURL    string
	APIToken     string
	BatchSize    int
	SyncInterval time.Duration
	MinBackoff   time.Duration
	MaxBackoff   time.Duration
	HTTPClient   *http.Client
}

// Syncer batches unsynced ScoredBucket rows from the local SQLite vault, signs
// them with HMAC-SHA256 + timestamp + random nonce, and uploads them to the
// central server with exponential backoff. Raw prompts, terminal output, file
// contents, and local filesystem paths are never included in HeartbeatBatch.
type Syncer struct {
	vault      *Vault
	serverURL  string
	apiToken   string
	batchSize  int
	interval   time.Duration
	minBackoff time.Duration
	maxBackoff time.Duration
	client     *http.Client
	backoffMu  sync.Mutex
	backoff    time.Duration
}

// NewSyncer creates a Syncer bound to vault. When ServerURL or APIToken is
// empty, SyncOnce is a safe no-op and data stays safely queued offline.
func NewSyncer(vault *Vault, opts SyncerOptions) *Syncer {
	if opts.BatchSize <= 0 {
		opts.BatchSize = defaultSyncBatch
	}
	if opts.SyncInterval <= 0 {
		opts.SyncInterval = defaultSyncInterval
	}
	if opts.MinBackoff <= 0 {
		opts.MinBackoff = defaultMinBackoff
	}
	if opts.MaxBackoff <= 0 {
		opts.MaxBackoff = defaultMaxBackoff
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &Syncer{
		vault:      vault,
		serverURL:  strings.TrimRight(opts.ServerURL, "/"),
		apiToken:   opts.APIToken,
		batchSize:  opts.BatchSize,
		interval:   opts.SyncInterval,
		minBackoff: opts.MinBackoff,
		maxBackoff: opts.MaxBackoff,
		client:     client,
	}
}

// Enabled reports whether server credentials are configured for remote sync.
func (s *Syncer) Enabled() bool {
	return s != nil && s.serverURL != "" && s.apiToken != ""
}

// BuildSignedBatch wraps buckets in a HeartbeatBatch signed with HMAC-SHA256
// over nonce|generated_at|payload_digest using token as the key.
func BuildSignedBatch(buckets []protocol.ScoredBucket, token string, now time.Time) (protocol.HeartbeatBatch, error) {
	if token == "" {
		return protocol.HeartbeatBatch{}, errors.New("daemon: BuildSignedBatch: empty token")
	}
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return protocol.HeartbeatBatch{}, fmt.Errorf("daemon: generate nonce: %w", err)
	}
	nonce := hex.EncodeToString(nonceBytes)

	payloadDigest, err := protocol.PayloadDigest(buckets)
	if err != nil {
		return protocol.HeartbeatBatch{}, err
	}
	sentAt := now.UTC().Truncate(time.Second)
	sig := SignHeartbeatBatch([]byte(token), nonce, sentAt, payloadDigest)

	return protocol.HeartbeatBatch{
		ClientVersion:  ClientVersion,
		GeneratedAt:    sentAt,
		Nonce:          nonce,
		Buckets:        buckets,
		Signature:      sig,
		SignatureAlgo:  "HMAC-SHA256",
		KeyFingerprint: protocol.KeyFingerprint([]byte(token)),
		PayloadDigest:  payloadDigest,
	}, nil
}

// SignHeartbeatBatch computes the canonical HMAC-SHA256 signature used by both
// the client syncer and the central server ingest verifier.
func SignHeartbeatBatch(secret []byte, nonce string, sentAt time.Time, payloadDigest string) string {
	mac := hmac.New(sha256.New, secret)
	msg := nonce + "|" + protocol.FormatTS(sentAt) + "|" + payloadDigest
	mac.Write([]byte(msg))
	return hex.EncodeToString(mac.Sum(nil))
}

// SyncOnce attempts to flush up to batchSize unsynced buckets to the central
// server. Returns the number of buckets marked synced.
func (s *Syncer) SyncOnce(ctx context.Context) (int, error) {
	if !s.Enabled() {
		return 0, nil
	}
	buckets, err := s.vault.UnsyncedBuckets(s.batchSize)
	if err != nil {
		return 0, err
	}
	if len(buckets) == 0 {
		return 0, nil
	}

	batch, err := BuildSignedBatch(buckets, s.apiToken, time.Now().UTC())
	if err != nil {
		return 0, err
	}
	body, err := json.Marshal(batch)
	if err != nil {
		return 0, fmt.Errorf("daemon: marshal HeartbeatBatch: %w", err)
	}

	endpoint := s.serverURL + "/api/v1/heartbeats"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("daemon: build sync request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.apiToken)
	req.Header.Set("X-Struggle-Signature", batch.Signature)
	req.Header.Set("X-Struggle-Nonce", batch.Nonce)

	resp, err := s.client.Do(req)
	if err != nil {
		s.bumpBackoff()
		return 0, fmt.Errorf("daemon: post heartbeats: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		s.bumpBackoff()
		return 0, fmt.Errorf("daemon: sync rejected with HTTP %d", resp.StatusCode)
	}

	if err := s.vault.MarkSynced(buckets); err != nil {
		return 0, err
	}
	s.backoffMu.Lock()
	s.backoff = 0
	s.backoffMu.Unlock()
	return len(buckets), nil
}

// CurrentBackoff exposes the active retry backoff delay (useful in tests).
func (s *Syncer) CurrentBackoff() time.Duration {
	s.backoffMu.Lock()
	defer s.backoffMu.Unlock()
	return s.backoff
}

func (s *Syncer) bumpBackoff() {
	s.backoffMu.Lock()
	defer s.backoffMu.Unlock()
	if s.backoff == 0 {
		s.backoff = s.minBackoff
		return
	}
	next := s.backoff * 2
	if next > s.maxBackoff {
		next = s.maxBackoff
	}
	s.backoff = next
}

// Run polls for unsynced buckets on interval (or exponential backoff after
// failures) until ctx is canceled.
func (s *Syncer) Run(ctx context.Context) error {
	for {
		delay := s.interval
		if b := s.CurrentBackoff(); b > 0 {
			delay = b
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
			_, _ = s.SyncOnce(ctx)
		}
	}
}
