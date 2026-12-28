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

package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/hackclub/struggle-tracker/internal/server/api"
	"github.com/hackclub/struggle-tracker/internal/server/db"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "struggle-server error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	listenAddr := envOr("LISTEN_ADDR", ":8080")
	publicBaseURL := envOr("PUBLIC_BASE_URL", "http://localhost:8080")
	databaseURL := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	sqlitePath := envOr("SQLITE_PATH", "./data/server.db")
	devAuth := strings.EqualFold(envOr("DEV_AUTH", "false"), "true") || os.Getenv("DEV_AUTH") == "1"

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var store db.Store
	var err error
	if databaseURL != "" {
		store, err = db.OpenPostgres(ctx, databaseURL)
		if err != nil {
			return fmt.Errorf("connect postgres: %w", err)
		}
	} else {
		store, err = db.OpenSQLite(sqlitePath)
		if err != nil {
			return fmt.Errorf("open embedded sqlite: %w", err)
		}
	}
	defer func() { _ = store.Close() }()

	storage, err := api.NewAuditStorage(api.S3Config{
		Endpoint:  os.Getenv("S3_ENDPOINT"),
		Region:    envOr("S3_REGION", "us-east-1"),
		Bucket:    envOr("S3_BUCKET", "struggle-audits"),
		AccessKey: os.Getenv("S3_ACCESS_KEY"),
		SecretKey: os.Getenv("S3_SECRET_KEY"),
		LocalDir:  envOr("AUDIT_STORAGE_DIR", "./data/audits"),
	})
	if err != nil {
		return err
	}

	srv, err := api.NewServer(api.Config{
		PublicBaseURL:        publicBaseURL,
		SessionSecret:        os.Getenv("SESSION_SECRET"),
		UnifiedWebhookSecret: os.Getenv("UNIFIED_DB_WEBHOOK_SECRET"),
		SlackClientID:        os.Getenv("SLACK_CLIENT_ID"),
		SlackClientSecret:    os.Getenv("SLACK_CLIENT_SECRET"),
		SlackRedirectURI:     envOr("SLACK_REDIRECT_URI", strings.TrimRight(publicBaseURL, "/")+"/auth/slack/callback"),
		DevAuth:              devAuth,
	}, store, storage)
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0, // Allow long-lived SSE streams.
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		fmt.Fprintf(os.Stderr, "struggle-server listening on %s (backend=%s, dev_auth=%v)\n",
			listenAddr, store.BackendName(), devAuth)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return httpSrv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
