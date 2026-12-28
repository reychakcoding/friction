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
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/hackclub/struggle-tracker/internal/daemon"
	"github.com/hackclub/struggle-tracker/internal/protocol"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "daemon":
		err = cmdDaemon(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	case "export":
		err = cmdExport(os.Args[2:])
	case "auth":
		err = cmdAuth(os.Args[2:])
	case "wrap":
		os.Exit(cmdWrap(os.Args[2:]))
	case "version", "--version", "-v":
		fmt.Printf("struggle %s\n", daemon.ClientVersion)
	case "help", "--help", "-h":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`struggle — AI-native Productive Struggle time tracker

Usage:
  struggle daemon [--db path] [--addr 127.0.0.1:19847] [--socket path] [--config path] [--watch dir] [--nudges=true|false]
  struggle wrap   [--project path] [--addr http://127.0.0.1:19847] -- <command...>
  struggle status [--db path] [--addr http://127.0.0.1:19847] [--json]
  struggle verify [--db path]
  struggle export --project <id|path> --out <file.tar.zst> [--redact-prompts] [--db path]
  struggle auth   --server <url> --token <api_key> [--config path]
  struggle version`)
}

func cmdDaemon(args []string) error {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	cfgPath := fs.String("config", daemon.DefaultConfigPath(), "path to config JSON")
	dbPath := fs.String("db", "", "path to SQLite vault (overrides config)")
	addr := fs.String("addr", "", "loopback listen address (overrides config)")
	socketPath := fs.String("socket", "", "Unix domain socket path on macOS/Linux (overrides config)")
	watchDir := fs.String("watch", "", "optional repository root to watch immediately")
	nudges := fs.Bool("nudges", true, "enable optional non-blocking, rate-limited OS flow nudges")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := daemon.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if *dbPath != "" {
		cfg.DBPath = *dbPath
	}
	if *addr != "" {
		cfg.ListenAddr = *addr
	}
	if *socketPath != "" {
		cfg.SocketPath = *socketPath
	}

	vault, err := daemon.OpenVault(cfg.DBPath)
	if err != nil {
		return err
	}
	defer func() { _ = vault.Close() }()

	syncer := daemon.NewSyncer(vault, daemon.SyncerOptions{
		ServerURL: cfg.ServerURL,
		APIToken:  cfg.APIToken,
	})
	focus := daemon.NewFocusMonitor()
	engine := daemon.NewEngine(vault, focus, syncer)
	engine.AttachNotifier(daemon.NewNotifier(*nudges, nil))

	watcher, err := daemon.NewWatcher(vault.Resolver(), func(ev protocol.RawEvent) {
		_ = engine.IngestEvent(ev)
	})
	if err != nil {
		return err
	}
	engine.AttachWatcher(watcher)
	if *watchDir != "" {
		if err := watcher.AddRoot(*watchDir); err != nil {
			return fmt.Errorf("watch %q: %w", *watchDir, err)
		}
	}

	server := daemon.NewLocalServer(engine, cfg.ListenAddr, cfg.SocketPath)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 3)
	go func() { errCh <- watcher.Run(ctx) }()
	go func() { errCh <- engine.RunFocusAndFlush(ctx) }()
	if syncer.Enabled() {
		go func() { errCh <- syncer.Run(ctx) }()
	}
	go func() { errCh <- server.Start(ctx) }()

	fmt.Fprintf(os.Stderr, "struggle daemon %s listening on http://%s (vault: %s)\n",
		daemon.ClientVersion, cfg.ListenAddr, cfg.DBPath)

	select {
	case <-ctx.Done():
		// Give focus/flush loop a moment to write the final in-progress bucket.
		time.Sleep(150 * time.Millisecond)
		return nil
	case err := <-errCh:
		stop()
		return err
	}
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	cfgPath := fs.String("config", daemon.DefaultConfigPath(), "path to config JSON")
	dbPath := fs.String("db", "", "path to SQLite vault")
	addr := fs.String("addr", "", "running daemon URL")
	asJSON := fs.Bool("json", false, "output raw JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, _ := daemon.LoadConfig(*cfgPath)
	if *dbPath != "" {
		cfg.DBPath = *dbPath
	}
	apiURL := *addr
	if apiURL == "" {
		apiURL = "http://" + cfg.ListenAddr
	}
	apiURL = strings.TrimRight(apiURL, "/")

	var snap daemon.StatusSnapshot
	fetchedLive := false
	client := &http.Client{Timeout: 800 * time.Millisecond}
	if resp, err := client.Get(apiURL + "/api/v1/status"); err == nil {
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(&snap); err == nil {
				fetchedLive = true
			}
		}
	}

	if !fetchedLive {
		vault, err := daemon.OpenVault(cfg.DBPath)
		if err != nil {
			return err
		}
		defer func() { _ = vault.Close() }()
		snap = daemon.ComputeVaultStatus(vault, time.Now().UTC())
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(snap)
	}

	manual := snap.TodayByCategory[protocol.CategoryManualCoding]
	orch := snap.TodayByCategory[protocol.CategoryAIOrchestration]
	debug := snap.TodayByCategory[protocol.CategoryDebuggingVerification]
	chainLabel := "OK"
	if !snap.ChainOK {
		chainLabel = "TAMPERED (" + snap.ChainError + ")"
	}
	proj := snap.ActiveProjectName
	if proj == "" {
		proj = "(none)"
	}
	mode := "offline vault"
	if fetchedLive {
		mode = "live daemon"
	}

	fmt.Printf("Struggle Tracker %s (%s)\n", snap.ClientVersion, mode)
	fmt.Printf("  Active project:           %s\n", proj)
	fmt.Printf("  Today effective time:     %s\n", formatDuration(snap.TodayEffectiveSecs))
	fmt.Printf("    Manual Coding:          %s\n", formatDuration(manual))
	fmt.Printf("    AI Orchestration (0.4x):%s\n", formatDuration(orch))
	fmt.Printf("    Debugging & Verif.:     %s\n", formatDuration(debug))
	fmt.Printf("  Active streak:            %d day(s)\n", snap.StreakDays)
	fmt.Printf("  Unsynced buckets:         %d\n", snap.UnsyncedBuckets)
	fmt.Printf("  Ledger chain integrity:   %s\n", chainLabel)
	return nil
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	cfgPath := fs.String("config", daemon.DefaultConfigPath(), "path to config JSON")
	dbPath := fs.String("db", "", "path to SQLite vault")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, _ := daemon.LoadConfig(*cfgPath)
	if *dbPath != "" {
		cfg.DBPath = *dbPath
	}
	vault, err := daemon.OpenVault(cfg.DBPath)
	if err != nil {
		return err
	}
	defer func() { _ = vault.Close() }()

	ok, err := vault.VerifyChain()
	if !ok || err != nil {
		return fmt.Errorf("ledger verification FAILED: %v", err)
	}
	fmt.Printf("Ledger chain VERIFIED OK (%s)\n", cfg.DBPath)
	return nil
}

func cmdExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	cfgPath := fs.String("config", daemon.DefaultConfigPath(), "path to config JSON")
	dbPath := fs.String("db", "", "path to SQLite vault")
	project := fs.String("project", "", "project ID (hex) or filesystem path")
	outPath := fs.String("out", "", "output .tar.zst path")
	redact := fs.Bool("redact-prompts", false, "replace raw prompts/outputs with [REDACTED] while keeping lengths and SHA-256 digests")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *project == "" || *outPath == "" {
		return fmt.Errorf("usage: struggle export --project <id|path> --out <file.tar.zst> [--redact-prompts]")
	}

	cfg, _ := daemon.LoadConfig(*cfgPath)
	if *dbPath != "" {
		cfg.DBPath = *dbPath
	}
	vault, err := daemon.OpenVault(cfg.DBPath)
	if err != nil {
		return err
	}
	defer func() { _ = vault.Close() }()

	projectID := *project
	if !isHexProjectID(projectID) {
		abs, err := filepath.Abs(projectID)
		if err != nil {
			return err
		}
		info, err := vault.Resolver().ResolveProject(abs)
		if err != nil {
			return err
		}
		projectID = info.ProjectID
	}

	if err := vault.ExportAuditBundle(projectID, *outPath, *redact); err != nil {
		return err
	}
	fmt.Printf("Exported audit bundle to %s (project=%s, redacted=%v)\n", *outPath, projectID[:12], *redact)
	return nil
}

func cmdAuth(args []string) error {
	fs := flag.NewFlagSet("auth", flag.ContinueOnError)
	cfgPath := fs.String("config", daemon.DefaultConfigPath(), "path to config JSON")
	serverURL := fs.String("server", "", "central server base URL")
	token := fs.String("token", "", "API token for HMAC-SHA256 sync signing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *serverURL == "" || *token == "" {
		return fmt.Errorf("usage: struggle auth --server <url> --token <api_key>")
	}

	cfg, err := daemon.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	cfg.ServerURL = strings.TrimRight(*serverURL, "/")
	cfg.APIToken = *token
	if err := daemon.SaveConfig(*cfgPath, cfg); err != nil {
		return err
	}
	fmt.Printf("Saved auth credentials for %s to %s\n", cfg.ServerURL, *cfgPath)
	return nil
}

func cmdWrap(args []string) int {
	// Split optional flags from the wrapped command at "--".
	flagArgs := args
	var cmdArgs []string
	for i, a := range args {
		if a == "--" {
			flagArgs = args[:i]
			cmdArgs = args[i+1:]
			break
		}
	}
	if len(cmdArgs) == 0 {
		// Allow `struggle wrap go test ./...` when no "--" separator is given.
		var parsedFlags []string
		for i, a := range args {
			if strings.HasPrefix(a, "-") {
				parsedFlags = append(parsedFlags, a)
				if !strings.Contains(a, "=") && i+1 < len(args) && (a == "--project" || a == "-project" || a == "--addr" || a == "-addr" || a == "--config" || a == "-config") {
					parsedFlags = append(parsedFlags, args[i+1])
				}
				continue
			}
			if len(parsedFlags) > 0 && (parsedFlags[len(parsedFlags)-1] == a) {
				continue
			}
			flagArgs = parsedFlags
			cmdArgs = args[i:]
			break
		}
	}

	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	cfgPath := fs.String("config", daemon.DefaultConfigPath(), "path to config JSON")
	project := fs.String("project", "", "project path (defaults to current working directory)")
	addr := fs.String("addr", "", "daemon HTTP URL (defaults to http://127.0.0.1:19847)")
	if err := fs.Parse(flagArgs); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	if len(cmdArgs) == 0 {
		cmdArgs = fs.Args()
	}
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "usage: struggle wrap [--project <path>] -- <command...>")
		return 2
	}

	daemonURL := *addr
	if daemonURL == "" {
		if cfg, err := daemon.LoadConfig(*cfgPath); err == nil && cfg.ListenAddr != "" {
			daemonURL = "http://" + cfg.ListenAddr
		} else {
			daemonURL = "http://" + daemon.DefaultListenAddr
		}
	}

	code, err := daemon.RunWrappedCommand(daemon.WrapOptions{
		ProjectPath: *project,
		DaemonURL:   daemonURL,
		Command:     cmdArgs,
		Stdin:       os.Stdin,
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
	}
	return code
}

func isHexProjectID(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func formatDuration(seconds float64) string {
	total := int(seconds + 0.5)
	h := total / 3600
	m := (total % 3600) / 60
	s := total % 60
	if h > 0 {
		return fmt.Sprintf("%dh %02dm %02ds", h, m, s)
	}
	return fmt.Sprintf("%dm %02ds", m, s)
}
