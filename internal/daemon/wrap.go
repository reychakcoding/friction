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
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/hackclub/struggle-tracker/internal/protocol"
)

// WrapOptions configures RunWrappedCommand.
type WrapOptions struct {
	ProjectPath string
	DaemonURL   string
	Command     []string
	Stdin       io.Reader
	Stdout      io.Writer
	Stderr      io.Writer
	HTTPClient  *http.Client
}

// RunWrappedCommand executes Command transparently, preserving stdin/stdout/stderr
// and the exact exit code, then posts a terminal_cmd event (with hashed command
// digest handled server-side by the local daemon) to DaemonURL/api/v1/events.
// Network errors fail open silently so wrapped builds/tests are never blocked.
func RunWrappedCommand(opts WrapOptions) (int, error) {
	if len(opts.Command) == 0 {
		return 2, errors.New("daemon: wrap requires a command to execute")
	}

	projPath := opts.ProjectPath
	if projPath == "" {
		if cwd, err := os.Getwd(); err == nil {
			projPath = cwd
		}
	}
	stdin := opts.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout := opts.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	cmd := exec.Command(opts.Command[0], opts.Command[1:]...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	start := time.Now().UTC()
	runErr := cmd.Run()
	elapsed := time.Since(start).Seconds()

	exitCode := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return 127, runErr
		}
	}

	reportWrappedEvent(opts.DaemonURL, opts.HTTPClient, projPath, strings.Join(opts.Command, " "), exitCode, elapsed)
	return exitCode, nil
}

func reportWrappedEvent(daemonURL string, client *http.Client, projectPath, command string, exitCode int, durationSecs float64) {
	if daemonURL == "" {
		daemonURL = "http://" + DefaultListenAddr
	}
	endpoint := strings.TrimRight(daemonURL, "/") + "/api/v1/events"
	if client == nil {
		client = &http.Client{Timeout: 600 * time.Millisecond}
	}

	payload := map[string]any{
		"timestamp":        time.Now().UTC().Format(time.RFC3339Nano),
		"event_type":       protocol.EventTerminalCmd,
		"project_path":     projectPath,
		"command":          command,
		"exit_code":        exitCode,
		"input_entropy":    3,
		"duration_seconds": durationSecs,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		// Fail open silently when the daemon is offline.
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	_ = resp.Body.Close()
}
