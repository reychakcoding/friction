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
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hackclub/struggle-tracker/internal/protocol"
)

func shellEchoCommand(msg string, exitCode int) []string {
	if runtime.GOOS == "windows" {
		if exitCode == 0 {
			return []string{"cmd", "/c", "echo " + msg}
		}
		return []string{"cmd", "/c", "echo " + msg + " && exit /b " + string(rune('0'+exitCode))}
	}
	if exitCode == 0 {
		return []string{"sh", "-c", "printf '%s\\n' '" + msg + "'"}
	}
	return []string{"sh", "-c", "printf '%s\\n' '" + msg + "'; exit " + string(rune('0'+exitCode))}
}

func TestRunWrappedCommand_PreservesOutputExitCodeAndReportsToDaemon(t *testing.T) {
	v := openTestVault(t)
	engine := NewEngine(v, nil, nil)
	srv := NewLocalServer(engine, "127.0.0.1:0", "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Failing command (exit code 1)
	var out1 bytes.Buffer
	code1, err := RunWrappedCommand(WrapOptions{
		ProjectPath: repo,
		DaemonURL:   ts.URL,
		Command:     shellEchoCommand("build_failed", 1),
		Stdout:      &out1,
		Stderr:      &out1,
	})
	if err != nil {
		t.Fatalf("unexpected error for exit 1: %v", err)
	}
	if code1 != 1 {
		t.Fatalf("expected exit code 1, got %d", code1)
	}
	if !strings.Contains(out1.String(), "build_failed") {
		t.Fatalf("stdout missing expected output: %q", out1.String())
	}

	// 2. Passing command (exit code 0)
	var out2 bytes.Buffer
	code2, err := RunWrappedCommand(WrapOptions{
		ProjectPath: repo,
		DaemonURL:   ts.URL,
		Command:     shellEchoCommand("build_ok", 0),
		Stdout:      &out2,
		Stderr:      &out2,
	})
	if err != nil {
		t.Fatalf("unexpected error for exit 0: %v", err)
	}
	if code2 != 0 {
		t.Fatalf("expected exit code 0, got %d", code2)
	}

	// Verify both terminal_cmd events were captured and produce a 1->0 exit transition.
	flushed, err := engine.FlushCompletedBuckets(time.Now().UTC().Add(2*time.Minute), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(flushed) != 1 {
		t.Fatalf("expected 1 flushed bucket, got %d", len(flushed))
	}
	if flushed[0].CmdRuns != 2 || flushed[0].ExitCodeTransitions != 1 {
		t.Fatalf("expected 2 cmd_runs and 1 exit transition, got %+v", flushed[0])
	}
	if flushed[0].Multiplier != 1.0 {
		t.Fatalf("expected 1.0x multiplier, got %v (%s)", flushed[0].Multiplier, flushed[0].Category)
	}
}

func TestRunWrappedCommand_FailsOpenWhenDaemonOffline(t *testing.T) {
	var out bytes.Buffer
	code, err := RunWrappedCommand(WrapOptions{
		ProjectPath: t.TempDir(),
		DaemonURL:   "http://127.0.0.1:1",
		Command:     shellEchoCommand("offline_ok", 0),
		Stdout:      &out,
		Stderr:      &out,
	})
	if err != nil || code != 0 {
		t.Fatalf("expected fail-open exit 0/nil, got code=%d err=%v", code, err)
	}
	if !strings.Contains(out.String(), "offline_ok") {
		t.Fatalf("expected stdout preserved while offline, got %q", out.String())
	}
}

func TestRunWrappedCommand_EmptyCommandError(t *testing.T) {
	code, err := RunWrappedCommand(WrapOptions{})
	if err == nil || code != 2 {
		t.Fatalf("expected error/2 on empty command, got %d/%v", code, err)
	}
}

// Keep protocol referenced cleanly for future assertions.
var _ = protocol.EventTerminalCmd
