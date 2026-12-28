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

//go:build darwin

package daemon

import (
	"bytes"
	"context"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type darwinFocusMonitor struct{}

// NewFocusMonitor returns a zero-CGO macOS active window and idle monitor
// using lsappinfo/osascript and ioreg.
func NewFocusMonitor() FocusMonitor {
	return &darwinFocusMonitor{}
}

var (
	darwinIdleRe  = regexp.MustCompile(`"HIDIdleTime"\s*=\s*(\d+)`)
	darwinLSAppRe = regexp.MustCompile(`"name"="([^"]+)"`)
)

func (m *darwinFocusMonitor) Sample() (FocusSample, error) {
	now := time.Now().UTC()
	idle := darwinIdleSeconds()
	proc, title := darwinFrontApp()

	target := ClassifyFocusTarget(proc, title)
	if idle >= 60 {
		target = "afk_idle"
	}
	return FocusSample{
		Timestamp:   now,
		FocusTarget: target,
		IdleSeconds: idle,
	}, nil
}

func darwinFrontApp() (procName, windowTitle string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Fast primary path via lsappinfo (no Automation permission prompt for app name).
	if out, err := exec.CommandContext(ctx, "lsappinfo", "front").Output(); err == nil {
		asn := strings.TrimSpace(string(out))
		if asn != "" {
			if info, err := exec.CommandContext(ctx, "lsappinfo", "info", "-only", "name", asn).Output(); err == nil {
				if m := darwinLSAppRe.FindSubmatch(info); m != nil {
					procName = string(m[1])
				}
			}
		}
	}

	// Optional window title lookup via osascript (gracefully ignored if denied).
	script := `tell application "System Events"
		set frontApp to first application process whose frontmost is true
		set appName to name of frontApp
		set winTitle to ""
		try
			set winTitle to name of front window of frontApp
		end try
		return appName & tab & winTitle
	end tell`
	if out, err := exec.CommandContext(ctx, "osascript", "-e", script).Output(); err == nil {
		parts := strings.SplitN(strings.TrimSpace(string(out)), "\t", 2)
		if len(parts) >= 1 && parts[0] != "" {
			procName = parts[0]
		}
		if len(parts) == 2 {
			windowTitle = parts[1]
		}
	}
	return procName, windowTitle
}

func darwinIdleSeconds() float64 {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	out, err := exec.CommandContext(ctx, "ioreg", "-c", "IOHIDSystem").Output()
	if err != nil {
		return 0
	}
	if m := darwinIdleRe.FindSubmatch(bytes.TrimSpace(out)); m != nil {
		if ns, err := strconv.ParseFloat(string(m[1]), 64); err == nil {
			return ns / 1e9
		}
	}
	return 0
}
