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

//go:build linux

package daemon

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type linuxFocusMonitor struct{}

// NewFocusMonitor returns a zero-CGO Linux active window and idle monitor
// using Wayland/X11 CLI tools, DBus ScreenSaver idle queries, and /proc
// inspection fallbacks.
func NewFocusMonitor() FocusMonitor {
	return &linuxFocusMonitor{}
}

var (
	linuxDBusIdleRe = regexp.MustCompile(`uint32\s+(\d+)`)
	linuxWMClassRe  = regexp.MustCompile(`"([^"]+)"`)
	linuxXdotoolPID = regexp.MustCompile(`(\d+)`)
)

func (m *linuxFocusMonitor) Sample() (FocusSample, error) {
	now := time.Now().UTC()
	idle := linuxIdleSeconds()
	proc, title := linuxFrontWindow()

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

func linuxFrontWindow() (procName, windowTitle string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Wayland (swaymsg) check.
	if os.Getenv("SWAYSOCK") != "" {
		if out, err := exec.CommandContext(ctx, "swaymsg", "-t", "get_tree").Output(); err == nil {
			if p, t := parseFocusedSwayNode(string(out)); p != "" || t != "" {
				return p, t
			}
		}
	}

	// X11 via xdotool + /proc/<pid>/comm.
	if os.Getenv("DISPLAY") != "" {
		if winOut, err := exec.CommandContext(ctx, "xdotool", "getactivewindow").Output(); err == nil {
			winID := strings.TrimSpace(string(winOut))
			if winID != "" {
				if tOut, err := exec.CommandContext(ctx, "xdotool", "getwindowname", winID).Output(); err == nil {
					windowTitle = strings.TrimSpace(string(tOut))
				}
				if pOut, err := exec.CommandContext(ctx, "xdotool", "getwindowpid", winID).Output(); err == nil {
					if m := linuxXdotoolPID.FindStringSubmatch(string(pOut)); m != nil {
						if comm, err := os.ReadFile(filepath.Join("/proc", m[1], "comm")); err == nil {
							procName = strings.TrimSpace(string(comm))
						}
					}
				}
				if procName == "" {
					if cOut, err := exec.CommandContext(ctx, "xprop", "-id", winID, "WM_CLASS").Output(); err == nil {
						if matches := linuxWMClassRe.FindAllStringSubmatch(string(cOut), -1); len(matches) > 0 {
							procName = matches[len(matches)-1][1]
						}
					}
				}
				if procName != "" || windowTitle != "" {
					return procName, windowTitle
				}
			}
		}
	}

	// Headless / SSH / terminal fallback: inspect active /proc tty processes.
	if entries, err := os.ReadDir("/proc"); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			if _, err := strconv.Atoi(e.Name()); err != nil {
				continue
			}
			comm, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
			if err != nil {
				continue
			}
			name := strings.TrimSpace(string(comm))
			if ClassifyFocusTarget(name, "") == protocolFocusIDE() {
				return name, ""
			}
		}
	}
	return procName, windowTitle
}

func protocolFocusIDE() string {
	return "ide"
}

func parseFocusedSwayNode(treeJSON string) (procName, title string) {
	idx := strings.Index(treeJSON, `"focused": true`)
	if idx < 0 {
		idx = strings.Index(treeJSON, `"focused":true`)
	}
	if idx < 0 {
		return "", ""
	}
	start := idx - 600
	if start < 0 {
		start = 0
	}
	end := idx + 400
	if end > len(treeJSON) {
		end = len(treeJSON)
	}
	slice := treeJSON[start:end]
	if m := regexp.MustCompile(`"app_id"\s*:\s*"([^"]+)"`).FindStringSubmatch(slice); m != nil {
		procName = m[1]
	}
	if m := regexp.MustCompile(`"name"\s*:\s*"([^"]+)"`).FindStringSubmatch(slice); m != nil {
		title = m[1]
	}
	return procName, title
}

func linuxIdleSeconds() float64 {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// X11 xprintidle returns milliseconds directly.
	if os.Getenv("DISPLAY") != "" {
		if out, err := exec.CommandContext(ctx, "xprintidle").Output(); err == nil {
			if ms, err := strconv.ParseFloat(strings.TrimSpace(string(out)), 64); err == nil {
				return ms / 1000.0
			}
		}
	}

	// FreeDesktop DBus ScreenSaver idle query (GNOME / KDE / Wayland sessions).
	if out, err := exec.CommandContext(ctx, "dbus-send", "--print-reply",
		"--dest=org.freedesktop.ScreenSaver", "/org/freedesktop/ScreenSaver",
		"org.freedesktop.ScreenSaver.GetSessionIdleTime").Output(); err == nil {
		if m := linuxDBusIdleRe.FindSubmatch(out); m != nil {
			if ms, err := strconv.ParseFloat(string(m[1]), 64); err == nil {
				return ms / 1000.0
			}
		}
	}
	return 0
}
