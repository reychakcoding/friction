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
	"strings"
	"time"

	"github.com/hackclub/struggle-tracker/internal/protocol"
)

// FocusSample represents one anonymized foreground-window observation.
// Raw window titles and URLs are classified locally and discarded before
// leaving the OS monitor layer.
type FocusSample struct {
	Timestamp   time.Time
	FocusTarget string
	IdleSeconds float64
}

// FocusMonitor samples the currently focused application class and OS idle
// duration without capturing keystroke contents, window titles, or URLs.
type FocusMonitor interface {
	Sample() (FocusSample, error)
}

var ideProcessHints = []string{
	"code", "cursor", "windsurf", "antigravity", "vscodium",
	"goland", "intellij", "idea64", "pycharm", "webstorm", "clion",
	"rider", "rubymine", "phpstorm", "datagrip", "fleet",
	"zed", "neovim", "nvim", "gvim", "emacs", "sublime_text",
	"xcode", "android studio", "studio64", "devenv", "helix", "hx",
	"kate", "geany", "eclipse",
}

var terminalProcessHints = []string{
	"windowsterminal", "wt", "powershell", "pwsh", "cmd", "conhost",
	"alacritty", "kitty", "wezterm", "iterm", "terminal", "hyper",
	"gnome-terminal", "konsole", "xfce4-terminal", "tilix", "terminator",
	"foot", "ghostty", "mintty", "bash", "zsh", "fish", "tmux", "warp",
}

var browserProcessHints = []string{
	"chrome", "chromium", "firefox", "msedge", "edge", "brave",
	"safari", "opera", "vivaldi", "arc", "zen", "librewolf", "waterfox",
}

var docProcessHints = []string{
	"acrobat", "acrord32", "sumatrapdf", "foxit", "okular", "evince",
	"preview", "obsidian", "logseq", "notion", "zeal", "dash", "devdocs",
}

var localPreviewTitleHints = []string{
	"localhost", "127.0.0.1", "[::1]", "0.0.0.0:", ".local:",
	"vite", "next.js", "storybook", "swagger", "grafana", "devtools",
}

var docTitleHints = []string{
	"documentation", "docs", "pkg.go.dev", "mdn", "developer mozilla",
	"stack overflow", "github", "gitlab", "rfc ", "api reference",
	"man page", "manual", "go doc", "rustdoc", "godoc", "learn.",
	"hack club", "architecture", "specification", "readme",
}

// ClassifyFocusTarget maps an OS process name and transient window title to a
// privacy-safe protocol focus target class. The title is inspected only in
// memory and never stored or transmitted.
func ClassifyFocusTarget(processName, windowTitle string) string {
	proc := strings.ToLower(strings.TrimSuffix(baseName(processName), ".exe"))
	title := strings.ToLower(windowTitle)

	if containsAny(proc, ideProcessHints) {
		return protocol.FocusIDE
	}
	if containsAny(proc, terminalProcessHints) {
		return protocol.FocusTerminal
	}
	if containsAny(proc, docProcessHints) {
		return protocol.FocusDocs
	}
	if containsAny(proc, browserProcessHints) {
		if containsAny(title, localPreviewTitleHints) {
			return protocol.FocusBrowserPreview
		}
		if containsAny(title, docTitleHints) {
			return protocol.FocusDocs
		}
		return "browser_non_dev"
	}
	if proc == "" {
		return "unknown"
	}
	return "non_dev"
}

func containsAny(s string, needles []string) bool {
	if s == "" {
		return false
	}
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}
