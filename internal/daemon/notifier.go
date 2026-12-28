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
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/hackclub/struggle-tracker/internal/protocol"
)

const (
	// NudgeCooldown rate-limits native OS flow nudges to at most once every 30 minutes.
	NudgeCooldown = 30 * time.Minute

	// IdleRecapMinActiveSeconds requires >= 20 minutes of active productive
	// struggle in the session before firing an idle recap notification.
	IdleRecapMinActiveSeconds = 20 * 60

	// IdleRecapMinConsecutiveIdle requires > 5 consecutive minutes of
	// filtered_idle before firing an idle recap notification (i.e. 6 buckets).
	IdleRecapMinConsecutiveIdle = 5
)

// Notification is a non-blocking OS nudge message.
type Notification struct {
	Title string
	Body  string
	Kind  string // "idle_recap" or "dark_flow"
}

// NotifyFunc delivers a notification natively (or records it in unit tests).
type NotifyFunc func(n Notification) error

// Notifier tracks session productive-struggle momentum and fires optional,
// non-blocking, rate-limited OS notifications for idle recaps and dark-flow loops.
type Notifier struct {
	enabled  bool
	cooldown time.Duration
	send     NotifyFunc
	async    bool

	mu                  sync.Mutex
	activeSeconds       float64
	consecutiveIdleMins int
	idleRecapSent       bool
	lastSentAt          time.Time
}

// NewNotifier creates a flow-nudge Notifier. When enabled is false, Observe is
// a zero-overhead no-op. Native OS delivery runs asynchronously so tracking
// never blocks and no persistent GUI process is held in memory.
func NewNotifier(enabled bool, send NotifyFunc) *Notifier {
	async := false
	if send == nil {
		send = sendNativeNotification
		async = true
	}
	return &Notifier{
		enabled:  enabled,
		cooldown: NudgeCooldown,
		send:     send,
		async:    async,
	}
}

// Observe inspects a freshly scored 60-second bucket and optionally emits a
// rate-limited flow nudge. Returns true if a notification was dispatched.
func (n *Notifier) Observe(b protocol.ScoredBucket, now time.Time) bool {
	if n == nil || !n.enabled {
		return false
	}
	now = now.UTC()

	n.mu.Lock()
	defer n.mu.Unlock()

	if b.EffectiveSeconds > 0 {
		n.activeSeconds += b.EffectiveSeconds
		n.consecutiveIdleMins = 0
		n.idleRecapSent = false
	} else if b.Category == protocol.CategoryFilteredIdle {
		n.consecutiveIdleMins++
	} else {
		// Non-idle filtered bucket (e.g. dark_flow / jiggler / oneshot) resets idle streak.
		n.consecutiveIdleMins = 0
	}

	canSend := n.lastSentAt.IsZero() || now.Sub(n.lastSentAt) >= n.cooldown
	if !canSend {
		return false
	}

	var note *Notification
	switch {
	case b.Category == protocol.CategoryFilteredDarkFlow:
		note = &Notification{
			Kind:  "dark_flow",
			Title: "Struggle Tracker — Pause & Inspect",
			Body:  "Looks like you've been stuck in a repeating loop for 5+ min. Try stepping back, reading the diff, or checking related files.",
		}
	case n.activeSeconds >= IdleRecapMinActiveSeconds && n.consecutiveIdleMins > IdleRecapMinConsecutiveIdle && !n.idleRecapSent:
		mins := int(n.activeSeconds / 60.0)
		note = &Notification{
			Kind:  "idle_recap",
			Title: "Struggle Tracker — Session Recap",
			Body:  fmt.Sprintf("Nice focus! You logged %d min of productive struggle before stepping away. Tracking resumes automatically when you return.", mins),
		}
		n.idleRecapSent = true
	}

	if note == nil {
		return false
	}
	n.lastSentAt = now

	if n.async {
		msg := *note
		go func() {
			_ = n.send(msg)
		}()
	} else {
		_ = n.send(*note)
	}
	return true
}

// sendNativeNotification fires a one-shot, non-blocking native OS toast using
// standard platform utilities (zero CGO, 0 MB persistent GUI RAM).
func sendNativeNotification(note Notification) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	switch runtime.GOOS {
	case "windows":
		title := escapePowerShellSingleQuoted(note.Title)
		body := escapePowerShellSingleQuoted(note.Body)
		script := fmt.Sprintf(
			`$t='%s';$b='%s';`+
				`try{[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]|Out-Null;`+
				`$x=[Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02);`+
				`$tx=$x.GetElementsByTagName('text');$tx.Item(0).AppendChild($x.CreateTextNode($t))|Out-Null;$tx.Item(1).AppendChild($x.CreateTextNode($b))|Out-Null;`+
				`[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Struggle Tracker').Show([Windows.UI.Notifications.ToastNotification]::new($x))}`+
				`catch{Add-Type -AssemblyName System.Windows.Forms;$ni=New-Object System.Windows.Forms.NotifyIcon;$ni.Icon=[System.Drawing.SystemIcons]::Information;$ni.Visible=$true;$ni.ShowBalloonTip(4000,$t,$b,[System.Windows.Forms.ToolTipIcon]::Info);Start-Sleep -Milliseconds 4200;$ni.Dispose()}`,
			title, body,
		)
		return exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script).Run()

	case "darwin":
		title := escapeAppleScript(note.Title)
		body := escapeAppleScript(note.Body)
		script := fmt.Sprintf(`display notification "%s" with title "%s"`, body, title)
		return exec.CommandContext(ctx, "osascript", "-e", script).Run()

	case "linux":
		return exec.CommandContext(ctx, "notify-send", note.Title, note.Body).Run()

	default:
		return nil
	}
}

func escapePowerShellSingleQuoted(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}

func escapeAppleScript(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `"`, `\"`)
}
