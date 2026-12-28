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
	"testing"
	"time"

	"github.com/hackclub/struggle-tracker/internal/protocol"
)

func TestNotifier_IdleRecapThresholdAndCooldown(t *testing.T) {
	var sent []Notification
	n := NewNotifier(true, func(note Notification) error {
		sent = append(sent, note)
		return nil
	})
	t0 := baseTestTime()

	// Log 20 minutes of active productive struggle.
	for i := 0; i < 20; i++ {
		ts := t0.Add(time.Duration(i) * time.Minute)
		b := protocol.ScoredBucket{
			BucketTS:         ts,
			EffectiveSeconds: 60,
			Multiplier:       1.0,
			Category:         protocol.CategoryManualCoding,
		}
		if n.Observe(b, ts) {
			t.Fatalf("unexpected nudge during active minute %d", i)
		}
	}

	// First 5 idle minutes must NOT trigger (requires > 5 min).
	for i := 0; i < 5; i++ {
		ts := t0.Add(time.Duration(20+i) * time.Minute)
		b := protocol.ScoredBucket{
			BucketTS:         ts,
			EffectiveSeconds: 0,
			Multiplier:       0.0,
			Category:         protocol.CategoryFilteredIdle,
		}
		if n.Observe(b, ts) {
			t.Fatalf("unexpected idle recap at idle minute %d (want > 5)", i+1)
		}
	}

	// 6th idle minute MUST trigger idle recap summarizing 20 min.
	tsFire := t0.Add(25 * time.Minute)
	if !n.Observe(protocol.ScoredBucket{BucketTS: tsFire, Category: protocol.CategoryFilteredIdle}, tsFire) {
		t.Fatal("expected idle recap notification after 20m active + 6m idle")
	}
	if len(sent) != 1 || sent[0].Kind != "idle_recap" || !strings.Contains(sent[0].Body, "20 min") {
		t.Fatalf("unexpected notification payload: %+v", sent)
	}

	// Rate-limiting: dark flow 5 minutes later must be suppressed by 30m cooldown.
	if n.Observe(protocol.ScoredBucket{BucketTS: tsFire.Add(5 * time.Minute), Category: protocol.CategoryFilteredDarkFlow}, tsFire.Add(5*time.Minute)) {
		t.Fatal("expected cooldown to suppress notification within 30 minutes")
	}
	if len(sent) != 1 {
		t.Fatalf("expected 1 total notification, got %d", len(sent))
	}

	// After 30m cooldown expires, dark flow nudge fires.
	tsLater := tsFire.Add(NudgeCooldown)
	if !n.Observe(protocol.ScoredBucket{BucketTS: tsLater, Category: protocol.CategoryFilteredDarkFlow}, tsLater) {
		t.Fatal("expected dark_flow nudge after 30m cooldown")
	}
	if len(sent) != 2 || sent[1].Kind != "dark_flow" {
		t.Fatalf("unexpected second notification: %+v", sent)
	}
}

func TestNotifier_DisabledIsNoOp(t *testing.T) {
	called := false
	n := NewNotifier(false, func(Notification) error {
		called = true
		return nil
	})
	t0 := baseTestTime()
	if n.Observe(protocol.ScoredBucket{BucketTS: t0, Category: protocol.CategoryFilteredDarkFlow}, t0) {
		t.Fatal("disabled notifier must never fire")
	}
	if called {
		t.Fatal("disabled notifier invoked sender")
	}
}

func TestNotifier_IdleRecapSkippedBelow20ActiveMinutes(t *testing.T) {
	var sent []Notification
	n := NewNotifier(true, func(note Notification) error {
		sent = append(sent, note)
		return nil
	})
	t0 := baseTestTime()

	// Only 10 active minutes.
	for i := 0; i < 10; i++ {
		ts := t0.Add(time.Duration(i) * time.Minute)
		n.Observe(protocol.ScoredBucket{BucketTS: ts, EffectiveSeconds: 60, Category: protocol.CategoryManualCoding}, ts)
	}
	// Followed by 10 idle minutes — must stay silent.
	for i := 0; i < 10; i++ {
		ts := t0.Add(time.Duration(10+i) * time.Minute)
		if n.Observe(protocol.ScoredBucket{BucketTS: ts, Category: protocol.CategoryFilteredIdle}, ts) {
			t.Fatalf("did not expect idle recap with only 10 active minutes")
		}
	}
}
