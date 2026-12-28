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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hackclub/struggle-tracker/internal/protocol"
)

// Scoring multipliers.
const (
	MultiplierManual        = 1.0
	MultiplierOrchestration = 0.4
	MultiplierFiltered      = 0.0
)

const (
	// OrchestrationCapBuckets strictly caps consecutive 0.4x AI orchestration
	// windows at 2 minutes (48s effective) before decaying to 0.0x until
	// human interaction resumes.
	OrchestrationCapBuckets = 2

	// JigglerStreakThreshold is the number of prior consecutive jiggler-like
	// windows required before the current window is classified
	// filtered_jiggler ("> 3 consecutive minutes" => 3 prior + current).
	JigglerStreakThreshold = 3

	// DarkFlowStreakBuckets is the consecutive-window count at which
	// dark-flow detection (diff oscillation or identical failing-command
	// repeats) decays the multiplier to 0.0x.
	DarkFlowStreakBuckets = 5

	// OneShotMaxCycles and OneShotMaxActiveSecond bound a trivial one-shot
	// session: fewer than 3 iteration cycles AND under 5 minutes of total
	// active time.
	OneShotMaxCycles       = 3
	OneShotMaxActiveSecond = 5 * 60

	// UnfocusedAfkSeconds is the non-dev focus duration above which a window
	// with zero project edits/commands is filtered as idle/AFK.
	UnfocusedAfkSeconds = 30.0
)

var (
	saltMu       sync.RWMutex
	machineSaltV []byte
)

// SetMachineSalt installs the machine salt used to derive salted project IDs
// during scoring. The vault calls this on open; tests may call it directly.
func SetMachineSalt(salt []byte) {
	saltMu.Lock()
	defer saltMu.Unlock()
	machineSaltV = make([]byte, len(salt))
	copy(machineSaltV, salt)
}

func getMachineSalt() []byte {
	saltMu.RLock()
	defer saltMu.RUnlock()
	return machineSaltV
}

// ScoreWindow is the deterministic Productive Struggle scoring engine. It
// scores one 60-second UTC window from the raw events captured inside it
// plus the previously scored bucket history for the same project, and
// returns the ScoredBucket. It performs no I/O and is safe for concurrent
// use.
//
// Scoring policy (product contract, see AGENTS.md):
//
//   - 1.0x  human edits with input entropy in IDE/terminal, OR AI tool
//     calls/responses accompanied by human verification (multi-file reads,
//     diff inspection, or build/test runs â€” especially non-zero -> 0 exit
//     transitions).
//   - 0.4x  AI agent modifying files while the user is focused on a localhost
//     preview or documentation, capped at 2 consecutive minutes (48s
//     effective) before decaying to 0.0x until human interaction resumes.
//   - 0.0x  filtered: unfocused/AFK (>30s on non-dev apps with zero project
//     edits/commands), dark-flow loop decay (>=5 consecutive oscillating
//     diff states or identical failing-command repeats with no structural
//     progress), mouse-jiggler / fake-keystroke patterns (>3 minutes of
//     focus pings with zero activity and an unchanged diff hash), and
//     one-shot trivial sessions (<3 iteration cycles and <5 minutes active).
func ScoreWindow(bucketTS time.Time, events []protocol.RawEvent, history []protocol.ScoredBucket) protocol.ScoredBucket {
	bts := protocol.AlignBucket(bucketTS)
	ev := make([]protocol.RawEvent, len(events))
	copy(ev, events)
	sort.SliceStable(ev, func(i, j int) bool { return ev[i].Timestamp.Before(ev[j].Timestamp) })

	w := analyzeWindow(ev)

	// Cross-window dark-flow detection (needs history).
	oscillating := detectOscillation(history, w.diffDigest)
	looping := w.anyFail && w.loopSignature != "" && w.filesTouched == 0 &&
		trailingLoopStreak(history, w.loopSignature)+1 >= DarkFlowStreakBuckets

	// Jiggler-like windows additionally require the diff hash to never
	// change relative to the previous bucket.
	jigglerLike := w.isJigglerLike
	if jigglerLike && len(history) > 0 && history[len(history)-1].DiffHashDigest != w.diffDigest {
		jigglerLike = false
	}

	var flags []string
	category := protocol.CategoryFilteredIdle
	multiplier := MultiplierFiltered

	switch {
	case jigglerLike:
		flags = append(flags, protocol.TrustFocusPing)
		if trailingJigglerStreak(history) >= JigglerStreakThreshold {
			category = protocol.CategoryFilteredJiggler
		}
		// Below the threshold the window stays filtered_idle but keeps the
		// focus_ping flag so the streak can be resumed from ledger history.

	case oscillating || looping:
		if oscillating {
			flags = append(flags, protocol.TrustDiffOscillation)
		}
		if looping {
			flags = append(flags, protocol.TrustLoopRepeat)
		}
		category = protocol.CategoryFilteredDarkFlow

	case w.unfocusedAFK:
		flags = append(flags, protocol.TrustUnfocused)

	case w.humanActive || (w.aiCalls > 0 && w.humanVerified):
		multiplier = MultiplierManual
		if w.aiCalls > 0 && w.humanVerified {
			category = protocol.CategoryDebuggingVerification
		} else {
			category = protocol.CategoryManualCoding
		}

	case w.agentModifying && w.previewOrDocsFocus && !w.humanInput && !w.humanVerified:
		if rollingOrchestrationBuckets(history, 5) >= OrchestrationCapBuckets {
			flags = append(flags, protocol.TrustOrchestrationCapped)
		} else {
			multiplier = MultiplierOrchestration
			category = protocol.CategoryAIOrchestration
		}

	default:
		if w.aiCalls > 0 || w.agentModifying {
			flags = append(flags, protocol.TrustUnattendedAI)
		}
	}

	if w.anyFail {
		flags = append(flags, protocol.TrustFailExit)
	}

	cycles := countIterationCycles(ev)
	if cycles > 0 {
		flags = append(flags, fmt.Sprintf("%s%d", protocol.IterationCyclesFlagPrefix, cycles))
	}

	bucket := protocol.ScoredBucket{
		BucketTS:            bts,
		ProjectID:           w.projectID,
		ProjectName:         w.projectName,
		Multiplier:          multiplier,
		Category:            category,
		EditCount:           w.humanEdits,
		FilesTouched:        w.filesTouched,
		AICalls:             w.aiCalls,
		CmdRuns:             w.cmdRuns,
		ExitCodeTransitions: w.exitTransitions,
		DiffHashDigest:      w.diffDigest,
		IsOneshotFlagged:    false,
		TrustFlags:          flags,
		LoopSignature:       w.loopSignature,
	}

	// One-shot trivial session flagging. Session state is derived from the
	// bucket history plus the current window. Only windows that earned full
	// credit (1.0x manual/debugging) are downgraded: 0.4x and 0.0x windows
	// are already discounted or filtered, and flagging them would erase the
	// orchestration record.
	sessionCycles := cycles
	activeSeconds := 0
	hasAISession := w.aiCalls > 0
	strongVerification := w.humanVerified || w.anyPass || w.exitTransitions > 0 || w.filesTouched >= 2
	for _, h := range history {
		if h.AICalls > 0 {
			hasAISession = true
		}
		if h.EffectiveSeconds > 0 {
			activeSeconds += 60
		}
		sessionCycles += parseCyclesFlag(h.TrustFlags)
		if h.ExitCodeTransitions > 0 || h.FilesTouched >= 2 || h.Category == protocol.CategoryDebuggingVerification {
			strongVerification = true
		}
	}
	if multiplier > 0 {
		activeSeconds += 60
	}

	if (category == protocol.CategoryManualCoding || category == protocol.CategoryDebuggingVerification) &&
		hasAISession && sessionCycles < OneShotMaxCycles &&
		activeSeconds < OneShotMaxActiveSecond && !strongVerification {
		category = protocol.CategoryFilteredOneshot
		multiplier = MultiplierFiltered
		bucket.IsOneshotFlagged = true
	}

	bucket.Category = category
	bucket.Multiplier = multiplier
	bucket.EffectiveSeconds = round2(multiplier * 60)
	if bucket.EffectiveSeconds > 60 {
		bucket.EffectiveSeconds = 60
	}
	return bucket
}

// windowMetrics holds every statistic derived from one window's events.
type windowMetrics struct {
	projectID     string
	projectName   string
	humanEdits    int
	agentEdits    int
	aiCalls       int
	cmdRuns       int
	filesTouched  int
	exitTransitions int
	anyFail       bool
	anyPass       bool
	humanAnyPass  bool
	diffDigest    string
	loopSignature string

	humanInputEntropy  int
	humanReads         int
	humanCmds          int
	humanVerified      bool
	humanActive        bool
	humanInput         bool
	agentModifying     bool
	previewOrDocsFocus bool

	unfocusedSeconds float64
	unfocusedAFK     bool
	isJigglerLike    bool
}

// analyzeWindow derives per-window statistics from chronologically ordered
// events.
func analyzeWindow(ev []protocol.RawEvent) windowMetrics {
	var m windowMetrics

	// Project attribution: the daemon scopes each window to a single
	// project; the first event's resolved project path wins.
	if len(ev) > 0 && ev[0].ProjectPath != "" {
		m.projectID = ComputeProjectID(getMachineSalt(), ev[0].ProjectPath)
		m.projectName = baseName(ev[0].ProjectPath)
	}

	fileSet := map[string]struct{}{}
	readSet := map[string]struct{}{}
	diffSet := map[string]struct{}{}
	focusSet := map[string]struct{}{}
	var cmdParts []string
	harnessToolCalls := 0
	hasFocusChange := false

	prevExit := protocol.ExitCodeNone
	for _, e := range ev {
		switch e.EventType {
		case protocol.EventFileEdit:
			if e.HarnessName == "" && e.FocusTarget != protocol.FocusSyntheticPing {
				m.humanEdits++
			} else {
				m.agentEdits++
			}
			if e.FilePath != "" {
				fileSet[e.FilePath] = struct{}{}
			}
		case protocol.EventFileRead:
			if e.HarnessName == "" && e.FocusTarget != protocol.FocusSyntheticPing {
				m.humanReads++
			}
			if e.FilePath != "" {
				fileSet[e.FilePath] = struct{}{}
				readSet[e.FilePath] = struct{}{}
			}
		case protocol.EventAIPrompt, protocol.EventAIToolCall, protocol.EventAIResponse:
			m.aiCalls++
			if e.EventType == protocol.EventAIToolCall && e.HarnessName != "" {
				harnessToolCalls++
			}
		case protocol.EventTerminalCmd:
			m.cmdRuns++
			if e.HarnessName == "" && e.FocusTarget != protocol.FocusSyntheticPing {
				m.humanCmds++
			}
			cmdParts = append(cmdParts, e.CommandDigest+":"+strconv.Itoa(e.ExitCode))
			if e.ExitCode != protocol.ExitCodeNone {
				if e.ExitCode != 0 {
					m.anyFail = true
				} else {
					m.anyPass = true
					if e.HarnessName == "" && e.FocusTarget != protocol.FocusSyntheticPing {
						m.humanAnyPass = true
					}
				}
				if prevExit != protocol.ExitCodeNone && prevExit != 0 && e.ExitCode == 0 {
					m.exitTransitions++
				}
				prevExit = e.ExitCode
			}
		case protocol.EventFocusChange:
			hasFocusChange = true
			focusSet[e.FocusTarget] = struct{}{}
			if !protocol.IsDevFocusTarget(e.FocusTarget) {
				m.unfocusedSeconds += e.DurationSeconds
			}
		case protocol.EventBrowserPreview:
			focusSet[protocol.FocusBrowserPreview] = struct{}{}
		case protocol.EventGitCommit:
			// Commits are captured for the audit bundle; they do not
			// themselves constitute scoring activity.
		}
		if e.HarnessName == "" && e.FocusTarget != protocol.FocusSyntheticPing {
			m.humanInputEntropy += e.InputEntropy
		}
		if e.DiffHash != "" {
			diffSet[e.DiffHash] = struct{}{}
		}
	}

	m.filesTouched = len(fileSet)
	m.humanInput = m.humanInputEntropy > 0 || m.humanEdits > 0 || m.humanCmds > 0 || m.humanReads > 0
	m.humanActive = m.humanInputEntropy > 0 && (m.humanEdits > 0 || m.humanCmds > 0)
	m.agentModifying = m.agentEdits > 0 || harnessToolCalls > 0

	// Human verification: requires real human inspection/verification
	// (multi-file human reads, human diff inspection, or human build/test
	// command runs) rather than counting agent-written diffs.
	humanDiffInspect := m.humanReads > 0 && m.humanEdits > 0
	m.humanVerified = m.humanReads >= 2 ||
		m.exitTransitions > 0 ||
		(m.humanCmds > 0 && m.humanAnyPass) ||
		humanDiffInspect

	// Preview/docs focus: localhost browser preview or documentation.
	_, inPreview := focusSet[protocol.FocusBrowserPreview]
	_, inDocs := focusSet[protocol.FocusDocs]
	m.previewOrDocsFocus = inPreview || inDocs

	// Unfocused/AFK: >30s on non-dev applications with zero project
	// edits/commands.
	m.unfocusedAFK = m.unfocusedSeconds > UnfocusedAfkSeconds && m.humanEdits == 0 && m.humanCmds == 0

	// Jiggler-like: focus_change pings with zero project activity, zero human
	// reads, and zero human input entropy (so reading docs/PRs never triggers
	// false positives).
	m.isJigglerLike = hasFocusChange && m.humanEdits == 0 && m.agentEdits == 0 &&
		m.cmdRuns == 0 && m.aiCalls == 0 && m.humanReads == 0 && m.humanInputEntropy == 0

	// Diff digest: sorted, distinct diff hashes (anonymized digests only).
	if len(diffSet) > 0 {
		sorted := make([]string, 0, len(diffSet))
		for d := range diffSet {
			sorted = append(sorted, d)
		}
		sort.Strings(sorted)
		m.diffDigest = strings.Join(sorted, ",")
	}

	// Loop signature: anonymized digest of (command digests + exit codes)
	// for consecutive-window loop detection.
	if m.cmdRuns > 0 {
		sum := sha256.Sum256([]byte(strings.Join(cmdParts, "|")))
		m.loopSignature = "cmd:" + hex.EncodeToString(sum[:])
	}

	return m
}

// countIterationCycles counts prompt -> inspect -> refine iteration cycles
// within one window's events (chronological order). A cycle is an ai_prompt
// followed by an inspection (file_read or terminal_cmd) followed by a
// refinement (file_edit or ai_tool_call).
func countIterationCycles(ev []protocol.RawEvent) int {
	const (
		stagePrompt = iota
		stageInspect
		stageRefine
	)
	stage := stagePrompt
	cycles := 0
	for _, e := range ev {
		switch stage {
		case stagePrompt:
			if e.EventType == protocol.EventAIPrompt {
				stage = stageInspect
			}
		case stageInspect:
			if e.EventType == protocol.EventFileRead || e.EventType == protocol.EventTerminalCmd {
				stage = stageRefine
			}
		case stageRefine:
			if e.EventType == protocol.EventFileEdit || e.EventType == protocol.EventAIToolCall {
				cycles++
				stage = stagePrompt
			}
		}
	}
	return cycles
}

func parseCyclesFlag(flags []string) int {
	total := 0
	for _, f := range flags {
		if strings.HasPrefix(f, protocol.IterationCyclesFlagPrefix) {
			if n, err := strconv.Atoi(strings.TrimPrefix(f, protocol.IterationCyclesFlagPrefix)); err == nil {
				total += n
			}
		}
	}
	return total
}

// trailingJigglerStreak counts consecutive history buckets that were marked
// as jiggler-like (focus_ping flag, zero activity).
func trailingJigglerStreak(history []protocol.ScoredBucket) int {
	streak := 0
	for i := len(history) - 1; i >= 0; i-- {
		h := history[i]
		if h.EditCount != 0 || h.CmdRuns != 0 || h.AICalls != 0 {
			break
		}
		if !containsString(h.TrustFlags, protocol.TrustFocusPing) {
			break
		}
		streak++
	}
	return streak
}

// rollingOrchestrationBuckets counts 0.4x AI orchestration buckets within
// the trailing windowSize buckets so the 2-minute preview cap applies across
// a rolling 5-minute window.
func rollingOrchestrationBuckets(history []protocol.ScoredBucket, windowSize int) int {
	start := len(history) - windowSize
	if start < 0 {
		start = 0
	}
	count := 0
	for i := start; i < len(history); i++ {
		if history[i].Category == protocol.CategoryAIOrchestration && history[i].Multiplier == MultiplierOrchestration {
			count++
		}
	}
	return count
}

// trailingLoopStreak counts consecutive history buckets sharing the given
// loop signature with zero files touched (no structural progress).
func trailingLoopStreak(history []protocol.ScoredBucket, sig string) int {
	streak := 0
	for i := len(history) - 1; i >= 0; i-- {
		h := history[i]
		if h.LoopSignature != sig || h.FilesTouched != 0 {
			break
		}
		streak++
	}
	return streak
}

// detectOscillation reports whether the trailing sequence of non-empty diff
// digests (history + current) forms an alternating run of two distinct
// states spanning at least DarkFlowStreakBuckets buckets (A -> B -> A -> B).
// Empty-digest windows do not reset the oscillation counter.
func detectOscillation(history []protocol.ScoredBucket, currentDigest string) bool {
	var seq []string
	for i := len(history) - 1; i >= 0; i-- {
		if history[i].DiffHashDigest == "" {
			continue
		}
		seq = append(seq, history[i].DiffHashDigest)
	}
	// seq is newest-first; reverse it back to chronological order.
	for l, r := 0, len(seq)-1; l < r; l, r = l+1, r-1 {
		seq[l], seq[r] = seq[r], seq[l]
	}
	if currentDigest != "" {
		seq = append(seq, currentDigest)
	}
	if len(seq) < DarkFlowStreakBuckets {
		return false
	}
	a, b := seq[len(seq)-1], seq[len(seq)-2]
	if a == b {
		return false
	}
	run := 2
	for i := len(seq) - 3; i >= 0; i-- {
		want := b
		if (len(seq)-1-i)%2 == 0 {
			want = a
		}
		if seq[i] != want {
			break
		}
		run++
	}
	return run >= DarkFlowStreakBuckets
}

func containsString(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// baseName returns the final element of a path with either separator style.
func baseName(p string) string {
	cleaned := strings.TrimRight(p, `/\`)
	if idx := strings.LastIndexAny(cleaned, `/\`); idx >= 0 {
		return cleaned[idx+1:]
	}
	if cleaned == "" {
		return p
	}
	return cleaned
}

func round2(f float64) float64 {
	return math.Round(f*100) / 100
}


