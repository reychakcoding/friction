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
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hackclub/struggle-tracker/internal/protocol"
)

func baseTestTime() time.Time {
	return time.Date(2026, 12, 27, 18, 0, 0, 0, time.UTC)
}

func TestScoreWindow_HumanAIExitCodeTransitionFlow(t *testing.T) {
	SetMachineSalt([]byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"))
	t0 := baseTestTime()
	repo := filepath.Join(t.TempDir(), "my-app")

	events := []protocol.RawEvent{
		{
			Timestamp:    t0.Add(2 * time.Second),
			EventType:    protocol.EventAIPrompt,
			ProjectPath:  repo,
			HarnessName:  "claude-code",
			ModelName:    "claude-sonnet",
			PromptLength: 140,
			ExitCode:     protocol.ExitCodeNone,
		},
		{
			Timestamp:   t0.Add(8 * time.Second),
			EventType:   protocol.EventAIToolCall,
			ProjectPath: repo,
			FilePath:    "main.go",
			DiffHash:    "sha256:diff1",
			HarnessName: "claude-code",
			ExitCode:    protocol.ExitCodeNone,
		},
		{
			Timestamp:   t0.Add(15 * time.Second),
			EventType:   protocol.EventFileRead,
			ProjectPath: repo,
			FilePath:    "main.go",
			ExitCode:    protocol.ExitCodeNone,
		},
		{
			Timestamp:   t0.Add(20 * time.Second),
			EventType:   protocol.EventFileRead,
			ProjectPath: repo,
			FilePath:    "main_test.go",
			ExitCode:    protocol.ExitCodeNone,
		},
		{
			Timestamp:     t0.Add(28 * time.Second),
			EventType:     protocol.EventTerminalCmd,
			ProjectPath:   repo,
			CommandDigest: "cmd:gotest",
			ExitCode:      1,
			InputEntropy:  5,
		},
		{
			Timestamp:    t0.Add(38 * time.Second),
			EventType:    protocol.EventFileEdit,
			ProjectPath:  repo,
			FilePath:     "main.go",
			DiffHash:     "sha256:diff2",
			InputEntropy: 18,
			ExitCode:     protocol.ExitCodeNone,
		},
		{
			Timestamp:     t0.Add(50 * time.Second),
			EventType:     protocol.EventTerminalCmd,
			ProjectPath:   repo,
			CommandDigest: "cmd:gotest",
			ExitCode:      0,
			InputEntropy:  3,
		},
	}

	b := ScoreWindow(t0, events, nil)
	if b.Multiplier != 1.0 || b.EffectiveSeconds != 60.0 {
		t.Fatalf("expected 1.0x / 60s, got multiplier=%v effective=%v category=%s", b.Multiplier, b.EffectiveSeconds, b.Category)
	}
	if b.Category != protocol.CategoryDebuggingVerification {
		t.Fatalf("expected category %s, got %s", protocol.CategoryDebuggingVerification, b.Category)
	}
	if b.ExitCodeTransitions != 1 {
		t.Fatalf("expected 1 exit code transition, got %d", b.ExitCodeTransitions)
	}
	if b.IsOneshotFlagged {
		t.Fatalf("did not expect verified 1->0 flow to be flagged as oneshot")
	}
	if b.ProjectName != "my-app" {
		t.Fatalf("expected project_name my-app, got %q", b.ProjectName)
	}
}

func TestScoreWindow_AILocalhostPreviewCapThenZero(t *testing.T) {
	SetMachineSalt([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
	t0 := baseTestTime()
	repo := filepath.Join(t.TempDir(), "web-app")

	makePreviewEvents := func(ts time.Time, diff string) []protocol.RawEvent {
		return []protocol.RawEvent{
			{
				Timestamp:   ts.Add(5 * time.Second),
				EventType:   protocol.EventAIToolCall,
				ProjectPath: repo,
				FilePath:    "index.html",
				DiffHash:    diff,
				HarnessName: "opencode",
				ExitCode:    protocol.ExitCodeNone,
			},
			{
				Timestamp:       ts.Add(10 * time.Second),
				EventType:       protocol.EventBrowserPreview,
				ProjectPath:     repo,
				FocusTarget:     protocol.FocusBrowserPreview,
				DurationSeconds: 50,
				ExitCode:        protocol.ExitCodeNone,
			},
		}
	}

	var history []protocol.ScoredBucket
	// Minute 0 & Minute 1: 0.4x (24s each = 48s total)
	for i := 0; i < 2; i++ {
		ts := t0.Add(time.Duration(i) * time.Minute)
		b := ScoreWindow(ts, makePreviewEvents(ts, fmt.Sprintf("diff-%d", i)), history)
		if b.Multiplier != 0.4 || b.EffectiveSeconds != 24.0 {
			t.Fatalf("minute %d: expected 0.4x / 24s, got %v / %v (%s)", i, b.Multiplier, b.EffectiveSeconds, b.Category)
		}
		if b.Category != protocol.CategoryAIOrchestration {
			t.Fatalf("minute %d: expected %s, got %s", i, protocol.CategoryAIOrchestration, b.Category)
		}
		history = append(history, b)
	}

	// Minute 2: exceeds 2-minute cap -> drops to 0.0x until human interaction resumes.
	ts2 := t0.Add(2 * time.Minute)
	b2 := ScoreWindow(ts2, makePreviewEvents(ts2, "diff-2"), history)
	if b2.Multiplier != 0.0 || b2.EffectiveSeconds != 0.0 {
		t.Fatalf("minute 2: expected 0.0x / 0s after cap, got %v / %v (%s)", b2.Multiplier, b2.EffectiveSeconds, b2.Category)
	}
	if !containsString(b2.TrustFlags, protocol.TrustOrchestrationCapped) {
		t.Fatalf("minute 2: expected trust flag %s, got %v", protocol.TrustOrchestrationCapped, b2.TrustFlags)
	}
	history = append(history, b2)

	// Minute 3: human steps in to inspect AI output and edit -> earns 1.0x again.
	ts3 := t0.Add(3 * time.Minute)
	b3 := ScoreWindow(ts3, []protocol.RawEvent{
		{
			Timestamp:   ts3.Add(5 * time.Second),
			EventType:   protocol.EventFileRead,
			ProjectPath: repo,
			FilePath:    "index.html",
			ExitCode:    protocol.ExitCodeNone,
		},
		{
			Timestamp:    ts3.Add(12 * time.Second),
			EventType:    protocol.EventFileEdit,
			ProjectPath:  repo,
			FilePath:     "style.css",
			DiffHash:     "diff-3",
			InputEntropy: 14,
			ExitCode:     protocol.ExitCodeNone,
		},
	}, history)
	if b3.Multiplier != 1.0 || b3.EffectiveSeconds != 60.0 {
		t.Fatalf("minute 3: expected human resume 1.0x / 60s, got %v / %v (%s)", b3.Multiplier, b3.EffectiveSeconds, b3.Category)
	}
}

func TestScoreWindow_UnattendedAIWhileAFK(t *testing.T) {
	t0 := baseTestTime()
	repo := filepath.Join(t.TempDir(), "afk-repo")

	events := []protocol.RawEvent{
		{
			Timestamp:       t0.Add(1 * time.Second),
			EventType:       protocol.EventFocusChange,
			ProjectPath:     repo,
			FocusTarget:     "video_player",
			DurationSeconds: 45,
			ExitCode:        protocol.ExitCodeNone,
		},
		{
			Timestamp:   t0.Add(15 * time.Second),
			EventType:   protocol.EventAIToolCall,
			ProjectPath: repo,
			FilePath:    "bot.go",
			DiffHash:    "diff-afk",
			HarnessName: "claude-code",
			ExitCode:    protocol.ExitCodeNone,
		},
	}

	b := ScoreWindow(t0, events, nil)
	if b.Multiplier != 0.0 || b.EffectiveSeconds != 0.0 {
		t.Fatalf("expected 0.0x while AFK, got %v / %v", b.Multiplier, b.EffectiveSeconds)
	}
	if b.Category != protocol.CategoryFilteredIdle {
		t.Fatalf("expected %s, got %s", protocol.CategoryFilteredIdle, b.Category)
	}
	if !containsString(b.TrustFlags, protocol.TrustUnfocused) {
		t.Fatalf("expected %s flag, got %v", protocol.TrustUnfocused, b.TrustFlags)
	}
}

func TestScoreWindow_DarkFlowOscillatingDiffs(t *testing.T) {
	t0 := baseTestTime()
	repo := filepath.Join(t.TempDir(), "osc-repo")
	hashes := []string{"diffA", "diffB", "diffA", "diffB", "diffA", "diffB"}

	var history []protocol.ScoredBucket
	for i, h := range hashes {
		ts := t0.Add(time.Duration(i) * time.Minute)
		b := ScoreWindow(ts, []protocol.RawEvent{
			{
				Timestamp:    ts.Add(10 * time.Second),
				EventType:    protocol.EventFileEdit,
				ProjectPath:  repo,
				FilePath:     "broken.go",
				DiffHash:     h,
				InputEntropy: 8,
				ExitCode:     protocol.ExitCodeNone,
			},
		}, history)
		if i >= 4 {
			if b.Multiplier != 0.0 || b.Category != protocol.CategoryFilteredDarkFlow {
				t.Fatalf("minute %d: expected dark flow 0.0x, got %v (%s)", i, b.Multiplier, b.Category)
			}
			if !containsString(b.TrustFlags, protocol.TrustDiffOscillation) {
				t.Fatalf("minute %d: expected %s flag, got %v", i, protocol.TrustDiffOscillation, b.TrustFlags)
			}
		}
		history = append(history, b)
	}
}

func TestScoreWindow_DarkFlowRepeatingFailingCommand(t *testing.T) {
	t0 := baseTestTime()
	repo := filepath.Join(t.TempDir(), "fail-loop")

	var history []protocol.ScoredBucket
	for i := 0; i < 6; i++ {
		ts := t0.Add(time.Duration(i) * time.Minute)
		b := ScoreWindow(ts, []protocol.RawEvent{
			{
				Timestamp:     ts.Add(15 * time.Second),
				EventType:     protocol.EventTerminalCmd,
				ProjectPath:   repo,
				CommandDigest: "cmd:build",
				ExitCode:      2,
				InputEntropy:  4,
			},
		}, history)
		if i >= 4 {
			if b.Multiplier != 0.0 || b.Category != protocol.CategoryFilteredDarkFlow {
				t.Fatalf("minute %d: expected dark flow 0.0x on repeated failure, got %v (%s)", i, b.Multiplier, b.Category)
			}
			if !containsString(b.TrustFlags, protocol.TrustLoopRepeat) {
				t.Fatalf("minute %d: expected %s flag, got %v", i, protocol.TrustLoopRepeat, b.TrustFlags)
			}
		} else if b.Multiplier != 1.0 {
			t.Fatalf("minute %d: expected 1.0x before dark-flow threshold, got %v (%s)", i, b.Multiplier, b.Category)
		}
		history = append(history, b)
	}

	// Sanity check: repeating a PASSING command (exit 0) must NOT trigger dark-flow.
	var passHistory []protocol.ScoredBucket
	for i := 0; i < 6; i++ {
		ts := t0.Add(time.Duration(i) * time.Minute)
		b := ScoreWindow(ts, []protocol.RawEvent{
			{
				Timestamp:     ts.Add(15 * time.Second),
				EventType:     protocol.EventTerminalCmd,
				ProjectPath:   repo,
				CommandDigest: "cmd:test-pass",
				ExitCode:      0,
				InputEntropy:  4,
			},
		}, passHistory)
		if b.Category == protocol.CategoryFilteredDarkFlow {
			t.Fatalf("minute %d: passing command loop wrongly flagged as dark flow", i)
		}
		passHistory = append(passHistory, b)
	}
}

func TestScoreWindow_MouseJigglerFilter(t *testing.T) {
	t0 := baseTestTime()
	repo := filepath.Join(t.TempDir(), "jiggle-repo")

	var history []protocol.ScoredBucket
	for i := 0; i < 5; i++ {
		ts := t0.Add(time.Duration(i) * time.Minute)
		b := ScoreWindow(ts, []protocol.RawEvent{
			{
				Timestamp:       ts.Add(20 * time.Second),
				EventType:       protocol.EventFocusChange,
				ProjectPath:     repo,
				FocusTarget:     protocol.FocusSyntheticPing,
				DurationSeconds: 10,
				InputEntropy:    1,
				ExitCode:        protocol.ExitCodeNone,
			},
		}, history)
		if b.Multiplier != 0.0 || b.EffectiveSeconds != 0.0 {
			t.Fatalf("minute %d: expected 0.0x, got %v", i, b.Multiplier)
		}
		if i < 3 {
			if b.Category != protocol.CategoryFilteredIdle {
				t.Fatalf("minute %d: expected %s before >3m streak, got %s", i, protocol.CategoryFilteredIdle, b.Category)
			}
		} else {
			if b.Category != protocol.CategoryFilteredJiggler {
				t.Fatalf("minute %d: expected %s after >3m streak, got %s", i, protocol.CategoryFilteredJiggler, b.Category)
			}
		}
		history = append(history, b)
	}
}

func TestScoreWindow_OneShotTrivialFlagging(t *testing.T) {
	t0 := baseTestTime()
	repo := filepath.Join(t.TempDir(), "oneshot-repo")

	// Single AI prompt + single human edit, < 3 cycles and < 5 minutes active,
	// no multi-file reads or exit-code transitions -> flagged as one-shot.
	events := []protocol.RawEvent{
		{
			Timestamp:    t0.Add(2 * time.Second),
			EventType:    protocol.EventAIPrompt,
			ProjectPath:  repo,
			HarnessName:  "opencode",
			PromptLength: 42,
			ExitCode:     protocol.ExitCodeNone,
		},
		{
			Timestamp:    t0.Add(15 * time.Second),
			EventType:    protocol.EventFileEdit,
			ProjectPath:  repo,
			FilePath:     "hello.go",
			DiffHash:     "sha256:oneshot",
			InputEntropy: 6,
			ExitCode:     protocol.ExitCodeNone,
		},
	}

	b := ScoreWindow(t0, events, nil)
	if !b.IsOneshotFlagged {
		t.Fatalf("expected trivial AI session to have IsOneshotFlagged=true")
	}
	if b.Category != protocol.CategoryFilteredOneshot || b.Multiplier != 0.0 {
		t.Fatalf("expected filtered_oneshot / 0.0x, got %s / %v", b.Category, b.Multiplier)
	}
}

func TestResolveProject_RapidSwitchingFiveReposAndWorktrees(t *testing.T) {
	root := t.TempDir()
	salt := []byte("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
	resolver := NewResolver(salt)

	// Create 5 distinct git repos with nested files and credentialed origin URLs.
	repoPaths := make([]string, 5)
	seenIDs := map[string]string{}
	for i := 0; i < 5; i++ {
		name := fmt.Sprintf("service-%d", i)
		repo := filepath.Join(root, name)
		gitDir := filepath.Join(repo, ".git")
		nested := filepath.Join(repo, "internal", "pkg")
		if err := os.MkdirAll(gitDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(nested, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/feat/v"+fmt.Sprint(i)+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg := fmt.Sprintf("[remote \"origin\"]\n\turl = https://alice:supersecret_token@github.com/hackclub/%s.git\n", name)
		if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(nested, "app.go")
		if err := os.WriteFile(file, []byte("package pkg\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		repoPaths[i] = repo

		info, err := resolver.ResolveProject(file)
		if err != nil {
			t.Fatalf("repo %d resolve failed: %v", i, err)
		}
		if info.ProjectName != name {
			t.Fatalf("repo %d: want name %q, got %q", i, name, info.ProjectName)
		}
		if info.Branch != "feat/v"+fmt.Sprint(i) {
			t.Fatalf("repo %d: want branch %q, got %q", i, "feat/v"+fmt.Sprint(i), info.Branch)
		}
		wantRemote := fmt.Sprintf("https://github.com/hackclub/%s.git", name)
		if info.RemoteOrigin != wantRemote {
			t.Fatalf("repo %d: want sanitized remote %q, got %q", i, wantRemote, info.RemoteOrigin)
		}
		if strings.Contains(info.RemoteOrigin, "supersecret_token") {
			t.Fatalf("repo %d: leaked credential in remote URL", i)
		}
		if prev, dup := seenIDs[info.ProjectID]; dup {
			t.Fatalf("project ID collision between %s and %s", prev, name)
		}
		seenIDs[info.ProjectID] = name
	}

	// Linked git worktree shares main repo's project_id and inherits origin URL.
	mainGitWorktree := filepath.Join(repoPaths[0], ".git", "worktrees", "wt-hotfix")
	wtDir := filepath.Join(root, "service-0-hotfix")
	if err := os.MkdirAll(mainGitWorktree, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(wtDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mainGitWorktree, "HEAD"), []byte("ref: refs/heads/hotfix\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wtDir, ".git"), []byte("gitdir: "+mainGitWorktree+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wtInfo, err := resolver.ResolveProject(wtDir)
	if err != nil {
		t.Fatalf("worktree resolve failed: %v", err)
	}
	if !wtInfo.IsWorktree {
		t.Fatalf("expected IsWorktree=true")
	}
	if wtInfo.ProjectID != ComputeProjectID(salt, repoPaths[0]) {
		t.Fatalf("worktree must share main repo project_id")
	}
	if wtInfo.Branch != "hotfix" {
		t.Fatalf("expected worktree branch hotfix, got %q", wtInfo.Branch)
	}
	if wtInfo.RemoteOrigin != "https://github.com/hackclub/service-0.git" {
		t.Fatalf("expected worktree to inherit stripped main remote, got %q", wtInfo.RemoteOrigin)
	}

	// Submodule resolves as its own project context.
	subDir := filepath.Join(repoPaths[0], "deps", "sublib")
	subGit := filepath.Join(repoPaths[0], ".git", "modules", "deps", "sublib")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(subGit, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, ".git"), []byte("gitdir: "+subGit+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	subInfo, err := resolver.ResolveProject(subDir)
	if err != nil {
		t.Fatalf("submodule resolve failed: %v", err)
	}
	if !subInfo.IsSubmodule || subInfo.ProjectName != "sublib" {
		t.Fatalf("expected submodule sublib, got %+v", subInfo)
	}
	if subInfo.ProjectID == ComputeProjectID(salt, repoPaths[0]) {
		t.Fatalf("submodule should have distinct project_id from parent repo")
	}

	// Marker fallback (go.mod without .git).
	markerDir := filepath.Join(root, "plain-mod")
	if err := os.MkdirAll(filepath.Join(markerDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(markerDir, "go.mod"), []byte("module example.com/plain\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mInfo, err := resolver.ResolveProject(filepath.Join(markerDir, "sub"))
	if err != nil {
		t.Fatalf("marker resolve failed: %v", err)
	}
	if mInfo.ProjectName != "plain-mod" {
		t.Fatalf("expected marker fallback plain-mod, got %q", mInfo.ProjectName)
	}
}

func TestRawEventJSONOmitsSecrets(t *testing.T) {
	ev := protocol.RawEvent{
		Timestamp:    baseTestTime(),
		EventType:    protocol.EventAIPrompt,
		PromptLength: 25,
		RawPrompt:    "TOP_SECRET_PROMPT_CONTENT",
		RawOutput:    "TOP_SECRET_OUTPUT_CONTENT",
	}
	data, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if strings.Contains(s, "TOP_SECRET_PROMPT_CONTENT") || strings.Contains(s, "TOP_SECRET_OUTPUT_CONTENT") {
		t.Fatalf("RawEvent JSON leaked local-only fields: %s", s)
	}
}
