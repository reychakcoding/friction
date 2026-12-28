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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/hackclub/struggle-tracker/internal/protocol"
)

const (
	// maxHashReadBytes bounds per-file SHA-256 reads so large binaries never
	// blow past the < 20MB RSS target.
	maxHashReadBytes = 1 * 1024 * 1024

	// watcherDebounce collapses rapid multi-write editor saves into one event.
	watcherDebounce = 250 * time.Millisecond
)

var ignoredDirNames = map[string]struct{}{
	"node_modules": {},
	"vendor":       {},
	"dist":         {},
	"target":       {},
	".next":        {},
	".nuxt":        {},
	"__pycache__":  {},
	".venv":        {},
	"venv":         {},
	".cache":       {},
	"coverage":     {},
}

// EventHandler receives synthesized RawEvents from the workspace watcher.
type EventHandler func(ev protocol.RawEvent)

// Watcher recursively watches repository roots via fsnotify, ignores build
// and vendor directories, computes anonymized SHA-256 diff hashes on file
// edits, and detects git commits from .git/HEAD and .git/logs/HEAD.
type Watcher struct {
	fw       *fsnotify.Watcher
	resolver *Resolver
	onEvent  EventHandler

	mu          sync.Mutex
	roots       map[string]struct{}
	watchedDirs map[string]struct{}
	lastHashes  map[string]string
	lastEventAt map[string]time.Time
	lastCommit  map[string]string
}

// NewWatcher creates a recursive workspace watcher.
func NewWatcher(resolver *Resolver, onEvent EventHandler) (*Watcher, error) {
	fw, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("daemon: create fsnotify watcher: %w", err)
	}
	return &Watcher{
		fw:          fw,
		resolver:    resolver,
		onEvent:     onEvent,
		roots:       make(map[string]struct{}),
		watchedDirs: make(map[string]struct{}),
		lastHashes:  make(map[string]string),
		lastEventAt: make(map[string]time.Time),
		lastCommit:  make(map[string]string),
	}, nil
}

// AddRoot recursively registers a directory tree (skipping ignored build,
// vendor, and .git/objects directories). It is safe to call concurrently and
// idempotent for already-watched roots.
func (w *Watcher) AddRoot(root string) error {
	if root == "" {
		return nil
	}
	abs, err := filepath.Abs(filepath.Clean(root))
	if err != nil {
		return fmt.Errorf("daemon: watcher abs %q: %w", root, err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return fmt.Errorf("daemon: watcher stat %q: %w", abs, err)
	}
	if !info.IsDir() {
		abs = filepath.Dir(abs)
	}

	w.mu.Lock()
	if _, seen := w.roots[abs]; seen {
		w.mu.Unlock()
		return nil
	}
	w.roots[abs] = struct{}{}
	w.mu.Unlock()

	return w.walkAndWatch(abs)
}

func (w *Watcher) walkAndWatch(root string) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if ShouldIgnorePath(path) {
			return filepath.SkipDir
		}
		return w.addWatchDir(path)
	})
}

func (w *Watcher) addWatchDir(dir string) error {
	w.mu.Lock()
	if _, exists := w.watchedDirs[dir]; exists {
		w.mu.Unlock()
		return nil
	}
	w.watchedDirs[dir] = struct{}{}
	w.mu.Unlock()

	if err := w.fw.Add(dir); err != nil {
		w.mu.Lock()
		delete(w.watchedDirs, dir)
		w.mu.Unlock()
		return nil
	}
	return nil
}

// ShouldIgnorePath reports whether a path falls inside an ignored build,
// dependency, or internal git object directory. Note that .git itself and
// .git/logs remain watched so HEAD/commit updates are captured.
func ShouldIgnorePath(path string) bool {
	slash := filepath.ToSlash(path)
	parts := strings.Split(slash, "/")
	for i, part := range parts {
		lower := strings.ToLower(part)
		if _, skip := ignoredDirNames[lower]; skip {
			return true
		}
		if lower == ".git" && i+1 < len(parts) {
			sub := strings.ToLower(parts[i+1])
			// Allow .git/logs (for HEAD commit log); skip .git/objects and other noisy internals.
			if sub == "objects" || sub == "hooks" || sub == "info" || sub == "rr-cache" {
				return true
			}
		}
	}
	return false
}

// Run processes fsnotify events until ctx is canceled.
func (w *Watcher) Run(ctx context.Context) error {
	defer func() { _ = w.fw.Close() }()
	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-w.fw.Events:
			if !ok {
				return nil
			}
			w.handleEvent(ev)
		case _, ok := <-w.fw.Errors:
			if !ok {
				return nil
			}
			// Continue running on transient OS watcher errors (e.g. deleted dir).
		}
	}
}

// Close closes the underlying fsnotify watcher.
func (w *Watcher) Close() error {
	return w.fw.Close()
}

func (w *Watcher) handleEvent(ev fsnotify.Event) {
	path := filepath.Clean(ev.Name)
	if ShouldIgnorePath(path) {
		return
	}

	// Automatically watch newly created subdirectories.
	if ev.Op&fsnotify.Create != 0 {
		if st, err := os.Stat(path); err == nil && st.IsDir() {
			_ = w.walkAndWatch(path)
			return
		}
	}

	if ev.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) == 0 {
		return
	}

	// Skip temporary editor swap/lock files.
	base := strings.ToLower(filepath.Base(path))
	if strings.HasSuffix(base, ".tmp") || strings.HasSuffix(base, ".swp") || strings.HasSuffix(base, ".lock") || strings.HasSuffix(base, "~") {
		return
	}

	// Check for .git/HEAD or .git/logs/HEAD commit updates.
	slash := strings.ToLower(filepath.ToSlash(path))
	if strings.HasSuffix(slash, "/.git/logs/head") || strings.HasSuffix(slash, "/.git/head") {
		w.handleGitHeadChange(path)
		return
	}
	// Ignore all other files inside .git/ (e.g. index churn).
	if strings.Contains(slash, "/.git/") {
		return
	}

	// Debounce rapid duplicate write notifications for the same file.
	now := time.Now().UTC()
	w.mu.Lock()
	if prev, ok := w.lastEventAt[path]; ok && now.Sub(prev) < watcherDebounce {
		w.mu.Unlock()
		return
	}
	w.lastEventAt[path] = now
	w.mu.Unlock()

	diffHash, err := hashFileBounded(path)
	if err != nil {
		return
	}

	w.mu.Lock()
	if prevHash, ok := w.lastHashes[path]; ok && prevHash == diffHash {
		w.mu.Unlock()
		return
	}
	w.lastHashes[path] = diffHash
	w.mu.Unlock()

	projPath := filepath.Dir(path)
	if w.resolver != nil {
		if info, err := w.resolver.ResolveProject(path); err == nil && info.RepoRoot != "" {
			projPath = info.RepoRoot
		}
	}

	if w.onEvent != nil {
		w.onEvent(protocol.RawEvent{
			Timestamp:    now,
			EventType:    protocol.EventFileEdit,
			ProjectPath:  projPath,
			FilePath:     path,
			DiffHash:     diffHash,
			ExitCode:     protocol.ExitCodeNone,
			InputEntropy: 1,
		})
	}
}

func (w *Watcher) handleGitHeadChange(path string) {
	slash := filepath.ToSlash(path)
	idx := strings.Index(strings.ToLower(slash), "/.git/")
	if idx <= 0 {
		return
	}
	repoRoot := filepath.FromSlash(slash[:idx])
	gitDir := filepath.Join(repoRoot, ".git")

	commitHash, summary := readLatestGitCommit(gitDir)
	if commitHash == "" {
		return
	}

	w.mu.Lock()
	if w.lastCommit[repoRoot] == commitHash {
		w.mu.Unlock()
		return
	}
	w.lastCommit[repoRoot] = commitHash
	w.mu.Unlock()

	if w.onEvent != nil {
		w.onEvent(protocol.RawEvent{
			Timestamp:   time.Now().UTC(),
			EventType:   protocol.EventGitCommit,
			ProjectPath: repoRoot,
			FilePath:    path,
			CommitHash:  commitHash,
			DiffHash:    "sha256:" + commitHash,
			DiffStats:   summary,
			ExitCode:    protocol.ExitCodeNone,
		})
	}
}

// readLatestGitCommit inspects .git/logs/HEAD (falling back to .git/HEAD and
// refs) purely from disk with zero subprocess spawns.
func readLatestGitCommit(gitDir string) (commitHash, summary string) {
	logPath := filepath.Join(gitDir, "logs", "HEAD")
	if data, err := os.ReadFile(logPath); err == nil {
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		if len(lines) > 0 {
			last := strings.TrimSpace(lines[len(lines)-1])
			// Format: <old> <new> <name> <email> <ts> <tz>\t<message>
			tabParts := strings.SplitN(last, "\t", 2)
			fields := strings.Fields(tabParts[0])
			if len(fields) >= 2 && isHexHash(fields[1]) {
				commitHash = fields[1]
				if len(tabParts) == 2 {
					summary = strings.TrimSpace(tabParts[1])
				}
				return commitHash, summary
			}
		}
	}

	// Fallback: resolve .git/HEAD -> ref file.
	headData, err := os.ReadFile(filepath.Join(gitDir, "HEAD"))
	if err != nil {
		return "", ""
	}
	head := strings.TrimSpace(string(headData))
	if strings.HasPrefix(head, "ref: ") {
		ref := strings.TrimSpace(strings.TrimPrefix(head, "ref: "))
		if refData, err := os.ReadFile(filepath.Join(gitDir, filepath.FromSlash(ref))); err == nil {
			h := strings.TrimSpace(string(refData))
			if isHexHash(h) {
				return h, ""
			}
		}
		return "", ""
	}
	if isHexHash(head) {
		return head, ""
	}
	return "", ""
}

func isHexHash(s string) bool {
	if len(s) < 7 || len(s) > 64 {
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

func hashFileBounded(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxHashReadBytes)); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}
