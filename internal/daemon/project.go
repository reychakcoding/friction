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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// projectMarkers are the root markers consulted when no .git directory is
// found while walking upward. The first marker found (nearest to the file)
// wins.
var projectMarkers = []string{"go.mod", "package.json", "Cargo.toml", "pyproject.toml"}

// ProjectInfo is the sanitized project context produced by ResolveProject.
type ProjectInfo struct {
	// ProjectID is the deterministic salted hash:
	// hex(SHA256(machine_salt + ":" + canonical_repo_path)).
	ProjectID string
	// ProjectName is the sanitized repo basename.
	ProjectName string
	// RepoRoot is the canonical repository root used for ProjectID. For git
	// worktrees this is the MAIN repo root (worktrees share project
	// identity); for plain checkouts it is the checkout root.
	RepoRoot string
	// WorktreeRoot is the working tree actually being edited. Equal to
	// RepoRoot unless this is a linked worktree.
	WorktreeRoot string
	// IsWorktree reports whether the path resolved through a linked git
	// worktree (.git file pointing into <main>/.git/worktrees/...).
	IsWorktree bool
	// IsSubmodule reports whether the path resolved through a git submodule.
	IsSubmodule bool
	// Branch is the checked-out branch name ("" when detached or unknown).
	Branch string
	// RemoteOrigin is the origin remote URL with any embedded credentials
	// stripped (e.g. "https://github.com/org/repo.git").
	RemoteOrigin string
}

// Resolver passively resolves project context for arbitrary file paths.
type Resolver struct {
	machineSalt []byte
}

// NewResolver builds a resolver bound to a machine salt. The salt is the same
// 32-byte value persisted by the vault; it makes project IDs machine-local and
// non-linkable across machines.
func NewResolver(machineSalt []byte) *Resolver {
	salt := make([]byte, len(machineSalt))
	copy(salt, machineSalt)
	return &Resolver{machineSalt: salt}
}

// ComputeProjectID derives the deterministic project ID for a canonical repo
// path: hex(SHA256(machine_salt + ":" + canonical_repo_path)).
func ComputeProjectID(machineSalt []byte, canonicalRepoPath string) string {
	sum := sha256.Sum256([]byte(string(machineSalt) + ":" + canonicalRepoPath))
	return hex.EncodeToString(sum[:])
}

// ResolveProject walks upward from filePath (or from filePath itself when it
// is a directory) to find the nearest .git directory/file (handling linked
// worktrees and submodules cleanly), falling back to project root markers
// (go.mod, package.json, Cargo.toml, pyproject.toml) or, as a last resort,
// the parent directory of filePath. It never requires manual timers: the
// daemon calls this per captured file path for rapid context switching across
// many projects.
func (r *Resolver) ResolveProject(filePath string) (ProjectInfo, error) {
	if filePath == "" {
		return ProjectInfo{}, errors.New("daemon: ResolveProject: empty file path")
	}

	startDir := filePath
	if info, err := os.Stat(filePath); err == nil && !info.IsDir() {
		startDir = filepath.Dir(filePath)
	}
	startDir = filepath.Clean(startDir)

	abs, err := filepath.Abs(startDir)
	if err != nil {
		return ProjectInfo{}, fmt.Errorf("daemon: resolve absolute path: %w", err)
	}

	dir := abs
	for {
		gitPath := filepath.Join(dir, ".git")
		if st, err := os.Stat(gitPath); err == nil {
			info, err := r.resolveGitRoot(dir, gitPath, st.IsDir())
			if err != nil {
				return ProjectInfo{}, err
			}
			return info, nil
		}
		for _, marker := range projectMarkers {
			if _, err := os.Stat(filepath.Join(dir, marker)); err == nil {
				return r.buildInfo(dir, dir, false, false, "", ""), nil
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			// Filesystem root reached with no .git and no markers: fall back
			// to the directory we started from (best-effort attribution).
			fallback := abs
			return r.buildInfo(fallback, fallback, false, false, "", ""), nil
		}
		dir = parent
	}
}

// resolveGitRoot interprets a .git entry (directory or gitfile) at gitDirPath
// inside rootDir and builds the project info.
func (r *Resolver) resolveGitRoot(rootDir, gitDirPath string, isDir bool) (ProjectInfo, error) {
	if isDir {
		branch, remote, err := readGitMetadata(filepath.Join(gitDirPath))
		if err != nil {
			return ProjectInfo{}, err
		}
		return r.buildInfo(rootDir, rootDir, false, false, branch, remote), nil
	}

	// .git is a file: "gitdir: <path>" — linked worktree or submodule.
	data, err := os.ReadFile(gitDirPath)
	if err != nil {
		return ProjectInfo{}, fmt.Errorf("daemon: read .git gitfile: %w", err)
	}
	line := strings.TrimSpace(string(data))
	const prefix = "gitdir:"
	if !strings.HasPrefix(line, prefix) {
		return ProjectInfo{}, fmt.Errorf("daemon: malformed .git gitfile %q", gitDirPath)
	}
	gitdir := strings.TrimSpace(strings.TrimPrefix(line, prefix))
	if !filepath.IsAbs(gitdir) {
		gitdir = filepath.Join(rootDir, gitdir)
	}
	gitdir = filepath.Clean(gitdir)

	segments := strings.ToLower(filepath.ToSlash(gitdir))
	switch {
	case strings.Contains(segments, "/.git/worktrees/"):
		// Linked worktree: <main>/.git/worktrees/<name>. Worktrees share the
		// main repo's project identity; the working tree is tracked separately.
		mainRoot := filepath.Dir(filepath.Dir(filepath.Dir(gitdir)))
		branch, remote, err := readGitMetadata(gitdir)
		if err != nil {
			return ProjectInfo{}, err
		}
		if remote == "" {
			_, remote, _ = readGitMetadata(filepath.Join(mainRoot, ".git"))
		}
		return r.buildInfo(mainRoot, rootDir, true, false, branch, remote), nil
	case strings.Contains(segments, "/.git/modules/"):
		// Submodule: <main>/.git/modules/<sub>. The submodule is its own
		// project context, rooted at its working tree.
		branch, remote, err := readGitMetadata(gitdir)
		if err != nil {
			return ProjectInfo{}, err
		}
		return r.buildInfo(rootDir, rootDir, false, true, branch, remote), nil
	default:
		// Unusual gitfile layout: treat the containing directory as the root.
		branch, remote, err := readGitMetadata(gitdir)
		if err != nil {
			return ProjectInfo{}, err
		}
		return r.buildInfo(rootDir, rootDir, false, false, branch, remote), nil
	}
}

// buildInfo assembles a ProjectInfo with the salted deterministic ID.
func (r *Resolver) buildInfo(repoRoot, worktreeRoot string, isWorktree, isSubmodule bool, branch, remote string) ProjectInfo {
	return ProjectInfo{
		ProjectID:    ComputeProjectID(r.machineSalt, repoRoot),
		ProjectName:  filepath.Base(filepath.Clean(repoRoot)),
		RepoRoot:     repoRoot,
		WorktreeRoot: worktreeRoot,
		IsWorktree:   isWorktree,
		IsSubmodule:  isSubmodule,
		Branch:       branch,
		RemoteOrigin: remote,
	}
}

// readGitMetadata reads the branch (from HEAD) and origin remote URL (from
// config) of a git dir, purely from disk — no git binary required.
func readGitMetadata(gitDir string) (branch, remote string, err error) {
	// Branch: HEAD contains either "ref: refs/heads/<name>" or a detached
	// commit hash.
	headBytes, headErr := os.ReadFile(filepath.Join(gitDir, "HEAD"))
	if headErr == nil {
		head := strings.TrimSpace(string(headBytes))
		const refPrefix = "ref: "
		if strings.HasPrefix(head, refPrefix) {
			branch = strings.TrimSpace(strings.TrimPrefix(head, refPrefix))
			branch = strings.TrimPrefix(branch, "refs/heads/")
		}
		// Detached HEAD (bare hash): branch stays "".
	}

	// Remote: parse [remote "origin"] url = ... out of the config file.
	configBytes, cfgErr := os.ReadFile(filepath.Join(gitDir, "config"))
	if cfgErr == nil {
		remote = parseOriginURL(string(configBytes))
	}
	return branch, remote, nil
}

// remoteSectionRe matches a [remote "origin"] section header (quoted or bare).
var remoteSectionRe = regexp.MustCompile(`(?i)^\s*\[\s*remote\s+"origin"\s*\]\s*$`)

// urlLineRe matches a url = ... assignment line.
var urlLineRe = regexp.MustCompile(`(?i)^\s*url\s*=\s*(.+?)\s*$`)

// parseOriginURL extracts the origin remote URL from git config text and
// strips any embedded credentials (https://user:token@host -> https://host).
func parseOriginURL(configText string) string {
	inOrigin := false
	for _, line := range strings.Split(configText, "\n") {
		trimmed := strings.TrimSpace(line)
		if remoteSectionRe.MatchString(line) {
			inOrigin = true
			continue
		}
		if inOrigin {
			if strings.HasPrefix(trimmed, "[") {
				break // left the origin section
			}
			if m := urlLineRe.FindStringSubmatch(line); m != nil {
				return StripCredentials(m[1])
			}
		}
	}
	return ""
}

// credRe matches scheme://userinfo@rest — userinfo is removed entirely.
var credRe = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9+.\-]*)://[^/@]*@(.*)$`)

// StripCredentials removes user:password@ / user@ credentials from a URL.
// scp-style URLs (git@host:path) keep the conventional public "git@" user.
func StripCredentials(url string) string {
	if m := credRe.FindStringSubmatch(url); m != nil {
		return m[1] + "://" + m[2]
	}
	return url
}
