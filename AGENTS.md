# AGENTS.md — Struggle Tracker Engineering Rules

These rules are **mandatory** for every agent and human working in this repository.
They exist to keep Struggle Tracker honest (anti-spoof), private (privacy-first),
and dependency-lean (zero-CGO, tiny footprint). Read them before touching any code.

## 1. License & headers

- The repository is licensed under the **GNU Affero General Public License v3.0 only**.
  A complete, unmodified `LICENSE` file lives at the repo root. Never edit it.
- **Every** `.go`, `.sh`, `.ps1`, `.js`, `.ts`, and `.html` file MUST begin with a
  valid AGPLv3 copyright header (SPDX identifiers plus the full notice block).
  Use the exact header template found at the top of any existing `.go` file.
- New files without headers are rejected in review. No exceptions.

## 2. Zero CGO & low resource footprint

- Everything MUST compile cleanly with `CGO_ENABLED=0`.
- SQLite access uses **`modernc.org/sqlite`** (pure Go). **Never** `mattn/go-sqlite3`.
- Zstandard compression uses **`github.com/klauspost/compress`** (pure Go).
- The client daemon targets **< 20 MB RSS** and **< 1% idle CPU**. No background
  polling loops faster than 1 Hz, no in-memory copies of raw prompt corpora,
  no embedded browsers or heavyweight runtimes.
- Prefer the standard library. Every third-party dependency must justify its
  weight and be pure Go.

## 3. No stubs or placeholders

- Never write `// TODO`, mock return values, dummy hashes, hardcoded
  "success" responses, or skipped tests.
- Every function merged to `main` must be production-complete and wired
  end-to-end. If a phase is not done, it does not exist yet — do not fake it.

## 4. Privacy-first data flow

- The following MUST NEVER leave the local SQLite vault during normal sync:
  source code, raw prompt contents, raw AI output, terminal output text,
  screenshots, absolute local file paths.
- Only **aggregated 60-second UTC bucket summaries** (`ScoredBucket`) and
  **anonymized / hashed digests** (`diff_hash`, `command_digest`,
  `prompt_sha256`, salted `project_id`) sync to the server via `HeartbeatBatch`.
- `RawEvent.RawPrompt` and `RawEvent.RawOutput` are local-vault-only. They are
  never placed into a `HeartbeatBatch`.
- Raw traces leave the machine **only** when the user explicitly runs
  `struggle export`, which produces a `.tar.zst` audit bundle
  (`ExportAuditBundle`). The bundle honors a `redactPrompts` flag that replaces
  prompt/output text with `"[REDACTED]"` while preserving exact byte lengths
  and SHA-256 digests.

## 5. Verification mandate

Before finishing any phase, run and pass all of:

```sh
go mod tidy
CGO_ENABLED=0 go test -race -v ./...
```

Zero compilation errors, zero test failures. Do not report a phase complete
without showing the test output.

## 6. Scoring honesty (anti-spoof) contract

The `ScoreWindow` engine in `internal/daemon/scorer.go` is the single source of
truth for effective time. Its rules (1.0x / 0.4x / 0.0x filters) are product
policy; changing a threshold requires changing the red-team tests in the same
commit. The ledger is hash-chained (`entry_hash` over
`prev_hash|bucket_ts|project_id|effective_seconds|event_digest|machine_salt`);
`VerifyChain` must detect any modified, deleted, or reordered row.

## Directory layout

```
struggle-tracker/
├── LICENSE                  # Official AGPLv3 text — never modify
├── AGENTS.md                # This file — mandatory engineering rules
├── go.mod / go.sum          # Pure-Go dependencies only
├── cmd/
│   └── struggle/            # CLI (phase 2): daemon start, export, verify
└── internal/
    ├── protocol/            # Wire schema: RawEvent, ScoredBucket, HeartbeatBatch
    │   └── events.go
    └── daemon/              # Client daemon core
        ├── project.go       # Passive multi-project resolver (nearest .git / markers)
        ├── scorer.go        # Productive Struggle scoring engine (60s UTC buckets)
        ├── vault.go         # Tamper-evident SQLite vault + .tar.zst audit export
        ├── scorer_test.go   # Unit + red-team anti-spoof tests
        └── vault_test.go    # Vault, chain integrity, tamper, rollback, export tests
```

## Naming & style conventions

- UTC everywhere; all bucket timestamps truncated to the minute (`bucket_ts`).
- Deterministic output: no map iteration order in anything that is hashed,
  serialized, or exported. Sort before hashing/joining.
- Errors are wrapped with context (`fmt.Errorf("...: %w", err)`).
- Tests live next to code (`_test.go`), use `t.TempDir()`, and must pass under
  `-race`.
