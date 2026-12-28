# Struggle Tracker

Open-source (**AGPLv3**), pure-Go (**`CGO_ENABLED=0`**), privacy-first AI-native developer time-tracking platform built for Hack Club's AI Time Tracking Bounty.

Struggle Tracker replaces keystroke-count metrics with **Productive Struggle Scoring**: rewarding human+AI verification (`non-zero -> 0` build/test transitions, multi-file diff inspection, active edits), discounting passive localhost previews (`0.4x` capped at 2 minutes), and filtering AFK idle, oscillating dark-flow loops, mouse-jigglers, and one-shot trivial sessions to `0.0x`.

---

## Architecture

```mermaid
flowchart LR
  subgraph Local["Developer Machine (<12 MB RSS, Zero CGO)"]
    Plugins["AI Harness Plugins<br/>(OpenCode, Claude Code,<br/>Cursor/VS Code, Aider, WakaTime)"]
    Watch["fsnotify Watcher<br/>+ 1 Hz Focus Monitor"]
    Daemon["struggle daemon<br/>127.0.0.1:19847 / Unix socket"]
    Vault[("Local SQLite Vault<br/>WAL + SHA-256 Chain")]
    Bundle[".tar.zst Audit Bundle<br/>(--redact-prompts)"]
  end

  subgraph Server["Central Server (<$50/mo VPS)"]
    API["struggle-server<br/>HMAC + Replay Guard + SSE"]
    DB[("PostgreSQL 16 (partitioned)<br/>or Embedded SQLite")]
    S3[("MinIO / S3<br/>(or local disk fallback)")]
    UI["HTMX + Tailwind + SSE<br/>Profiles & Fraud Squad Inspector"]
    Unified["Hack Club Unified DB<br/>& Hackatime Read API"]
  end

  Plugins --> Daemon
  Watch --> Daemon
  Daemon --> Vault
  Vault -->|"60s ScoredBucket summaries ONLY<br/>(no prompts, code, or paths)"| API
  Vault -.->|"explicit `struggle export`"| Bundle
  Bundle -.->|"manual upload"| API
  API --> DB
  API --> S3
  API --> UI
  API --> Unified
```

## Privacy Guarantee

During normal tracking and server sync, the following **never** leave your machine:
- Source code or file contents
- Raw AI prompts or AI output text
- Raw terminal command lines or output (commands are SHA-256 hashed locally)
- Screenshots or raw window titles/URLs
- Absolute local filesystem paths

Only anonymized 60-second UTC `ScoredBucket` summaries (signed with HMAC-SHA256 + timestamp + random nonce) sync to the central server. Raw traces leave your machine **only** when you explicitly run `struggle export --project <path> --out audit.tar.zst [--redact-prompts]`.

---

## One-Line Client Install

**macOS / Linux:**
```sh
curl -fsSL https://raw.githubusercontent.com/reychakcoding/struggle-tracker/main/scripts/install.sh | sh
```

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/reychakcoding/struggle-tracker/main/scripts/install.ps1 | iex
```

## CLI Quick Reference

```sh
struggle daemon [--nudges=true|false] [--watch <dir>]   # Start loopback tracker (127.0.0.1:19847)
struggle wrap -- go test ./...                          # Wrap any build/test command with exact exit codes
struggle status                                         # Today's Productive Struggle breakdown & chain health
struggle verify                                         # Verify local SQLite SHA-256 ledger integrity
struggle export --project . --out audit.tar.zst --redact-prompts
struggle auth --server https://struggle.example.com --token stk_...
```

---

## Local Server Quickstart (Zero External Dependencies)

When `DATABASE_URL` is unset, `struggle-server` automatically runs on embedded pure-Go SQLite (`modernc.org/sqlite` in WAL mode) with local disk fallback for audit bundles:

```sh
DEV_AUTH=true go run ./cmd/server
```

Open `http://localhost:8080` and click **Launch 1-Click Demo Sandbox** to seed:
- A demo builder profile (`@demo_builder`) with 30 days of activity heatmap data
- 3 active Git projects with Unified Projects DB JSON endpoints & SVG badges
- A cryptographically valid, pre-verified `.tar.zst` Fraud Squad audit report

## Production Self-Hosting (Docker Compose)

```sh
cp .env.example .env
# Edit secrets and Slack OAuth credentials in .env
docker compose up -d --build
```

Includes PostgreSQL 16 (monthly range-partitioned `scored_buckets`, bounded connection pool) and MinIO (S3-compatible `.tar.zst` storage via pure-Go AWS SigV4), tuned to handle **15,488+ MAU / 109,759+ hours/month** on a single 2–4 vCPU, 4 GB RAM VPS (`<$50/month`).

---

## Key Server Endpoints

| Endpoint | Description |
|---|---|
| `POST /api/v1/heartbeats` | Signed `HeartbeatBatch` ingest (HMAC-SHA256, nonce replay rejection, 2m future skew guard) |
| `GET /api/v1/stream/{username}` | Server-Sent Events (SSE) live profile stats stream |
| `GET /api/v1/users/{username}/stats` | Hackatime-compatible public read stats JSON |
| `GET /api/v1/users/{username}/heartbeats` | Hackatime-compatible anonymized heartbeat read JSON |
| `GET /badge/{username}.svg` | Embeddable GitHub README SVG badge (user) |
| `GET /badge/{username}/{project_hash}.svg` | Embeddable GitHub README SVG badge (project) |
| `GET /api/v1/unified-projects/{project_hash}` | Signed Hack Club Unified Projects DB payload |
| `POST /api/v1/unified-projects/webhooks` | Register webhook target for signed Unified DB updates |
| `POST /api/v1/audits/upload` | Multipart `.tar.zst` upload + server-side SHA-256 chain verification |
| `GET /u/{username}` | Public developer profile (live SSE, 365d heatmap, transparency card) |
| `GET /audits/{audit_id}` | Fraud Squad Audit Bundle Inspector (timeline scrubber + YSWS receipt) |

## Scale Benchmark

```sh
go run scripts/bench_scale.go -url http://127.0.0.1:8080 -token <api_token> -requests 500 -concurrency 20
```

## License

Licensed under the **GNU Affero General Public License v3.0 or later** (`AGPL-3.0-or-later`). See [LICENSE](LICENSE).
