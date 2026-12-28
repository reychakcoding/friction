# Struggle Tracker Local Plugin API

The local client daemon binds strictly to loopback **`http://127.0.0.1:19847`** (and a mode-`0600` Unix domain socket at **`~/.struggle/struggle.sock`** on macOS/Linux). No authentication token is required for local plugins; non-loopback interfaces are never bound.

Any AI harness, editor, shell wrapper, or tool can integrate in under 10 minutes by posting JSON events and **failing open silently** if the daemon is offline.

---

## `POST /api/v1/events`

Accepts either a **single event object** or a **JSON array** of event objects (up to 4 MB per request).

### Event Fields

| Field | Type | Required | Description |
|---|---|---|---|
| `timestamp` | string | No | UTC ISO-8601/RFC3339 timestamp (defaults to server `now`). |
| `event_type` | string | **Yes** | One of `file_edit`, `file_read`, `ai_prompt`, `ai_tool_call`, `ai_response`, `terminal_cmd`, `focus_change`, `git_commit`, `browser_preview`. |
| `project_path` | string | No | Local filesystem path (file or repo dir). The daemon walks upward to detect `.git` / worktrees / submodules / root markers automatically. |
| `file_path` | string | No | File affected by the event (never synced to the central server). |
| `diff_hash` | string | No | Anonymized SHA-256 digest of file content/diff (`"sha256:..."`). |
| `exit_code` | integer | No | Process exit code for `terminal_cmd` (`0`, `1`, etc.). Enables `non-zero -> 0` verification scoring. |
| `command` | string | No | Optional raw command line. **Hashed immediately** to `command_digest` (`SHA-256`) and discarded before storage. |
| `command_digest` | string | No | Pre-hashed command digest (`"sha256:..."`). |
| `prompt_length` | integer | No | Byte length of the prompt (computed automatically if `raw_prompt` is provided). |
| `model_name` | string | No | Model identifier (e.g., `"claude-sonnet"`, `"gpt-5"`). |
| `harness_name` | string | No | Harness identifier (e.g., `"opencode"`, `"claude-code"`, `"aider"`). Leave empty for human actions. |
| `raw_prompt` | string | No | **LOCAL VAULT ONLY.** Stored solely in local SQLite for explicit `struggle export` audits; never synced or exposed on HTTP. |
| `raw_output` | string | No | **LOCAL VAULT ONLY.** Stored solely in local SQLite for explicit `struggle export` audits; never synced or exposed on HTTP. |
| `input_entropy` | integer | No | Keystroke/scroll/command variance count (never keystroke content). |
| `focus_target` | string | No | One of `ide`, `terminal`, `browser_preview`, `docs`, `synthetic_ping`, `non_dev`. |
| `duration_seconds` | number | No | Seconds spent on `focus_target` or command duration. |
| `commit_hash` | string | No | Git commit hash for `git_commit`. |
| `diff_stats` | string | No | Summary line for `git_commit` (e.g., `"2 files changed, 14 insertions(+)"`). |

### Example Request

```sh
curl -X POST http://127.0.0.1:19847/api/v1/events \
  -H "Content-Type: application/json" \
  -d '{
    "event_type": "terminal_cmd",
    "project_path": "/home/alex/my-app",
    "command": "go test ./...",
    "exit_code": 0,
    "input_entropy": 3
  }'
```

### Response (`202 Accepted`)

```json
{
  "status": "accepted",
  "accepted": 1
}
```

### Minimal 10-Line Plugin Example (Node.js)

```js
await fetch("http://127.0.0.1:19847/api/v1/events", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({
    event_type: "ai_tool_call",
    project_path: process.cwd(),
    file_path: "src/index.ts",
    harness_name: "my-new-agent",
    model_name: "my-model",
  }),
  signal: AbortSignal.timeout(500),
}).catch(() => {});
```

### Unix Domain Socket Example (macOS / Linux)

```sh
curl --unix-socket ~/.struggle/struggle.sock \
  http://localhost/api/v1/status
```

---

## WakaTime-Compatible Endpoints

Existing WakaTime plugins work out of the box when pointed at `http://127.0.0.1:19847/api/v1`:

- `POST /api/v1/users/current/heartbeats` — Single heartbeat (`201 Created`)
- `POST /api/v1/users/current/heartbeats.bulk` — Array or `{ "data": [...] }` (`202 Accepted`)

Fields mapped automatically: `entity`, `type`, `category`, `time`, `project`, `project_root_path`, `is_write`, `cursorpos`, `lines`.

---

## `GET /api/v1/status`

Returns live daemon metrics without exposing raw prompts or absolute local paths:

```json
{
  "client_version": "0.1.0",
  "generated_at": "2026-12-27T18:00:00Z",
  "uptime_seconds": 3600,
  "active_project_id": "a1b2c3...",
  "active_project_name": "my-app",
  "current_bucket_ts": "2026-12-27T17:59:00Z",
  "current_bucket_score": 60,
  "current_bucket_multiplier": 1,
  "current_category": "debugging_verification",
  "today_effective_seconds": 1800,
  "today_by_category": {
    "manual_coding": 900,
    "ai_orchestration": 120,
    "debugging_verification": 780,
    "filtered_idle": 0,
    "filtered_dark_flow": 0,
    "filtered_jiggler": 0,
    "filtered_oneshot": 0
  },
  "streak_days": 4,
  "chain_ok": true,
  "unsynced_buckets": 0,
  "total_pending_events": 3
}
```

## `GET /healthz`

Returns `{"status":"ok"}` (`200 OK`).

## Privacy Contract

Raw prompts, raw outputs, source code, terminal text, and absolute filesystem paths **never** leave your machine during normal tracking or server sync. Only aggregated 60-second UTC `ScoredBucket` rows signed with HMAC-SHA256 sync to the central server.
