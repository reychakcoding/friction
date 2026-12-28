# OpenCode Plugin for Struggle Tracker

Captures `ai_prompt`, `ai_tool_call`, `ai_response`, `file_edit`, `terminal_cmd`, `model_name`, and `prompt_length` events and posts them to the local loopback daemon (`http://127.0.0.1:19847/api/v1/events`).

## Install

Copy either file into OpenCode's plugin directory:

```sh
mkdir -p ~/.config/opencode/plugin
cp struggle-opencode.js ~/.config/opencode/plugin/struggle-opencode.js
```

Or use `struggle-opencode.ts` directly with Bun/TypeScript-enabled OpenCode installations.

## Configuration

Set `STRUGGLE_DAEMON_URL` if your daemon listens on a custom loopback port (default: `http://127.0.0.1:19847`).

## Privacy

`raw_prompt` and `raw_output` are sent **only** over loopback `127.0.0.1` into your local SQLite vault and are never synced to the central server.
