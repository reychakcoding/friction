# Cursor / VS Code / Windsurf / Antigravity Extension

Lightweight zero-dependency extension (`extension.js`) that tracks:
- Active file navigation (`file_read`)
- Edits and saves (`file_edit` with anonymized SHA-256 `diff_hash` and `input_entropy` count — never file contents or keystrokes)
- IDE focus changes (`focus_change`)
- Integrated terminal command exit codes (`terminal_cmd` with exact `exit_code`, hashed command digest handled by daemon)

## Local Install

Copy this directory into your editor's extensions folder:
- VS Code: `~/.vscode/extensions/hackclub.struggle-tracker-0.1.0`
- Cursor: `~/.cursor/extensions/hackclub.struggle-tracker-0.1.0`
- Windsurf: `~/.windsurf/extensions/hackclub.struggle-tracker-0.1.0`
- Antigravity: `~/.antigravity/extensions/hackclub.struggle-tracker-0.1.0`

Restart the editor. Requests are restricted strictly to loopback (`127.0.0.1` / `localhost` / `::1`).
