# Claude Code Hooks for Struggle Tracker

Captures `UserPromptSubmit` (`ai_prompt`), `PreToolUse` (`ai_tool_call`), `PostToolUse` (`ai_response`), and `Stop` events using zero-dependency shell or PowerShell forwarders.

## macOS / Linux

```sh
mkdir -p ~/.struggle/hooks
cp hook.sh ~/.struggle/hooks/claude-hook.sh
chmod +x ~/.struggle/hooks/claude-hook.sh
```

Merge `settings.json` into `~/.claude/settings.json`.

## Windows (PowerShell)

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.struggle\hooks" | Out-Null
Copy-Item hook.ps1 "$env:USERPROFILE\.struggle\hooks\claude-hook.ps1"
```

Replace the hook commands in `~/.claude/settings.json` with:
`powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File %USERPROFILE%\.struggle\hooks\claude-hook.ps1 <EventName>`
