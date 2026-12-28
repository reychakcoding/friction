# SPDX-FileCopyrightText: 2026 The Struggle Tracker Authors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

param(
    [Parameter(Position = 0)]
    [string]$HookEvent = "PostToolUse"
)

$ErrorActionPreference = "SilentlyContinue"
$daemonUrl = if ($env:STRUGGLE_DAEMON_URL) { $env:STRUGGLE_DAEMON_URL.TrimEnd("/") } else { "http://127.0.0.1:19847" }
$rawInput = [Console]::In.ReadToEnd()
$data = $null
if ($rawInput) {
    try { $data = $rawInput | ConvertFrom-Json } catch { $data = $null }
}

$eventType = switch ($HookEvent) {
    "UserPromptSubmit" { "ai_prompt" }
    "PreToolUse"       { "ai_tool_call" }
    "PostToolUse"      { "ai_response" }
    "Stop"             { "ai_response" }
    default            { "ai_tool_call" }
}

$projectPath = if ($data -and $data.cwd) { [string]$data.cwd } else { (Get-Location).Path }
$filePath = if ($data -and $data.tool_input -and $data.tool_input.file_path) {
    [string]$data.tool_input.file_path
} elseif ($data -and $data.file_path) {
    [string]$data.file_path
} else {
    ""
}
$modelName = if ($data -and $data.model) { [string]$data.model } else { "" }
$rawPrompt = if ($data -and $data.prompt) { [string]$data.prompt } else { "" }
$rawOutput = if ($data -and $data.tool_response) { ($data.tool_response | ConvertTo-Json -Compress -Depth 4) } else { "" }

$payload = @{
    timestamp     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    event_type    = $eventType
    project_path  = $projectPath
    file_path     = $filePath
    harness_name  = "claude-code"
    model_name    = $modelName
    prompt_length = $rawPrompt.Length
    raw_prompt    = $rawPrompt
    raw_output    = $rawOutput
} | ConvertTo-Json -Compress

try {
    Invoke-RestMethod -Method Post -Uri "$daemonUrl/api/v1/events" -ContentType "application/json" -Body $payload -TimeoutSec 1 | Out-Null
} catch {
    # Fail open silently when the local daemon is stopped.
}

exit 0
