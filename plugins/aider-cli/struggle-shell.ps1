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

# Dot-source in your PowerShell $PROFILE to capture Aider, Copilot CLI, and
# wrapped build/test exit-code transitions (non-zero -> 0).

$Global:StruggleDaemonUrl = if ($env:STRUGGLE_DAEMON_URL) {
    $env:STRUGGLE_DAEMON_URL.TrimEnd("/")
} else {
    "http://127.0.0.1:19847"
}

function Send-StruggleCommandEvent {
    param(
        [int]$ExitCode,
        [string]$CommandLine,
        [string]$HarnessName = "",
        [string]$EventType = "terminal_cmd"
    )
    $payload = @{
        timestamp     = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        event_type    = $EventType
        project_path  = (Get-Location).Path
        command       = $CommandLine
        harness_name  = $HarnessName
        exit_code     = $ExitCode
        input_entropy = 2
    } | ConvertTo-Json -Compress

    try {
        Invoke-RestMethod -Method Post -Uri "$($Global:StruggleDaemonUrl)/api/v1/events" `
            -ContentType "application/json" -Body $payload -TimeoutSec 1 | Out-Null
    } catch {
        # Fail open silently if daemon is not running.
    }
}

function Invoke-StruggleAider {
    [CmdletBinding()]
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$ArgsList)
    Send-StruggleCommandEvent -ExitCode 0 -CommandLine "aider" -HarnessName "aider" -EventType "ai_prompt"
    & aider @ArgsList
    $rc = $LASTEXITCODE
    Send-StruggleCommandEvent -ExitCode $rc -CommandLine ("aider " + ($ArgsList -join " ")) -HarnessName "aider"
    $global:LASTEXITCODE = $rc
}

function Invoke-StruggleWrap {
    [CmdletBinding()]
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$ArgsList)
    if (Get-Command struggle -ErrorAction SilentlyContinue) {
        & struggle wrap -- @ArgsList
        return
    }
    if ($ArgsList.Count -eq 0) { return }
    $exe = $ArgsList[0]
    $rest = if ($ArgsList.Count -gt 1) { $ArgsList[1..($ArgsList.Count - 1)] } else { @() }
    & $exe @rest
    $rc = $LASTEXITCODE
    Send-StruggleCommandEvent -ExitCode $rc -CommandLine ($ArgsList -join " ")
    $global:LASTEXITCODE = $rc
}

Set-Alias -Name st -Value Invoke-StruggleWrap -Force
