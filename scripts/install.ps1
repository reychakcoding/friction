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

# One-line Windows installer for Struggle Tracker.
# Usage:
#   irm https://raw.githubusercontent.com/reychakcoding/struggle-tracker/main/scripts/install.ps1 | iex
#   .\scripts\install.ps1 -RepoDir D:\struggle-tracker

param(
    [string]$RepoDir = "",
    [string]$InstallDir = "$env:LOCALAPPDATA\StruggleTracker\bin",
    [string]$ReleaseBase = "https://github.com/reychakcoding/struggle-tracker/releases/latest/download"
)

$ErrorActionPreference = "Stop"

if (-not $RepoDir -and $PSScriptRoot) {
    $candidate = Split-Path -Parent $PSScriptRoot
    if (Test-Path (Join-Path $candidate "plugins")) {
        $RepoDir = $candidate
    }
}

$StruggleHome = Join-Path $env:USERPROFILE ".struggle"
$HooksDir = Join-Path $StruggleHome "hooks"
$GitHooksDir = Join-Path $StruggleHome "git-hooks"
New-Item -ItemType Directory -Force -Path $InstallDir, $HooksDir, $GitHooksDir | Out-Null

$DestExe = Join-Path $InstallDir "struggle.exe"
$LocalBin = if ($RepoDir) { Join-Path $RepoDir "dist\struggle-windows-amd64.exe" } else { "" }

if ($LocalBin -and (Test-Path $LocalBin)) {
    Write-Host "Installing local binary $LocalBin -> $DestExe"
    Copy-Item -Force $LocalBin $DestExe
} else {
    $DownloadUrl = "$ReleaseBase/struggle-windows-amd64.exe"
    Write-Host "Downloading $DownloadUrl ..."
    Invoke-WebRequest -Uri $DownloadUrl -OutFile $DestExe -UseBasicParsing
}

# Register user PATH if missing.
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -notlike "*$InstallDir*") {
    $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
    Write-Host "Added $InstallDir to User PATH."
}

# Register Windows autostart via Scheduled Task (with Startup folder fallback).
$TaskName = "StruggleTrackerDaemon"
try {
    $Action = New-ScheduledTaskAction -Execute $DestExe -Argument "daemon"
    $Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -Force | Out-Null
    Write-Host "Registered Scheduled Task '$TaskName'."
} catch {
    $StartupDir = [Environment]::GetFolderPath("Startup")
    $Launcher = Join-Path $StartupDir "StruggleTracker.vbs"
    $Vbs = "CreateObject(""WScript.Shell"").Run """"""$DestExe"""" daemon"", 0, False"
    Set-Content -Path $Launcher -Value $Vbs -Encoding ASCII
    Write-Host "Registered Startup folder launcher at $Launcher."
}

# Auto-configure detected AI harnesses when plugin files are present.
if ($RepoDir -and (Test-Path (Join-Path $RepoDir "plugins"))) {
    # OpenCode
    $OpenCodeDir = Join-Path $env:USERPROFILE ".config\opencode"
    if ((Test-Path $OpenCodeDir) -or (Get-Command opencode -ErrorAction SilentlyContinue)) {
        $PluginDir = Join-Path $OpenCodeDir "plugin"
        New-Item -ItemType Directory -Force -Path $PluginDir | Out-Null
        Copy-Item -Force (Join-Path $RepoDir "plugins\opencode\struggle-opencode.js") (Join-Path $PluginDir "struggle-opencode.js")
        Write-Host "Configured OpenCode plugin."
    }

    # Claude Code
    $ClaudeDir = Join-Path $env:USERPROFILE ".claude"
    if ((Test-Path $ClaudeDir) -or (Get-Command claude -ErrorAction SilentlyContinue)) {
        $HookDest = Join-Path $HooksDir "claude-hook.ps1"
        Copy-Item -Force (Join-Path $RepoDir "plugins\claude-code\hook.ps1") $HookDest
        New-Item -ItemType Directory -Force -Path $ClaudeDir | Out-Null
        $SettingsPath = Join-Path $ClaudeDir "settings.json"
        if (-not (Test-Path $SettingsPath)) {
            $WinSettings = @{
                hooks = @{
                    UserPromptSubmit = @(@{ hooks = @(@{ type = "command"; command = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$HookDest`" UserPromptSubmit" }) })
                    PreToolUse       = @(@{ matcher = "*"; hooks = @(@{ type = "command"; command = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$HookDest`" PreToolUse" }) })
                    PostToolUse      = @(@{ matcher = "*"; hooks = @(@{ type = "command"; command = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$HookDest`" PostToolUse" }) })
                    Stop             = @(@{ hooks = @(@{ type = "command"; command = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$HookDest`" Stop" }) })
                }
            } | ConvertTo-Json -Depth 8
            Set-Content -Path $SettingsPath -Value $WinSettings -Encoding UTF8
        }
        Write-Host "Configured Claude Code hook at $HookDest."
    }

    # Cursor / VS Code / Windsurf / Antigravity
    $EditorRoots = @(
        (Join-Path $env:USERPROFILE ".vscode\extensions"),
        (Join-Path $env:USERPROFILE ".cursor\extensions"),
        (Join-Path $env:USERPROFILE ".windsurf\extensions"),
        (Join-Path $env:USERPROFILE ".antigravity\extensions")
    )
    foreach ($Root in $EditorRoots) {
        if (Test-Path $Root) {
            $Target = Join-Path $Root "hackclub.struggle-tracker-0.1.0"
            New-Item -ItemType Directory -Force -Path $Target | Out-Null
            Copy-Item -Force (Join-Path $RepoDir "plugins\cursor-vscode\package.json") $Target
            Copy-Item -Force (Join-Path $RepoDir "plugins\cursor-vscode\extension.js") $Target
            Write-Host "Installed editor extension to $Target."
        }
    }

    # PowerShell wrapper & Git hooks
    Copy-Item -Force (Join-Path $RepoDir "plugins\aider-cli\struggle-shell.ps1") (Join-Path $HooksDir "struggle-shell.ps1")
    if (Get-Command git -ErrorAction SilentlyContinue) {
        Copy-Item -Force (Join-Path $RepoDir "plugins\aider-cli\post-commit") (Join-Path $GitHooksDir "post-commit")
        Copy-Item -Force (Join-Path $RepoDir "plugins\aider-cli\post-checkout") (Join-Path $GitHooksDir "post-checkout")
        git config --global core.hooksPath ($GitHooksDir -replace '\\', '/')
        Write-Host "Configured global Git hooks at $GitHooksDir."
    }
}

Write-Host "Struggle Tracker installed! Run 'struggle status' in a new terminal to verify."
