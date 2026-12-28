#!/bin/sh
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

# Zero-dependency Claude Code hook forwarder for Struggle Tracker.
# Reads Claude Code hook JSON from stdin and posts a normalized event to
# http://127.0.0.1:19847/api/v1/events. Fails open silently.

set -u

HOOK_EVENT="${1:-PostToolUse}"
DAEMON_URL="${STRUGGLE_DAEMON_URL:-http://127.0.0.1:19847}"
INPUT="$(cat 2>/dev/null || true)"
TS="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
PROJ="${PWD}"

json_escape() {
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e ':a;N;$!ba;s/\n/\\n/g' -e 's/\r/\\r/g' -e 's/\t/\\t/g'
}

case "$HOOK_EVENT" in
  UserPromptSubmit)
    EV_TYPE="ai_prompt"
    ;;
  PreToolUse)
    EV_TYPE="ai_tool_call"
    ;;
  PostToolUse)
    EV_TYPE="ai_response"
    ;;
  Stop)
    EV_TYPE="ai_response"
    ;;
  *)
    EV_TYPE="ai_tool_call"
    ;;
esac

# Extract optional fields cleanly without requiring jq or python.
MODEL="$(printf '%s' "$INPUT" | sed -n 's/.*"model"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
FILE_PATH="$(printf '%s' "$INPUT" | sed -n 's/.*"file_path"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
CWD_VAL="$(printf '%s' "$INPUT" | sed -n 's/.*"cwd"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
[ -n "$CWD_VAL" ] && PROJ="$CWD_VAL"
PROMPT_VAL="$(printf '%s' "$INPUT" | sed -n 's/.*"prompt"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
PROMPT_LEN="${#PROMPT_VAL}"

ESC_PROJ="$(json_escape "$PROJ")"
ESC_FILE="$(json_escape "$FILE_PATH")"
ESC_MODEL="$(json_escape "$MODEL")"
ESC_PROMPT="$(json_escape "$PROMPT_VAL")"

PAYLOAD="{\"timestamp\":\"$TS\",\"event_type\":\"$EV_TYPE\",\"project_path\":\"$ESC_PROJ\",\"file_path\":\"$ESC_FILE\",\"harness_name\":\"claude-code\",\"model_name\":\"$ESC_MODEL\",\"prompt_length\":$PROMPT_LEN,\"raw_prompt\":\"$ESC_PROMPT\"}"

if command -v curl >/dev/null 2>&1; then
  curl -sf -m 1 -X POST -H "Content-Type: application/json" -d "$PAYLOAD" "${DAEMON_URL%/}/api/v1/events" >/dev/null 2>&1 || true
fi

exit 0
