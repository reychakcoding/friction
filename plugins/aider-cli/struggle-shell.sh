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

# Source this file from ~/.bashrc or ~/.zshrc to capture Aider, Copilot CLI,
# and terminal build/test exit-code transitions (non-zero -> 0).

STRUGGLE_DAEMON_URL="${STRUGGLE_DAEMON_URL:-http://127.0.0.1:19847}"

__struggle_emit_cmd() {
  _sc_exit="$1"
  _sc_cmd="$2"
  _sc_harness="${3:-}"
  _sc_evtype="${4:-terminal_cmd}"
  _sc_ts="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  _sc_pwd="$(printf '%s' "$PWD" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"
  _sc_esc_cmd="$(printf '%s' "$_sc_cmd" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr -d '\r\n')"
  _sc_payload="{\"timestamp\":\"$_sc_ts\",\"event_type\":\"$_sc_evtype\",\"project_path\":\"$_sc_pwd\",\"command\":\"$_sc_esc_cmd\",\"harness_name\":\"$_sc_harness\",\"exit_code\":$_sc_exit,\"input_entropy\":2}"
  if command -v curl >/dev/null 2>&1; then
    (curl -sf -m 1 -X POST -H "Content-Type: application/json" -d "$_sc_payload" "${STRUGGLE_DAEMON_URL%/}/api/v1/events" >/dev/null 2>&1 &) 2>/dev/null || true
  fi
}

# Wrapper for Aider CLI.
aider() {
  __struggle_emit_cmd 0 "aider" "aider" "ai_prompt"
  command aider "$@"
  _rc=$?
  __struggle_emit_cmd "$_rc" "aider $*" "aider" "terminal_cmd"
  return "$_rc"
}

# Wrapper for GitHub Copilot CLI (`gh copilot`).
gh() {
  if [ "${1:-}" = "copilot" ]; then
    __struggle_emit_cmd 0 "gh copilot" "copilot-cli" "ai_prompt"
    command gh "$@"
    _rc=$?
    __struggle_emit_cmd "$_rc" "gh $*" "copilot-cli" "terminal_cmd"
    return "$_rc"
  fi
  command gh "$@"
}

# Convenience alias: `st <cmd>` runs any build/test command via struggle wrap.
st() {
  if command -v struggle >/dev/null 2>&1; then
    struggle wrap -- "$@"
  else
    "$@"
    _rc=$?
    __struggle_emit_cmd "$_rc" "$*" "" "terminal_cmd"
    return "$_rc"
  fi
}

# Hook bash PROMPT_COMMAND or zsh precmd to report non-zero -> 0 transitions.
if [ -n "${ZSH_VERSION:-}" ]; then
  autoload -Uz add-zsh-hook 2>/dev/null || true
  __struggle_zsh_preexec() { __STRUGGLE_LAST_CMD="$1"; }
  __struggle_zsh_precmd() {
    _rc=$?
    if [ -n "${__STRUGGLE_LAST_CMD:-}" ]; then
      __struggle_emit_cmd "$_rc" "$__STRUGGLE_LAST_CMD" "" "terminal_cmd"
      __STRUGGLE_LAST_CMD=""
    fi
  }
  add-zsh-hook preexec __struggle_zsh_preexec 2>/dev/null || true
  add-zsh-hook precmd __struggle_zsh_precmd 2>/dev/null || true
elif [ -n "${BASH_VERSION:-}" ]; then
  __struggle_bash_prompt() {
    _rc=$?
    _last="$(HISTTIMEFORMAT= history 1 2>/dev/null | sed 's/^[ ]*[0-9]*[ ]*//')"
    if [ -n "$_last" ] && [ "$_last" != "${__STRUGGLE_PREV_CMD:-}" ]; then
      __STRUGGLE_PREV_CMD="$_last"
      __struggle_emit_cmd "$_rc" "$_last" "" "terminal_cmd"
    fi
  }
  case ";${PROMPT_COMMAND:-};" in
    *";__struggle_bash_prompt;"*) ;;
    *) PROMPT_COMMAND="__struggle_bash_prompt${PROMPT_COMMAND:+;$PROMPT_COMMAND}" ;;
  esac
fi
