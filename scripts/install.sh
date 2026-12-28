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

# One-line cross-platform installer for macOS and Linux.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/reychakcoding/struggle-tracker/main/scripts/install.sh | sh
#   STRUGGLE_REPO_DIR=/path/to/struggle-tracker sh scripts/install.sh

set -eu

REPO_URL="${STRUGGLE_RELEASE_BASE:-https://github.com/reychakcoding/struggle-tracker/releases/latest/download}"
INSTALL_DIR="${STRUGGLE_INSTALL_DIR:-$HOME/.local/bin}"
STRUGGLE_HOME="$HOME/.struggle"
SCRIPT_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd || pwd)"
REPO_DIR="${STRUGGLE_REPO_DIR:-$(cd "$SCRIPT_DIR/.." 2>/dev/null && pwd || true)}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$OS" in
  darwin) OS="darwin" ;;
  linux)  OS="linux" ;;
  *)
    echo "Unsupported OS: $OS" >&2
    exit 1
    ;;
esac
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

BIN_NAME="struggle-${OS}-${ARCH}"
mkdir -p "$INSTALL_DIR" "$STRUGGLE_HOME/hooks" "$STRUGGLE_HOME/git-hooks"

if [ -n "$REPO_DIR" ] && [ -f "$REPO_DIR/dist/$BIN_NAME" ]; then
  echo "Installing local binary $REPO_DIR/dist/$BIN_NAME -> $INSTALL_DIR/struggle"
  cp "$REPO_DIR/dist/$BIN_NAME" "$INSTALL_DIR/struggle"
else
  TMP_BIN="$(mktemp)"
  trap 'rm -f "$TMP_BIN"' EXIT
  echo "Downloading $REPO_URL/$BIN_NAME ..."
  curl -fsSL "$REPO_URL/$BIN_NAME" -o "$TMP_BIN"
  mv "$TMP_BIN" "$INSTALL_DIR/struggle"
fi
chmod 755 "$INSTALL_DIR/struggle"

# Register OS autostart (macOS LaunchAgent or Linux systemd --user service).
if [ "$OS" = "darwin" ]; then
  PLIST_DIR="$HOME/Library/LaunchAgents"
  PLIST_PATH="$PLIST_DIR/com.hackclub.struggle.plist"
  mkdir -p "$PLIST_DIR"
  cat > "$PLIST_PATH" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.hackclub.struggle</string>
  <key>ProgramArguments</key>
  <array>
    <string>$INSTALL_DIR/struggle</string>
    <string>daemon</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$STRUGGLE_HOME/daemon.log</string>
  <key>StandardErrorPath</key><string>$STRUGGLE_HOME/daemon.err</string>
</dict>
</plist>
EOF
  launchctl unload "$PLIST_PATH" >/dev/null 2>&1 || true
  launchctl load "$PLIST_PATH" >/dev/null 2>&1 || true
  echo "Registered macOS LaunchAgent at $PLIST_PATH"
elif [ "$OS" = "linux" ] && command -v systemctl >/dev/null 2>&1; then
  UNIT_DIR="$HOME/.config/systemd/user"
  UNIT_PATH="$UNIT_DIR/struggle.service"
  mkdir -p "$UNIT_DIR"
  cat > "$UNIT_PATH" <<EOF
[Unit]
Description=Struggle Tracker local daemon
After=network.target

[Service]
ExecStart=$INSTALL_DIR/struggle daemon
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
EOF
  systemctl --user daemon-reload >/dev/null 2>&1 || true
  systemctl --user enable --now struggle.service >/dev/null 2>&1 || true
  echo "Registered systemd user service at $UNIT_PATH"
fi

# Auto-configure detected AI harnesses when plugin files are available.
if [ -n "$REPO_DIR" ] && [ -d "$REPO_DIR/plugins" ]; then
  # OpenCode
  if [ -d "$HOME/.config/opencode" ] || command -v opencode >/dev/null 2>&1; then
    mkdir -p "$HOME/.config/opencode/plugin"
    cp "$REPO_DIR/plugins/opencode/struggle-opencode.js" "$HOME/.config/opencode/plugin/struggle-opencode.js"
    echo "Configured OpenCode plugin."
  fi

  # Claude Code
  if [ -d "$HOME/.claude" ] || command -v claude >/dev/null 2>&1; then
    cp "$REPO_DIR/plugins/claude-code/hook.sh" "$STRUGGLE_HOME/hooks/claude-hook.sh"
    chmod 755 "$STRUGGLE_HOME/hooks/claude-hook.sh"
    mkdir -p "$HOME/.claude"
    if [ ! -f "$HOME/.claude/settings.json" ]; then
      cp "$REPO_DIR/plugins/claude-code/settings.json" "$HOME/.claude/settings.json"
    fi
    echo "Configured Claude Code hook at $STRUGGLE_HOME/hooks/claude-hook.sh"
  fi

  # Cursor / VS Code / Windsurf / Antigravity
  for EXT_ROOT in "$HOME/.vscode/extensions" "$HOME/.cursor/extensions" "$HOME/.windsurf/extensions" "$HOME/.antigravity/extensions"; do
    if [ -d "$EXT_ROOT" ]; then
      TARGET="$EXT_ROOT/hackclub.struggle-tracker-0.1.0"
      mkdir -p "$TARGET"
      cp "$REPO_DIR/plugins/cursor-vscode/package.json" "$REPO_DIR/plugins/cursor-vscode/extension.js" "$TARGET/"
      echo "Installed editor extension to $TARGET"
    fi
  done

  # Aider / shell wrapper & Git hooks
  cp "$REPO_DIR/plugins/aider-cli/struggle-shell.sh" "$STRUGGLE_HOME/hooks/struggle-shell.sh"
  chmod 755 "$STRUGGLE_HOME/hooks/struggle-shell.sh"
  if command -v git >/dev/null 2>&1; then
    cp "$REPO_DIR/plugins/aider-cli/post-commit" "$STRUGGLE_HOME/git-hooks/post-commit"
    cp "$REPO_DIR/plugins/aider-cli/post-checkout" "$STRUGGLE_HOME/git-hooks/post-checkout"
    chmod 755 "$STRUGGLE_HOME/git-hooks/post-commit" "$STRUGGLE_HOME/git-hooks/post-checkout"
    git config --global core.hooksPath "$STRUGGLE_HOME/git-hooks"
    echo "Configured global Git hooks at $STRUGGLE_HOME/git-hooks"
  fi
fi

echo "Struggle Tracker installed! Ensure $INSTALL_DIR is on your PATH."
echo "Run 'struggle status' to verify."
