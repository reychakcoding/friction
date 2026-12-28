// SPDX-FileCopyrightText: 2026 The Struggle Tracker Authors
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

"use strict";

const crypto = require("crypto");
const http = require("http");
const path = require("path");
const vscode = require("vscode");

function getConfig() {
  const cfg = vscode.workspace.getConfiguration("struggleTracker");
  return {
    enabled: cfg.get("enabled", true),
    daemonUrl: String(cfg.get("daemonUrl", "http://127.0.0.1:19847")).replace(/\/+$/, ""),
  };
}

function sha256Hex(text) {
  return "sha256:" + crypto.createHash("sha256").update(String(text || "")).digest("hex");
}

function projectPathForUri(uri) {
  if (!uri) {
    const folders = vscode.workspace.workspaceFolders;
    return folders && folders.length > 0 ? folders[0].uri.fsPath : "";
  }
  const folder = vscode.workspace.getWorkspaceFolder(uri);
  if (folder) return folder.uri.fsPath;
  return path.dirname(uri.fsPath);
}

function sendEvent(event) {
  const cfg = getConfig();
  if (!cfg.enabled) return;

  let url;
  try {
    url = new URL(cfg.daemonUrl + "/api/v1/events");
  } catch {
    return;
  }

  // Strictly refuse non-loopback endpoints from the editor extension.
  if (url.hostname !== "127.0.0.1" && url.hostname !== "localhost" && url.hostname !== "::1") {
    return;
  }

  const body = JSON.stringify(event);
  const req = http.request(
    {
      hostname: url.hostname,
      port: url.port || 19847,
      path: url.pathname,
      method: "POST",
      timeout: 500,
      headers: {
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(body),
      },
    },
    (res) => {
      res.resume();
    }
  );
  req.on("error", () => {});
  req.on("timeout", () => req.destroy());
  req.write(body);
  req.end();
}

function activate(context) {
  const lastEditSent = new Map();
  let entropyCounter = 0;

  const onEditorChange = vscode.window.onDidChangeActiveTextEditor((editor) => {
    if (!editor || editor.document.uri.scheme !== "file") return;
    sendEvent({
      timestamp: new Date().toISOString(),
      event_type: "file_read",
      project_path: projectPathForUri(editor.document.uri),
      file_path: editor.document.uri.fsPath,
      input_entropy: 1,
    });
  });

  const onDocChange = vscode.workspace.onDidChangeTextDocument((e) => {
    if (!e || e.document.uri.scheme !== "file" || e.contentChanges.length === 0) return;
    entropyCounter += e.contentChanges.length;

    const fsPath = e.document.uri.fsPath;
    const now = Date.now();
    const prev = lastEditSent.get(fsPath) || 0;
    if (now - prev < 2000) return;

    lastEditSent.set(fsPath, now);
    const entropy = entropyCounter;
    entropyCounter = 0;

    sendEvent({
      timestamp: new Date().toISOString(),
      event_type: "file_edit",
      project_path: projectPathForUri(e.document.uri),
      file_path: fsPath,
      diff_hash: sha256Hex(`${fsPath}:${e.document.version}:${e.document.lineCount}`),
      input_entropy: Math.max(1, entropy),
    });
  });

  const onDocSave = vscode.workspace.onDidSaveTextDocument((doc) => {
    if (!doc || doc.uri.scheme !== "file") return;
    sendEvent({
      timestamp: new Date().toISOString(),
      event_type: "file_edit",
      project_path: projectPathForUri(doc.uri),
      file_path: doc.uri.fsPath,
      diff_hash: sha256Hex(`${doc.uri.fsPath}:${doc.version}:${doc.getText().length}`),
      input_entropy: Math.max(1, entropyCounter),
    });
    entropyCounter = 0;
  });

  const onWindowState = vscode.window.onDidChangeWindowState((state) => {
    sendEvent({
      timestamp: new Date().toISOString(),
      event_type: "focus_change",
      focus_target: state.focused ? "ide" : "non_dev",
      duration_seconds: state.focused ? 1 : 0,
      input_entropy: 0,
    });
  });

  context.subscriptions.push(onEditorChange, onDocChange, onDocSave, onWindowState);

  // Track integrated terminal command exit codes when shell integration is available.
  if (typeof vscode.window.onDidEndTerminalShellExecution === "function") {
    const onShellEnd = vscode.window.onDidEndTerminalShellExecution((ev) => {
      const exitCode = typeof ev.exitCode === "number" ? ev.exitCode : 0;
      const cwd =
        (ev.execution && ev.execution.cwd && ev.execution.cwd.fsPath) ||
        projectPathForUri(null);
      const cmdLine =
        (ev.execution && ev.execution.commandLine && ev.execution.commandLine.value) || "";

      sendEvent({
        timestamp: new Date().toISOString(),
        event_type: "terminal_cmd",
        project_path: cwd,
        command: cmdLine,
        exit_code: exitCode,
        input_entropy: 2,
      });
    });
    context.subscriptions.push(onShellEnd);
  }
}

function deactivate() {}

module.exports = { activate, deactivate };
