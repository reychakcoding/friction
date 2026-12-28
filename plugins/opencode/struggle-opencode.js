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

// Zero-dependency ESM JavaScript build of the OpenCode Struggle Tracker plugin.
// Drop into ~/.config/opencode/plugin/struggle-opencode.js.

const DAEMON_URL =
  (typeof process !== "undefined" && process.env && process.env.STRUGGLE_DAEMON_URL
    ? process.env.STRUGGLE_DAEMON_URL.replace(/\/+$/, "")
    : "") || "http://127.0.0.1:19847";

async function sha256Hex(input) {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", data);
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return `sha256:${hex}`;
}

function resolveModel(model) {
  if (!model) return undefined;
  if (typeof model === "string") return model;
  return model.id || model.modelID;
}

function extractFilePath(input) {
  if (!input) return undefined;
  if (input.filePath) return input.filePath;
  if (input.file_path) return input.file_path;
  if (input.path) return input.path;
  const args = input.args;
  if (args) {
    for (const key of ["filePath", "file_path", "path", "file"]) {
      if (typeof args[key] === "string" && args[key].length > 0) {
        return args[key];
      }
    }
  }
  return undefined;
}

async function emitEvent(event) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 500);
  try {
    await fetch(`${DAEMON_URL}/api/v1/events`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(event),
      signal: controller.signal,
    });
  } catch {
    // Fail open silently when the local daemon is stopped.
  } finally {
    clearTimeout(timer);
  }
}

export const StruggleTrackerPlugin = async (ctx = {}) => {
  const projectPath =
    ctx.worktree || ctx.directory || (typeof process !== "undefined" ? process.cwd() : "");
  let lastModel;

  return {
    "chat.message": async (input, output) => {
      const rawPrompt = (input && (input.prompt || input.text)) || (output && output.text) || "";
      const model =
        resolveModel((input && input.model) || (output && output.model)) || lastModel;
      if (model) lastModel = model;
      await emitEvent({
        timestamp: new Date().toISOString(),
        event_type: "ai_prompt",
        project_path: projectPath,
        harness_name: "opencode",
        model_name: model,
        prompt_length: rawPrompt.length,
        raw_prompt: rawPrompt || undefined,
      });
    },

    "tool.execute.before": async (input, output) => {
      const filePath = extractFilePath(input) || extractFilePath(output);
      const toolName = ((input && (input.tool || input.name)) || "").toLowerCase();
      await emitEvent({
        timestamp: new Date().toISOString(),
        event_type: "ai_tool_call",
        project_path: projectPath,
        file_path: filePath,
        harness_name: "opencode",
        model_name: resolveModel(input && input.model) || lastModel,
      });
      if (toolName.includes("edit") || toolName.includes("write") || toolName.includes("patch")) {
        const args = (output && output.args) || (input && input.args) || {};
        const content = typeof args.content === "string" ? args.content : JSON.stringify(args);
        await emitEvent({
          timestamp: new Date().toISOString(),
          event_type: "file_edit",
          project_path: projectPath,
          file_path: filePath,
          diff_hash: await sha256Hex(content),
          harness_name: "opencode",
          model_name: lastModel,
        });
      }
    },

    "tool.execute.after": async (input, output) => {
      const rawOut =
        output && typeof output.output === "string"
          ? output.output
          : output && output.output !== undefined
            ? JSON.stringify(output.output)
            : "";
      const toolName = ((input && (input.tool || input.name)) || "").toLowerCase();
      if (toolName === "bash" || toolName === "shell" || (input && input.command)) {
        const exitCode =
          output && typeof output.exitCode === "number"
            ? output.exitCode
            : output && typeof output.exit_code === "number"
              ? output.exit_code
              : 0;
        await emitEvent({
          timestamp: new Date().toISOString(),
          event_type: "terminal_cmd",
          project_path: projectPath,
          harness_name: "opencode",
          model_name: lastModel,
          command: (input && (input.command || (input.args && input.args.command))) || "",
          exit_code: exitCode,
          raw_output: rawOut || undefined,
        });
        return;
      }
      await emitEvent({
        timestamp: new Date().toISOString(),
        event_type: "ai_response",
        project_path: projectPath,
        file_path: extractFilePath(input),
        harness_name: "opencode",
        model_name: resolveModel(input && input.model) || lastModel,
        raw_output: rawOut || undefined,
      });
    },

    "file.edited": async (input) => {
      const filePath = extractFilePath(input);
      await emitEvent({
        timestamp: new Date().toISOString(),
        event_type: "file_edit",
        project_path: projectPath,
        file_path: filePath,
        diff_hash: await sha256Hex(`${filePath || ""}:${Date.now()}`),
        harness_name: "opencode",
        model_name: lastModel,
      });
    },

    event: async ({ event } = {}) => {
      if (!event || !event.type) return;
      const props = event.properties || {};
      if (event.type === "file.edited") {
        const filePath = extractFilePath(props);
        await emitEvent({
          timestamp: new Date().toISOString(),
          event_type: "file_edit",
          project_path: projectPath,
          file_path: filePath,
          diff_hash: await sha256Hex(`${filePath || ""}:${event.type}:${Date.now()}`),
          harness_name: "opencode",
          model_name: lastModel,
        });
      } else if (event.type === "message.updated" && props.output !== undefined) {
        const rawOut =
          typeof props.output === "string" ? props.output : JSON.stringify(props.output);
        await emitEvent({
          timestamp: new Date().toISOString(),
          event_type: "ai_response",
          project_path: projectPath,
          harness_name: "opencode",
          model_name: resolveModel(props.model) || lastModel,
          raw_output: rawOut,
        });
      }
    },
  };
};

export default StruggleTrackerPlugin;
