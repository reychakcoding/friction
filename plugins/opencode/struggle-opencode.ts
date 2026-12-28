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

// Native OpenCode plugin forwarding AI harness activity to the local
// Struggle Tracker daemon on http://127.0.0.1:19847.
// Raw prompts/output are sent only to loopback for the local SQLite vault;
// they never leave your machine during normal sync.

export interface StruggleEvent {
  timestamp: string;
  event_type:
    | "ai_prompt"
    | "ai_tool_call"
    | "ai_response"
    | "file_edit"
    | "file_read"
    | "terminal_cmd";
  project_path?: string;
  file_path?: string;
  diff_hash?: string;
  exit_code?: number;
  prompt_length?: number;
  model_name?: string;
  harness_name: string;
  raw_prompt?: string;
  raw_output?: string;
  command?: string;
  input_entropy?: number;
}

export interface OpenCodePluginContext {
  directory?: string;
  worktree?: string;
}

interface HookPayload {
  prompt?: string;
  text?: string;
  model?: string | { id?: string; modelID?: string };
  tool?: string;
  name?: string;
  filePath?: string;
  file_path?: string;
  path?: string;
  args?: Record<string, unknown>;
  output?: unknown;
  command?: string;
  exitCode?: number;
  exit_code?: number;
}

const DAEMON_URL =
  process.env.STRUGGLE_DAEMON_URL?.replace(/\/+$/, "") ||
  "http://127.0.0.1:19847";

async function sha256Hex(input: string): Promise<string> {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", data);
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return `sha256:${hex}`;
}

function resolveModel(model: HookPayload["model"]): string | undefined {
  if (!model) return undefined;
  if (typeof model === "string") return model;
  return model.id || model.modelID;
}

function extractFilePath(input: HookPayload): string | undefined {
  if (input.filePath) return input.filePath;
  if (input.file_path) return input.file_path;
  if (input.path) return input.path;
  const args = input.args;
  if (args) {
    for (const key of ["filePath", "file_path", "path", "file"]) {
      const value = args[key];
      if (typeof value === "string" && value.length > 0) return value;
    }
  }
  return undefined;
}

async function emitEvent(event: StruggleEvent): Promise<void> {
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

export const StruggleTrackerPlugin = async (ctx: OpenCodePluginContext = {}) => {
  const projectPath = ctx.worktree || ctx.directory || process.cwd();
  let lastModel: string | undefined;

  return {
    "chat.message": async (input: HookPayload, output?: HookPayload) => {
      const rawPrompt = input?.prompt ?? input?.text ?? output?.text ?? "";
      const model = resolveModel(input?.model ?? output?.model) ?? lastModel;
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

    "tool.execute.before": async (input: HookPayload, output?: HookPayload) => {
      const filePath = extractFilePath(input) ?? extractFilePath(output ?? {});
      const toolName = (input?.tool || input?.name || "").toLowerCase();
      await emitEvent({
        timestamp: new Date().toISOString(),
        event_type: "ai_tool_call",
        project_path: projectPath,
        file_path: filePath,
        harness_name: "opencode",
        model_name: resolveModel(input?.model) ?? lastModel,
      });
      if (toolName.includes("edit") || toolName.includes("write") || toolName.includes("patch")) {
        const content =
          typeof output?.args?.content === "string"
            ? output.args.content
            : JSON.stringify(output?.args ?? input?.args ?? {});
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

    "tool.execute.after": async (input: HookPayload, output?: HookPayload) => {
      const rawOut =
        typeof output?.output === "string"
          ? output.output
          : output?.output !== undefined
            ? JSON.stringify(output.output)
            : "";
      const toolName = (input?.tool || input?.name || "").toLowerCase();
      if (toolName === "bash" || toolName === "shell" || input?.command) {
        const exitCode =
          typeof output?.exitCode === "number"
            ? output.exitCode
            : typeof output?.exit_code === "number"
              ? output.exit_code
              : 0;
        await emitEvent({
          timestamp: new Date().toISOString(),
          event_type: "terminal_cmd",
          project_path: projectPath,
          harness_name: "opencode",
          model_name: lastModel,
          command: input?.command ?? String(input?.args?.command ?? ""),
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
        model_name: resolveModel(input?.model) ?? lastModel,
        raw_output: rawOut || undefined,
      });
    },

    "file.edited": async (input: HookPayload) => {
      const filePath = extractFilePath(input);
      const diffSource = `${filePath ?? ""}:${Date.now()}`;
      await emitEvent({
        timestamp: new Date().toISOString(),
        event_type: "file_edit",
        project_path: projectPath,
        file_path: filePath,
        diff_hash: await sha256Hex(diffSource),
        harness_name: "opencode",
        model_name: lastModel,
      });
    },

    event: async ({ event }: { event?: { type?: string; properties?: HookPayload } }) => {
      if (!event?.type) return;
      const props = event.properties ?? {};
      if (event.type === "file.edited") {
        const filePath = extractFilePath(props);
        await emitEvent({
          timestamp: new Date().toISOString(),
          event_type: "file_edit",
          project_path: projectPath,
          file_path: filePath,
          diff_hash: await sha256Hex(`${filePath ?? ""}:${event.type}:${Date.now()}`),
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
          model_name: resolveModel(props.model) ?? lastModel,
          raw_output: rawOut,
        });
      }
    },
  };
};

export default StruggleTrackerPlugin;
