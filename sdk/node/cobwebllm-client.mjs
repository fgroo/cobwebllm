/**
 * CobwebLLM v3.4 — Zero-Proxy, Zero-CA Direct-IPC Client for Node.js Custom Harnesses.
 * Connects over Linux Unix Domain Socket ($XDG_RUNTIME_DIR/cobwebllm-$UID.sock) with HTTP fallback.
 */
import http from "node:http";
import fs from "node:fs";
import path from "node:path";

export class CobwebLLMClient {
  constructor({ harnessName = "custom-node-harness", socketPath = "", httpUrl = "" } = {}) {
    this.harnessName = harnessName;
    this.httpUrl = (httpUrl || process.env.COBWEBLLM_IPC_URL || process.env.SUPERFILTER_IPC_URL /* lint:allow-legacy-name */ || "http://127.0.0.1:8898").replace(/\/$/, "");
    if (socketPath) {
      this.socketPath = socketPath;
    } else if ((process.env.COBWEBLLM_IPC_SOCK || process.env.SUPERFILTER_IPC_SOCK /* lint:allow-legacy-name */) && fs.existsSync(process.env.COBWEBLLM_IPC_SOCK || process.env.SUPERFILTER_IPC_SOCK)) {
      this.socketPath = process.env.COBWEBLLM_IPC_SOCK || process.env.SUPERFILTER_IPC_SOCK; // lint:allow-legacy-name
    } else {
      const xdg = process.env.XDG_RUNTIME_DIR || "/tmp";
      const uid = typeof process.getuid === "function" ? process.getuid() : 1000;
      const cand = path.join(xdg, `cobwebllm-${uid}.sock`);
      this.socketPath = fs.existsSync(cand) ? cand : "";
    }
  }

  _post(apiPath, payload) {
    return new Promise((resolve, reject) => {
      const data = Buffer.from(JSON.stringify(payload), "utf-8");
      const opts = {
        method: "POST",
        path: apiPath,
        headers: { "Content-Type": "application/json", "Content-Length": data.length },
      };
      if (this.socketPath && fs.existsSync(this.socketPath)) {
        opts.socketPath = this.socketPath;
      } else {
        const u = new URL(this.httpUrl);
        opts.hostname = u.hostname;
        opts.port = u.port || 8898;
      }

      const req = http.request(opts, (res) => {
        let out = "";
        res.setEncoding("utf-8");
        res.on("data", (c) => (out += c));
        res.on("end", () => {
          try { resolve(out ? JSON.parse(out) : {}); } catch (e) { reject(e); }
        });
      });
      req.on("error", reject);
      req.write(data);
      req.end();
    });
  }

  filterRequest(targetUrl, body) {
    return this._post("/ipc/v1/filter_request", {
      adapter: "direct_ipc",
      harness_name: this.harnessName,
      target_url: targetUrl,
      body,
    });
  }

  rehydrateText(turnId, sessionId, text, { jsonSafe = false, isFirst = false } = {}) {
    return this._post("/ipc/v1/rehydrate_text", {
      turn_id: turnId,
      session_id: sessionId,
      text,
      json_safe: jsonSafe,
      is_first: isFirst,
    });
  }

  inspectTool(turnId, sessionId, modelId, toolName, argsStr, rawFormat = "json") {
    return this._post("/ipc/v1/inspect_tool", {
      turn_id: turnId,
      session_id: sessionId,
      model_id: modelId,
      tool_name: toolName,
      arguments: argsStr,
      raw_format: rawFormat,
    });
  }

  completeTurn(turnId, filteredOutput, toolCalls = []) {
    return this._post("/ipc/v1/complete_turn", {
      turn_id: turnId,
      filtered_output: filteredOutput,
      tool_calls: toolCalls,
    });
  }
}
