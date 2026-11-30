/*
 * CobwebLLM v3 - Certificate-Free & Proxy-Free Node.js Runtime-Hook
 * Loaded via: NODE_OPTIONS=--require "path/to/node-preload.cjs"
 * Intercepts globalThis.fetch BEFORE TLS encryption and delegates JSON filtering
 * and rehydration to CobwebLLM's local Direct-IPC endpoint (no CA needed!).
 *
 * Failure policy (plan §3.2):
 *   - IPC unreachable before anything was sent  -> the request proceeds unfiltered (documented
 *                                                 default, infer.FailOpen).
 *   - IPC blocks the request                    -> the call resolves with a 403 Response.
 *   - Once the filtered request has been sent, a failure during rehydration falls back to the
 *     raw upstream response. The original request is never sent a second time.
 */
(function () {
  "use strict";
  const http = require("http");
  const fs = require("fs");
  // The pre-rename names of the three variables stay accepted for existing harness configurations.
  const env = (current, legacy) => process.env[current] || process.env[legacy]; //lint:allow-legacy-name
  const ipcBase = (env("COBWEBLLM_IPC_URL", "SUPERFILTER_IPC_URL") || "http://127.0.0.1:8898").replace(/\/$/, ""); //lint:allow-legacy-name
  // The 0600 Unix socket when COBWEBLLM_IPC_SOCK names one: no TCP port is involved. Callers
  // on the socket send "Host: localhost"; the TCP listener's same-origin guard does not apply.
  const sockEnv = env("COBWEBLLM_IPC_SOCK", "SUPERFILTER_IPC_SOCK"); //lint:allow-legacy-name
  const sockPath = sockEnv && fs.existsSync(sockEnv) ? sockEnv : "";
  const harnessName = env("COBWEBLLM_HARNESS_NAME", "SUPERFILTER_HARNESS_NAME") || "node-harness"; //lint:allow-legacy-name
  const origFetch = globalThis.fetch;
  if (typeof origFetch !== "function") return;

  function postSocket(path, body) {
    return new Promise((resolve, reject) => {
      const req = http.request(
        {
          socketPath: sockPath,
          path,
          method: "POST",
          headers: { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) },
        },
        (res) => {
          let data = "";
          res.setEncoding("utf8");
          res.on("data", (chunk) => (data += chunk));
          res.on("end", () => {
            try {
              resolve(JSON.parse(data));
            } catch (err) {
              reject(err);
            }
          });
        }
      );
      req.on("error", reject);
      req.end(body);
    });
  }

  async function callIPC(path, payload) {
    const body = JSON.stringify(payload);
    if (sockPath) {
      try {
        return await postSocket(path, body);
      } catch (_err) {
        // socket refused: fall back to the HTTP endpoint
      }
    }
    const res = await origFetch(ipcBase + path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
    });
    return res.json();
  }

  // Asks CobwebLLM about a request. Returns { nextInit, turnId, sessionId } when it must be
  // when it is blocked, or null when it should pass untouched.
  async function decide(url, init, body) {
    let filtered;
    try {
      filtered = await callIPC("/ipc/v1/filter_request", {
        adapter: "runtime_hook",
        harness_name: harnessName,
        target_url: url,
        body,
      });
    } catch (_err) {
      return null; // IPC unreachable or answer unusable: fail-open (documented default)
    }
    if (!filtered || !filtered.is_llm) return null;
    if (filtered.blocked) {
      return {
        response: new Response(
          JSON.stringify({ error: { message: "CobwebLLM blockiert: " + (filtered.reason || "Policy") } }),
          { status: 403, headers: { "Content-Type": "application/json" } }
        ),
      };
    }
    return {
      nextInit: Object.assign({}, init, { body: JSON.stringify(filtered.body) }),
      turnId: filtered.turn_id,
      sessionId: filtered.session_id,
    };
  }

  globalThis.fetch = async function cobwebllmFetch(input, init) {
    const url = typeof input === "string" ? input : (input && input.url) || "";
    if (!url || url.startsWith(ipcBase)) {
      return origFetch(input, init);
    }
    const method = ((init && init.method) || (input && input.method) || "GET").toUpperCase();
    if (method !== "POST" || !init || typeof init.body !== "string") {
      return origFetch(input, init);
    }
    const trimmed = init.body.trim();
    if (!trimmed.startsWith("{")) {
      return origFetch(input, init);
    }
    let body;
    try {
      body = JSON.parse(trimmed);
    } catch (_err) {
      return origFetch(input, init);
    }

    const verdict = await decide(url, init, body);
    if (!verdict) {
      return origFetch(input, init);
    }
    if (verdict.response) {
      return verdict.response;
    }

    // The filtered request is decided. Nothing below may send the original.
    const upstreamRes = await origFetch(input, verdict.nextInit);
    const ct = (upstreamRes.headers.get("content-type") || "").toLowerCase();

    if (ct.includes("application/json")) {
      const rawText = await upstreamRes.text();
      const rehyd = await callIPC("/ipc/v1/rehydrate_text", {
        turn_id: verdict.turnId,
        session_id: verdict.sessionId,
        text: rawText,
        json_safe: true,
        is_first: true,
      }).catch(() => null);
      await callIPC("/ipc/v1/complete_turn", {
        turn_id: verdict.turnId,
        filtered_output: rawText.slice(0, 4000),
        tool_calls: [],
      }).catch(() => {});
      return new Response((rehyd && rehyd.text) || rawText, {
        status: upstreamRes.status,
        statusText: upstreamRes.statusText,
        headers: upstreamRes.headers,
      });
    }

    if (ct.includes("text/event-stream") && upstreamRes.body && typeof TransformStream === "function") {
      const dec = new TextDecoder();
      const enc = new TextEncoder();
      let first = true;
      let acc = "";
      const ts = new TransformStream({
        async transform(chunk, controller) {
          const text = dec.decode(chunk, { stream: true });
          acc += text;
          const rehyd = await callIPC("/ipc/v1/rehydrate_text", {
            turn_id: verdict.turnId,
            session_id: verdict.sessionId,
            text,
            json_safe: true,
            is_first: first,
          }).catch(() => ({ text }));
          first = false;
          controller.enqueue(enc.encode((rehyd && rehyd.text) || text));
        },
        async flush() {
          await callIPC("/ipc/v1/complete_turn", {
            turn_id: verdict.turnId,
            filtered_output: acc.slice(0, 4000),
            tool_calls: [],
          }).catch(() => {});
        },
      });
      return new Response(upstreamRes.body.pipeThrough(ts), {
        status: upstreamRes.status,
        statusText: upstreamRes.statusText,
        headers: upstreamRes.headers,
      });
    }

    return upstreamRes;
  };
})();
