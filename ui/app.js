(function () {
  "use strict";

  const state = {
    tab: "setup",
    theme: localStorage.getItem("sf_theme") || "light",
    devMode: false,
    agentFirewall: localStorage.getItem("sf_firewall") === "true", // Default OFF = pure PII filter
    animVariant: localStorage.getItem("sf_anim_variant") || "morph", // "morph" | "scramble" | "wave"
    captureMode: "env_proxy",
    wpsActive: false,
    wpsTimer: null,
    wpsSeconds: 0,
    sysProxyActive: false,
    tokens: new Map(),
    parsedTools: [],
    bypassActive: false,
    streamRawText: "",
    streamThinkingText: "",
    streamToolName: "",
    toolStreamText: "",
    isStreamingResponse: false,
    auditOpen: false,
    auditRecords: [],
    radarCandidates: new Map(),
    activeGateID: null,

    // Active timers (always cleared cleanly on new turn so nothing ever loops forever!)
    connectorTimer: null,
    tokenizerTimers: [],
    tokenizerRunId: 0,

    // Dev-mode Filter-Ticker state
    tickerStartTs: 0,
    tickerForwardTs: 0,
    tickerInterval: null,
    tickerEndpoint: "",
    tickerSummaryPrefix: "",
  };

  const $ = (id) => document.getElementById(id);

  function applyTheme(t) {
    state.theme = t;
    document.documentElement.setAttribute("data-theme", t);
    localStorage.setItem("sf_theme", t);
    $("btnTheme").textContent = t === "dark" ? "☾" : "☀";
  }

  function applyAgentFirewallUI(enabled) {
    state.agentFirewall = !!enabled;
    localStorage.setItem("sf_firewall", String(state.agentFirewall));
    const btn = $("btnAgentFirewall");
    btn.classList.toggle("active", state.agentFirewall);
    btn.setAttribute("aria-pressed", String(state.agentFirewall));
    const fwLabel = $("fwLabel");
    if (fwLabel) fwLabel.textContent = state.agentFirewall ? "Agent-Firewall: AN" : "Agent-Firewall";

    // Show or hide tool-call authorization panel & firewall elements cleanly!
    $("parsedToolsPanel").classList.toggle("hidden", !state.agentFirewall);
    if (!state.agentFirewall) {
      $("toolGateCard").classList.add("hidden");
      $("toolStreamBox").classList.add("hidden");
      $("rehydrateToolBox").classList.add("hidden");
    }
  }

  async function toggleAgentFirewall() {
    const next = !state.agentFirewall;
    applyAgentFirewallUI(next);
    try {
      await fetch("/api/firewall/toggle", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled: next }),
      });
    } catch (e) {}
  }

  function applyBypassUI(bypassed) {
    state.bypassActive = !!bypassed;
    const btn = $("btnPower");
    btn.classList.toggle("bypassed", state.bypassActive);
    btn.setAttribute("aria-pressed", String(state.bypassActive));
    btn.textContent = state.bypassActive ? "⏻ Aus (Durchlauf)" : "⏻";
    $("bypassBanner").classList.toggle("hidden", !state.bypassActive);
    $("connDot").style.background = state.bypassActive ? "var(--amber)" : "var(--green)";

    if (state.bypassActive) {
      cancelTokenizerAnimation();
      setConnectorState("idle");
      $("flowDirectionPill").className = "flow-pill";
      $("flowDirectionText").textContent = "Durchlauf-Modus · alle Harnesses laufen ungefiltert weiter";
      $("signalPill").className = "signal-pill idle";
      $("signalPill").textContent = "Durchlauf (AUS)";
      $("dispatchSignal").className = "dispatch-signal";
      $("dispatchText").textContent = "Ungefilterter Direkt-Durchlauf aktiv";
      $("dispatchDir").textContent = "⇄";
    } else {
      // Filter wieder SCHARF: auch Flow-Banner & Signale sauber zuruecksetzen
      // (vorher blieb "Durchlauf-Modus ..." stehen, obwohl der Filter aktiv war)
      $("flowDirectionPill").className = "flow-pill";
      $("flowDirectionText").textContent = "Bereit für KI-Traffic · Filter aktiv";
      $("signalPill").className = "signal-pill idle";
      $("signalPill").textContent = "Bereit";
      $("dispatchSignal").className = "dispatch-signal";
      $("dispatchText").textContent = "Kein aktiver Transfer";
      $("dispatchDir").textContent = "•";
    }
  }

  async function setBypassMode(bypass) {
    try {
      const res = await fetch("/api/bypass", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ bypass: !!bypass }),
      });
      const data = await res.json();
      if (data.ok) {
        applyBypassUI(!!data.bypass_active);
        loadStatus();
      }
    } catch (e) {}
  }

  async function hardShutdownProcess() {
    const ok = confirm(
      "CobwebLLM-Prozess wirklich komplett beenden?\n\n" +
      "Achtung: Dadurch wird Port 8899 geschlossen. Bereits gestartete Proxy-Harnesses müssen danach neu gestartet werden.\n" +
      "(Wenn Harnesses ungefiltert weiterlaufen sollen, reicht der Durchlauf-Modus.)"
    );
    if (!ok) return;
    try {
      await fetch("/api/shutdown", { method: "POST" });
      document.body.innerHTML = `<div style="display:grid;place-items:center;height:100vh;font-family:Segoe UI,sans-serif;color:#656e7b;text-align:center;"><div><h2 style="margin-bottom:8px;">CobwebLLM v3.3 Prozess beendet</h2><p>Proxy-gekoppelte Harnesses bei Bedarf neu starten.</p></div></div>`;
    } catch (e) {}
  }

  function renderLiveStreamCol1() {
    const box = $("col1Content");
    const parts = [];
    if (state.streamThinkingText) {
      parts.push(`<div class="stream-thinking">${highlightPlaceholders(state.streamThinkingText)}</div>`);
    }
    if (state.streamRawText) {
      parts.push(`<div>${highlightPlaceholders(state.streamRawText)}${state.isStreamingResponse && !state.toolStreamText ? '<span class="stream-cursor"></span>' : ""}</div>`);
    }
    if (state.toolStreamText || state.streamToolName) {
      parts.push(
        `<div class="stream-tool-inline"><strong>⚙ ${escapeHTML(state.streamToolName || "tool_call")}</strong>
${highlightPlaceholders(state.toolStreamText)}${state.isStreamingResponse ? '<span class="stream-cursor"></span>' : ""}</div>`
      );
    }
    if (parts.length === 0) {
      box.innerHTML = `<span style="color:var(--text-muted)">Streamt Tokens bis Abschluss…</span>`;
      return;
    }
    box.innerHTML = parts.join("");
    box.scrollTop = box.scrollHeight;
  }

  function toggleDevMode() {
    state.devMode = !state.devMode;
    $("btnDevMode").classList.toggle("active", state.devMode);
    $("btnDevMode").setAttribute("aria-pressed", String(state.devMode));
    $("devBar").classList.toggle("hidden", !state.devMode);
    document.querySelectorAll(".dev-only").forEach((el) => {
      el.classList.toggle("hidden", !state.devMode);
    });
  }

  function switchTab(tabName) {
    state.tab = tabName;
    $("tabBtnSetup").classList.toggle("active", tabName === "setup");
    $("tabBtnLive").classList.toggle("active", tabName === "live");
    $("viewSetup").classList.toggle("active", tabName === "setup");
    $("viewLive").classList.toggle("active", tabName === "live");
  }

  function setCaptureMode(mode) {
    state.captureMode = mode;
    $("modeEnvProxy").classList.toggle("active", mode === "env_proxy");
    $("modeRuntimeHook").classList.toggle("active", mode === "runtime_hook");
  }

  function escapeHTML(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function highlightPlaceholders(text) {
    const safe = escapeHTML(text);
    return safe.replace(/\[[A-Z0-9_]+_[0-9a-fA-F]+\]/g, (m) => `<span class="tok-masked">${m}</span>`);
  }

  function highlightRestored(text, restoredFindings) {
    let safe = escapeHTML(text);
    if (!restoredFindings || restoredFindings.length === 0) return safe;
    for (const f of restoredFindings) {
      if (!f.original) continue;
      const needle = escapeHTML(f.original);
      safe = safe.split(needle).join(`<span class="tok-restored">${needle}</span>`);
    }
    return safe;
  }

  // Splits agent boilerplate snapshot (e.g. "Current runtime context...") into collapsible header + active passage
  function splitBoilerplate(text) {
    const raw = String(text || "");
    const isBoilerplate =
      raw.startsWith("Current runtime context") ||
      raw.startsWith("<environment_details>") ||
      raw.startsWith("# Environment");
    if (isBoilerplate && raw.length > 260) {
      const paras = raw.split("\n\n");
      if (paras.length >= 2) {
        return {
          hasCtx: true,
          ctx: paras.slice(0, paras.length - 1).join("\n\n"),
          main: paras[paras.length - 1],
        };
      }
    }
    return { hasCtx: false, ctx: "", main: raw };
  }

  function renderSmartPromptHTML(text, formatter) {
    const raw = String(text || "");
    if (!raw) return "—";
    const parts = splitBoilerplate(raw);
    if (parts.hasCtx) {
      return `
        <details class="ctx-collapse">
          <summary>Kontext-Snapshot anzeigen (${parts.ctx.length} Zeichen)</summary>
          <div class="ctx-collapse-body">${formatter(parts.ctx)}</div>
        </details>
        <div>${formatter(parts.main)}</div>
      `;
    }
    return formatter(raw);
  }

  // =========================================================
  // CONNECTOR STATE MACHINE (1 <-> 2)
  //   "stream-out"      : blue flowing bar, NO arrow (waiting to see what needs filtering)
  //   "stream-in"       : green flowing bar, NO arrow (agent streaming tokens until EOS)
  //   "return-left-out" : bounded 900ms blue left-arrow (<-) returning filtered payload to Element 1 (Endpoint)
  //   "return-left-in"  : bounded 900ms green left-arrow (<-) returning restored answer to Element 1 (Harness)
  //   "idle"            : completely still (stops immediately on EOS & during Tokenizer!)
  // =========================================================
  function setConnectorState(mode) {
    const c12 = $("conn12");
    const a12 = $("arrow12");
    if (state.connectorTimer) {
      clearTimeout(state.connectorTimer);
      state.connectorTimer = null;
    }
    c12.classList.remove("flow-stream-out", "flow-stream-in", "return-left-out", "return-left-in");

    if (mode === "stream-out") {
      a12.classList.add("hidden");
      c12.classList.add("flow-stream-out");
    } else if (mode === "stream-in") {
      a12.classList.add("hidden");
      c12.classList.add("flow-stream-in");
    } else if (mode === "return-left-out" || mode === "return-left-in") {
      a12.textContent = "←";
      a12.classList.remove("hidden");
      void c12.offsetWidth;
      c12.classList.add(mode);
      // Bounded animation: ALWAYS returns cleanly to calm idle after 950ms!
      state.connectorTimer = setTimeout(() => {
        c12.classList.remove("return-left-out", "return-left-in");
        a12.classList.add("hidden");
        state.connectorTimer = null;
      }, 950);
    } else {
      a12.classList.add("hidden");
    }
  }

  function triggerDispatchFlash(kind) {
    const cls = kind === "inbound" ? "inbound-flash" : "forward-flash";
    const el = $("dispatchSignal");
    if (!el) return;
    el.classList.remove("forward-flash", "inbound-flash");
    void el.offsetWidth;
    el.classList.add(cls);
  }

  // =========================================================
  // A/B TOKENIZER ANIMATION ENGINE (Element 2)
  //   direction: "mask" (raw -> placeholder) | "restore" (placeholder -> original)
  //   variants : "morph" (A) | "scramble" (B) | "wave" (C)
  // =========================================================
  function cancelTokenizerAnimation() {
    state.tokenizerRunId++;
    state.tokenizerTimers.forEach((id) => clearTimeout(id));
    state.tokenizerTimers = [];
    const st = $("col2Stage");
    if (st) st.classList.remove("wave-mask", "wave-restore");
  }

  function scheduleTok(fn, delayMs) {
    const id = setTimeout(fn, delayMs);
    state.tokenizerTimers.push(id);
    return id;
  }

  function scrambleGlyphs(len) {
    const alphabet = "▪▫▓▒░·•#*%";
    const n = Math.max(4, Math.min(len, 16));
    let out = "";
    for (let i = 0; i < n; i++) {
      out += alphabet[(i * 7 + Math.floor(Math.random() * alphabet.length)) % alphabet.length];
    }
    return out;
  }

  // Builds DOM with <span class="tok-live"> around each exact matched PII span so the tokenizer can animate each token in place!
  function buildTokenizedPassageHTML(sourceText, pairs, direction) {
    if (!sourceText) return "—";
    if (!pairs || pairs.length === 0) {
      return direction === "mask" ? highlightPlaceholders(sourceText) : escapeHTML(sourceText);
    }

    // Find all non-overlapping occurrences of pair.from sorted by position
    const sortedPairs = [...pairs].filter((p) => p.from && p.to).sort((a, b) => b.from.length - a.from.length);
    const hits = [];
    const used = new Array(sourceText.length).fill(false);

    for (const pair of sortedPairs) {
      let pos = 0;
      while (pos < sourceText.length) {
        const idx = sourceText.indexOf(pair.from, pos);
        if (idx < 0) break;
        let overlap = false;
        for (let k = idx; k < idx + pair.from.length; k++) {
          if (used[k]) { overlap = true; break; }
        }
        if (!overlap) {
          for (let k = idx; k < idx + pair.from.length; k++) used[k] = true;
          hits.push({ start: idx, end: idx + pair.from.length, from: pair.from, to: pair.to, cat: pair.cat });
        }
        pos = idx + pair.from.length;
      }
    }

    if (hits.length === 0) {
      return direction === "mask" ? highlightPlaceholders(sourceText) : escapeHTML(sourceText);
    }
    hits.sort((a, b) => a.start - b.start);

    const initCls = direction === "mask" ? "state-raw" : "state-masked";
    let html = "";
    let cursor = 0;
    hits.forEach((h, i) => {
      if (h.start > cursor) {
        html += escapeHTML(sourceText.slice(cursor, h.start));
      }
      html += `<span class="tok-live ${initCls}" data-tok-idx="${i}" data-from="${escapeHTML(h.from)}" data-to="${escapeHTML(h.to)}" title="${escapeHTML(h.cat || "")}">${escapeHTML(h.from)}</span>`;
      cursor = h.end;
    });
    if (cursor < sourceText.length) {
      html += escapeHTML(sourceText.slice(cursor));
    }
    return html;
  }

  function runTokenizerAnimation(opts) {
    cancelTokenizerAnimation();
    const runId = state.tokenizerRunId;
    const { sourceText, finalText, pairs, direction, badgeText, onComplete } = opts;
    const variant = state.animVariant || "morph";
    const container = $("col2Content");
    const stage = $("col2Stage");

    // Extract active passage (keeps long runtime boilerplate collapsed cleanly)
    const parts = splitBoilerplate(sourceText || finalText || "");
    const chipCls = direction === "restore" ? "passage-chip restore" : "passage-chip";
    const chipHTML = badgeText ? `<div class="${chipCls}">${escapeHTML(badgeText)}</div>` : "";
    const ctxHTML = parts.hasCtx
      ? `<details class="ctx-collapse"><summary>Kontext-Snapshot anzeigen (${parts.ctx.length} Zeichen)</summary><div class="ctx-collapse-body">${direction === "mask" ? highlightPlaceholders(parts.ctx) : escapeHTML(parts.ctx)}</div></details>`
      : "";

    const bodyHTML = buildTokenizedPassageHTML(parts.main, pairs, direction);
    container.innerHTML = chipHTML + ctxHTML + `<div>${bodyHTML}</div>`;

    const spans = Array.from(container.querySelectorAll(".tok-live"));
    if (spans.length === 0) {
      // No tokens to morph — briefly show passage and hand back via left arrow
      scheduleTok(() => {
        if (state.tokenizerRunId !== runId) return;
        if (typeof onComplete === "function") onComplete();
      }, 260);
      return;
    }

    const doneCls = direction === "mask" ? "state-masked" : "state-restored";
    const detectCls = direction === "mask" ? "state-detecting" : "state-restoring";

    // Variant C: Scan-Wave sweeps across Element 2 and locks tokens as it crosses
    if (variant === "wave") {
      stage.classList.remove("wave-mask", "wave-restore");
      void stage.offsetWidth;
      stage.classList.add(direction === "mask" ? "wave-mask" : "wave-restore");
      const step = Math.min(130, Math.floor(520 / Math.max(1, spans.length)));
      spans.forEach((sp, idx) => {
        scheduleTok(() => {
          if (state.tokenizerRunId !== runId) return;
          sp.className = `tok-live ${detectCls}`;
        }, idx * step + 80);
        scheduleTok(() => {
          if (state.tokenizerRunId !== runId) return;
          sp.textContent = sp.dataset.to;
          sp.className = `tok-live ${doneCls}`;
        }, idx * step + 250);
      });
      scheduleTok(() => {
        if (state.tokenizerRunId !== runId) return;
        stage.classList.remove("wave-mask", "wave-restore");
        if (typeof onComplete === "function") onComplete();
      }, spans.length * step + 480);
      return;
    }

    // Variant B: Cipher-Tokenizer (3-step glyph scramble into pseudonym / back into original)
    if (variant === "scramble") {
      const step = Math.min(140, Math.floor(560 / Math.max(1, spans.length)));
      spans.forEach((sp, idx) => {
        const base = idx * step + 60;
        const target = sp.dataset.to || "";
        scheduleTok(() => {
          if (state.tokenizerRunId !== runId) return;
          sp.className = `tok-live ${detectCls}`;
          sp.textContent = scrambleGlyphs(target.length);
        }, base);
        scheduleTok(() => {
          if (state.tokenizerRunId !== runId) return;
          sp.className = "tok-live state-morphing";
          sp.textContent = scrambleGlyphs(target.length);
        }, base + 110);
        scheduleTok(() => {
          if (state.tokenizerRunId !== runId) return;
          sp.textContent = target;
          sp.className = `tok-live ${doneCls}`;
        }, base + 220);
      });
      scheduleTok(() => {
        if (state.tokenizerRunId !== runId) return;
        if (typeof onComplete === "function") onComplete();
      }, spans.length * step + 420);
      return;
    }

    // Variant A (Default): Token-Morph (Flip) — clean sequential highlight -> morph -> lock-in
    const step = Math.min(130, Math.floor(540 / Math.max(1, spans.length)));
    spans.forEach((sp, idx) => {
      const base = idx * step + 70;
      scheduleTok(() => {
        if (state.tokenizerRunId !== runId) return;
        sp.className = `tok-live ${detectCls}`;
      }, base);
      scheduleTok(() => {
        if (state.tokenizerRunId !== runId) return;
        sp.className = "tok-live state-morphing";
      }, base + 130);
      scheduleTok(() => {
        if (state.tokenizerRunId !== runId) return;
        sp.textContent = sp.dataset.to;
        sp.className = `tok-live ${doneCls}`;
      }, base + 230);
    });
    scheduleTok(() => {
      if (state.tokenizerRunId !== runId) return;
      if (typeof onComplete === "function") onComplete();
    }, spans.length * step + 440);
  }

  // ---------- Dev-Mode Filter-Ticker ----------
  function clearTickerTimers() {
    if (state.tickerInterval) { clearInterval(state.tickerInterval); state.tickerInterval = null; }
  }

  function startFilterTicker(endpoint) {
    clearTickerTimers();
    state.tickerStartTs = performance.now();
    state.tickerForwardTs = 0;
    state.tickerEndpoint = endpoint || "Endpoint";
    state.tickerSummaryPrefix = "";

    $("filterTicker").classList.remove("error");
    $("tStep1").className = "t-step done";
    $("tStep1Ico").textContent = "✓";
    $("tStep2").className = "t-step active";
    $("tStep2Ico").textContent = "◌";
    $("tStep2Txt").textContent = "Scan [0 ms]";
    $("tStep3").className = "t-step";
    $("tStep3Ico").textContent = "·";
    $("tStep3Txt").textContent = "Maskiert";
    $("tStep4").className = "t-step";
    $("tStep4Ico").textContent = "→";
    $("tStep4Txt").textContent = "An LLM";
    $("tickerSub").textContent = "Cache-Prüfung & Go Pre-Scan läuft…";

    state.tickerInterval = setInterval(() => {
      const elapsed = Math.round(performance.now() - state.tickerStartTs);
      $("tStep2Txt").textContent = `Scan [${elapsed} ms]`;
    }, 90);
  }

  function finishFilterTicker(stats, findingsCount, endpoint) {
    clearTickerTimers();
    state.tickerForwardTs = performance.now();
    state.tickerEndpoint = endpoint || state.tickerEndpoint;

    const ms = stats && typeof stats.filter_ms === "number"
      ? stats.filter_ms
      : Math.round(performance.now() - state.tickerStartTs);
    const total = (stats && stats.total_blocks) || 0;
    const skipped = ((stats && stats.cached_blocks) || 0) + ((stats && stats.fast_path_blocks) || 0);
    const evals = (stats && stats.evaluated_blocks) || 0;

    $("tStep1").className = "t-step done";
    $("tStep2").className = "t-step done";
    $("tStep2Ico").textContent = "✓";
    $("tStep2Txt").textContent = `Scan (${ms} ms)`;
    $("tStep3").className = "t-step done";
    $("tStep3Ico").textContent = "✓";
    $("tStep3Txt").textContent = findingsCount > 0 ? `${findingsCount} Tokens` : "Sauber";
    $("tStep4").className = "t-step waiting";
    $("tStep4Ico").textContent = "↗";
    $("tStep4Txt").textContent = "Gesendet (TTFT…)";

    const cachePart = total > 0 ? `Cache ${skipped}/${total} (${evals} neu)` : "Direkt";
    state.tickerSummaryPrefix = `${cachePart} · ${ms} ms · ${findingsCount} Tokens maskiert`;
    $("tickerSub").textContent = `${state.tickerSummaryPrefix} · Endpoint ${state.tickerEndpoint}`;

    state.tickerInterval = setInterval(() => {
      const ttft = Math.round(performance.now() - state.tickerForwardTs);
      $("tStep4Txt").textContent = `Warte (${ttft} ms)`;
    }, 100);
  }

  function confirmLLMStartedTicker(ttftMs) {
    clearTickerTimers();
    const ttft = typeof ttftMs === "number" && ttftMs > 0
      ? ttftMs
      : (state.tickerForwardTs ? Math.round(performance.now() - state.tickerForwardTs) : 0);
    $("tStep4").className = "t-step done";
    $("tStep4Ico").textContent = "✓";
    $("tStep4Txt").textContent = `LLM antwortet (${ttft} ms)`;
    if (state.tickerSummaryPrefix) {
      $("tickerSub").textContent = `${state.tickerSummaryPrefix} · TTFT ${ttft} ms`;
    }
  }

  function completeTurnTicker(ttftMs, durationMs) {
    clearTickerTimers();
    const totalS = durationMs ? (durationMs / 1000).toFixed(2) + " s" : "fertig";
    $("tStep4").className = "t-step done";
    $("tStep4Ico").textContent = "✓";
    $("tStep4Txt").textContent = `Fertig (${totalS})`;
    if (state.tickerSummaryPrefix) {
      $("tickerSub").textContent = `${state.tickerSummaryPrefix} · TTFT ${ttftMs || 0} ms · Turn gesamt ${totalS}`;
    }
  }

  function failFilterTicker(msg) {
    clearTickerTimers();
    $("filterTicker").classList.add("error");
    $("tStep2").className = "t-step err";
    $("tStep2Ico").textContent = "✕";
    $("tStep2Txt").textContent = "Fehler";
    $("tStep4").className = "t-step err";
    $("tStep4Ico").textContent = "✕";
    $("tStep4Txt").textContent = "Gestoppt";
    $("tickerSub").textContent = msg || "Klassifizierung fehlgeschlagen";
  }

  function showAlert(msg, isError) {
    const banner = $("alertBanner");
    if (!msg) { banner.classList.add("hidden"); return; }
    banner.classList.remove("hidden");
    banner.classList.toggle("err", !!isError);
    $("alertBannerText").textContent = msg;
  }

  function updateCachePill(stats) {
    const pill = $("cachePill");
    if (!stats || !stats.total_blocks) { pill.classList.add("hidden"); return; }
    const skipped = (stats.cached_blocks || 0) + (stats.fast_path_blocks || 0);
    pill.textContent = `Cache ${skipped}/${stats.total_blocks} · ${stats.filter_ms || 0} ms`;
    if (state.devMode) pill.classList.remove("hidden");
    pill.classList.toggle("warm", skipped > 0);
  }

  // ---------- Status, Plugins, Profiles, Harnesses & WPS ----------
  async function loadStatus() {
    try {
      const res = await fetch("/api/status");
      const data = await res.json();
      // Version und Brand kommen aus /api/status (buildinfo) — nirgends im UI hard-codiert.
      if (data.version) {
        const pill = document.querySelector(".version-pill");
        if (pill && pill.textContent !== data.version) {
          pill.textContent = data.version;
          document.title = (data.brand || "CobwebLLM") + " " + data.version;
        }
      }
      if (data.ipc_socket_path) {
        const sock = $("devSockPath");
        if (sock) {
          sock.textContent = "unix://" + data.ipc_socket_path;
          sock.classList.remove("hidden");
        }
      }
      // Der Agent-Firewall-Zustand liegt im Backend (persistiert); die UI folgt ihm.
      if (data.infer_config && typeof data.infer_config.tool_gate_enabled === "boolean") {
        applyAgentFirewallUI(data.infer_config.tool_gate_enabled);
      }
      if (state.backendLost) {
        state.backendLost = false;
        document.body.classList.remove("backend-lost");
        showAlert("", false);
      }
      const banner = $("backendLostBanner");
      if (banner) banner.classList.add("hidden");
      updateStatusUI(data);
    } catch (e) {
      // Backend nicht erreichbar: klar sichtbar machen statt tote Buttons
      // (sonst wirken Power-Button & Co. wie "stuck", obwohl der Prozess tot ist).
      if (!state.backendLost) {
        state.backendLost = true;
        document.body.classList.add("backend-lost");
        showAlert("Backend nicht erreichbar, der CobwebLLM-Prozess läuft nicht (mehr).", true);
        const banner = $("backendLostBanner");
        if (banner) banner.classList.remove("hidden");
        const dot = $("connDot");
        if (dot) dot.style.background = "var(--amber)";
        const btn = $("btnPower");
        if (btn) btn.textContent = "⏻ ?";
      }
    }
  }

  function syncCompiledPluginsDropdown(plugins, currentBackend) {
    const sel = $("selectBackend");
    if (!sel) return;
    const list = Array.isArray(plugins) ? plugins : [];
    $("devPluginCount").textContent = `${list.length} ${list.length === 1 ? "Plugin" : "Plugins"}`;
    $("devPluginCount").classList.toggle("on", list.length > 0);

    Array.from(sel.querySelectorAll("option[data-plugin='1']")).forEach((o) => o.remove());
    list.forEach((pl) => {
      const opt = document.createElement("option");
      opt.value = pl.id;
      opt.dataset.plugin = "1";
      opt.textContent = `★ Plugin: ${pl.name || pl.id}`;
      sel.appendChild(opt);
    });
    if (currentBackend) sel.value = currentBackend;
  }

  function updateStatusUI(s) {
    if (!s) return;
    $("devProxyAddr").textContent = s.proxy_addr || "127.0.0.1:8899";
    $("devIPCAddr").textContent = s.ipc_base_url || "http://127.0.0.1:8898";
    $("devCAPath").textContent = s.ca_cert_path || "—";
    $("devCacheCount").textContent = `${s.cache_entries || 0} Blöcke`;
    if (typeof s.lan_bypass_list === "string") $("inputLANBypass").value = s.lan_bypass_list;

    const currentBackend = (s.infer_config && s.infer_config.backend) || "pre_scan";
    syncCompiledPluginsDropdown(s.compiled_plugins || [], currentBackend);

    if (s.infer_config) {
      $("selectBackend").value = currentBackend;
      $("inputWorkerURL").value = s.infer_config.endpoint_url || "";
      $("inputTimeoutSec").value = s.infer_config.timeout_sec || 15;
      $("selectFailMode").value = s.infer_config.fail_mode || "fail_open";
      $("chkLongContext").checked = !!s.infer_config.supports_long_context;
      if (s.infer_config.llama_bin_path) $("inputLlamaBin").value = s.infer_config.llama_bin_path;
      if (s.infer_config.llama_model_path) $("inputLlamaModel").value = s.infer_config.llama_model_path;
      if (typeof s.infer_config.llama_gpu_layers === "number") $("inputLlamaNGL").value = s.infer_config.llama_gpu_layers;
    }

    const llamaOn = !!s.llama_managed_running;
    $("devLlamaState").textContent = llamaOn ? "Aktiv (:8081)" : "Aus";
    $("devLlamaState").classList.toggle("on", llamaOn);

    state.sysProxyActive = !!s.system_proxy_active;
    // Was "System-Proxy" auf dieser Maschine bedeutet (GNOME, KDE, Windows, nur Umgebung).
    const proxyMode = String(s.system_proxy_mode || "").toLowerCase();
    const proxyModeLabel = { gnome: "GNOME", kde: "KDE", windows: "Windows" }[proxyMode] || "";
    const sysProxyBtn = $("btnToggleSysProxy");
    if (proxyMode === "env" || proxyMode === "none") {
      sysProxyBtn.textContent = "System-Proxy: nicht verfügbar";
      sysProxyBtn.title = "Kein Desktop-Proxy auf diesem System, gestartete Harnesses erhalten den Proxy über ihre Umgebung.";
    } else {
      sysProxyBtn.textContent = state.sysProxyActive
        ? `System-Proxy: Aktiv${proxyModeLabel ? " (" + proxyModeLabel + ")" : ""}`
        : `System-Proxy: Aus${proxyModeLabel ? " (" + proxyModeLabel + ")" : ""}`;
      sysProxyBtn.title = proxyMode === "kde" ? "Proxy-Einstellung von KDE Plasma (kioslaverc)" : proxyMode === "gnome" ? "Proxy-Einstellung von GNOME (gsettings)" : "";
    }

    if (s.active_harness_name || s.active_harness) {
      $("activeHarnessPill").textContent = s.active_harness_name || s.active_harness;
      $("activeHarnessPill").classList.remove("hidden");
    }
    if (s.active_adapter) {
      $("activeAdapterPill").textContent = s.active_adapter;
      $("activeAdapterPill").classList.remove("hidden");
    }

    if (typeof s.bypass_active === "boolean") {
      applyBypassUI(s.bypass_active);
    }

    const trusted = !!s.ca_trusted;
    $("trustDot").classList.toggle("ok", trusted);
    $("trustText").textContent = trusted
      ? "CA aktiv (für Env-Proxy bereit)"
      : "CA einmalig aktivieren (nur für Env-Proxy)";
    $("btnTrustCA").classList.toggle("hidden", trusted);
  }

  async function loadHarnesses() {
    try {
      const res = await fetch("/api/harnesses");
      const data = await res.json();
      renderProfiles(data.profiles || []);

      const grid = $("harnessGrid");
      grid.innerHTML = "";
      (data.harnesses || []).forEach((h) => {
        const btn = document.createElement("button");
        btn.className = "harness-tile" + (h.installed ? " installed" : "") + (h.running ? " running" : "");
        const stateLabel = h.running ? "Läuft · Neu starten" : h.installed ? "Gefunden" : h.kind.toUpperCase();
        btn.innerHTML = `
          <div class="harness-top">
            <span class="harness-name">${escapeHTML(h.name)}</span>
            <span class="harness-state">${escapeHTML(stateLabel)}</span>
          </div>
          <span class="harness-desc">${escapeHTML(h.description)}</span>
        `;
        btn.addEventListener("click", () => {
          const cmd = h.command || h.process_name || h.name;
          launchHarness(cmd, h.kind, h.name, state.captureMode, $("chkInterceptLocal").checked, $("chkRestartRunning").checked || h.running);
        });
        grid.appendChild(btn);
      });
    } catch (e) {}
  }

  function renderProfiles(list) {
    const sec = $("profilesSection");
    const wrap = $("profileChips");
    if (!list || list.length === 0) { sec.classList.add("hidden"); return; }
    sec.classList.remove("hidden");
    wrap.innerHTML = "";
    list.forEach((p) => {
      const chip = document.createElement("div");
      chip.className = "profile-chip";
      const modeTag = p.capture_mode === "runtime_hook" ? " (Hook)" : "";
      chip.innerHTML = `<span>▶ ${escapeHTML(p.name)}${modeTag}</span><button class="profile-del" title="Entfernen">✕</button>`;
      chip.addEventListener("click", (ev) => {
        if (ev.target.classList.contains("profile-del")) return;
        launchHarness(p.command, p.kind, p.name, p.capture_mode || state.captureMode, !!p.intercept_localhost, $("chkRestartRunning").checked);
      });
      chip.querySelector(".profile-del").addEventListener("click", async () => {
        await fetch("/api/profiles?id=" + encodeURIComponent(p.id), { method: "DELETE" });
        loadHarnesses();
      });
      wrap.appendChild(chip);
    });
  }

  async function launchHarness(command, kind, name, captureMode, interceptLocalhost, restartIfRunning, workDir, restartPid, args) {
    const res = await fetch("/api/launch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        command, kind, name,
        args: args || [],
        capture_mode: captureMode || state.captureMode,
        intercept_localhost: !!interceptLocalhost,
        restart_if_running: !!restartIfRunning,
        work_dir: workDir || "",
        restart_pid: restartPid || 0,
      }),
    });
    const data = await res.json();
    if (data.error) { $("wpsHint").textContent = "Hinweis: " + data.error; return; }
    // A restarted instance is gone: its radar entry goes with it, or its button would point at a
    // process that no longer exists.
    if (restartPid) {
      for (const [key, c] of state.radarCandidates) {
        if (Number(c.pid) === Number(restartPid)) state.radarCandidates.delete(key);
      }
      renderRadarList();
    }
    $("activeHarnessPill").textContent = name || data.process.name;
    $("activeHarnessPill").classList.remove("hidden");
    const mLabel = (captureMode || state.captureMode) === "runtime_hook" ? "zertifikatsfreier Runtime-Hook" : "isolierter Env-Proxy";
    $("wpsHint").textContent = `${name || command} gestartet (${mLabel}), wechselt bei Traffic automatisch zum Live-Filter.`;
    loadStatus();
    loadHarnesses();
  }

  async function toggleWPS() {
    if (state.wpsActive) {
      await fetch("/api/wps/stop", { method: "POST" });
      setWPSUI(false, 0);
      return;
    }
    state.radarCandidates.clear();
    const res = await fetch("/api/wps/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enable_system_proxy: false }),
    });
    const data = await res.json();
    if (data.ok) { setWPSUI(true, data.duration_sec || 60); loadStatus(); }
  }

  function setWPSUI(active, seconds) {
    state.wpsActive = active;
    document.querySelector(".wps-card").classList.toggle("scanning", active);
    if (state.wpsTimer) { clearInterval(state.wpsTimer); state.wpsTimer = null; }
    if (active) {
      state.wpsSeconds = seconds || 60;
      $("wpsTitle").textContent = "Sucht…";
      $("wpsSub").textContent = `${state.wpsSeconds}s · IPv4/6`;
      $("wpsHint").textContent = "Sende im Harness eine Nachricht oder klicke unten auf „Neu starten & koppeln“.";
      state.wpsTimer = setInterval(() => {
        state.wpsSeconds--;
        if (state.wpsSeconds <= 0) setWPSUI(false, 0);
        else $("wpsSub").textContent = `${state.wpsSeconds}s · IPv4/6`;
      }, 1000);
    } else {
      $("wpsTitle").textContent = "Erkennen";
      $("wpsSub").textContent = "„WPS“-Radar";
    }
  }

  function renderRadarList() {
    const box = $("radarBox");
    const list = $("radarList");
    const items = Array.from(state.radarCandidates.values());
    if (items.length === 0) { box.classList.add("hidden"); return; }
    box.classList.remove("hidden");
    list.innerHTML = items
      .map(
        (c) => `
      <div class="radar-item">
        <div>
          <strong>${escapeHTML(c.process)}</strong>
          <div class="radar-meta">${escapeHTML(c.ip_version || "IPv4")} · Port ${c.remote_port}</div>
          ${c.command ? `<div class="radar-meta" title="So wurde der Prozess gestartet">${escapeHTML(c.command)}</div>` : ""}
        </div>
        ${restartButton(c)}
      </div>`
      )
      .join("");
    list.querySelectorAll("button[data-key]").forEach((b) => {
      b.addEventListener("click", () => {
        const c = state.radarCandidates.get(b.dataset.key);
        if (!c) return;
        launchHarness(c.command || c.path, c.kind, c.process.replace(/\.exe$/i, ""), state.captureMode,
          $("chkInterceptLocal").checked, true, c.work_dir || "", Number(c.pid) || 0, c.args || []);
      });
    });
  }

  // One entry per process: several windows of the same harness must each stay restartable.
  function radarKey(c) { return `${Number(c.pid) || 0}:${(c.process || "").toLowerCase()}:${c.remote_port}`; }

  // The radar says how a process can be started again: "cli" in a terminal, with its command line in
  // its working directory; "gui" as a window. Without a kind the command line is unknown (a node.exe
  // on Windows) — a program path alone would start an empty interpreter.
  function restartButton(c) {
    if (!c.kind) return `<span class="radar-meta">Befehlszeile unbekannt, über die Liste oben starten</span>`;
    return `<button class="mini-btn" data-key="${escapeHTML(radarKey(c))}">Neu starten &amp; koppeln</button>`;
  }

  // ---------- Element 3 & EU AI Act Trace Rendering ----------
  function renderTokens() {
    const list = $("tokenList");
    const items = Array.from(state.tokens.values());
    $("tokenCountChip").textContent = String(items.length);
    if (items.length === 0) { list.innerHTML = `<div class="mini-empty">Noch keine gefilterten Wörter</div>`; return; }
    list.innerHTML = items
      .map(
        (f) => `
      <div class="token-pair">
        <div class="token-pair-top">
          <span class="token-cat">${escapeHTML(f.category)}</span>
          ${f.restored ? `<span class="token-restored-badge">Zurückgestellt ✓</span>` : ""}
        </div>
        <div class="token-diff">
          <span class="tok-orig">${escapeHTML(f.original)}</span>
          <span class="tok-arrow">${f.restored ? "⇄" : "→"}</span>
          <span class="tok-masked">${escapeHTML(f.placeholder)}</span>
        </div>
      </div>`
      )
      .join("");
  }

  function renderParsedTools() {
    const el = $("parsedToolsList");
    $("toolCountChip").textContent = String(state.parsedTools.length);
    if (state.parsedTools.length === 0) { el.innerHTML = `<div class="mini-empty">Noch keine Tool-Aufrufe</div>`; return; }
    el.innerHTML = state.parsedTools
      .slice(0, 12)
      .map(
        (t) => `
      <div class="parsed-tool-item">
        <span class="parsed-tool-name">${escapeHTML(t.name)}</span>
        <span class="parsed-tool-status ${t.blocked ? "blocked" : ""}">${escapeHTML(t.status)}</span>
      </div>`
      )
      .join("");
  }

  function renderSchema(schema) {
    if (!schema) return;
    const wrap = $("parserToolsWrap");
    const badge = $("parserModeBadge");
    badge.textContent = schema.parser_mode || "Aktiv";
    badge.classList.add("ready");
    const chips = [];
    if (schema.protocol) chips.push(`<span class="schema-chip">${escapeHTML(schema.protocol)}</span>`);
    (schema.tools || []).forEach((t) => chips.push(`<span class="schema-chip">⚙ ${escapeHTML(t.name)}</span>`));
    (schema.detected_tags || []).forEach((tag) => chips.push(`<span class="schema-chip xml">${escapeHTML(tag.open_tag)}&gt;</span>`));
    wrap.innerHTML = chips.length > 0 ? chips.join("") : `<div class="mini-empty">Standard JSON-Stream erkannt</div>`;
    if (schema.system_snippet) $("devSystemSnippet").textContent = schema.system_snippet;
  }

  async function loadAuditHistory() {
    try {
      const res = await fetch("/api/audit");
      const data = await res.json();
      state.auditRecords = data.records || [];
      renderAuditHistory();
    } catch (e) {}
  }

  function renderAuditNodeHTML(rec) {
    const dt = rec.timestamp_start ? new Date(rec.timestamp_start).toLocaleTimeString("de-DE") : "";
    const retDate = rec.retention_until ? new Date(rec.retention_until).toLocaleDateString("de-DE") : "—";
    const redEntries = Object.entries(rec.redaction_summary || {}).map(([k, v]) => `${v}× ${k}`);
    const tools = rec.tool_calls || [];

    let statusClass = "";
    const ov = rec.oversight_status || "auto_policy";
    if (ov === "fallback_prescan" || ov === "human_approved") statusClass = "warn";
    if (ov === "blocked_policy" || ov === "human_rejected" || ov === "timeout_abort" || ov === "upstream_error") statusClass = "err";

    const cs = rec.cache_stats || {};
    const skipped = (cs.cached_blocks || 0) + (cs.fast_path_blocks || 0);
    const cacheLabel = cs.total_blocks ? `Cache ${skipped}/${cs.total_blocks} (${cs.filter_ms || 0} ms)` : "";
    const previewLine = rec.error_state
      ? `Fehler: ${rec.error_state}`
      : (rec.filtered_input || "—").replace(/\s+/g, " ").slice(0, 110);

    const toolsHTML = tools.length
      ? `<div>
          <div class="audit-detail-section-label">Tool-Calls (maskierte Parameter)</div>
          ${tools
            .map(
              (t) => `
            <div class="audit-tool-card">
              <div class="audit-tool-head">
                <span>⚙ ${escapeHTML(t.tool_name)} (${escapeHTML(t.format || "json")})</span>
                <span class="audit-status-pill ${t.decision === "blocked" || t.decision === "human_rejected" ? "err" : ""}">${escapeHTML(t.decision)}${t.rehydrated_count > 0 ? ` · ↺${t.rehydrated_count}` : ""}</span>
              </div>
              <pre class="audit-tool-args">${highlightPlaceholders(t.masked_arguments || "{}")}</pre>
              ${t.policy_note ? `<div class="radar-meta">${escapeHTML(t.policy_note)}</div>` : ""}
            </div>`
            )
            .join("")}
        </div>`
      : "";

    return `
      <details class="audit-node" data-event-id="${escapeHTML(rec.event_id || "")}">
        <summary>
          <div class="audit-node-top">
            <div class="audit-node-left">
              <span class="audit-turn-badge">#${rec.turn_index || 1}</span>
              <span>${escapeHTML(rec.model_id || "Modell")}</span>
              <span class="audit-status-pill ${statusClass}">${escapeHTML(ov)}</span>
            </div>
            <span class="audit-time">${escapeHTML(dt)}</span>
          </div>
          <div class="audit-node-preview">${escapeHTML(previewLine)}</div>
        </summary>
        <div class="audit-node-detail">
          <div>
            <div class="audit-detail-section-label">An LLM gesendet (gefiltert · Rolle: ${escapeHTML(rec.input_role || "user")})</div>
            <div class="audit-detail-text">${highlightPlaceholders(rec.filtered_input || "—")}</div>
          </div>
          ${rec.filtered_output ? `<div><div class="audit-detail-section-label">Antwort vom LLM (gefiltert)</div><div class="audit-detail-text">${highlightPlaceholders(rec.filtered_output)}</div></div>` : ""}
          ${toolsHTML}
          ${rec.error_state ? `<div><div class="audit-detail-section-label">Ausnahme / Fehler</div><div class="audit-detail-text">${escapeHTML(rec.error_state)}</div></div>` : ""}
          <div class="audit-meta-grid">
            <span class="audit-tag">Adapter: ${escapeHTML(rec.capture_adapter || "env_proxy")}</span>
            <span class="audit-tag">Redaktion: ${redEntries.length ? escapeHTML(redEntries.join(", ")) : "keine"}</span>
            ${cacheLabel ? `<span class="audit-tag">${escapeHTML(cacheLabel)}</span>` : ""}
            ${rec.ttft_ms ? `<span class="audit-tag">TTFT: ${rec.ttft_ms} ms</span>` : ""}
            ${rec.duration_ms ? `<span class="audit-tag">Dauer: ${(rec.duration_ms / 1000).toFixed(2)} s</span>` : ""}
            <span class="audit-tag">Aufbewahrung bis: ${escapeHTML(retDate)}</span>
            <span class="audit-tag">Policy: ${escapeHTML(rec.policy_version || "—")}</span>
            <span class="audit-tag dev-only ${state.devMode ? "" : "hidden"}">Input-Hash: ${escapeHTML((rec.input_sha256 || "").slice(0, 18))}…</span>
            <span class="audit-tag dev-only ${state.devMode ? "" : "hidden"}">Record-Hash: ${escapeHTML((rec.record_hash || "").slice(0, 18))}…</span>
          </div>
        </div>
      </details>`;
  }

  function renderAuditHistory() {
    $("auditCount").textContent = String(state.auditRecords.length);
    const list = $("auditList");
    if (state.auditRecords.length === 0) {
      list.innerHTML = `<div class="audit-empty">Noch keine Einträge. Gespeichert werden ausschließlich gefilterte Prozess-Traces (EU AI Act Art. 12/14).</div>`;
      return;
    }

    // Scroll-Position & aufgeklappte Gruppen ueber Live-Re-Rettes retten
    const prevScroll = list.scrollTop;
    const openTids = new Set(
      Array.from(list.querySelectorAll("details.trace-group[open]"))
        .map((d) => d.dataset.tid)
    );
    const hadGroups = list.querySelectorAll("details.trace-group").length > 0;
    // Auch einzeln aufgeklappte Audit-Zellen übernehmen (Liste wird live neu gerendert).
    const openEvents = new Set(Array.from(list.querySelectorAll("details.audit-node[open]")).map((el) => el.dataset.eventId));

    const groups = new Map();
    for (const rec of state.auditRecords.slice(0, 60)) {
      const tid = rec.trace_id || rec.event_id;
      if (!groups.has(tid)) groups.set(tid, []);
      groups.get(tid).push(rec);
    }

    let idx = 0;
    const htmlParts = [];
    for (const [tid, recs] of groups.entries()) {
      const head = recs[0];
      const toolTotal = recs.reduce((acc, r) => acc + ((r.tool_calls || []).length), 0);
      const isOpen = openTids.has(tid) || (!hadGroups && idx === 0) ? "open" : "";
      idx++;
      htmlParts.push(`
        <details class="trace-group" data-tid="${escapeHTML(tid)}" ${isOpen}>
          <summary>
            <span>Prozess ${escapeHTML(tid)} · ${escapeHTML(head.harness_process || "Harness")}</span>
            <span class="audit-time">${recs.length} ${recs.length === 1 ? "Schritt" : "Schritte"}${toolTotal ? ` · ${toolTotal} Tool` : ""}</span>
          </summary>
          <div class="trace-steps-wrap">${recs.map(renderAuditNodeHTML).join("")}</div>
        </details>
      `);
    }
    list.innerHTML = htmlParts.join("");
    if (openEvents.size > 0) {
      list.querySelectorAll("details.audit-node").forEach((el) => {
        if (openEvents.has(el.dataset.eventId)) el.setAttribute("open", "");
      });
    }
    list.scrollTop = prevScroll;
  }

  // =========================================================
  // REAL-TIME SSE PIPELINE HANDLERS (EXACT PIPE-FLOW MODEL)
  // =========================================================
  function handleEvent(ev) {
    const p = ev.payload || {};
    switch (ev.type) {
      case "init_status":
        updateStatusUI(p);
        break;
      case "firewall_status":
        applyAgentFirewallUI(!!p.enabled);
        break;
      case "bypass_status":
        applyBypassUI(!!p.bypass_active);
        break;
      case "wps_status":
        if (!p.active) setWPSUI(false, 0);
        break;
      case "wps_radar_candidates":
        (p.candidates || []).forEach((c) => {
          state.radarCandidates.set(radarKey(c), c);
        });
        renderRadarList();
        break;
      case "wps_paired":
        setWPSUI(false, 0);
        if (p.harness) {
          $("activeHarnessPill").textContent = p.harness;
          $("activeHarnessPill").classList.remove("hidden");
        }
        switchTab("live");
        break;
      case "schema_detected":
        renderSchema(p.schema);
        break;

      // -------------------------------------------------------
      // PHASE 1: User / Harness Input arrives -> Element 1 ("Eingabe vom Harness")
      // Connector flows WITHOUT arrow until clear what new passages need filtering
      // -------------------------------------------------------
      case "request_raw": {
        cancelTokenizerAnimation();
        if (state.tab !== "live") switchTab("live");
        $("liveBadge").classList.remove("hidden");
        if (p.harness) {
          $("activeHarnessPill").textContent = p.harness;
          $("activeHarnessPill").classList.remove("hidden");
        }
        if (p.capture_adapter) {
          $("activeAdapterPill").textContent = p.capture_adapter;
          $("activeAdapterPill").classList.remove("hidden");
        }
        showAlert("", false);
        $("toolGateCard").classList.add("hidden");

        $("flowDirectionPill").className = "flow-pill outbound";
        $("flowDirectionText").textContent = `Eingabe vom Harness → PII-Filter (Turn #${p.turn_index || 1})`;
        $("metaModel").textContent = "Modell: " + (p.model_id || "—");
        $("metaProtocol").textContent = "Protokoll: " + (p.protocol || "—");
        $("metaEndpoint").textContent = "Endpoint: " + (p.endpoint || "—");
        $("cardModelVal").textContent = p.model_id || "—";
        $("cardEndpointVal").textContent = p.endpoint || "—";

        // Element 1: Dynamic user-friendly title for incoming Harness input
        $("col1Title").textContent = "Eingabe vom Harness";
        $("col1Sub").textContent = "Ungefilterte Nachricht · wird geprüft";
        const rTag = $("col1RoleTag");
        rTag.className = "role-tag" + (p.untrusted_tool_input ? " untrusted" : "");
        rTag.textContent = p.untrusted_tool_input ? "Tool-Ergebnis" : p.role === "tool" ? "Tool-Ergebnis" : "Eingabe";
        rTag.classList.remove("hidden");
        $("col1Content").innerHTML = renderSmartPromptHTML(p.raw_text, escapeHTML);
        $("toolStreamBox").classList.add("hidden");
        $("rehydrateToolBox").classList.add("hidden");

        // Element 2: Preparing to identify new passages
        $("col2Title").textContent = "PII-Filter & Tokenizer";
        $("col2Sub").textContent = "Ermittelt neue Passagen…";
        $("col1").className = "stage-col col-1 highlight-out";
        $("col2").className = "stage-col col-2";

        // Connector flows smoothly WITHOUT arrow while identifying new passages
        setConnectorState("stream-out");

        $("signalPill").className = "signal-pill filtering";
        $("signalPill").textContent = "Prüft…";
        $("dispatchSignal").className = "dispatch-signal";
        $("dispatchText").textContent = "Suche neue Passagen…";
        $("dispatchDir").textContent = "…";

        startFilterTicker(p.endpoint);
        break;
      }

      case "request_error": {
        cancelTokenizerAnimation();
        setConnectorState("idle");
        $("col1").className = "stage-col col-1";
        $("col2").className = "stage-col col-2 highlight-err";
        $("flowDirectionPill").className = "flow-pill error";
        $("flowDirectionText").textContent = "Unterbrochen / Fehler";
        $("signalPill").className = "signal-pill error";
        $("signalPill").textContent = p.stage === "blocked" ? "Blockiert" : "Fehler / Timeout";
        updateCachePill(p.cache_stats);
        showAlert(p.message || "Klassifizierung fehlgeschlagen", true);
        failFilterTicker(p.message);
        $("dispatchSignal").className = "dispatch-signal sent-error";
        $("dispatchText").textContent = p.message || "Transfer abgebrochen";
        $("dispatchDir").textContent = "✕";
        break;
      }

      // -------------------------------------------------------
      // PHASE 2: Clear what needs filtering!
      //   1. Connector STOPS immediately (idle)
      //   2. Element 2 shows exact passages & plays A/B Tokenizer Animation (raw -> pseudonym)
      //   3. Once Tokenizer finishes -> Left-Arrow (<-) fires back to Element 1,
      //      which switches title to "LLM / Agent Endpoint (Sendet gefilterte Version · empfängt Antworten)"!
      // -------------------------------------------------------
      case "request_filtered": {
        // 1. Stop connector flow immediately — now focus is on Element 2's Tokenizer!
        setConnectorState("idle");
        $("col1").className = "stage-col col-1";
        $("col2").className = "stage-col col-2 highlight-out";

        $("col2Title").textContent = "PII-Filter & Tokenizer";
        const newCount = (p.cache_stats && p.cache_stats.evaluated_blocks) || 0;
        const findingList = p.findings || [];
        $("col2Sub").textContent = findingList.length > 0
          ? `${findingList.length} PII-Stellen erkannt · pseudonymisiere…`
          : "Neue Passage geprüft · keine PII gefunden";

        updateCachePill(p.cache_stats);
        if (p.used_fallback) {
          showAlert("Worker-Fallback (Go Pre-Scan genutzt): " + (p.fallback_error || ""), false);
        } else {
          showAlert("", false);
        }

        $("signalPill").className = "signal-pill filtering";
        $("signalPill").textContent = findingList.length > 0 ? "Pseudonymisiert…" : "Sauber";
        $("dispatchSignal").className = "dispatch-signal";
        $("dispatchText").textContent = "Tokenizer maskiert erkannte Stellen…";
        $("dispatchDir").textContent = "…";

        finishFilterTicker(p.cache_stats, findingList.length, p.endpoint);

        // Update Element 3 token table
        (p.vault || findingList).forEach((f) => state.tokens.set(f.placeholder, f));
        renderTokens();
        loadStatus();

        // Build exact pairs for Tokenizer Animation in Element 2 (raw -> placeholder)
        const allPairs = (p.vault || findingList).map((f) => ({
          from: f.original,
          to: f.placeholder,
          cat: f.category,
        }));
        const badgeText = newCount > 0
          ? `Neue Passage (${newCount} ${newCount === 1 ? "Block" : "Blöcke"} neu geprüft)`
          : "Gecachte Passage · konsistent maskiert";

        runTokenizerAnimation({
          sourceText: p.raw_text || p.filtered_text || "",
          finalText: p.filtered_text || "",
          pairs: allPairs,
          direction: "mask",
          badgeText,
          onComplete: () => {
            // 3. Tokenizer finished -> fire LEFT arrow (<-) back to Element 1 ("LLM / Agent Endpoint")!
            setConnectorState("return-left-out");
            $("col2Sub").textContent = "Pseudonymisierung abgeschlossen · an Endpoint übergeben";
            $("signalPill").className = "signal-pill forwarded";
            $("signalPill").textContent = "An Endpoint ←";
            $("dispatchSignal").className = "dispatch-signal sent-endpoint";
            $("dispatchText").textContent = "Gefilterte Version an " + (p.endpoint || "LLM / Agent Endpoint") + " gesendet";
            $("dispatchDir").textContent = "←";
            triggerDispatchFlash("outbound");

            // Element 1 becomes the Endpoint pipe view (sending filtered version & awaiting response)
            $("col1Title").textContent = "LLM / Agent Endpoint";
            $("col1Sub").textContent = "Sendet gefilterte Version · wartet auf Antwort";
            $("col1RoleTag").className = "role-tag endpoint";
            $("col1RoleTag").textContent = "Endpoint";
            $("col1Content").innerHTML = renderSmartPromptHTML(p.filtered_text || "—", highlightPlaceholders);
            $("col1").className = "stage-col col-1 highlight-out";
            $("col2").className = "stage-col col-2";
          },
        });
        break;
      }

      // -------------------------------------------------------
      // PHASE 3: Endpoint responds!
      //   - Element 1 ("LLM / Agent Endpoint") streams incoming response with filtered keywords
      //   - Connector flows WITHOUT arrow ONLY while streaming SSE (waiting for EOS!)
      //   - Non-streaming keeps connector completely calm!
      // -------------------------------------------------------
      case "response_start": {
        cancelTokenizerAnimation();
        state.streamRawText = "";
        state.streamThinkingText = "";
        state.streamToolName = "";
        state.toolStreamText = "";
        state.isStreamingResponse = !!p.is_sse;
        confirmLLMStartedTicker(p.ttft_ms);

        $("flowDirectionPill").className = "flow-pill inbound";
        $("flowDirectionText").textContent = "LLM / Agent Endpoint → empfängt Antwort";

        $("col1Title").textContent = "LLM / Agent Endpoint";
        $("col1Sub").textContent = p.is_sse
          ? "Empfängt Antwort-Stream (gefilterte Keywords)"
          : "Empfängt Antwort (gefilterte Keywords)";
        $("col1RoleTag").className = "role-tag endpoint";
        $("col1RoleTag").textContent = "Endpoint";
        $("col1Content").innerHTML = `<span style="color:var(--text-muted)">${p.is_sse ? "Streamt Tokens bis Abschluss…" : "Empfängt Antwort…"}</span>`;

        $("toolStreamBox").classList.add("hidden");
        $("toolStreamBox").classList.remove("done", "blocked");

        $("col1").className = "stage-col col-1 highlight-in";
        $("col2").className = "stage-col col-2";

        setConnectorState(p.is_sse ? "stream-in" : "idle");

        $("signalPill").className = "signal-pill filtering";
        $("signalPill").textContent = p.is_sse ? "Wartet auf EOS…" : "Empfängt…";
        break;
      }

      case "response_thinking_chunk":
        state.streamThinkingText += p.delta || "";
        renderLiveStreamCol1();
        break;

      case "response_chunk_raw":
        state.streamRawText += p.delta || "";
        renderLiveStreamCol1();
        break;

      case "tool_stream_start":
        state.toolStreamText = "";
        state.streamToolName = p.tool_name || "tool_call";
        renderLiveStreamCol1();
        if (state.agentFirewall) {
          $("toolStreamBox").classList.remove("hidden", "done", "blocked");
          $("toolStreamLabel").textContent = "Tool-Call startet · wird bis Abschluss gepuffert…";
          $("toolStreamName").textContent = state.streamToolName;
          $("toolStreamCode").textContent = "";
        }
        break;

      case "tool_stream_chunk":
        state.toolStreamText += p.delta || "";
        renderLiveStreamCol1();
        if (state.agentFirewall) {
          $("toolStreamCode").textContent = state.toolStreamText;
        }
        break;

      case "tool_gate_pending": {
        // Defensive: Bei deaktivierter Agent-Firewall niemals fragen oder Karte zeigen —
        // ausstehende Gates automatisch freigeben, damit der Stream nie haengen bleibt.
        if (!state.agentFirewall) {
          fetch("/api/toolgate/decide", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ gate_id: p.gate_id, approved: true, note: "Auto: Agent-Firewall deaktiviert" }),
          }).catch(() => {});
          $("toolGateCard").classList.add("hidden");
          state.activeGateID = null;
          break;
        }
        state.activeGateID = p.gate_id;
        setConnectorState("idle");
        $("flowDirectionPill").className = "flow-pill gate";
        $("flowDirectionText").textContent = "Agent-Firewall · warte auf deine Entscheidung";
        $("col2").className = "stage-col col-2 highlight-gate";
        $("signalPill").className = "signal-pill filtering";
        $("signalPill").textContent = "Freigabe nötig";

        $("gateToolName").textContent = p.tool_name || "tool";
        $("gateRiskBadge").textContent = p.risk_score ? `Risiko ${Math.round(p.risk_score * 100)}%` : "Prüfung";
        $("gateReason").textContent = p.reason || "Kritischer Tool-Aufruf erkannt.";
        $("gateMaskedArgs").innerHTML = highlightPlaceholders(p.masked_args || "{}");
        $("toolGateCard").classList.remove("hidden");
        break;
      }

      case "tool_gate_resolved":
        state.activeGateID = null;
        $("toolGateCard").classList.add("hidden");
        break;

      case "tool_rehydrated": {
        const isBlocked = !!p.blocked;
        if (state.agentFirewall) {
          const box = $("toolStreamBox");
          box.classList.remove("done", "blocked");
          box.classList.add(isBlocked ? "blocked" : "done");
          $("toolStreamLabel").textContent = isBlocked
            ? "Tool-Call durch Agent-Firewall blockiert"
            : "Tool-Call vollständig geprüft & freigegeben";

          const rbox = $("rehydrateToolBox");
          rbox.classList.remove("hidden", "blocked");
          if (isBlocked) rbox.classList.add("blocked");
          $("rehydrateToolIcon").textContent = isBlocked ? "✕" : "✓";
          $("rehydrateToolTitle").textContent = isBlocked
            ? `Tool „${p.tool_name}“ blockiert (${p.policy_note || "Firewall"})`
            : `Tool „${p.tool_name}“ zurückgestellt & freigegeben`;
          $("rehydrateToolCode").innerHTML = isBlocked
            ? escapeHTML(p.raw_arguments || "")
            : highlightRestored(p.rehydrated_args || p.raw_arguments || "", p.restored_findings || []);
        }

        if (!isBlocked) {
          (p.restored_findings || []).forEach((f) => {
            f.restored = true;
            state.tokens.set(f.placeholder, f);
          });
          renderTokens();
        }

        let label = "Freigegeben ✓";
        if (isBlocked) label = "Blockiert ✕";
        else if (p.decision === "human_approved") label = "Nutzer-Freigabe ✓";
        else if ((p.restored_findings || []).length > 0) label = "Zurückgestellt ✓";

        state.parsedTools.unshift({ name: p.tool_name || "tool", status: label, blocked: isBlocked });
        renderParsedTools();
        break;
      }

      // -------------------------------------------------------
      // PHASE 4: EOS reached!
      //   1. Streaming bar STOPS immediately (idle) — fixes infinite bar!
      //   2. Element 2 ("Rückstellung für Harness") runs reverse Tokenizer Animation (placeholder -> original)
      //   3. Once restored -> Left-Arrow (<-, green) returns back to Element 1 ("Ausgabe ans Harness"),
      //      then everything settles completely calm!
      // -------------------------------------------------------
      case "response_complete": {
        state.isStreamingResponse = false;
        setConnectorState("idle");
        completeTurnTicker(p.ttft_ms, p.duration_ms);

        $("col1").className = "stage-col col-1";
        $("col2").className = "stage-col col-2 highlight-in";

        const restoredList = p.restored_findings || [];
        restoredList.forEach((f) => {
          f.restored = true;
          state.tokens.set(f.placeholder, f);
        });
        renderTokens();

        $("col2Title").textContent = "Rückstellung für Harness";
        $("col2Sub").textContent = restoredList.length > 0
          ? `${restoredList.length} gefilterte Keywords werden zurückgestellt…`
          : "Antwort bereit zur Übergabe";

        $("signalPill").className = "signal-pill filtering";
        $("signalPill").textContent = restoredList.length > 0 ? "Stellt zurück…" : "Bereit";

        const restorePairs = restoredList.map((f) => ({
          from: f.placeholder,
          to: f.original,
          cat: f.category,
        }));

        const finalOutputText = p.restored_output || p.filtered_output || "—";

        runTokenizerAnimation({
          sourceText: p.filtered_output || finalOutputText,
          finalText: finalOutputText,
          pairs: restorePairs,
          direction: "restore",
          badgeText: restoredList.length > 0
            ? `Rückstellung · ${restoredList.length} Keywords`
            : "Antwort ohne Platzhalter",
          onComplete: () => {
            // Fire bounded GREEN left-arrow (<-) back to Element 1 ("Ausgabe ans Harness") -> then calm idle!
            setConnectorState("return-left-in");

            $("flowDirectionPill").className = "flow-pill inbound";
            $("flowDirectionText").textContent = "Abgeschlossen · Ausgabe ans Harness übergeben";

            $("col1Title").textContent = "Ausgabe ans Harness";
            $("col1Sub").textContent = p.forwarded_to_tool
              ? "Wiederhergestellte Antwort & Tool-Daten übergeben"
              : "Wiederhergestellte Antwort übergeben";
            $("col1RoleTag").className = "role-tag endpoint";
            $("col1RoleTag").textContent = "Ausgabe";
            $("col1Content").innerHTML = highlightRestored(finalOutputText, restoredList);

            $("col2Sub").textContent = "Rückstellung abgeschlossen";
            $("signalPill").className = "signal-pill restored";
            $("signalPill").textContent = restoredList.length > 0 ? "Zurückgestellt ✓" : "Fertig ✓";

            $("dispatchSignal").className = "dispatch-signal sent-tool";
            $("dispatchText").textContent = p.forwarded_to_tool
              ? "Zurückgestellt & ans Harness / Tool übergeben"
              : "Wiederhergestellt & ans Harness übergeben";
            $("dispatchDir").textContent = "←";
            triggerDispatchFlash("inbound");

            $("col1").className = "stage-col col-1 highlight-in";
            $("col2").className = "stage-col col-2";
          },
        });
        break;
      }

      case "audit_appended":
        state.auditRecords.unshift(p);
        renderAuditHistory();
        break;
    }
  }

  function connectSSE() {
    const es = new EventSource("/api/events");
    es.onopen = () => {
      $("connDot").style.background = state.bypassActive ? "var(--amber)" : "var(--green)";
      $("backendLostBanner").classList.add("hidden");
    };
    es.onmessage = (msg) => { try { handleEvent(JSON.parse(msg.data)); } catch (e) {} };
    es.onerror = () => {
      $("connDot").style.background = "var(--amber)";
      $("backendLostBanner").classList.remove("hidden");
    };
  }

  async function decideToolGate(approved) {
    if (!state.activeGateID) return;
    await fetch("/api/toolgate/decide", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ gate_id: state.activeGateID, approved }),
    });
    $("toolGateCard").classList.add("hidden");
  }

  function init() {
    applyTheme(state.theme);
    applyAgentFirewallUI(state.agentFirewall);

    // Der Agent-Firewall-Zustand kommt aus /api/status (im Backend persistiert). Die UI sendet
    // ihren Startwert nicht mehr: Ein Seitenladevorgang hätte einen gespeicherten "An"-Zustand
    // sonst wieder ausgeschaltet.

    // Init A/B Tokenizer Animation selector
    $("selectAnimVariant").value = state.animVariant;
    $("selectAnimVariant").addEventListener("change", () => {
      state.animVariant = $("selectAnimVariant").value;
      localStorage.setItem("sf_anim_variant", state.animVariant);
    });

    $("tabBtnSetup").addEventListener("click", () => switchTab("setup"));
    $("tabBtnLive").addEventListener("click", () => switchTab("live"));
    $("modeEnvProxy").addEventListener("click", () => setCaptureMode("env_proxy"));
    $("modeRuntimeHook").addEventListener("click", () => setCaptureMode("runtime_hook"));
    $("btnTheme").addEventListener("click", () => applyTheme(state.theme === "dark" ? "light" : "dark"));
    $("btnAgentFirewall").addEventListener("click", toggleAgentFirewall);
    $("btnDevMode").addEventListener("click", toggleDevMode);
    $("btnWPS").addEventListener("click", toggleWPS);

    $("btnGateApprove").addEventListener("click", () => decideToolGate(true));
    $("btnGateReject").addEventListener("click", () => decideToolGate(false));

    $("btnPower").addEventListener("click", () => setBypassMode(!state.bypassActive));
    $("btnResumeFilter").addEventListener("click", () => setBypassMode(false));
    $("btnHardShutdown").addEventListener("click", hardShutdownProcess);
    $("btnDevHardShutdown").addEventListener("click", hardShutdownProcess);

    $("btnTrustCA").addEventListener("click", async () => {
      $("trustText").textContent = "Windows-Dialog bestätigen…";
      const res = await fetch("/api/trust-ca", { method: "POST" });
      const data = await res.json();
      $("trustText").textContent = data.message || (data.ok ? "Aktiv" : "Fehlgeschlagen");
      loadStatus();
    });

    $("btnToggleSysProxy").addEventListener("click", async () => {
      await fetch("/api/proxy/toggle", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enable: !state.sysProxyActive }),
      });
      loadStatus();
    });

    $("btnResetProxy").addEventListener("click", async () => {
      await fetch("/api/proxy/reset", { method: "POST" });
      loadStatus();
    });

    $("btnSaveLAN").addEventListener("click", async () => {
      await fetch("/api/lan-bypass", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ lan_bypass_list: $("inputLANBypass").value.trim() }),
      });
      loadStatus();
    });

    $("btnSaveInfer").addEventListener("click", async () => {
      const cfg = {
        backend: $("selectBackend").value,
        endpoint_url: $("inputWorkerURL").value.trim(),
        timeout_sec: parseInt($("inputTimeoutSec").value, 10) || 15,
        fail_mode: $("selectFailMode").value,
        tool_gate_enabled: state.agentFirewall,
        supports_long_context: $("chkLongContext").checked,
        enable_prescan: true,
        tool_risk_threshold: 0.70,
        llama_bin_path: $("inputLlamaBin").value.trim(),
        llama_model_path: $("inputLlamaModel").value.trim(),
        llama_gpu_layers: parseInt($("inputLlamaNGL").value, 10) || 0,
      };
      await fetch("/api/infer/config", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(cfg),
      });
      loadStatus();
    });

    $("btnStartLlama").addEventListener("click", async () => {
      const res = await fetch("/api/infer/llama/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          llama_bin_path: $("inputLlamaBin").value.trim(),
          llama_model_path: $("inputLlamaModel").value.trim(),
          llama_gpu_layers: parseInt($("inputLlamaNGL").value, 10) || 0,
          port: 8081,
        }),
      });
      const data = await res.json();
      if (data.error) alert("llama.cpp Start fehlgeschlagen: " + data.error);
      loadStatus();
    });

    $("btnStopLlama").addEventListener("click", async () => {
      await fetch("/api/infer/llama/stop", { method: "POST" });
      loadStatus();
    });

    $("btnClearCache").addEventListener("click", async () => {
      await fetch("/api/cache/clear", { method: "POST" });
      loadStatus();
    });

    $("btnLaunchCustom").addEventListener("click", () => {
      const cmd = $("customHarnessInput").value.trim();
      const kind = $("customHarnessKind").value;
      if (cmd) {
        launchHarness(cmd, kind, cmd, state.captureMode, $("chkInterceptLocal").checked, $("chkRestartRunning").checked);
      }
    });

    const triggerDemo = async () => {
      switchTab("live");
      await fetch("/api/demo", { method: "POST" });
    };
    $("btnDemo").addEventListener("click", triggerDemo);
    $("btnEmptyDemo").addEventListener("click", triggerDemo);

    $("btnAuditToggle").addEventListener("click", () => {
      state.auditOpen = !state.auditOpen;
      $("auditDrawer").classList.toggle("open", state.auditOpen);
      $("auditList").classList.toggle("hidden", !state.auditOpen);
      $("btnAuditExport").classList.toggle("hidden", !state.auditOpen);
      $("btnAuditToggle").setAttribute("aria-expanded", String(state.auditOpen));
    });

    loadStatus();
    loadHarnesses();
    loadAuditHistory();
    connectSSE();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
