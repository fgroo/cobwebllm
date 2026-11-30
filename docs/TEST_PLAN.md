# CobwebLLM — Test Plan: from requirements to persistent tests

Status: plan (v1). Sources of the requirements: `README.md`, `docs/CAPTURE_ADAPTERS.md`,
`docs/EU_AI_ACT_LOGGING.md`, `docs/PLUGINS_AND_INFERENCE.md`, `docs/LINUX_CUSTOM_HARNESS.md`,
`sidecar/README.md`, the CLI usage text, the control API, the UI, the hooks and the SDKs.

---

## 0. Why this plan exists — and what would be cheating

Honest starting point: 40 test functions, **18.7 %** of all statements covered, the central
function (the proxy filtering real traffic) has never carried real traffic in a test, nothing runs
automatically on a push, and most of the verification done so far were one-off shell commands that
no longer exist.

A test that records what the code happens to do today will keep passing after a rewrite only if the
rewrite makes the same mistakes. Such a test measures the implementation, not the product. So:

| # | Principle |
|---|---|
| P1 | **Spec first.** Every behaviour test cites a requirement ID from §3. No requirement → no test, but a decision to make (§4). |
| P2 | **Black box.** Behaviour tests observe the product only through its public surfaces (§2). They never import internal packages, call unexported functions, read internal state, or construct the product's own components in-process. |
| P3 | **Expectations come from the spec, never from the output.** The expected value must be derivable from the requirement or a fixture by someone who has not read the code. |
| P4 | **Mock only the other side.** Mocks are allowed for parties the product talks to (LLM provider, inference worker, llama-server, browser). The component under test is never mocked. |
| P4b | **Real clients are the oracle.** Hand-written protocol fixtures tend to copy what the implementation parses. The real harness applications produce the real request shapes (Anthropic system blocks and beta headers, OpenAI Responses vs. Chat, Gemini roles, tool schemas, streaming quirks) and the real SDKs' HTTP behaviour. Where a real harness can be driven, it is preferred over a fixture (L8). |
| P5 | **Assert at the boundary.** Tests assert on bytes that cross a boundary — to the provider, to the client, to disk, over the socket — not on internal state or log wording. |
| P6 | **Negatives are mandatory.** For every "X is masked" there is a "non-X is untouched"; for every "blocked sends nothing" there is a test that nothing left the process. |
| P7 | **Rewrite check.** A reimplementation that meets the requirements passes the suite unchanged. If a test fails after a behaviour-preserving refactor, the *test* was coupled to the implementation and gets fixed. |
| P8 | **Gaps stay visible.** A test for an unmet requirement exists and is listed in the gap registry (§6). It is never deleted, silently skipped, or bent to match the gap. |
| P9 | **Test the tests.** Before relying on the suite for a safety property, break the product on purpose (e.g. disable masking) and require the suite to fail. |

Not valid as behaviour tests (all of these exist today, see §7): "characterisation" tests that pin
current behaviour; snapshots of current output; tests that call an unexported converter; tests that
build a `Server{}` and call handlers; expectations copied from a previous run.

---

## 1. Test levels

| Level | What | Where | Speed |
|---|---|---|---|
| L0 | Static gates: build, vet, gofmt, platform lint, name lint | `make ci` | seconds, blocking |
| L1 | Component contracts for pure algorithms with an **external** specification (RFC, kernel file format, documented file format, cryptography). Same-package tests are allowed here, and only here. | next to the code | fast |
| L2 | Service contracts: the real executable as a black box — CLI, TCP API, SSE, Unix socket, files, lifecycle | `tests/system` | ~1 min |
| L3 | Protocol end-to-end: fake LLM provider ↔ CobwebLLM proxy ↔ real HTTP clients, per protocol, JSON and streaming | `tests/e2e` | minutes |
| L4 | Runtime integration: hooks inside real Node/Python processes talking to the **real** product; SDKs used by user-style programs; worker protocols against fake workers | `tests/hooks`, `tests/sdk`, `tests/e2e` | minutes |
| L5 | User interface in a real browser against the real product | `tests/ui` | minutes |
| L6 | Operating-system integration: shell wrappers, systemd, CA stores, network sandbox, Windows tray/sidecar/system proxy | `tests/os`, Windows CI runner | varies |
| L7 | Properties, fault injection, soak, performance budgets | `tests/e2e`, `tests/gaps` | long |
| L8 | **Field tests with the real thing**: the real harness applications installed on the machine (Claude Code, Codex CLI, Gemini CLI, aider, opencode) through every capture layer, and real inference engines (llama.cpp, Ollama). The mocks stay for precision and failure injection; the field tier proves the product against the actual clients and engines. | `tests/field` | minutes to hours; SKIP with reason when a tool is absent |

---

## 2. Public surfaces — the only things behaviour tests may touch

| Surface | Contract |
|---|---|
| S1 Process | the executable; flags `-ui -proxy -sock -backend -worker -llama-bin -llama-model -llama-ngl -timeout -no-browser`; subcommands `run <cmd>`, `hook <cmd>`; `-h`; exit codes; stdout/stderr; SIGINT/SIGTERM |
| S2 Control API | TCP, default `127.0.0.1:8898`: `/api/status`, `/api/harnesses`, `/api/profiles`, `/api/wps/start`, `/api/wps/stop`, `/api/trust-ca`, `/api/proxy/toggle`, `/api/proxy/reset`, `/api/lan-bypass`, `/api/launch`, `/api/audit`, `/api/audit/export`, `/api/infer/config`, `/api/infer/plugins`, `/api/infer/llama/start`, `/api/infer/llama/stop`, `/api/toolgate/decide`, `/api/firewall/toggle`, `/api/cache/clear`, `/api/bypass`, `/api/shutdown`, `/api/demo`, `/api/events` (SSE). SSE event names are part of the contract: `init_status`, `request_filtered`, `request_raw`, `response_start`, `response_complete`, `tool_gate_pending`, `tool_gate_resolved`, `wps_status`, `wps_radar_candidates`, `wps_paired`, `harness_launched`, `firewall_status`, `bypass_status`, `ca_status`, `audit_appended`, `schema_detected`, `request_error` |
| S3 Local IPC | Unix socket, default `$XDG_RUNTIME_DIR/cobwebllm-<uid>.sock`: `/ipc/v1/filter_request`, `/ipc/v1/rehydrate_text`, `/ipc/v1/inspect_tool`, `/ipc/v1/complete_turn` |
| S4 Proxy | HTTP/HTTPS proxy at `127.0.0.1:8899` as any HTTP client sees it |
| S5 Files | data directory `CobwebLLM` under the user config dir: CA cert/key, vault salt, `infer_config.json`, audit log, sidecar log; runtime dir: socket, lock |
| S6 Hooks | `hooks/node-preload.cjs`, `hooks/python_hook/sitecustomize.py` as loaded by real runtimes through `COBWEBLLM_IPC_URL`, `COBWEBLLM_IPC_SOCK`, `COBWEBLLM_HARNESS_NAME` |
| S7 SDKs | `sdk/go`, `sdk/node`, `sdk/python` as used by a user program |
| S8 Scripts | `start.sh`, `build.sh`, `scripts/linux/*` in bash and zsh; the Windows `.bat`/`.ps1` files in cmd/PowerShell |
| S9 UI | the web UI in a real browser — **requires stable `data-testid` attributes on every control (K-0)** |
| S10 OS | process list (single instance), Windows proxy settings and certificate store, systemd units, network namespaces |

---

## 3. Requirements catalogue

"Now": ✅ a persistent black-box test exists · 🟡 something exists but is white-box, partial or a
one-off · ⬜ nothing. Almost everything is ⬜ or 🟡 today — that is the point of this plan.

### A. Process, lifecycle, files

| ID | Requirement | Observed through | Level | Now |
|---|---|---|---|---|
| A-1 | `-h` prints usage, exit 0. Unknown flag → exit 2 with usage. Every documented flag is accepted with its documented default. | S1 | L2 | ⬜ |
| A-2 | `run <cmd>` starts the command as a harness with proxy env and CA trust; `hook <cmd>` with runtime-hook env. The process shows up in `/api/harnesses` and as a profile. | S1, S2 | L2 | ⬜ |
| A-3 | Single instance: a second start while one runs binds no port, changes no file, exits 0 (opens the UI unless `-no-browser`). | S1, S10 | L2 | 🟡 one-off |
| A-4 | Shutdown on SIGINT, SIGTERM and `POST /api/shutdown`: exit 0, socket removed, lock released, a supervised sidecar is terminated, filter memory cleared (a placeholder from before is not rehydrated after restart). | S1, S5 | L2 | 🟡 one-off |
| A-5 | Crash recovery: after SIGKILL the next start succeeds (stale socket replaced); on Windows a system proxy left set by the crashed process is reset. | S1, S10 | L2/N | ⬜ |
| A-6 | Data directory named `CobwebLLM`, mode 0700; CA cert 0644, CA key 0600, vault salt 0600, settings 0600. A directory from before the rename is migrated once: same CA (byte-identical), same salt, same settings; idempotent; no-op when absent. A CA key in any valid encoding is loaded, never replaced. | S5 | L2 | 🟡 one-off; last sentence is a known gap |
| A-7 | `/api/status` reports the version from `VERSION` and the commit; the UI shows version and brand; nothing in the UI hard-codes them. | S2, S9 | L2/L5 | 🟡 one-off |
| A-8 | Logs never contain an original of filtered data (see O-1). Windows GUI builds log to a file, everything else to stderr. | S1, S5 | L2 | ⬜ |

### B. Control API

| ID | Requirement | Observed through | Level | Now |
|---|---|---|---|---|
| B-1 | Every route answers its documented method with the documented shape; the status contains the documented fields (version, brand, commit, platform_support, ipc_socket_path, ipc_max_batch, infer_config, ca_trusted, ca_env_prepared, lan_bypass_list, audit_file_path, hooks_dir, compiled_plugins, llama_managed_running, …). | S2 | L2 | ⬜ |
| B-2 | Same-origin policy: mutating routes reject GET/HEAD/OPTIONS (405). Requests under `/api` and `/ipc` with an `Origin` must match `http://<Host>`; `Sec-Fetch-Site` must be `same-origin`/`none`; `Host` must be a loopback name plus the bound port (binding all interfaces relaxes the host check and is logged). Requests without these headers (hooks, SDKs, curl) pass. `DELETE /api/profiles` and the download link work. | S2 | L2 | 🟡 white-box |
| B-3 | Settings precedence: the file decides fail mode, firewall toggle, its threshold, long-context flag and per-category thresholds (merged over defaults); CLI flags decide backend, worker URL, model paths, GPU layers and timeout. Invalid values in the file are ignored. Settings persist across restarts. | S1, S2 | L2 | 🟡 white-box + one-off |
| B-4 | SSE: `init_status` is the first event; every documented state change produces its event; a reconnecting client receives a fresh `init_status`. | S2 | L2 | ⬜ |
| B-5 | Validation: malformed JSON → 400; wrong method → 405; unknown path → 404; bad input never yields 5xx; oversized bodies are rejected. | S2 | L2 | ⬜ |
| B-6 | Both listeners bind loopback by default; a non-loopback address is used only when given explicitly. | S1, S2 | L2 | ⬜ |

### C. Direct IPC

| ID | Requirement | Observed through | Level | Now |
|---|---|---|---|---|
| C-1 | Socket path default and mode 0600 in a 0700 directory; `-sock` overrides; `-sock ""` disables; removed at exit. | S5 | L2 | 🟡 white-box |
| C-2 | Only the same OS user can connect. | S3, S10 | L2 (privileged) | ⬜ |
| C-3 | `filter_request` response: `is_llm`, `blocked`, `reason`, `body` (filtered), `turn_id`, `session_id`; identical results over TCP and socket. | S2, S3 | L2 | ⬜ |
| C-4 | `rehydrate_text` replaces this turn's placeholders with originals; other turns' placeholders untouched; `json_safe` keeps JSON valid; chunk-wise rehydration joins placeholders split across chunks. | S3 | L2 | ⬜ |
| C-5 | `inspect_tool` returns allow / requires_confirm / block with category and note for the catalogue in E-6. | S3 | L2 | ⬜ |
| C-6 | `complete_turn` ends the turn; its placeholders are no longer rehydrated. | S3 | L2 | ⬜ |

### D. Proxy capture adapter — the centre of the product

| ID | Requirement | Observed through | Level | Now |
|---|---|---|---|---|
| D-1 | Plain-HTTP requests to LLM endpoints are filtered; to other endpoints passed unchanged. | S4 | L3 | ⬜ |
| D-2 | HTTPS to non-LLM hosts is tunnelled unchanged: the client sees the upstream's real certificate (a client trusting only public roots succeeds without the CobwebLLM CA); browsers and system processes are never intercepted. | S4 | L3 | ⬜ |
| D-3 | HTTPS to LLM hosts is intercepted with a certificate valid for that hostname, issued by the local CA; a client not trusting the CA gets a TLS error. | S4 | L3 | ⬜ |
| D-4 | Request filtering per protocol (OpenAI Chat, Anthropic Messages, Gemini, OpenAI Responses, generic JSON): every required span in the user's latest message is replaced before the request leaves; system prompt, tool schemas and earlier messages are byte-identical to what the client sent (prefix-cache stability). | S4 | L3 | ⬜ |
| D-5 | Placeholders: format `[CATEGORY_hex]`; identical text → identical placeholder within and across runs (salt persisted); different categories → different placeholders. | S4, S3 | L3 | ⬜ |
| D-6 | JSON responses: client receives the provider response with placeholders replaced by originals; everything else byte-identical. | S4 | L3 | ⬜ |
| D-7 | Streaming responses (SSE): chunks rehydrated in order; a placeholder split across chunks is held and emitted whole; unknown placeholders left as-is; the concatenated stream equals the non-streamed response. | S4 | L3 | ⬜ |
| D-8 | Process attribution: the client process of a connection is identified (name, path) and shown in status and profiles; unknown → documented fallback. The radar lists processes with connections to LLM endpoints during its window and pairs them on request. | S2 | L2/L3 | 🟡 one-off |
| D-9 | Bypass: LLM traffic passes byte-for-byte unchanged; status and UI show it; the system proxy is not enabled while bypassed. | S2, S4 | L3 | ⬜ |
| D-10 | Failure modes: provider unreachable → client gets an error within the timeout, never a hang; inference worker unreachable or too slow → request proceeds (default) or is blocked (fail-closed when configured); non-JSON or oversized bodies pass unchanged rather than breaking the client. | S4 | L3 | ⬜ |
| D-11 | LAN bypass: default `192.168.0.0/16,10.0.0.0/8,.local`; changeable via API; used by subsequently launched harnesses. | S1, S2 | L2 | ⬜ |
| D-12 | Intercept-localhost: off by default; when on, local LLM servers are intercepted. | S1, S4 | L3 | ⬜ |

### E. Detection and filtering — the specification

The specification lives in fixtures, not in tests: `tests/fixtures/pii_corpus.jsonl`
(`text`, `must_find` [{span, category}], `must_not_find` [span]) and
`tests/fixtures/tool_commands.jsonl`.

| ID | Requirement | Observed through | Level | Now |
|---|---|---|---|---|
| E-1 | Deterministic layer finds: API keys (OpenAI, GitHub, GitLab, Google, AWS, Slack formats), full e-mail addresses (including non-ASCII local parts; a trailing `.eml` does not split the address), IBANs of every length (including German 22 characters), private IPv4 ranges (10/8, 172.16/12, 192.168/16), file paths (Windows user/document paths; Linux home, root, etc, opt paths), passwords stated in context (German and English phrasing) — only the secret is masked. | S3 | L2 | 🟡 white-box; two entries are known gaps |
| E-2 | Deterministic layer does **not** touch: public IPs, existing placeholders, code tokens, version strings, hostnames without paths, documented example values. | S3 | L2 | 🟡 partial |
| E-3 | Positional integrity (property over the corpus): filtered text = original text with exactly the required spans replaced; every other byte unchanged (non-ASCII, whitespace, order); every occurrence replaced; overlapping spans → the longest. | S3 | L2/L7 | ⬜ |
| E-4 | Idempotence: filtering already-filtered text changes nothing. | S3 | L2 | 🟡 white-box |
| E-5 | Thresholds: a finding below its category threshold is not masked, at or above it is; configurable per category, persisted; defaults per decision DEC-6. | S2, S3 | L2 | ⬜ |
| E-6 | Tool-command risk catalogue: destructive (all `rm` recursive+force spellings, `mkfs`, `dd if=`), exfiltration (`curl`/`wget` with upload or piped into a shell, `nc`/`socat`), obfuscation (`base64 -d \| sh`, encoded PowerShell), credential access (SSH keys, `/etc/shadow`, `/etc/sudoers`, Windows SAM/registry) → requires_confirm with the category; harmless commands (`ls`, `rm -f file`, `rm -r dir` without force, `git status`) → allow. | S3 | L2 | 🟡 white-box |
| E-7 | Worker offsets: a span is applied where its offsets say only if they agree with its text; otherwise every occurrence of the text is masked; an entity reported once but present twice without offsets → both occurrences masked. Never a leak of a repeat. | S3 + fake worker | L4 | 🟡 white-box |
| E-8 | Batch budget: requests with more blocks than the budget still return; only the newest N blocks go to the worker; older blocks keep deterministic filtering; invalid values fall back to the default and say so in the log. | S3, S1 | L4 | 🟡 white-box |
| E-9 | Request classification: LLM requests are recognised by protocol shape regardless of host, BOM-prefixed bodies included; non-LLM JSON is returned unchanged with `is_llm=false`. | S3 | L2 | 🟡 white-box |
| E-10 | History selection: the latest user message is filtered; tool or system output after it does not displace it; multi-part content; Anthropic and Gemini shapes. | S3 | L2 | 🟡 white-box |
| E-11 | Backends: `pre_scan` (no network), `ipc_worker`, `llama_cpp`, plugins — every backend applies the deterministic layer first. | S1, S3 | L4 | ⬜ |
| E-12 | Noise guard: off by default; when on, single-word generic PERSON/ORG/LOC findings below the bar are not masked; bar configurable. | S1, S3 | L4 | 🟡 white-box |

### F. Runtime hooks

| ID | Requirement | Observed through | Level | Now |
|---|---|---|---|---|
| F-1 | Python: `requests` and `httpx` (sync, async, bytes, streaming bodies) — LLM requests are filtered before leaving; other requests untouched. | real Python + fake LLM | L4 | ✅ against a mock IPC |
| F-2 | Node: `fetch` requests filtered; streamed responses rehydrated. | real Node + fake LLM | L4 | ✅ against a mock IPC |
| F-3 | A blocked decision raises an error in the harness and nothing is sent. | L4 | ✅ |
| F-4 | Failure policy: IPC unreachable before sending → request proceeds (default, decision DEC-2); failure after a rewrite was decided → not sent unfiltered; after a filtered request was sent, a rehydration failure returns the raw response and never re-sends the original. | L4 | ✅ |
| F-5 | Transport: socket when configured, TCP otherwise; legacy variable names accepted. | L4 | ✅ |
| F-6 | The hook's own IPC calls are never intercepted. | L4 | ⬜ |
| F-7 | All of the above against the **real** product as IPC (the mock stays only for failure injection). | L4 | ⬜ |

### G. SDKs — the C contracts through `sdk/go`, `sdk/node`, `sdk/python`; no third-party dependencies.

### H. Audit (Art. 12 and 14 as documented)

| ID | Requirement | Observed through | Level | Now |
|---|---|---|---|---|
| H-1 | Every filtered turn appends records grouped by `trace_id` → `parent_event_id` → `turn_index`; `/api/audit` returns them as a connected tree. | S2, S5 | L2 | ⬜ |
| H-2 | Data minimisation: the audit file never contains an original of any filtered span; only filtered payloads and cryptographic references. | S5 | L2/L7 | ⬜ |
| H-3 | Every record has `retention_until` (+6 months) and a `prev_hash` → `record_hash` SHA-256 chain; changing one record breaks the chain (decision DEC-4: does the product verify it?). | S5 | L1/L2 | ⬜ |
| H-4 | Tool-gate decisions are recorded as human-oversight entries (approve/reject, note). | S5 | L2 | ⬜ |
| H-5 | `/api/audit/export` returns the complete log as JSONL (valid JSON per line). | S2 | L2 | ⬜ |

### I. Tool gate (Art. 14)

| ID | Requirement | Observed through | Level | Now |
|---|---|---|---|---|
| I-1 | Firewall on + model tool call matching E-6 → the stream pauses, `tool_gate_pending` carries the masked arguments, the gate card appears. | S2, S9 | L3/L5 | ⬜ |
| I-2 | Approve (API or UI) → the call proceeds with the original arguments; `tool_gate_resolved`. | L3/L5 | ⬜ |
| I-3 | Reject → the call is blocked for the harness; recorded. | L3 | ⬜ |
| I-4 | No decision within the timeout → decision DEC-5. | L3 | ⬜ |
| I-5 | Firewall off → no gating. | L3 | ⬜ |
| I-6 | The toggle persists across restarts and the UI follows the backend. | S2, S9 | L2/L5 | 🟡 one-off |

### J. Cache and vault

| ID | Requirement | Observed through | Level | Now |
|---|---|---|---|---|
| J-1 | Identical requests hit the cache (no second worker call); `/api/cache/clear` empties it; cache never reaches disk. | S2, S3 + fake worker | L4 | ⬜ |
| J-2 | A guessed or foreign placeholder is never rehydrated (scope per decision DEC-3). | S3 | L2 | ⬜ |
| J-3 | Shutdown wipes all originals from memory. | S5 | L2 | ⬜ |

### K. User interface (real browser)

| ID | Requirement | Observed through | Level | Now |
|---|---|---|---|---|
| K-0 | Every control has a stable `data-testid` (testability requirement — to add). | S9 | L5 | ⬜ |
| K-1 | Setup tab: version and brand from status; harness list with installed/running; launching a custom harness (env-proxy or runtime-hook) makes it appear; profiles can be deleted. | L5 | ⬜ |
| K-2 | Radar: start and stop; candidates appear; pairing. | L5 | ⬜ |
| K-3 | Live tab: the demo shows ticker, events, the tool-gate card with approve/reject, the grouped trace. | L5 | ⬜ |
| K-4 | Bypass toggle reflected everywhere; filter resumes. | L5 | ⬜ |
| K-5 | Firewall toggle; its panel only when on. | L5 | 🟡 one-off |
| K-6 | Connection states: green, amber on bypass, banner when the backend is gone, hidden after reconnect. | L5 | 🟡 one-off |
| K-7 | Dev section: infer config, plugins, llama start/stop (fake llama-server), cache clear, CA trust, proxy toggle/reset, LAN bypass, hard shutdown. | L5 | ⬜ |
| K-8 | Theme toggle persists; both themes render without console errors. | L5 | ⬜ |

### L. Inference workers and plugins

| ID | Requirement | Observed through | Level | Now |
|---|---|---|---|---|
| L-1 | `ipc_worker`: `/v1/filter_spans` and `/v1/inspect_tool`; legacy `/classify_batch` with fallback to `/classify`; offsets rule E-7; budget E-8; timeout D-10. | fake worker | L4 | ⬜ |
| L-2 | `llama_cpp` managed: documented `/completion` contract (`cache_prompt`, slots, GBNF); start/stop via API; status shows it; switching away frees it. | fake llama-server | L4 | ⬜ |
| L-3 | Plugins: a plugin registered the documented way and compiled in appears in `/api/infer/plugins` and is selectable via `-backend <id>`. | S1, S2 | L4 | ⬜ |

### M. Scripts and OS integration (Linux)

| ID | Requirement | Observed through | Level | Now |
|---|---|---|---|---|
| M-1 | `start.sh` builds when missing and starts; `build.sh` stamps version and commit. | S8 | L6 | 🟡 one-off |
| M-2 | `sf` / `sf-hook` pass arguments verbatim (spaces, `;`, `$`), resolve aliases and functions, set the documented variables and NO_PROXY list. | S8 | L6 | 🟡 one-off |
| M-3 | systemd user unit validates; with a user manager it starts, restarts on failure, stops, logs to the journal. | S10 | L6 | ⬜ |
| M-4 | CA install per distro family (Debian, Fedora, Arch). | S10 | L6 (root) | ⬜ |
| M-5 | Sandbox: inside the namespace no default route, only the proxy endpoint reachable, other traffic rejected immediately; on the host the proxy port is reachable only from loopback and the veth; setup refuses while an agent runs; teardown leaves nothing. | S10 | L6 (NET_ADMIN) | ⬜ |
| M-6 | Node-based harnesses appear under the name of the package they belong to — the known ones under the name users know (`@deepseek-ai/dsh` → DeepSeek Harness, `@anthropic-ai/claude-code` → Claude Code, `@openai/codex` → Codex CLI, `@google/gemini-cli` → Gemini CLI), any other under its package name, the script name as fallback — never as "MainThread". | S2 (SSE `wps_radar_candidates`) | L2 | ✅ `tests/system` `TestRadarRecognisesNodeHarnessByItsPackage` |
| M-7 | The "system proxy" switch changes the desktop's proxy setting (GNOME or KDE) with backup, exact restore on off, and repair after a crash; loopback and the local network bypass the proxy; without a desktop it is the environment file and says so (`system_proxy_mode`). | S2, S10 (desktop tools faked) | L2 | ✅ `tests/system` |
| M-8 | The installer gives the user a command, a running instance that restarts (service or watchdog), and a menu entry; the installed command attaches to the running instance; the uninstaller removes all of it but the settings, and nothing outside its own installation: a test run must leave the user's real installation untouched (a tripwire in the test fails it otherwise); an update keeps the sidecar's environment and model link, and one that broke off while carrying them over costs nothing — the next one puts them back. | S8, S1, S10 | L6 | ✅ `tests/os` (`TestInstallAndUninstall`, `TestInstallRecoversTheSidecarOfAnInterruptedUpdate`; without systemd; the systemd path on a real session) |
| M-10 | A worker span that overlaps or lies inside a placeholder the deterministic layer already made is never applied (it would produce `[[…]]` and break rehydration). | fake worker | L4 | 🟡 component test; seen with the real sidecar |
| M-11 | The reference's emergency tools have a Linux counterpart: one command ends CobwebLLM and the harness instances it coupled (recognised by the coupling in their environment, never the terminal the recovery runs in), gives the desktop its proxy settings back from the backup — or switches a proxy off that still points at the dead filter — removes the proxy environment, and starts those harnesses again, uncoupled; a second command does only CobwebLLM and the proxy. Installed as `cobwebllm-recovery` / `cobwebllm-reset-proxy`. | real CobwebLLM, a coupled stand-in harness, a fake KDE desktop; the crash scenario with CobwebLLM killed without restoring anything | the process table, `kioslaverc`, the data dir, the stand-in's own environment report | ✅ `tests/system` (`TestRecoveryRestoresNormalOperation`, `TestRecoveryProxyOnlyLeavesTheHarnessesRunning`, `TestProxyResetAfterACrashRestoresTheDesktop`) — mutation-checked in both directions |

### N. Windows (CI runner `windows-latest` or a Windows machine)

| ID | Requirement | Observed through | Level | Now |
|---|---|---|---|---|
| N-1 | Build scripts produce `cobwebllm.exe`; Start, Recovery and proxy-reset scripts run; the watchdog restarts the process after a kill. | S8 | L6/N | ⬜ |
| N-2 | Single-instance mutex; second start opens the UI. | S10 | L6/N | ⬜ |
| N-3 | System proxy: enable sets the per-user proxy with bypass list; disable and reset restore the previous state; after a crash the next start restores it. | S10 | L6/N | ⬜ |
| N-4 | CA trust via `certutil`; status reports trusted; (decision: an uninstall path for the CA?). | S10 | L6/N | ⬜ |
| N-5 | Tray icon present; menu actions (open UI, pause, firewall, reset, exit) take effect. | S10 | L6/N | ⬜ |
| N-6 | Sidecar supervisor: starts hidden (no console window), skips when the health URL answers, stops with the parent. | S10 | L6/N | ⬜ |
| N-7 | The UI opens as an Edge app window. | S10 | L6/N | ⬜ |
| N-8 | Start-menu install/uninstall create and remove the shortcuts (both names). | S10 | L6/N | ⬜ |

### O. Properties, faults, budgets

| ID | Requirement | Observed through | Level | Now |
|---|---|---|---|---|
| O-1 | **Privacy sweep**: after any traffic with the corpus, no original appears anywhere it must not: at the provider, in any file under the data directory, in stdout/stderr/log, in the audit export. | L7 | ⬜ |
| O-2 | Untouched traffic is byte-exact: non-LLM HTTP(S) through the proxy equals direct. | L7 | ⬜ |
| O-3 | SIGKILL during streaming; restart: no stale socket or lock, no orphaned sidecar, filtering correct afterwards. | L7 | ⬜ |
| O-4 | ≥ 20 concurrent harnesses: correct, isolated placeholders; no cross-talk of originals between sessions. | L7 | ⬜ |
| O-5 | Scale: 200 000-character conversation, 10 000 blocks, 50 tools — within budgets, no crash. | L7 | ⬜ |
| O-6 | Slow or failing provider: timeouts respected; client errors within timeout + margin. | L7 | ⬜ |
| O-7 | Budgets per decision DEC-7 (README claims deterministic filtering < 0.2 ms; proxy overhead and first-byte delay to be fixed). | L7 | ⬜ |
| O-8 | Soak: 1 h mixed traffic without growth in memory, file descriptors or placeholder memory. | L7 | ⬜ |

### R. Real harnesses and real engines — field tests

Driven only through public surfaces. A field test checks that its tool is present and otherwise
SKIPs with a named reason. Nothing here needs an API key or the internet unless marked *live*.

| ID | Requirement | Set-up | Observed through | Now |
|---|---|---|---|---|
| R-1 | A real harness talking to a local real engine through the proxy has its PII filtered and its answers rehydrated. Harnesses: Claude Code, Codex CLI, aider, opencode. | real harness, configured to the local Strata server (R-9; it speaks the OpenAI, Anthropic and Responses dialects) or llama.cpp with a chat GGUF; started with the proxy env from the launcher and localhost interception on (D-12), since the launcher's default NO_PROXY excludes `127.0.0.1` | a transparent recorder in front of the engine (what arrived), the harness's own output (what it displayed), exit code | ⬜ |
| R-2 | A real harness through the runtime hooks (no proxy, no CA) — same assertions. | real harness started by `sf-hook`, hook layer, fake provider speaking the harness's protocol | recorder at the provider, harness output | ⬜ |
| R-3 | **Real harness vs. fake provider**: each installed harness is driven against the fake LLM provider (which speaks its protocol) through the proxy. The request that arrives contains no corpus PII and everything the harness sent besides the user text is byte-identical (system prompt, tools, cache markers). This is the guard against fixtures that copy the implementation. | Claude Code, Codex CLI, Gemini CLI, aider, opencode — each with its real HTTP stack, pointed at a local HTTPS endpoint through the proxy | recorder (fake provider), harness output | ⬜ |
| R-4 | Real harness detection: every installed harness that opens a connection to an LLM endpoint appears in the radar and in the profiles under its proper name (claude, codex, gemini, aider, opencode), a Node-based one under its package's name (the DeepSeek Harness as "DeepSeek Harness"). Reported are connections to 443 (harness runtimes and known harness programs only — a desktop shell with an HTTPS connection, plasmashell, never appears), the usual local LLM ports (11434, 1234, 8000, 8080, 3000) and — **whatever the port** — loopback connections to a port a *local engine* listens on (Strata, Ollama, llama.cpp, LM Studio, vLLM), the engine recognised by what it was started as (its program, or its command line such as `--engine strata`). One entry per process, each with its command line unsplit, its working directory and how it can be restarted (`kind`: `cli` in a terminal, `gui` as a window). "Neu starten & koppeln" relaunches that command with its exact arguments in that directory with the selected capture mode and the harness's name. It stops the detected instance by its pid **only while that pid still has the reported command line**, together with the processes it started, and only once the replacement is ready (working directory and hook exist); an unrelated process of the same runtime keeps running. For a Chromium/Electron application (VS Code, Cursor, Windsurf) the application itself is reported, not the helper process that keeps its connections; a helper whose application cannot be found gets no restart button. "Restart the running app" ends the running instances of a harness program by the name it was started under (Node calls its main thread "MainThread", so that name is read from the command line) — and only those: never an interpreter, never an engine that merely shares the name (ollama), never a shell. | each harness started with a dummy key and a local endpoint; the Node-based case with a local Node harness; for the engine rule a Python interpreter started under the name `strata` on a random loopback port, and an ordinary listener on another random port as the negative control | SSE `wps_radar_candidates` (`process`, `command`, `args`, `work_dir`, `kind`, `pid`); `/api/launch` with `args`, `work_dir`, `restart_pid`, then the process table and the new process's environment; a stale `restart_pid` → 400 | 🟡 Node-based harness and the engine rule black-box (`tests/system`: `TestRadarRecognisesNodeHarnessByItsPackage`, `TestLaunchRestartsTheDetectedHarnessAndCouplesIt`, `TestLaunchLeavesAProcessAloneThatIsNotTheReportedInstance`, `TestRadarSeesAHarnessUsingALocalEngineOnAnyPort`, `TestRadarReportsTheApplicationBehindAChromiumHelper`, `TestLaunchRestartsRunningHarnessesButNeverEnginesOrShells` — the last three mutation-checked in both directions), seen live with the real DeepSeek Harness; claude, codex, gemini, aider, opencode ⬜; **Windows is the reference and keeps its behaviour**: the radar's button restarts by image name, every entry has one; not compiled-and-run here beyond the cross build. Deviations from the reference, both deliberate: a connection to a local engine is reported whatever its port (DEC-14), and an interpreter (node.exe, python.exe …) is never ended by image name. |
| R-5 | Managed llama.cpp backend with the real `llama-server` (bundled at `/usr/lib/ollama/llama-server`) and a real chat GGUF: start via API/CLI, GBNF-constrained answers are schema-valid, the offsets rule holds, stop frees it. Model *quality* is not asserted — the contract is. | `-backend llama_cpp -llama-bin … -llama-model …` | `/api/status`, `/ipc/v1/filter_request` results | ⬜ |
| R-7 | Ollama as a second real engine (service currently inactive): import a GGUF, serve OpenAI-compatible, run R-1's harnesses against it. | `ollama serve` + Modelfile | as R-1 | ⬜ |
| R-9 | **Strata as the primary real engine** (the user's local build at `notensor-dev/strata`, serving Qwen3.8-Flash-Next on `127.0.0.1:23420` with the `/v1/chat/completions`, `/v1/messages` and `/v1/responses` dialects, 120k context, vision): a running instance is reused, never started or stopped by a test (it needs ~40 GB and minutes to load). While it runs, tests keep their own memory footprint small and never start a second large engine. | running Strata instance | its HTTP API | ⬜ |
| R-8 | *Live, opt-in* (`COBWEBLLM_LIVE_TESTS=1`, needs keys and network, costs tokens): a real harness → CobwebLLM → the real cloud API. The outgoing request the product reports (`request_filtered`, audit) contains no corpus PII; the harness displays the original. | real harness, real account | product's public report of what it sent, harness output | ⬜ |

Harness × layer × engine matrix (✓ = field test exists; · = not applicable; S = SKIP reason):

| Harness | proxy → real engine (R-1) | hooks (R-2) | proxy → fake provider (R-3) | detection (R-4) |
|---|---|---|---|---|
| Claude Code 2.1 (Anthropic Messages) | ✓ (via Strata `/v1/messages`) | ✓ | ✓ | ✓ |
| Codex CLI 0.132 (OpenAI) | ✓ | ✓ | ✓ | ✓ |
| Gemini CLI 0.17 (Gemini) | S (no local engine speaks the Gemini dialect) | ✓ (if the CLI honours the hook env) | ✓ | ✓ |
| aider 0.85 (OpenAI-compatible) | ✓ | ✓ (Python hook) | ✓ | ✓ |
| opencode 1.17 (provider config) | ✓ | S (binary, check hook support) | ✓ | ✓ |


**Decided (DEC-14, option A):** Strata listens on port 23420. Until 3.5 the radar reported local connections only on a fixed port list (443, 11434, 1234, 8000, 8080, 3000), so a harness using the local Strata was invisible to it. The radar now also reports every loopback connection to a port a local engine listens on, whatever its number; the engine is recognised by what it was started as. Strata is started by a Python interpreter (`python3 -m serve.server --engine strata …`, or `polystrata.py`), so a rule built on program names alone would have missed the user's own engine.

---

## 4. Decisions needed before some tests can exist

Tests do not invent behaviour. For each of these the requirement must be decided first:

| # | Decision | Why it blocks tests |
|---|---|---|
| DEC-1 | Scope of the deterministic catalogue (E-1): phone numbers? names without an ML backend? Which key formats? | The corpus is the spec; its content is a product decision. |
| DEC-2 | Fail-open when the IPC/worker is unreachable — keep "request proceeds"? | F-4, D-10 assert one or the other. |
| DEC-3 | Placeholder scope for rehydration (session, turn). | J-2, C-4. |
| DEC-4 | Must the product verify its audit hash chain (endpoint or tool)? | H-3. |
| DEC-5 | Tool-gate timeout default: approve, reject, or keep waiting? | I-4. |
| DEC-6 | Default thresholds per category. | E-5, corpus. |
| DEC-7 | Performance budget numbers. | O-7. |
| DEC-8 | Protocol scope for v1 (all five?) and streaming variants per protocol. | D-4, D-7, L3. |
| DEC-9 | Browser matrix for the UI (Chromium/Edge only, or Firefox too?). | L5. |
| DEC-10 | macOS support level (builds today; platform layer degraded). | N/M matrix. |
| DEC-11 | Are live tests against real cloud APIs wanted (R-8)? Which accounts/keys, what budget? | R-8. |
| DEC-13 | ~~"strata" — which engine is meant?~~ Resolved: the user's Strata build, running locally (R-9). | — |
| DEC-14 | ~~Must the radar detect local LLM servers on arbitrary ports?~~ **Resolved by the user — option A:** a loopback connection to a port a local engine listens on is reported whatever the port; the engine is recognised by its program or its command line (Strata, Ollama, llama-server, LM Studio, vLLM). "Any local port for any Node/Python process" was rejected: measured on this machine, such processes keep about ten other loopback connections (browser, DevTools, tools), and every one of them would have been listed as an AI app. | D-8, R-4. |
| DEC-15 | May tests send prompts to the running Strata instance (small load, no cost)? Tests never start or stop it. | R-1, R-3, R-9. |

---

## 5. Test infrastructure — persistent, in the repository

```
tests/
  README.md            how to run, how to write a test (the rules of §0), SKIP policy
  harness/             Go, standard library only: start/stop the real binary, free ports,
                       temporary HOME/XDG, wait-for-ready, read the CA, request helpers
  fixtures/            the specification as data
    pii_corpus.jsonl     text, must_find [{span, category}], must_not_find [span]
    tool_commands.jsonl  command, expected: allow | confirm | block, category
    protocols/           sample requests per protocol with required spans
    responses/           fake provider response templates (placeholders to rehydrate)
  fakes/               the other side — never the product
    fakellm/             TLS server speaking OpenAI Chat, Anthropic, Gemini, Responses + SSE;
                         records every byte it receives
    fakeworker/          /v1/filter_spans, /v1/inspect_tool, /classify_batch, /classify
    fakellama/           /completion with cache_prompt and slot behaviour
    fakesidecar.sh       stands in for the Python sidecar in lifecycle tests
  system/              L2  *_test.go — harness + net/http only
  e2e/                 L3  proxy protocol tests, properties, faults
  hooks/               L4  wire test (moved from hooks/test) + "real product" mode
  sdk/                 L4
  ui/                  L5  Playwright, own package.json — not part of the Go module
  os/                  L6  bash tests for scripts, systemd, sandbox (SKIP with reason when unprivileged)
  field/               L8  real harnesses and real engines; each test SKIPs with a reason when its tool is absent
    tap/                 transparent recording reverse proxy placed in front of a real engine or the sidecar
    harnesses/           per-harness set-up: config files, base URLs, dummy keys, non-interactive invocations
  gaps/                L7  tests for unmet requirements (§6)
```

Rules enforced by the lint: `tests/**` may not import `cobwebllm/internal/...` (the documented
plugin API excepted, for L-3); `internal/**` may keep only L1 component tests whose expectation
comes from an external specification.

Make targets: `test` (L0+L1), `test-system`, `test-e2e`, `test-hooks`, `test-sdk`, `test-ui`,
`test-os`, `test-field` (`test-field-live` only with the opt-in), `test-gaps`, `test-all`,
`coverage` (with a floor file), `ci`.

Field tier in CI: a runner installs what is installable (the npm-based harnesses, a llama.cpp
release, a small chat GGUF) and runs the field suite; a developer machine with the full set runs
everything. SKIPs are counted per machine class so a silently missing tool shows up.

Reporting: one line per requirement ID; every SKIP carries a reason and is counted; JUnit XML in
`tests/out/` for the CI service.

---

### The product's filter is active while its own tests are written

CobwebLLM was coupled to the session in which these tests were written. Its filter masks anything
that looks like personal data in the text that passes through it — including the contents of a
test file on their way to disk. A literal such as the launcher's prompt, written verbatim, arrived
as a placeholder and the test that used it could never match. Needles that could look like data
are therefore assembled from parts at run time (`markerProduct` in `tests/system/recovery_test.go`),
and mutation checks are written from a file, not inline: an inline mutation that silently never
applied looks exactly like a passing test.

### The system tests run in a process namespace of their own

`tests/system` starts and stops processes. Its `TestMain` runs the whole test binary inside a process namespace (`unshare --user --map-root-user --pid --fork --mount-proc`), where the tests can only see — and so only ever stop — the processes they started themselves. A test that stops processes *by name* refuses to run without that namespace; without `unshare`, or where the system forbids unprivileged process namespaces (Ubuntu ≥ 24.04 by default), the package says so and runs in the machine's own.

Why: on 2026-11-25 a mutation check that disabled the guard "only harness programs are stopped by name" let a test stop every `bash` process on the development machine — the user's terminal sessions among them. A test must not be able to do that, whatever is wrong with the product.

## 6. Gap registry — unmet requirements stay visible

| Requirement | Current behaviour | Test |
|---|---|---|
| E-1 IBAN | German 22-character IBANs are not detected | `tests/gaps/iban_de` |
| E-1 e-mail | non-ASCII local part only partly masked | `tests/gaps/email_non_ascii` |
| A-6 CA key | a CA key not stored as SEC1 EC is silently replaced by a new CA | `tests/gaps/ca_key_encodings` |
| everything marked ⬜ above | **not measured** — the first full run of the suite fills this table | — |

Policy: gap tests are run by `make test-gaps`, are expected to fail, the CI reports their number,
and the number may only go down. When a gap is closed the test moves to its permanent place.

---

## 7. Audit of the existing tests

| File | Kind | Action |
|---|---|---|
| `hooks/test/wiretest.py` | black-box, but mocks the product's IPC | keep; move to `tests/hooks`; add F-7 (real product) |
| `internal/server/guard_test.go` | white-box (builds a `Server`) | replace by `tests/system` on the real port (B-2) |
| `internal/infer/prescan_test.go` | white-box; "known gaps" pinned = characterisation | replace by corpus-driven tests through `/ipc/v1/filter_request`; the pinned gaps go to §6 |
| `internal/infer/worker_test.go` | white-box (unexported converter) | replace by fake-worker tests (E-7, E-8) |
| `internal/infer/config_store_test.go` | white-box | replace by system test (B-3) |
| `internal/parser/protocols_test.go` | white-box | replace by system tests (E-9, E-10) |
| `internal/platform/platform_linux_test.go` | mixed: `/proc` format parsing has an external spec (keep as L1); lookup, scan, naming, CA semantics are behaviour | keep the format test; replace the rest by black-box tests (D-8, M-6, A-6) |
| `internal/platform/localipc_unix_test.go` | white-box | replace by `tests/system` (C-1) |
| `internal/desktop/sidecar_unix_test.go` | white-box | replace by system test with `fakesidecar.sh` (N-6 on Linux) |

After the migration no behaviour test lives inside `internal/`.

---

## 8. CI/CD

- **Local, immediately:** a pre-push hook (`make install-hooks`) runs `make ci`, `make test-system`
  and `make test-e2e`. Nothing is pushed that fails.
- **Service:** `.github/workflows/ci.yml` — matrix `ubuntu` (everything), `windows-latest`
  (`ci`, system, e2e, hooks, N-1…N-8), `macos` (`ci`, system). A privileged job (container with
  `NET_ADMIN`) runs the sandbox and CA tests. Artifacts: JUnit, coverage. Trigger: push and pull
  request. Requires a hosted remote, which does not exist yet.
- **Delivery:** a release workflow on tags `v*` runs `make release` and attaches archives and
  checksums.
- **Coverage floor:** `tests/coverage.floor` — per-package minimums that may rise, never fall.

---

## 9. Execution plan — ordered by risk

| Phase | Scope | Exit criterion | Size |
|---|---|---|---|
| T0 | Infrastructure: harness, fakes, fixtures, make targets, reporting, SKIP policy, gap registry, pre-push hook, CI workflow file | `make test-all` runs on an empty suite and reports honestly | ½–1 day |
| T1 | **Privacy-critical path**: O-1 sweep, D-1…D-7, E-1…E-4 through the proxy and the IPC — **and R-3: each real harness against the fake provider**, so the request shapes come from the real clients, not from fixtures | the centre of the product is tested with real TLS traffic and real harnesses | 1–2 days |
| T2 | Control API, socket, lifecycle, files, security (A, B, C, J) | area green in CI | 1 day |
| T3 | Tool gate and audit (H, I) | area green | ½–1 day |
| T4 | Hooks against the real product, SDKs (F, G) | area green | ½ day |
| T5 | UI (K), incl. `data-testid` | area green | 1 day |
| T6 | Workers and plugins (L) | area green | 1 day |
| T7 | OS integration Linux (M), Windows via runner (N) | area green or SKIP with reason | 1–2 days |
| T7b | Field tests with real engines: R-1, R-2, R-4…R-7, R-9 (R-8 only if decided) | field suite green on this machine with Strata running; SKIPs explained elsewhere | 1 day |
| T8 | Faults, properties, budgets, soak (O) | budgets fixed and enforced | 1 day |

---

## 10. What "tested" means at the end

For every requirement in §3 a persistent test exists at the stated level, runs in CI on the stated
platforms, and passes — or is a registered gap with a decision attached. **No requirement without
a test. No test without a requirement. No expectation taken from the output.** And the real
harnesses installed here have been driven through every capture layer (§3 R).
