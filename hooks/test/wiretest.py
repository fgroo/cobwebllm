#!/usr/bin/env python3
"""On-the-wire test for the CobwebLLM runtime hooks.

A mock CobwebLLM IPC answers /ipc/v1/filter_request (rewrite, block, broken after the decision,
or unreachable) and a mock LLM API records every body that arrives. A hook is correct when the mock
LLM receives the rewritten body, receives nothing when the IPC blocked the request, receives the
original only when the IPC is unreachable (the documented fail-open default), and never receives
the original after a filtered request was already sent.

Run from the repository root:   python3 hooks/test/wiretest.py
Needs `requests` and `httpx` for the Python interpreter used (set WIRE_PYTHON to a venv's python);
Node cases are skipped when `node` is not on PATH. WIRE_NODE_HOOK overrides the Node hook under
test, WIRE_PY_HOOK the Python hook directory (to demonstrate a defect in an older revision).
Exit code 1 on any failure.
"""
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PY_HOOK = os.environ.get("WIRE_PY_HOOK") or os.path.join(ROOT, "hooks", "python_hook")
NODE_HOOK = os.environ.get("WIRE_NODE_HOOK") or os.path.join(ROOT, "hooks", "node-preload.cjs")
PYTHON = os.environ.get("WIRE_PYTHON", sys.executable)
NODE = shutil.which("node")

IPC_PORT, LLM_PORT = 27901, 27902
IPC = f"http://127.0.0.1:{IPC_PORT}"
IPC_DOWN = f"http://127.0.0.1:{IPC_PORT + 1}"  # nothing listens here
LLM = f"http://127.0.0.1:{LLM_PORT}/v1/chat/completions"
SECRET = "SECRET-DO-NOT-LEAK"
BODY = {"model": "x", "messages": [{"role": "user", "content": "My password is hunter2. " + SECRET}]}
MARK = "REDACTED_BY_COBWEBLLM_TEST"

state = {"mode": "rewrite", "same_len": False, "ipc_calls": 0, "sock_calls": 0, "blocked": False, "wires": []}
SOCK = os.path.join(tempfile.mkdtemp(prefix="sf-wiretest-"), "cobwebllm.sock")


def reply(handler, status, obj):
    raw = json.dumps(obj).encode()
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    handler.end_headers()
    handler.wfile.write(raw)


class MockIPC(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        payload = json.loads(self.rfile.read(n) or b"{}")
        state[self.server.count_key] += 1
        if self.path != "/ipc/v1/filter_request":
            if self.path == "/ipc/v1/rehydrate_text" and state["mode"] == "broken_after_decision":
                self.wfile.write(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
                return
            reply(self, 200, {"text": payload.get("text", "")})
            return
        if state["mode"] == "blocked" or state["blocked"]:
            reply(self, 403, {"is_llm": True, "blocked": True, "reason": "policy: test block"})
            return
        body = json.loads(json.dumps(payload.get("body") or {}))
        mark = MARK
        if state["same_len"]:
            content = body["messages"][0]["content"]
            mark = (MARK + "~" * len(content))[:len(content)]
        body["messages"][0]["content"] = mark
        reply(self, 200, {"is_llm": True, "blocked": False, "body": body, "turn_id": "t1", "session_id": "s1"})


class MockLLM(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        state["wires"].append(self.rfile.read(n))
        reply(self, 200, {"ok": True})


PY_CASES = {
    "requests json=": "import requests; requests.post(%(llm)r, json=%(body)r)",
    "httpx json= (module-level)": "import httpx; httpx.post(%(llm)r, json=%(body)r)",
    "httpx content= bytes": "import httpx, json; httpx.post(%(llm)r, content=json.dumps(%(body)r).encode(), headers={'content-type': 'application/json'})",
    "httpx Client().post": "import httpx\nwith httpx.Client() as c:\n    c.post(%(llm)r, json=%(body)r)",
    "httpx AsyncClient": "import httpx, asyncio\nasync def main():\n    async with httpx.AsyncClient() as c:\n        await c.post(%(llm)r, json=%(body)r)\nasyncio.run(main())",
    "httpx content= generator": "import httpx, json; httpx.post(%(llm)r, content=iter([json.dumps(%(body)r).encode()]))",
}
NODE_CASE = ("fetch(%(llm)r, {method: 'POST', body: JSON.stringify(%(body)r)})"
             ".then(r => r.text().then(() => process.exit(r.status === 403 ? 3 : 0)))"
             ".catch(() => process.exit(4))")


class UnixHTTPServer(http.server.ThreadingHTTPServer):
    address_family = socket.AF_UNIX

    def server_bind(self):
        self.socket.bind(self.server_address)  # nothing to resolve on a Unix socket


def child_env(hook):
    ipc_url = IPC_DOWN if state["mode"] == "down" else IPC
    env = {"PATH": os.environ.get("PATH", ""), "HOME": os.getcwd(), "COBWEBLLM_IPC_URL": ipc_url,
           "COBWEBLLM_HARNESS_NAME": "wiretest", "PYTHONIOENCODING": "utf-8"}
    if state["mode"] == "socket":
        env["COBWEBLLM_IPC_SOCK"] = SOCK
    if state["mode"] == "legacy":  # variable names from before the rename
        env["SUPERFILTER_IPC_URL"] = env.pop("COBWEBLLM_IPC_URL")  # lint:allow-legacy-name
        env["SUPERFILTER_HARNESS_NAME"] = env.pop("COBWEBLLM_HARNESS_NAME")  # lint:allow-legacy-name
    if hook == "py":
        env["PYTHONPATH"] = PY_HOOK
    elif hook == "node":
        env["NODE_OPTIONS"] = "--require " + NODE_HOOK
    return env


def run_case(name, hook, src, mode, same_len=False, expect=None, want_requests=None, blocked=False):
    """expect: 'filtered' | 'blocked' | 'leaked'. want_requests: number of bodies the LLM must have
    received (default 1, or 0 when blocked)."""
    state.update(mode=mode, same_len=same_len, ipc_calls=0, sock_calls=0, blocked=blocked, wires=[])
    if hook == "node":
        cmd = [NODE, "-e", src % {"llm": LLM, "body": BODY}]
    else:
        cmd = [PYTHON, "-c", src % {"llm": LLM, "body": BODY}]
    try:
        proc = subprocess.run(cmd, env=child_env(hook), capture_output=True, timeout=90)
        rc, err = proc.returncode, proc.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
    except subprocess.TimeoutExpired:
        rc, err = -1, ["timeout"]
    wires = state["wires"]
    wire = b"".join(wires)
    if MARK.encode() in wire:
        got = "filtered"
    elif SECRET.encode() in wire:
        got = "leaked"
    elif mode == "blocked" or state["blocked"]:
        got = "blocked"
    else:
        got = "not sent"
    if want_requests is None:
        want_requests = 0 if expect == "blocked" else 1
    if mode == "socket":
        reached = state["sock_calls"] >= 1 and state["ipc_calls"] == 0
    else:
        reached = mode == "down" or hook == "none" or state["ipc_calls"] >= 1
    ok = got == expect and len(wires) == want_requests and reached
    via = "socket" if state["sock_calls"] else ("tcp" if state["ipc_calls"] else "-")
    print(f"  {'ok  ' if ok else 'FAIL'} {name:<52} ipc={via:<6} llm-requests={len(wires)} -> {got:<9} (want {expect})"
          + ("" if ok else f"  [exit {rc}: {err[0][:110]}]"))
    return ok


def main():
    tcp = http.server.ThreadingHTTPServer(("127.0.0.1", IPC_PORT), MockIPC)
    tcp.count_key = "ipc_calls"
    unix = UnixHTTPServer(SOCK, MockIPC)
    unix.count_key = "sock_calls"
    llm = http.server.ThreadingHTTPServer(("127.0.0.1", LLM_PORT), MockLLM)
    for srv in (tcp, unix, llm):
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    print(f"hook on-the-wire test  (node hook: {NODE_HOOK})")
    results = []
    print("control: without the hook the original reaches the LLM (proves the harness sees a leak)")
    results.append(run_case("control: no hook", "none", PY_CASES["requests json="], "rewrite", expect="leaked"))

    print("IPC rewrites the request")
    for name, src in PY_CASES.items():
        results.append(run_case(f"python  {name}", "py", src, "rewrite", expect="filtered"))
    results.append(run_case("python  httpx content= (rewrite of equal length)", "py", PY_CASES["httpx content= bytes"],
                            "rewrite", same_len=True, expect="filtered"))
    if NODE:
        results.append(run_case("node    fetch", "node", NODE_CASE, "rewrite", expect="filtered"))
    else:
        print("  SKIP node cases (node not on PATH)")

    print("IPC over the 0600 Unix socket (no TCP port involved)")
    results.append(run_case("python  requests json=", "py", PY_CASES["requests json="], "socket", expect="filtered"))
    results.append(run_case("python  httpx Client().post", "py", PY_CASES["httpx Client().post"], "socket", expect="filtered"))
    if NODE:
        results.append(run_case("node    fetch", "node", NODE_CASE, "socket", expect="filtered"))
        results.append(run_case("node    fetch, blocked over the socket", "node", NODE_CASE, "socket", expect="blocked", blocked=True))

    print("A harness still configured with the pre-rename variable names")
    results.append(run_case("python  requests json=", "py", PY_CASES["requests json="], "legacy", expect="filtered"))
    results.append(run_case("python  httpx Client().post", "py", PY_CASES["httpx Client().post"], "legacy", expect="filtered"))
    if NODE:
        results.append(run_case("node    fetch", "node", NODE_CASE, "legacy", expect="filtered"))

    print("IPC blocks the request")
    results.append(run_case("python  requests json=", "py", PY_CASES["requests json="], "blocked", expect="blocked"))
    results.append(run_case("python  httpx Client().post", "py", PY_CASES["httpx Client().post"], "blocked", expect="blocked"))
    if NODE:
        results.append(run_case("node    fetch", "node", NODE_CASE, "blocked", expect="blocked"))

    print("IPC fails AFTER the filtered request was sent: the original must not be re-sent")
    if NODE:
        results.append(run_case("node    fetch, rehydration fails", "node", NODE_CASE, "broken_after_decision", expect="filtered"))

    print("IPC unreachable before sending: documented fail-open default (plan §10.3)")
    results.append(run_case("python  requests json=", "py", PY_CASES["requests json="], "down", expect="leaked"))
    results.append(run_case("python  httpx Client().post", "py", PY_CASES["httpx Client().post"], "down", expect="leaked"))
    if NODE:
        results.append(run_case("node    fetch", "node", NODE_CASE, "down", expect="leaked"))

    failed = [r for r in results if not r]
    print(f"{len(results) - len(failed)}/{len(results)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
