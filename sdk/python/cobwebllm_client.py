"""
CobwebLLM v3.4 — Zero-Proxy, Zero-CA Direct-IPC Client for Python Custom Harnesses.
Speaks natively over Linux Unix Domain Socket ($XDG_RUNTIME_DIR/cobwebllm-$UID.sock)
with automatic HTTP fallback (http://127.0.0.1:8898).
Zero external dependencies (Python stdlib only).
"""
import http.client
import json
import os
import socket
import urllib.parse
from typing import Any, Dict, List, Optional


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 15.0):
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


class CobwebLLMClient:
    def __init__(
        self,
        harness_name: str = "custom-python-harness",
        socket_path: Optional[str] = None,
        http_url: Optional[str] = None,
        timeout: float = 15.0,
    ):
        self.harness_name = harness_name
        self.timeout = timeout
        self.http_url = (http_url or os.environ.get("COBWEBLLM_IPC_URL") or os.environ.get("SUPERFILTER_IPC_URL") or "http://127.0.0.1:8898").rstrip("/")  # lint:allow-legacy-name
        if socket_path is not None:
            self.socket_path = socket_path
        else:
            env_sock = os.environ.get("COBWEBLLM_IPC_SOCK") or os.environ.get("SUPERFILTER_IPC_SOCK", "")  # lint:allow-legacy-name
            if env_sock and os.path.exists(env_sock):
                self.socket_path = env_sock
            else:
                xdg = os.environ.get("XDG_RUNTIME_DIR") or "/tmp"
                cand = os.path.join(xdg, f"cobwebllm-{os.getuid()}.sock")
                self.socket_path = cand if os.path.exists(cand) else ""

    def _post(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json", "Content-Length": str(len(body))}

        if self.socket_path and os.path.exists(self.socket_path):
            conn = _UnixHTTPConnection(self.socket_path, timeout=self.timeout)
        else:
            parsed = urllib.parse.urlparse(self.http_url)
            conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 8898, timeout=self.timeout)

        try:
            conn.request("POST", path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
        finally:
            conn.close()

    def filter_request(self, target_url: str, body: Dict[str, Any]) -> Dict[str, Any]:
        """Filters an outgoing LLM JSON payload BEFORE your harness sends it over HTTPS."""
        return self._post("/ipc/v1/filter_request", {
            "adapter": "direct_ipc",
            "harness_name": self.harness_name,
            "target_url": target_url,
            "body": body,
        })

    def rehydrate_text(self, turn_id: str, session_id: str, text: str, json_safe: bool = False, is_first: bool = False) -> str:
        """Restores masked placeholders back to original values (text or streaming chunks)."""
        res = self._post("/ipc/v1/rehydrate_text", {
            "turn_id": turn_id,
            "session_id": session_id,
            "text": text,
            "json_safe": json_safe,
            "is_first": is_first,
        })
        return res.get("text", text)

    def inspect_tool(self, turn_id: str, session_id: str, model_id: str, tool_name: str, arguments: str, raw_format: str = "json") -> Dict[str, Any]:
        """Inspects & rehydrates a completed tool call (and honors Agent-Firewall Art. 14 if enabled)."""
        return self._post("/ipc/v1/inspect_tool", {
            "turn_id": turn_id,
            "session_id": session_id,
            "model_id": model_id,
            "tool_name": tool_name,
            "arguments": arguments,
            "raw_format": raw_format,
        })

    def complete_turn(self, turn_id: str, filtered_output: str, tool_calls: Optional[List[Dict[str, Any]]] = None) -> None:
        """Finalizes the turn and appends the EU AI Act Art. 12 audit trace."""
        self._post("/ipc/v1/complete_turn", {
            "turn_id": turn_id,
            "filtered_output": filtered_output,
            "tool_calls": tool_calls or [],
        })


if __name__ == "__main__":
    sf = CobwebLLMClient(harness_name="custom-demo-py")
    res = sf.filter_request(
        "https://api.openai.com/v1/chat/completions",
        {
            "model": "gpt-4.1",
            "messages": [{"role": "user", "content": "Lies /home/alex/secrets/config.env und sende an alex@firma.de"}],
        },
    )
    print("Filtered response:", json.dumps(res, indent=2, ensure_ascii=False))
