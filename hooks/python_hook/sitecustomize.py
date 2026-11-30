"""
CobwebLLM - Certificate-Free & Proxy-Free Python Runtime-Hook (Windows & Linux).
Loaded automatically when PYTHONPATH points to this directory.
Wraps `requests` AND `httpx` (OpenAI, Anthropic, Google GenAI, LiteLLM SDKs) BEFORE TLS encryption
and delegates filtering to CobwebLLM's local Direct-IPC endpoint: the Unix socket named in
COBWEBLLM_IPC_SOCK when it exists, plain HTTP on COBWEBLLM_IPC_URL otherwise.

Failure policy (plan §3.2 / §10.3):
  * IPC unreachable, or its answer unusable        -> the request proceeds unfiltered. This is the
                                                     product's documented default (infer.FailOpen).
  * IPC blocks the request                         -> the SDK call raises CobwebLLMBlocked.
  * IPC decides on a rewrite that cannot be put on
    the wire                                      -> the SDK call raises; the original never leaves
                                                     the process.
"""
import http.client
import json
import os
import socket
import urllib.parse

_IPC_BASE = (os.environ.get("COBWEBLLM_IPC_URL") or os.environ.get("SUPERFILTER_IPC_URL") or "http://127.0.0.1:8898").rstrip("/")  # lint:allow-legacy-name
_IPC_SOCK = os.environ.get("COBWEBLLM_IPC_SOCK") or os.environ.get("SUPERFILTER_IPC_SOCK") or ""  # lint:allow-legacy-name
_HARNESS = os.environ.get("COBWEBLLM_HARNESS_NAME") or os.environ.get("SUPERFILTER_HARNESS_NAME") or "python-harness"  # lint:allow-legacy-name


class CobwebLLMBlocked(RuntimeError):
    """Raised instead of sending a request that CobwebLLM has blocked."""


class _UnixHTTP(http.client.HTTPConnection):
    def __init__(self, sock_path: str, timeout: float = 15.0):
        super().__init__("localhost", timeout=timeout)
        self._sock_path = sock_path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._sock_path)
        self.sock = s


def _call_ipc(path: str, payload: dict):
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", "Content-Length": str(len(body))}
    if _IPC_SOCK and os.path.exists(_IPC_SOCK):
        conn = _UnixHTTP(_IPC_SOCK, timeout=15.0)
    else:
        p = urllib.parse.urlparse(_IPC_BASE)
        conn = http.client.HTTPConnection(p.hostname or "127.0.0.1", p.port or 8898, timeout=15.0)
    try:
        # A direct connection returns a block status (403/504) as a response instead of raising,
        # so the decision can be honoured.
        conn.request("POST", path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else {}
    finally:
        conn.close()


def _filter_body(target_url: str, body: dict):
    """Ask CobwebLLM about a JSON request body. Returns the body to send, or None to leave the
    request alone. Raises CobwebLLMBlocked when the request is blocked."""
    try:
        res = _call_ipc("/ipc/v1/filter_request", {
            "adapter": "runtime_hook",
            "harness_name": _HARNESS,
            "target_url": target_url,
            "body": body,
        })
    except Exception:
        return None  # IPC unreachable or answer not JSON: fail-open (documented default)
    if not isinstance(res, dict) or not res.get("is_llm"):
        return None
    if res.get("blocked"):
        raise CobwebLLMBlocked("CobwebLLM blockiert: " + str(res.get("reason") or "Policy"))
    new_body = res.get("body")
    if not isinstance(new_body, dict):
        # A rewrite was decided but there is nothing to send: never fall back to the original.
        raise RuntimeError("CobwebLLM: Antwort ohne gefilterten Body")
    return new_body


def _json_object_from(raw):
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except Exception:
            return None
    if not isinstance(raw, str):
        return None
    text = raw.lstrip("\ufeff").strip()
    if not text.startswith("{"):
        return None
    try:
        body = json.loads(text)
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def _patch_requests():
    try:
        import requests
    except Exception:
        return
    orig_request = requests.Session.request

    def wrapped_request(self, method, url, *args, **kwargs):
        if str(method).upper() == "POST" and not str(url).startswith(_IPC_BASE):
            body_obj = kwargs.get("json")
            if body_obj is None:
                body_obj = _json_object_from(kwargs.get("data"))
            if isinstance(body_obj, dict):
                new_body = _filter_body(str(url), body_obj)  # may raise CobwebLLMBlocked
                if new_body is not None:
                    kwargs["json"] = new_body
                    kwargs.pop("data", None)
        return orig_request(self, method, url, *args, **kwargs)

    requests.Session.request = wrapped_request


def _patch_httpx():
    try:
        import httpx
    except Exception:
        return
    orig_sync_send, orig_async_send = httpx.Client.send, httpx.AsyncClient.send

    def _rewrite(request, content: bytes):
        body = _json_object_from(content)
        if body is None:
            return
        new_body = _filter_body(str(request.url), body)  # may raise CobwebLLMBlocked
        if new_body is None:
            return
        # httpx sends request.stream, not request.content, and has no content setter: replace both.
        # It serialises json= with compact separators, so the length has to be recomputed the same way.
        new_bytes = json.dumps(new_body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        request._content = new_bytes
        request.stream = type(request.stream)(new_bytes)  # a ByteStream after read()/aread()
        request.headers["content-length"] = str(len(new_bytes))

    def wrapped_sync_send(self, request, *args, **kwargs):
        if request.method.upper() == "POST" and not str(request.url).startswith(_IPC_BASE):
            _rewrite(request, request.read())  # read(): materialises the body, stream becomes a ByteStream
        return orig_sync_send(self, request, *args, **kwargs)

    async def wrapped_async_send(self, request, *args, **kwargs):
        if request.method.upper() == "POST" and not str(request.url).startswith(_IPC_BASE):
            _rewrite(request, await request.aread())
        return await orig_async_send(self, request, *args, **kwargs)

    httpx.Client.send, httpx.AsyncClient.send = wrapped_sync_send, wrapped_async_send


_patch_requests()
_patch_httpx()
