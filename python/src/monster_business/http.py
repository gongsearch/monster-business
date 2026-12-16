"""The server over HTTPS (PROTOCOL.md §4.2–4.3), with the standard library only."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from . import VERSION
from .crypto import from_json


class ApiError(Exception):
    """An answer of the server with status >= 400: status, error code (e.g. "credit_low") and the JSON body."""

    def __init__(self, status: int, error: str | None, body=None):
        super().__init__(f"{status} {error or ''}".strip())
        self.status, self.error, self.body = status, error, body


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Transport:
    """POSTs JSON and GETs bytes; keeps the session cookies itself (the server marks them Secure)."""

    def __init__(self, base_url: str, timeout: float = 60):
        self.base = base_url.rstrip("/")
        u = urllib.parse.urlsplit(self.base)
        local = u.hostname in ("localhost", "127.0.0.1", "::1")
        if not (u.scheme == "https" or (u.scheme == "http" and local)):
            raise ValueError("The server must be reached over https: " + self.base)
        self.timeout = timeout
        self.cookies: dict[str, str] = {}
        self._opener = urllib.request.build_opener(_NoRedirect())

    def post(self, path: str, body: dict) -> dict:
        data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        text = self._send(path, data, {"Content-Type": "application/json"})
        return from_json(text) if text.strip() else {}

    def get(self, path: str) -> bytes:
        return self._send(path, None, {})

    def _send(self, path: str, data: bytes | None, headers: dict) -> bytes:
        attempt = 0
        while True:
            h = {"User-Agent": "monster-business-python/" + VERSION, "Accept": "application/json", **headers}
            if self.cookies:
                h["Cookie"] = "; ".join(k + "=" + v for k, v in self.cookies.items())
            request = urllib.request.Request(self.base + path, data=data, headers=h, method="POST" if data is not None else "GET")
            try:
                with self._opener.open(request, timeout=self.timeout) as response:
                    self._keep(response.headers.get_all("Set-Cookie") or [])
                    return response.read()
            except urllib.error.HTTPError as e:
                self._keep(e.headers.get_all("Set-Cookie") or [])
                if e.code in (502, 503) and attempt < 2:  # the server restarting: a few seconds
                    attempt += 1
                    time.sleep(2 * attempt)
                    continue
                raw = e.read()
                try:
                    body = from_json(raw)
                except ValueError:
                    body = None
                error = body.get("error") if isinstance(body, dict) else None
                raise ApiError(e.code, error or None, body) from None
            except (urllib.error.URLError, OSError):
                attempt += 1
                if attempt >= 3:
                    raise
                time.sleep(attempt)

    def _keep(self, set_cookies):
        for line in set_cookies:
            pair = line.split(";", 1)[0]
            if "=" in pair:
                name, value = pair.split("=", 1)
                if name.strip():
                    self.cookies[name.strip()] = value.strip()
