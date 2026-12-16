"""Checking a webhook call (PROTOCOL.md §9)."""
from __future__ import annotations

import hmac
import json
from datetime import datetime, timedelta, timezone

import hashlib
import threading

from .crypto import hmac_sha256


def verify_webhook(secret: str, body: bytes, signature: str | None, max_age: timedelta = timedelta(minutes=10)) -> bool:
    """True if body (the raw request bytes) was signed with the secret (header X-Monster-Signature) and is recent.

    The call carries no data: pull when it comes. The same signed call is taken again while it is recent (a replay only
    triggers one more pull); to take each call once, keep a WebhookSeen and call its verify.

    An empty secret raises ValueError: anyone can compute a signature made with it.
    """
    if not isinstance(secret, str) or secret == "":
        raise ValueError("The webhook secret must not be empty")
    if not signature or not isinstance(signature, str):
        return False
    expected = hmac_sha256(secret.encode("utf-8"), body).hex().encode("ascii")
    # compared as bytes: compare_digest raises TypeError on str with non-ASCII characters
    if not hmac.compare_digest(expected, signature.strip().lower().encode("utf-8", "replace")):
        return False
    try:
        at = datetime.fromisoformat(json.loads(body)["at"].replace("Z", "+00:00"))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError):
        return False
    if at.tzinfo is None:
        return False
    return abs(datetime.now(timezone.utc) - at) <= max_age


class WebhookSeen:
    """Takes each signed call once: remembers the calls of the last max_age (at most max_entries, while the process
    runs) and refuses one seen before. Thread-safe."""

    def __init__(self, max_age: timedelta = timedelta(minutes=10), max_entries: int = 10000):
        self.max_age, self.max_entries = max_age, max_entries
        self._seen: dict[str, datetime] = {}
        self._lock = threading.Lock()

    def verify(self, secret: str, body: bytes, signature: str | None) -> bool:
        """As verify_webhook, and False for a call verified here before."""
        if not verify_webhook(secret, body, signature, self.max_age):
            return False
        key = hashlib.sha256(body).hexdigest()
        now = datetime.now(timezone.utc)
        with self._lock:
            # a verified call is at most max_age from now, so entries twice that old can never match again
            for k in [k for k, t in self._seen.items() if now - t > 2 * self.max_age]:
                del self._seen[k]
            if key in self._seen:
                return False
            if len(self._seen) >= self.max_entries:
                del self._seen[next(iter(self._seen))]
            self._seen[key] = now
        return True
