"""Checking a webhook call (PROTOCOL.md §9)."""
from __future__ import annotations

import hmac
import json
from datetime import datetime, timedelta, timezone

from .crypto import hmac_sha256


def verify_webhook(secret: str, body: bytes, signature: str | None, max_age: timedelta = timedelta(minutes=10)) -> bool:
    """True if body (the raw request bytes) was signed with the secret (header X-Monster-Signature) and is recent.

    The call carries no data: pull when it comes.
    """
    if not signature or not isinstance(signature, str):
        return False
    expected = hmac_sha256(secret.encode("utf-8"), body).hex().encode("ascii")
    # compared as bytes: compare_digest raises TypeError on str with non-ASCII characters
    if not hmac.compare_digest(expected, signature.strip().lower().encode("utf-8", "replace")):
        return False
    try:
        at = datetime.fromisoformat(json.loads(body)["at"].replace("Z", "+00:00"))
    except (ValueError, KeyError, TypeError, AttributeError):
        return False
    if at.tzinfo is None:
        return False
    return abs(datetime.now(timezone.utc) - at) <= max_age
