"""mycontact.monster for companies: read the data your customers share with you (PROTOCOL.md in monster-business).

    import os
    from monster_business import MonsterBusiness, FileMarks

    with MonsterBusiness.login(os.environ["MONSTER_API_KEY"], marks=FileMarks("/var/lib/my-app/monster")) as monster:
        pull = monster.pull()
        for c in pull.customers:
            ...  # c.user_id, c.ref, c.contact, c.fields
        for r in pull.removed:
            ...  # delete r.user_id's data unless the law requires keeping them
        for w in pull.withdrawn:
            ...  # delete that value of w["userId"] (w["kind"], w["id"]; w.get("address") for a replaced address)
"""
VERSION = "1.8.0"

from . import cryptopolicy, keys  # noqa: E402 - public keys in a card (PROTOCOL.md §8.2)
from .client import SERVER, Customer, Field, MonsterBusiness, Pull, Removal  # noqa: E402
from .crypto import SecurityError  # noqa: E402
from .http import ApiError  # noqa: E402
from .keys import PublicKeyError  # noqa: E402
from .marks import FileMarks, MemoryMarks  # noqa: E402
from .webhooks import WebhookSeen, verify_webhook  # noqa: E402
from .withdrawals import fingerprint, next_state, state_key, withdrawn  # noqa: E402

__version__ = VERSION
__all__ = ["VERSION", "SERVER", "MonsterBusiness", "Pull", "Customer", "Field", "Removal", "ApiError", "SecurityError",
           "FileMarks", "MemoryMarks", "verify_webhook", "WebhookSeen", "withdrawn", "next_state", "fingerprint", "state_key",
           "keys", "cryptopolicy", "PublicKeyError"]
