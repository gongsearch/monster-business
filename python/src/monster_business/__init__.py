"""mycontact.monster for companies: read the data your customers share with you (PROTOCOL.md in monster-business).

    import os
    from monster_business import MonsterBusiness, FileMarks

    with MonsterBusiness.login(os.environ["MONSTER_API_KEY"], marks=FileMarks("/var/lib/my-app/monster")) as monster:
        pull = monster.pull()
        for c in pull.customers:
            ...  # c.user_id, c.ref, c.contact, c.fields
        for r in pull.removed:
            ...  # delete r.user_id's data unless the law requires keeping them
"""
VERSION = "1.1.0"

from .client import SERVER, Customer, Field, MonsterBusiness, Pull, Removal  # noqa: E402
from .crypto import SecurityError  # noqa: E402
from .http import ApiError  # noqa: E402
from .marks import FileMarks, MemoryMarks  # noqa: E402
from .webhooks import verify_webhook  # noqa: E402

__version__ = VERSION
__all__ = ["VERSION", "SERVER", "MonsterBusiness", "Pull", "Customer", "Field", "Removal", "ApiError", "SecurityError",
           "FileMarks", "MemoryMarks", "verify_webhook"]
