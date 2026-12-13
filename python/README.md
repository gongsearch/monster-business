# mycontact-monster-business

Read the data your customers share with your company on [mycontact.monster](https://mycontact.monster).

Customers' data are end-to-end encrypted with post-quantum keys. This package decrypts them on your machine: the
server never sees them in the clear. It does the same as the Java library and command line of `monster-business`, and
follows [PROTOCOL.md](https://github.com/gongsearch/monster-business/blob/main/PROTOCOL.md).

Requirements: Python 3.10+ and [cryptography](https://cryptography.io) 46 or newer, which brings ML-KEM and ML-DSA.

## Command line

```sh
pip install mycontact-monster-business      # or, from this directory: pip install .
MONSTER_API_KEY=mcm_… monster-business pull --out customers.json
```

- `pull` prints `{at, customers, removed}` as JSON, the same as the Java command line. `--out` writes it to a file
  readable only by you.
- `--state DIR` is where the list's rollback mark is kept. The default is `$MONSTER_STATE_DIR` or
  `~/.local/state/monster-business`. The mark lets the client notice if the server ever hands out an older copy of your
  connection list.
- `MONSTER_URL` selects another server (development).

## Library

```python
import os
from monster_business import MonsterBusiness, FileMarks

with MonsterBusiness.login(os.environ["MONSTER_API_KEY"], marks=FileMarks("/var/lib/my-app/monster")) as monster:
    pull = monster.pull()
    for c in pull.customers:
        print(c.user_id, c.ref)              # stable id, and your reference from the data request
        for f in c.fields:
            entry = c.entry(f)               # the answering entry of c.contact, or None
            print(f.type, f.status, f.verified)  # verified: 0 none, 1 mail confirmed, 2 eID or VAT register
    for r in pull.removed:
        print("delete", r.user_id, r.ref)    # unless the law requires keeping the data
```

**What to know:**
- **Removals are reported once:** a pull confirms them to the customer. Store them before you act on them.
- **Credit:** while your prepaid credit is overdrawn, a pull raises `ApiError` with `error == "credit_low"` (status
  402).
- **Threads:** one `MonsterBusiness` per thread, or a lock around it.
- **Keep the API key secret:** whoever has it can read all your customers' data.

## Webhooks

```python
from monster_business import verify_webhook

if verify_webhook(secret, request_body_bytes, request.headers.get("X-Monster-Signature")):
    ...  # pull now; the call itself carries no data
```

## Tests

```sh
python3 -m unittest discover -s tests       # with the package installed, or PYTHONPATH=src
```

The tests run the package against the test vectors in `../vectors`, the same ones the Java library passes. They also
cover key changes of customers and refusing an older list.
