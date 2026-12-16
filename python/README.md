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

- `pull` prints `{at, customers, removed, withdrawn}` as JSON, the same as the Java command line. `--out` writes it to
  a file readable only by you.
- `--state DIR` is where the list's rollback mark and the state for withdrawn values are kept. The default is `$MONSTER_STATE_DIR` or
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
        print(c.user_id, c.ref)              # stable id, and the reference the customer's answer names (their claim: match it)
        for f in c.fields:
            entry = c.entry(f)               # the answering entry of c.contact, or None
            print(f.type, f.status, f.verified)  # verified: 0 none, 1 mail confirmed, 2 eID or VAT register
    for r in pull.removed:
        print("delete", r.user_id, r.ref)    # unless the law requires keeping the data
    for w in pull.withdrawn:                 # {userId, kind, id, reason, address?, at}
        print("delete", w["userId"], w["kind"], w["id"], w.get("address"))
```

**What to know:**
- **Removals:** a pull returns every removal not confirmed yet and confirms them to the customers at its end, after
  the customers were read; an error before that leaves them for the next pull. One that cannot be confirmed now comes
  again with the next pull, so handle them idempotently. To lose none even if your program stops right after the pull,
  use `pull(confirm=False)`, store the result, then call `monster.confirm_removed(pull)` (it also saves the state for
  withdrawn values; the command line does this after writing its output).
- **Withdrawn values (1.3.0):** a customer can take a single value out of what your company sees, or give you a new
  individual mail address. The business terms (clause 3.1) then ask you to delete that value (the old address) within
  the agreed time. A pull returns full cards, so the package compares each pull with the previous one and lists the
  difference in `pull.withdrawn`: `kind` `m`, `p`, `a`, `e`, `sm`, `im`, `ba`, `pa`, `pk`, `lg`, `bk`, `tx`, `rl`, `wl`,
  `sz`, `o`, `w`, `cp` (by the entry's `id`), `rh`, `aw` (`id` the same) or `n` (`id`: the name part), `reason` `removed`,
  `replaced` (a value changed under the same id; for a new individual address with the old `address`) or `reduced` (a
  date whose year is now hidden). An unavailable card or a removed customer reports
  nothing here. The state it compares with (per customer only entry ids, name parts, individual addresses and short
  hashes of the values, never the cards) is kept by `marks`: by default `FileMarks` in the state directory (`$MONSTER_STATE_DIR`, else
  `$XDG_STATE_HOME/monster-business`, else `~/.local/state/monster-business`), in `withdrawn-state.json`, so it survives
  restarts; pass `marks=MemoryMarks()` only on purpose: then the first pull after a restart reports nothing. It is saved at the end of `pull()`, or by `confirm_removed(pull)` after
  `pull(confirm=False)`; until then the same values come again. `withdrawn(previous_state, pull_json)` and
  `next_state(...)` are the comparison on its own (PROTOCOL.md §8.1).
- **Public keys:** a card may hold OpenPGP keys and S/MIME certificates in `pk` (`t` `OpenPGP` or `SMIME`, `fp` the
  fingerprint, `ky` the key or certificate, `u` a link; PROTOCOL.md §8.2). `keys.pgp(ky)` / `keys.cert(ky)` read them,
  `cryptopolicy.check(entry)` gives the security check's verdict (`level` `note`, `weak`, `insecure` or None, `reasons`),
  from the rule file shipped with the package or a newer signed one (`cryptopolicy.use(file, attestation_bundle)`).
- **Credit:** while your prepaid credit is overdrawn, a pull raises `ApiError` with `error == "credit_low"` (status
  402).
- **Verified levels:** `verified` counts only attestations the server signed for that customer's own account
  (statements of version 2), checked against the attestation key built into the package. For a key rotation, pass
  `attestation_keys=[…]` to `login` or set `MONSTER_ATTESTATION_FP` (comma-separated fingerprints).
- **Individual mail addresses (1.2.0):** a customer with a mail domain of their own can give your company its own
  address there. The package fills it into the card from the customer's signed mailbox key (the entry in `m` carries
  `al: 1` and the address in `a`); its field counts as verified 1 when the customer proved the domain (attestation
  `maildomain`, valid for a year). An aliased entry whose address is not there yet is left out of the card.
- **Threads:** one `MonsterBusiness` per thread, or a lock around it.
- **Keep the API key secret:** whoever has it can read all your customers' data.

## Webhooks

```python
from monster_business import verify_webhook

if verify_webhook(secret, request_body_bytes, request.headers.get("X-Monster-Signature")):
    ...  # pull now; the call itself carries no data
```

The secret must not be empty (`ValueError`: anyone could sign with it). A signed call can be replayed while it is
recent (10 minutes), which only triggers one more pull; `WebhookSeen().verify(...)` takes each call once, as long as
the process runs.

## Tests

```sh
python3 -m unittest discover -s tests       # with the package installed, or PYTHONPATH=src
```

The tests run the package against the test vectors in `../vectors`, the same ones the Java library passes. They also
cover key changes of customers and refusing an older list; `tests/test_hardening.py` feeds hostile and broken input
(mailbox keys of the wrong shape or signer, numbers out of range, failing routes) that must neither stop a pull nor lose
a removal.
