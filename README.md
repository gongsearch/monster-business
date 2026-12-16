# monster-business (Java)

The library a company's own systems use to fetch the data its customers share with it at mycontact.monster
(protocol: `PROTOCOL.md`). Java 17 or newer. Also here: a Python package (`python/`) and a Docker image (`docker/`).

The API key (company portal → API keys) opens the company's account key on your machine: your customers' data are
decrypted here, never on our server. Treat the key like a password.

## Build

Maven Central (Gradle: `implementation 'monster.mycontact:monster-business:1.8.0'`):

```xml
<dependency>
  <groupId>monster.mycontact</groupId>
  <artifactId>monster-business</artifactId>
  <version>1.8.0</version>
</dependency>
```

From the sources:

    ./gradlew build      # tests, build/libs/monster-business-1.8.0.jar, and -all.jar: the command line with everything in it

## Use from Java

```java
import monster.mycontact.business.*;

try (MonsterBusiness monster = MonsterBusiness.login(System.getenv("MONSTER_API_KEY"))) {
    Pull pull = monster.pull();
    for (Customer c : pull.getCustomers()) {
        // c.getUserId() is stable: the key in your systems. c.getRef(): the reference of your data request.
        for (Field f : c.getFields()) {
            JSONObject entry = c.entry(f);   // the shared entry answering this field, or null
            int level = f.getVerified();     // 0 none, 1 mail confirmed by code, 2 eID or VIES (checked here)
        }
    }
    for (Removal r : pull.getRemoved()) {
        // r.getUserId() stopped sharing: delete their data unless the law requires you to keep them
    }
    for (Withdrawn w : pull.getWithdrawn()) {
        // w.getUserId() withdrew one value: w.getKind() (m, p, a, e, sm, im, ba, pa, pk, lg, bk, tx, rl, wl, sz, n) and w.getId(); w.getAddress() for a replaced
        // individual address. Delete it within the agreed time (business terms, clause 3.1).
    }
}
```

`pull()` returns all current customers each time. A customer who stops sharing appears in `removed`; the pull confirms
the notice into the customer's own sharing log at its end, after the customers were read. An error before that leaves
the notice for the next pull, and one that cannot be confirmed now comes again, so handle removals idempotently. To lose
none even if your program stops right after the pull: `pull(false)`, store the result, then `confirmRemovals(pull)`
(it also saves the state for withdrawn values, below). A customer whose data do not check out (a key not signed by the customer, a view
that does not open) is listed with `contact` null; the others are not affected.

**What a customer's answer says about itself:** `ref`, `request` and each field's `l` and `s` come from the customer's
client, signed by the customer and by nobody else. A customer counts as yours only when they answer a data request of
your account (the library looks the request up) or already share with you, but the server does not check that `ref`
is the reference you handed out or that a level was reached. Match `ref` against what you sent, and rely on
`verified` (checked by the library against the attestations) where a level matters.

**Withdrawn values (1.3.0):** a customer can take a single value out of what your company sees, or give you a new
individual mail address. The business terms (clause 3.1) then ask you to delete that value (the old address) within the
agreed time. A pull returns full cards, so the library compares each pull with the previous one and lists the
difference in `getWithdrawn()`: `{userId, kind, id, reason, address?, at}`, `reason` `removed`, `replaced` (a value
changed under the same id; for a new individual address with the old `address`) or `reduced` (a date whose year is now
hidden). A customer whose card is unavailable, or who stopped sharing (`removed`), reports nothing here. The
library keeps a small state for this (per customer only entry ids, name parts, individual addresses and short hashes of
the values, never the cards), saved at the end of the pull. By default it is kept in the state directory (`$MONSTER_STATE_DIR`, else
`$XDG_STATE_HOME/monster-business`, else `~/.local/state/monster-business`), so it survives restarts; choose another
with `monster.setWithdrawalState(new FileMarks(dir))`. `Withdrawals.MemoryStore()` only on purpose: then the first pull
after a restart reports nothing. With `pull(false)`, `confirmRemovals(pull)` saves it, after you stored the result; until then the same
values come again. `Withdrawals.withdrawn(previousState, pullJson)` is the comparison on its own (PROTOCOL.md §8.1).

**Public keys:** a card may hold OpenPGP keys and S/MIME certificates in `pk` (`t` `OpenPGP` or `SMIME`, `fp` the
fingerprint, `ky` the key or certificate, `u` a link; PROTOCOL.md §8.2). `PublicKeys.pgp(ky)` / `PublicKeys.cert(ky)`
read them, `CryptoPolicy.check(entry)` gives the security check's verdict (`level` `note`, `weak`, `insecure` or null,
`reasons`) from the rule file built into the library, or a newer one the attestation key signed
(`CryptoPolicy.verifyPolicy`, `CryptoPolicy.load`). Both are in the package `monster.mycontact.android.e2e`.

`getVerified()` counts only attestations the server signed for that customer's own account (statements of version 2),
checked against the attestation key built into the library. For a key rotation: `login(key, server, attestationKeys)`
or `MONSTER_ATTESTATION_FP` (comma-separated fingerprints).

**Individual mail addresses (1.2.0):** a customer with a mail domain of their own can give your company its own address
there (e.g. `beispiel-gmbh.k7q2m9ab@example.org`). The library fills it into the card from the customer's signed mailbox
key: the entry in `m` carries `al: 1` and the address in `a`, as any other entry. Its field counts as verified 1 when the
customer proved the domain (attestation `maildomain`, valid for a year). Store it like any address; it reaches the
customer, and if the customer gives you a new one, the next pull has it. An aliased entry whose address is not there
yet is left out of the card.

## Command line

    MONSTER_API_KEY=mcm_… java -jar monster-business-1.8.0-all.jar pull [--out customers.json] [--state DIR]

prints `{at, customers, removed, withdrawn}` as JSON, the same as the Python package; the removals are confirmed, and the
state for withdrawn values saved, after the output is written. `--state` is where the list's rollback mark and that
state are kept: the client notices if the server ever hands out an older copy of the list. The default is `$MONSTER_STATE_DIR` or `~/.local/state/monster-business`.

## Docker: the bridge

For systems in any language: the bridge runs **at the company** and holds the API key. It serves the decrypted data as
plain JSON on the company's own network. The data never reach mycontact.monster in the clear.

    install -m 600 /dev/null monster-bridge.env        # readable by you only; then put in two lines:
    #   MONSTER_API_KEY=mcm_…
    #   MONSTER_BRIDGE_TOKEN=<at least 32 random characters>
    docker run -d --name monster-bridge -p 127.0.0.1:8080:8080 -v monster-bridge:/data \
      --env-file monster-bridge.env ghcr.io/gongsearch/monster-business:1.8.0

The key and token go in a file, not on the command line, where they would end up in your shell history and in the
process list.

The image is for amd64 and arm64. To build it yourself: `sh docker/build.sh` (image `monster-business:1.8.0`).

Every call except `/health` needs `Authorization: Bearer <MONSTER_BRIDGE_TOKEN>`:

| Call | Answer |
|---|---|
| `POST /pull` | pulls now: `{at, customers, removed, withdrawn}` |
| `GET /customers` | the result of the last pull (pulls first if there was none) |
| `GET /removed?after=n` | the removal log from entry n on: `{entries: [{n, userId, ref, at, logged}], last}` |
| `GET /withdrawn?after=n` | the log of withdrawn values from entry n on: `{entries: [{n, userId, kind, id, reason, address?, at, logged}], last}` |
| `GET /usage` | the metering counters |
| `GET /health` | `{ok}` without the token, `{ok, version}` with it |

**What to know:**
- **Removals** come in the answer of `/pull`. The bridge first writes them into its log in the volume `/data` (synced
  to disk) and only then confirms them to the customers, so a caller that missed an answer fetches them with
  `/removed?after=<last n it handled>`. A removal that could not be confirmed comes again, but is logged once.
- **Withdrawn values** (PROTOCOL.md §8.1) come in the answer of `/pull` too and go into their own log in `/data` first;
  only then is the state saved that the next pull compares with. Fetch missed ones with `/withdrawn?after=<last n>`.
  Delete each value within the agreed time (business terms, clause 3.1).
- **The logs keep an entry for 30 days** after it was logged (`logged`), the deletion period of the business terms
  (clause 3.3); older entries are deleted on start, after each pull and when a log is read. Take what you need within
  these 30 days (poll `/removed` and `/withdrawn` at least weekly, or act on each `/pull` answer). The numbers `n` keep
  growing even when entries are gone (the highest is kept in `removed.last` / `withdrawn.last`), so `after=<last n>`
  keeps working, and `last` never goes back. Backups of the volume hold the entries as long as the backups are kept:
  keep them for 30 days at most, or delete withdrawn values from them too.
- **The volume** also keeps the list's rollback mark and the state for withdrawn values. Keep it.
- **Errors:** the server's answers come through with their status, e.g. 402 `credit_low` while the prepaid credit is
  overdrawn.
- **No TLS of its own:** run it on a private network or behind your reverse proxy, never reachable from the internet.
- **Your webhook** (§9 of PROTOCOL.md) goes to your own system, which then calls `POST /pull`.
- **Without Docker:** `java -jar monster-business-1.8.0-all.jar serve [--port 8080] [--host 127.0.0.1] [--state DIR]` does the
  same. It listens on 127.0.0.1 unless `--host` or `MONSTER_BRIDGE_HOST` says otherwise (the image sets 0.0.0.0 inside
  its container). The state directory is created readable by you only (700).
- **Inside your own program (1.3.1):** `Bridge.pull()` does what `POST /pull` does (logs written first), also without
  `start()`; `onPull` is called after each pull. The local proxy (monster-proxy) uses this for its company mode.

## Webhooks

If you set a webhook in the portal, mycontact.monster calls it when something changed (the call carries no data):

```java
if (Webhooks.verify(secret, requestBody, request.getHeader("X-Monster-Signature"))) {
    // pull now
}
```

The secret must not be empty (`IllegalArgumentException`: anyone could sign with it). A signed call can be replayed
while it is recent (10 minutes), which only triggers one more pull; `new Webhooks.Seen().verify(...)` takes each call
once, as long as the process runs.

## Inside

The library compiles the app's own client code (`mycontact.monster/src/main/java/.../e2e`, the files listed in
`build.gradle`), so it reads sharing lists, keys and views exactly as the app does. Those files must stay free of
Android: logging goes through `e2e/Log`, built-in keys through `e2e/Pins`, photo scaling through `Photos.normalizer`.

## Other languages

**Python:** the package in `python/` (`mycontact-monster-business`, `pip install ./python`) does the same as this
library, with the command line `monster-business pull`; see `python/README.md`. Other languages can use the bridge
above, or build a client of their own from `PROTOCOL.md`:

`PROTOCOL.md` describes every step a company client does, byte by byte, and `vectors/` holds test vectors to check an
implementation against: `vectors/check_vectors.py` is an independent check in Python written from that document alone
(`python3 vectors/check_vectors.py`, needs pyca/cryptography 46+). The library's own test (`BusinessVectorsTest`) runs a
whole pull against the same vectors; `MONSTER_WRITE_VECTORS=1 ./gradlew test` writes new ones. The alias derivation
vectors of the service (`dev/alias-vectors.json` in the API repository) are not needed here: a company client never
computes addresses, it only reads the one the customer gave it.

## License

MIT (`LICENSE`): the library, the command line, the Python package and the Docker image.
