# The company client protocol of mycontact.monster, version 1.3

This document describes everything a company's own system does to read the data its customers share with it.
It is written for developers who build a client in a language other than Java or JavaScript, or who want to check ours.

Customers' data are encrypted on their devices. The server stores only encrypted data and never holds the keys.
A company client therefore does the cryptography itself:
- it opens the company's keys with its API key;
- it decrypts and checks what customers sent;
- it writes back the company's encrypted list of connections.

A mistake here leaks data or accepts forged data, so please check your client against the test vectors (§11) before
you use it with real customers.

**Reference implementations**
- The JVM library and command line in this directory (`monster-business`, Kotlin, usable from Java 17+). Its `serve`
  command and Docker image (the bridge, see `README.md`) serve the decrypted data as plain JSON to any language.
- The Python package in `python/` (`mycontact-monster-business`).

**Test vectors** are in `vectors/`:
- `business-v1.json`: every step, plus a whole pull against a stand-in server;
- `match-keys.json`: the match keys of attestations;
- `inbox-vectors.json`: the inbox rules (§5.3): reading, cleaning, applying and capping, shared with the web portal
  and the apps (written by the web portal's reference implementation);
- `pgp-selfsig-vectors.json`: OpenPGP self-signatures (§8.2);
- `check_vectors.py`: an independent check written from this document. It needs Python and pyca/cryptography.

**Background:** references written "e2e-spec §x" point to the service's internal design document. This document
repeats every part a company client needs.

**Contents**
1. Overview
2. Encodings and primitives
3. Keys, signatures and boxes
4. API key and login
5. The connection list
6. Attestations
7. Removal notices
8. The pull (8.1 Withdrawn values)
9. Webhooks
10. Routes
11. Test vectors
12. Security checklist
13. Versions

---

## 1. Overview

```
API key ──HMAC──▶ auth (login) + wrapKey
login ──▶ wrap ──wrapKey──▶ account key AK ──▶ identity seed ──▶ X-Wing key (decrypt) + Ed25519/ML-DSA-65 key (sign)

list/get ──AK──▶ connection list + inbox events (boxes to the company, signed by customers)
            merge: "shared" adds a customer, "removed" ends one ──▶ list/put (encrypted again)

for each customer (list.in):
  sync ──▶ mailbox key (box to the company, signed by the customer) ──▶ group key
  views/read ──group key──▶ the customer's card (JSON), with attestations the server signed
```

**What a company client does on each pull:**
1. Merge the inbox into the list.
2. Confirm removal notices.
3. Read every customer's current card.

**What a company client never does in version 1:**
- sign anything;
- post inbox events;
- change its profile or groups.

Those happen in the company portal on the web.

## 2. Encodings and primitives

### 2.1 Encodings

- **Base64:** standard base64 with padding (RFC 4648 §4), unless stated otherwise.
- **base64url:** RFC 4648 §5, without padding. Used for fingerprints in the list and for the API key's secret.
- **Text:** UTF-8.
- **Keys and contexts** (AAD, HKDF infos, signature contexts) are ASCII strings.
- **JSON:** UTF-8. Encrypted JSON is parsed after decryption, so key order and spacing don't matter. Where a vector
  shows "canonical" JSON, that means sorted keys and no spaces; you only need it to compare with the vectors.
- **Ids:**
  - account ids and view ids are UUIDs in lower case;
  - mailbox ids are opaque strings (UUIDs today);
  - inbox entry ids are opaque JSON values: send them back as you got them.
- **Times:** ISO 8601 strings, except the `t` of an inbox event, which is milliseconds since 1970.

### 2.2 Primitives

| Name | Definition |
|---|---|
| `Aead(key, plaintext, aad)` | AES-256-GCM with a random 96-bit nonce. Output: `nonce (12) ‖ ciphertext ‖ tag (16)`. `aad` may be empty. |
| `HMAC(key, data)` | HMAC-SHA256, 32 bytes. |
| `HKDF(key, info)` | HKDF-SHA256 (RFC 5869), **no salt** (32 zero bytes, as RFC 5869 says for a missing salt), `info` as ASCII, 32 bytes out. |
| `derive(AK, purpose)` | `HMAC(AK, "monster-account:" + purpose)`. |
| `SHA-256`, `SHA3-256`, `SHAKE256` | FIPS 180-4 and FIPS 202. |
| ML-KEM-768 | FIPS 203. |
| ML-DSA-65 | FIPS 204, "pure" mode, empty context string. |
| X25519, Ed25519 | RFC 7748, RFC 8032. |

## 3. Keys, signatures and boxes

### 3.1 The identity of an account

Every account (companies and customers alike) has a 32-byte **identity seed** `IS`. Its keys are derived from it:

| Key | Derivation |
|---|---|
| X-Wing key pair, for decrypting boxes | `HKDF(IS, "monster-xwing-v1")`: a 32-byte X-Wing seed, expanded as in §3.2. |
| Ed25519 key pair | `HKDF(IS, "monster-ed25519-v1")`: the RFC 8032 private key (seed). |
| ML-DSA-65 key pair | `HKDF(IS, "monster-mldsa65-v1")`: the seed ξ of FIPS 204 `ML-DSA.KeyGen_internal`. |

**Public bundle** (`publicKey` at login, `keys` route): 3201 bytes.

```
0x01 ‖ X-Wing public key (1216) ‖ Ed25519 public key (32) ‖ ML-DSA-65 public key (1952)
```

**Fingerprint** = `SHA-256(bundle)`, 32 bytes. The list stores fingerprints as base64url.

### 3.2 X-Wing

X-Wing combines ML-KEM-768 and X25519 (draft-connolly-cfrg-xwing-kem). Some libraries offer it directly; with others,
build it from ML-KEM-768 and X25519 as follows.

**Key pair from the 32-byte X-Wing seed `s`:**
- `e = SHAKE256(s, 96 bytes)`.
- `e[0:64]` is the ML-KEM-768 seed `d ‖ z` for FIPS 203 `KeyGen_internal(d, z)`.
- `e[64:96]` is the X25519 private key `sk_X`.
- `pk = pk_M (1184) ‖ pk_X (32)`, where `pk_X = X25519(sk_X, 9)`.

**Ciphertext:** `ct = ct_M (1088) ‖ ct_X (32)`.

**Decapsulation:**

```
ss_M = ML-KEM-768.Decaps(sk_M, ct_M)
ss_X = X25519(sk_X, ct_X)
ss   = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ 0x5c2e2f2f5e5c)
```

The last 6 bytes are the label `\.//^\`.

**Encapsulation** (for the consent box, §7):
1. Pick a fresh random X25519 key `ek`.
2. `ct_X = X25519(ek, 9)` and `ss_X = X25519(ek, pk_X)`.
3. `(ss_M, ct_M) = ML-KEM-768.Encaps(pk_M)`.
4. Combine as above.

The vectors give the identity seed, the X-Wing seed and the bundle, so you can check this part on its own (§11).

### 3.3 Signatures

A signature is `Ed25519 signature (64) ‖ ML-DSA-65 signature (3309)` = 3373 bytes. Both parts sign the same
**frame**:

```
"monster-sig-v1" ‖ u16 big-endian length of context ‖ context (ASCII) ‖ recipient fingerprint (32) ‖ message
```

A signature is valid **only if both parts verify** with the signer's public bundle. Accept no other length.

### 3.4 Boxes

A box encrypts to someone's X-Wing key, optionally signed:

```
box   = 0x01 ‖ X-Wing ciphertext (1120) ‖ Aead(HKDF(ss, "monster-box-v1:" + context), inner, aad = "monster-box-v1:" + context)
inner = 0x00 ‖ plaintext                                                    unsigned
      | 0x01 ‖ sender fingerprint (32) ‖ signature (3373) ‖ plaintext       signed
```

**Opening:**
1. Decapsulate with your X-Wing key.
2. Derive the key from the shared secret.
3. Open the Aead with the same `"monster-box-v1:" + context` string as AAD.

The **context** names where the box belongs, so a box moved elsewhere doesn't open. A company client meets these:

| Context | Contents | Signed by |
|---|---|---|
| `inbox:<company id>` | an inbox event (§5.3) | the customer |
| `mailbox:<mailbox id>` | a group key `{k, kv, p, pa?}` (§8) | the customer |
| `consent:<customer id>` | `{n: name}`, written by the company (§7) | unsigned |

**Checking a signed box:**
1. The sender fingerprint inside must equal the fingerprint of the bundle you expect (the pinned key of the claimed
   sender, §5.4).
2. The signature must verify over the frame of §3.3 with:
   - context = the box's context;
   - recipient fingerprint = the fingerprint of **your** identity that opened it;
   - message = the plaintext.

## 4. API key and login

### 4.1 The API key

The company creates API keys in the company portal. A key is shown once:

```
mcm_<id>.<secret>      id: [A-Za-z0-9_-]{8,24}     secret: 32 bytes as base64url (43 characters)
```

From the secret `S`:
- `auth = HMAC(S, "monster-bkey:auth")`
- `wrapKey = HMAC(S, "monster-bkey:wrap")`

The server stores only a keyed hash of `auth` and `wrap = Aead(wrapKey, AK, aad = "monster-bkey:" + id)`. It never sees
`S` or `AK`. Keep the key like a password: whoever has it can read all customers' data.

### 4.2 Login

```
POST /api/b/v1/login          {"key": "<id>.<base64 of auth>"}
200 {"userid", "wrap", "identity", "publicKey"}        (base64 values)
401 {"error": "invalid_key"}                            (unknown or revoked key, or the company is not registered)
```

1. `AK = Aead.open(wrapKey, wrap, aad = "monster-bkey:" + id)`.
2. `identity` is `0x01 ‖ Aead(derive(AK, "identity"), IS, aad = "monster-identity:" + userid)`. Open it to get `IS`.
3. Derive the bundle from `IS` (§3.1). It **must equal** `publicKey`; otherwise stop. The server would be handing out a
   key that isn't yours.

**Session:**
- The login sets a session cookie. Send every cookie the server set back with each call. It's marked `Secure`, so keep
  it yourself if your HTTP library drops Secure cookies outside HTTPS.
- Use HTTPS. Don't follow redirects.
- End the session with `POST /api/account/logout` (`/api/logout` also works).

### 4.3 What a session of an API key may do

- **Allowed:** only the routes in §10. Any other answers 403 `api_key_scope`.
- **Overdrawn:** while the company's prepaid credit is overdrawn, `sync` and `views/read` answer 402 `credit_low`.
- **Errors:** they come as `{"error": "<code>"}` with a 4xx or 5xx status.
- **Retries:** a 502 or 503 means the server is restarting; retry after a few seconds.

## 5. The connection list

The company's **list** is one encrypted JSON object. The web portal reads and writes the same object, so the rules in
§5.5 matter.

### 5.1 Reading

```
POST /api/v2/list/get   {}   →   {"data": base64 or null, "version": n, "inbox": [{"id", "data"}]}
list = JSON(Aead.open(derive(AK, "connections"), data, aad = "monster-list:" + userid))
```

**Rollback mark:**
- Keep the highest `list.lv` you have seen, per account (store it on disk).
- Refuse a list with a lower `lv`, or `data: null` when you have seen a list before (`list_rollback`).
- Otherwise a server could hand you an older list with older key pins.

### 5.2 The fields a company client uses

| Field | Meaning |
|---|---|
| `in` | Customers sharing with the company: `[{m: mailbox id, o: customer id, c: since, dr: answer to a data request, b: address books}]` |
| `nts` | Removal notices not yet confirmed: `[{m, o, ref, c}]` (§7) |
| `fps` | Pinned keys: `{account id: fingerprint (base64url)}` (§5.4) |
| `ev`, `evf` | Merged event ids and their floor (§5.3) |
| `lv` | The list's own counter, raised on every write |
| `ab` | Address books `[{id, n, auto}]`. Every `in` entry without `b` gets `b` = the ids of the books with `auto: true`. If `ab` is missing, add `[{id: new UUID, n: "Personal", auto: true}]`; if `tg` or `abv` is missing, add `tg: {}` and `abv: 1`. |
| `oxk` | Earlier identities, after a key change: `[{x: X-Wing private key = HKDF(seed, "monster-xwing-v1"), b: public bundle}]` (base64). Try them too when a box doesn't open; they open boxes but cannot sign (the X-Wing part of `b` must be `x`'s). |
| `oid` | The earlier form of `oxk`: the whole identity seeds (base64). Read it too; when you write the list, turn each seed into an `oxk` entry and remove `oid`, so nobody who opens the list can sign with a retired identity. |

Everything else belongs to the web portal: keep it unchanged. This includes `ob` and `ol` (memberships and links of
the account's own contacts): own contacts now carry their address books in their own sealed data (`b`), and the web
portal and the app drop `ob` entries as they convert them. A company client reads neither and must not change them.

### 5.3 Merging the inbox

Each inbox entry is a box with context `inbox:<company id>` holding an event, a JSON object with these fields:
- `type`;
- `f`: who claims to have sent it (a user id);
- `i`: a random id;
- `t`: the sender's time in milliseconds;
- the type's own fields.

Anyone with an account can post to any inbox, so everything in an entry is written by a stranger until proven
otherwise. The rules are the same in every client (web portal, apps, proxy, this library). They are spelled out, with
all 22 event types, in the library's `InboxRules.kt` (Python: `inboxrules.py`), and checked by
`vectors/inbox-vectors.json` (§11). The summary:

**For each entry, inside one guard** (in Java `catch (Throwable)`, so that a `StackOverflowError` is caught too). An
entry that fails a step is **dropped**: send its id in `applied`. It never stops the other entries or the pull, and it
is never kept for another try.
1. **Open** the box with your identity (and those in `oxk`, or `oid`).
2. **Read the plaintext:** 1 to 8192 bytes of valid UTF-8. **Before a JSON parser sees it**, count `[` and `{`
   outside string literals: more than 16 open at once is dropped (parsers recurse; a deep text can end the process).
   It must parse to a JSON **object**.
3. **Clean it** (`clean`): `f` a UUID (used in lower case), `type` one of the 22 known names, `i` matching
   `[A-Za-z0-9_-]{1,32}`, `t` a finite number. Per type, only the known fields are kept, each checked: ids are UUIDs,
   times match `YYYY-MM-DDThh:mm:ss(.fraction)Z`, names and labels are text of at most 100 code points without control
   and bidi characters. A required field that is missing or wrong drops the event. **An unknown type is dropped.**
4. **Find the sender's key:** `keys` for `f` (§5.4).
   - Key changed and not confirmed: **leave** the entry in the inbox. Don't drop it, don't apply it.
   - The lookup failed for now (network, 5xx, 429): **leave** the sender's entries for the next time.
   - No key: drop.
5. **Check the signature** (§3.4) against the sender's bundle. Unsigned, or not by that key: drop.
6. **Check freshness:** drop unless `i` is not a key of `list.ev`, `t ≥ now − 180 days` and `t > list.evf`.
7. **Apply** it by type (below). The entry goes to `applied` whether the event changed the list or a rule dropped it.
8. **Remember** it: `ev[i] = min(t, now)`; forget entries older than 180 days; if more than 1000 remain, drop the
   oldest and raise `evf` to the newest time dropped.

So only three kinds of entries stay in the inbox: a changed key, a sender lookup that failed for now, and a `shared`
event whose data request could not be looked up for now (below).

**Every client applies every type.** The web portal reads the same list, and an entry you delete is gone for it
too: a client that knows only `shared` and `removed` must not delete the others unread. Use the libraries' rules, or
port them and run the vectors.

**The two event types of a company:**

**`shared {m, o, c, dr}`:** a customer started sharing, or answered a data request again.
- Only if `o` equals the verified sender, **and only if you asked for it**. That is the case when one of these holds:
  - `list.sent` has an entry with `o` = the sender (a request of yours to them);
  - `list.out` has an entry with `r` = the sender (you share with them);
  - `list.in` has an entry with `o` = the sender (they share with you already);
  - the event has a `dr` whose `id` is a **data request of your account**.
  Otherwise the event is dropped: a stranger cannot make themselves your customer.
- **Whose data request it is:** `GET /api/business/request?id=<id>` (public) → `{"request": {"u": company id, …}}`.
  It is yours if and only if `request.u` is your user id. Keep the answer per id. A 4xx other than 429 means it is
  not yours. A network error, 5xx or 429 means you don't know yet: leave the events naming that id in the inbox.
- If `in` has no entry with this `m`, add `{m, o, c, dr}`. `dr` is stored only if the request is yours, cleaned as
  below. A sender with 4 entries already loses the first one. (`b` is set when the list is normalized, §5.2.)
- If `in` already has an entry with this `m`, its `o` must be the sender; its `dr` is replaced if the new one is yours.

**Cleaning `dr`:**
- `id` must match `[A-Za-z0-9_-]{12,32}`; otherwise drop `dr`.
- `ref`: text of at most 64 code points, or absent.
- `f`: at most 20 objects of the form `{t: ≤16, e: null or ≤64, l: integer 0 to 9 (else 0), s: ≤16}`.

`ref`, `f` and with them `request`, `ref`, the fields' `l` and `s` in a pull's result are **what the customer's client
says**, signed by the customer. Nobody else vouches for them: the server does not check that `ref` is the reference
you gave, nor that a level was reached. Take `ref` as a hint for matching (and check it against what you sent out);
for levels use `verified`, which the client computes itself from the attestations (§6).

**`removed {m}`:** a customer stopped sharing.
- Only if `in` has an entry with this `m` whose `o` is the sender.
- Remove that entry, and add `{m, o, ref: dr.ref or null, c: now (ISO)}` to `nts` (at most 1000 are kept).

**What waits in the list stays small** (`tidy`, `fit`): after every open and before every write, the parts others can
add to (`req`, `pbr`, `pbx`, `dlr`, and the account's open links `dli`, `pbi`) are cleaned again and capped, oldest
first; and before sealing, a list whose JSON text is over 573,440 bytes loses `pbx`, then `pbr`, then `req` entries,
oldest first. If it is still too long, the write fails (`list_full`) instead of sending what the server would refuse.

### 5.4 Keys of others and pinning

```
POST /api/v2/keys  {"ids": [...]}   →   {"keys": {id: bundle (base64)}, "rot": {id: [base64(old bundle ‖ statement)]}, "gone": [ids]}
```

- **First use:** pin `fps[id]` = fingerprint (base64url) of the bundle. Write the pin with the next list write.
- **Later:** if the bundle's fingerprint differs from the pin, accept it only through a valid chain of **rotation
  statements** in `rot[id]`:
  1. Each element is an old bundle (3201 bytes) followed by a statement (3373 bytes).
  2. Start at the **last** element whose old bundle has the pinned fingerprint.
  3. From there, each old bundle must have signed the next key with context `rotate`, recipient fingerprint = the old
     bundle's own fingerprint, and message = the next bundle. The "next key" is the next element's old bundle, and
     after the last element the current bundle.
  4. If every link holds, re-pin to the current fingerprint and set `rtd[id] = 1`.
- **Otherwise the key changed:** don't use it.
  - The customer's card is unavailable (`contact: null`).
  - Their inbox events wait in the inbox until someone confirms the new key in the web portal.
- Accounts in `gone` were deleted.

### 5.5 Writing

```
list.lv = list.lv + 1
POST /api/v2/list/put  {"data": base64(Aead(derive(AK, "connections"), JSON(list), aad = "monster-list:" + userid)),
                        "version": <version from list/get>, "applied": [inbox ids]}
→ {"rc": 0, "version"}  written;  {"rc": 5, "version"}  someone else wrote first
```

On `rc: 5`, start over: get, open, merge, change and put again. Give up after 10 tries.

**Keep every field you don't know**, with its value unchanged. Write the whole object back, not only the fields of
§5.2. Two things are not kept as they were: the pending parts are cleaned and capped (`tidy`, `fit`, §5.3), and a
string with a lone surrogate (JSON can carry one as `\ud800`) is written with that escape again, as the web portal
does: it must not make the list unwritable.

**Load the list** like this:
- Read it.
- If the inbox is empty and nothing needs normalizing (`ab`, books), use it as it is.
- Otherwise merge and write it.

## 6. Attestations

A customer's entries can carry **attestations**: statements the server signed after checking a value itself, such as a
mail address it sent a code to, or a name read from an ID card. They sit on the entry as `vf: [{st, sg, s}]`, at most 5.

**Attestation key (pinned):**
- `GET /api/verify/key` → `{bundle, fp}`.
- base64(`SHA-256(bundle)`) must be one of the fingerprints **built into your client**. The `fp` of the same answer
  proves nothing: a server that lies about the key would lie about its fingerprint too.
  - production: `pV6+dYqHCycn1iQMg/Rpuh7qI99mH0+RZtk2x3jijro=`
  - development server (accept it only for a server on your own machine, such as `127.0.0.1` or `localhost`):
    `HGaJ4ZKDmdCCJr7dO6tE6cGF0jP6bjnmSTY+eFoUsOg=`
- Keep the fingerprints a list, with a way to set it from outside (the libraries: the option `attestationKeys` /
  `attestation_keys` or `MONSTER_ATTESTATION_FP`, comma-separated), so a new key can be added before a rotation.
- A key that is not pinned: count every entry as not verified (0), and go on with the pull.
- Cache the key.

**Checking one attestation of type `t` on an entry of customer `C` (their account id, `o` of the list entry):**
1. `st` is JSON: `{at, h, iss, l, m, t, u, v: 2}` (keys sorted, no spaces; `u` the account whose value the server
   checked, a UUID string). Skip it unless `v = 2`, `st.t = t` and `st.u = C`. Statements of version 1 (no `u`) no
   longer count: anyone could copy a value with its mark from someone else's card.
2. Compute the entry's **match key** `key` for `t` (below). Skip it if there is none.
3. `h` must equal base64(`SHA-256("monster-vf-v1\n" + t + "\n" + s + "\n" + key)`).
4. `sg` (base64) must be a valid signature (§3.3) of the bytes of `st`. Use context `monster-attestation` and 32 zero
   bytes as the recipient fingerprint.

The entry's **level** is the highest `st.l` of its valid attestations (0 if none):
- 1: a mail address confirmed by code, or an address at a mail domain the customer proved (`maildomain`, below);
- 2: data read from a German ID card (eID), or a company name from the EU VAT register (VIES).

**Mail domains (`maildomain`).** A customer who owns a mail domain with a catch-all mailbox can give each company its
own address there (§8, individual mail addresses). The server attests the domain once:
`{at, h, iss, l: 1, m: "catchall", t: "maildomain", u, v: 2}`, meaning "every address at this domain reaches account
`u`". For a **mail** field, an attestation of type `maildomain` on the entry counts too. Check it as above, with these
differences:
- step 1 takes `st.t = "maildomain"` (for a mail field), and the hash of step 3 uses `t = "maildomain"`;
- its match key is the domain: `a` trimmed must be a mail address with exactly one `@` (the profile format: letters, digits and `._%+-` before it, a domain after it); the part after the `@` in lower case. Anything else (`a@b@domain`, spaces, no `@`) has no match key and gets no mark (since library 1.6.0, security review K4; before, the part after the last `@` counted);
- it holds only while `at` (ISO 8601) is **less than 366 days** before now: the customer renews it every year;
- it counts as level 1.

A changed value no longer matches, so its mark disappears by itself.

**Match keys:**

| Type | Entry | Key |
|---|---|---|
| `mail` | `m[]` entry `{a}` | `a` trimmed and in lower case |
| `name` | `n` `{g, f}` | `N(first word of g) + "\|" + N(f)` |
| `birthday` | `e[]` entry `{t: "Birthday", d}` | `d` when it is `YYYY-MM-DD` |
| `address` | `a[]` entry `{s, pc, c}` | `N(s) + "\|" + N(pc) + "\|" + N(c)` (needs `s` and `c`) |
| `company` | `n` `{c}` | `N(c)` |
| `maildomain` | `m[]` entry `{a}` | the domain of `a` (trimmed) when it is a mail address with exactly one `@`, in lower case |
| `phone` | | none yet: level 0 |

**`N(x)`**, applied in this order:
1. Unicode NFKC, then lower case (locale-free).
2. Replace `ä→ae`, `ö→oe`, `ü→ue`, `ß→ss`.
3. Unicode NFD, then remove all combining marks (category M).
4. Replace `str` or `str.` not followed by a letter with `strasse`.
5. Keep only letters and digits (Unicode categories L and N).

`vectors/match-keys.json` has cases for each step.

## 7. Removal notices

When a customer stops sharing, the `removed` event (§5.3) puts a notice into `nts`. The company confirms it into the
**customer's** sharing log, so the customer sees when the company was told.

1. Get your display name: `POST /api/v2/account/data {}` → `{data, …}`. Open it with
   `Aead.open(derive(AK, "profile"), data, aad = "monster-profile:" + userid)` and take its `n` object.
2. For each notice, take the customer's pinned bundle (§5.4). If the key changed, leave the notice for later.
3. Seal an **unsigned** box (§3.4, inner `0x00`) to that bundle, with context `consent:<customer id>` and plaintext
   `{"n": <your n>}`.
4. `POST /api/v2/consent/add {"user": customer id, "counterpart": your id, "action": "notice_seen", "name": base64(box)}`.
5. Remove the confirmed notices from `nts` with a list write (§5.5).
6. Report every notice of `nts` as a removal: `{userId: o, ref, at: c}`.

**Order:** confirm a notice only after the rest of the pull succeeded and the removal is handed over safely (returned
to the caller, or written to disk first). An error before that leaves the notice in `nts`, so it comes again with the
next pull. A notice that cannot be confirmed now (a changed key, an error) stays too and is reported again: handle
removals idempotently. Never drop a notice that wasn't confirmed.

The business terms oblige the company to delete the customer's data within the agreed time, unless the law requires
keeping them.

## 8. The pull

1. Load the list (§5.5). Its `nts` are the removals (§7); confirm them at the end, after the steps below succeeded.
2. For the list's `in` entries, call:
   ```
   POST /api/v2/sync {"mailboxes": [{"m": mailbox id}, …]}
   → {"upserts": [{"mailbox", "wrappedKey", "keyVersion", "viewVersion", "updated"}], "deletes", "retry", "cursor", "full"}
   ```
   Leave out entries without an upsert: their mailbox is gone, and they are no longer customers.
3. **Group key:**
   - Open `wrappedKey` as a box with context `mailbox:<m>`.
   - It must be **signed by the customer** (`o`, pinned key, §5.4): not by one of your own identities, and never
     unsigned, even for a mailbox in the list's `mig` (that exception is for the apps only).
   - Its plaintext is `{k: group key (base64, 32 bytes), kv: key version (integer, default 1), p: view id (UUID),
     pa?: object}`. Check this shape (`pa`, if there, must be an object).
   - `pa` holds the customer's own mail addresses for **you**: `{"<entry id>": {a: address, vf: [attestations]}}`
     (individual mail addresses, step 4).
   - Refuse unsigned mailbox keys.
   - **One customer at a time:** a key or view that fails a check makes only that customer unavailable (`contact` null).
     It must not stop the pull. Treat a JSON number out of range (`1e400`) as an error, never as infinity.
4. **Views:** `POST /api/v2/views/read {"ids": [distinct p]}` → `{"views": {id: {data, keyVersion, version}}}`.
   - Use a view only if its `keyVersion` equals `kv`.
   - Open it with `Aead.open(k, data, aad = view id as 16 bytes (UUID, big-endian) ‖ kv as 4 bytes big-endian)`.
   - The result is `{c: card, v: 1, ph?: photo}`. The card is the customer's contact as they share it with you.
   - **Individual mail addresses:** a view is shared by a group of recipients, so a mail entry whose address differs
     per recipient comes as `{id, t, al: 1}`, without `a` and `vf`. For each entry of `m` whose `al` is the number 1:
     - if `pa` of this customer's mailbox key has an object for the entry's `id` with a non-empty string `a`, set the
       entry's `a` to it and its `vf` to that object's `vf` (at most 5 `{st, sg, s}`; no `vf` if it has none). Keep
       `al: 1`: it tells you the address is the customer's own for you;
     - otherwise **leave the entry out** of `m` (an older or not yet updated customer client): never show it without
       an address.
     Leave every other entry as it is, whatever `pa` says about it. The address is usually at the customer's own
     domain, with a `maildomain` attestation (§6).
5. **Fields:** for each field of `dr.f`, find its entry in the card:
   - `"n"` is the name object;
   - any other value is the `id` of an entry in `m`, `p`, `a` or `e`;
   - `null` means declined.
   Compute the entry's current level (§6).

**The card**, as far as a company uses it. Treat other fields as opaque.

| Field | Contents |
|---|---|
| `n` | `{g given name, f family name, m middle, p prefix, s suffix, c company, vf}` |
| `m` | `[{id, t, a mail address, vf, al?}]` (`al: 1`: an individual address, filled in from `pa`, step 4) |
| `p` | `[{id, t, n number}]` |
| `a` | `[{id, t, s street, pc postal code, c city, r region, co country, po, ge, vf}]` |
| `e` | `[{id, t: "Birthday", d: date, vf}]` |
| `o`, `w`, `cp` | organisation details, web addresses, contact persons |

**The result** (the JSON the command line prints; the vectors' `expect.pull` uses the same form):

```json
{"at": "<time of the pull>",
 "customers": [{"userId", "since", "request", "ref",
                "fields": [{"t", "e", "l", "s", "verified"}], "contact": {card} or null}],
 "removed": [{"userId", "ref", "at"}],
 "withdrawn": [{"userId", "kind", "id", "reason", "address"?, "at"}]}
```

- `l` is the level when the customer answered.
- `s` is `ok`, `unverified` (below the level you asked for) or `declined`.
- `verified` is the level checked now.
- `withdrawn`: the values customers withdrew since the previous pull (§8.1).
- Use `userId` as the stable key in your systems.

### 8.1 Withdrawn values

A customer can take a single value out of what you see (it is missing from the next pull), change a value (the old
one then counts as withdrawn), hide the year of a date, or give you a new individual mail address (the old one then
counts as withdrawn). The business terms (clause 3.1) end the sharing of that
value: delete it within the agreed time. The pull returns full cards, so the client compares each pull with the state
the previous one left and reports the difference as `withdrawn`.

**The state:** per company account, `{customer userId: fingerprint}`. The fingerprint of a card holds only what is
needed to notice a withdrawal, never the card itself:

```json
{"m": ["<ids>"], "p": ["<ids>"], "a": ["<ids>"], "e": ["<ids>"], "sm": ["<ids>"], "im": ["<ids>"], "ba": ["<ids>"], "pa": ["<ids>"],
 "pk": ["<ids>"], "lg": ["<ids>"], "bk": ["<ids>"], "tx": ["<ids>"], "rl": ["<ids>"], "wl": ["<ids>"], "sz": ["<ids>"],
 "o": ["<ids>"], "w": ["<ids>"], "cp": ["<ids>"], "rh": ["rh"], "aw": ["aw"],
 "n": ["<names>"], "al": {"<id>": "<address>"}, "vk": {"<kind>": {"<id or name part>": "<hash>"}}, "y": ["<ids>"]}
```

- `m`, `p`, `a`, `e`, `sm`, `im`, `ba`, `pa`, `pk`, `lg`, `bk`, `tx`, `rl`, `wl`, `sz`, `o`, `w`, `cp`: the `id`s of
  the card's entries (mail addresses, phone numbers, addresses, dates, social media profiles, messengers, bank
  accounts, payment handles, public keys, languages, booking links, business identifiers, relations, wishlist links,
  sizes, organisations, web sites, contact persons; §8.3), only non-empty strings, sorted, without duplicates. A data
  request cannot ask for the lists after `e`, but a customer may show them to the company's group;
- `rh`, `aw`: `["rh"]`, `["aw"]` when the card has a non-empty object `rh` (reachability) or `aw` (away notice): a
  single object counts as one entry whose id is its own name;
- `n`: the name parts `g f m p s c lf nn ad pg pf pr ab` whose value is a non-empty string, in that order (`nn`, `ad`:
  the nickname and form of address the customer gives the company's group);
- `al`: for each mail entry with `al` the integer 1, a non-empty string `id` and a non-empty string `a`: `id` → `a`
  (the first entry of an id counts). These addresses are kept because a replaced one must be reported;
- `vk`: a short keyed hash of each value: per kind (a list name, `rh`, `aw`, or `n`) and id (or name part), the first
  16 hex digits (lower case) of HMAC-SHA256, under the **state key** = `derive(AK, "withdrawn-state")` (§2.2), over
  the canonical JSON (§2) of the value. Keyed, because a plain hash of a phone number or a date of birth can be
  guessed by anyone who reads the state file; the key is never stored with it. States written by library 1.7.0 have
  plain SHA-256 hashes under `v` instead: compare such a fingerprint by its plain hashes once more, and write the
  next state with `vk` only. For an entry or `rh`/`aw` that is the
  object without the keys `id t l pf al vf g gy` (its type, label, marks and attestations are not its value); for a
  name part its string. Only to notice a change; the value itself is never kept;
- `y`: the ids of the `e` entries whose `d` starts with four digits and `-` (the date has a year), sorted;
- empty parts are left out. A state written by library 1.6.0 or older has no hashes and no `y`: nothing is then
  reported as replaced or reduced, and the next state has them.

Keep it with the rollback mark (§5.1), as private (mode 600) and written as safely (a new file moved over the old one).
A damaged state fails closed: taking it as empty would skip the values withdrawn since.

**Withdrawn values** of a pull, from the previous state (none: the first pull) and the pull's result (§8):
1. No previous state: report nothing.
2. Take each customer of the result once (the first entry of a `userId`). Skip a customer who is in `removed` (the
   removal covers all of their data), one whose `contact` is null now (unavailable is not withdrawn), and one without a
   fingerprint in the previous state (new). A customer missing from the result reports nothing either.
3. For the others, compute the fingerprint of the current card and compare with the previous one:
   - for `m`, `p`, `a`, `e`, `sm`, `im`, `ba`, `pa`, `pk`, `lg`, `bk`, `tx`, `rl`, `wl`, `sz`, `o`, `w`, `cp`, `rh`,
     `aw` in this order, each previous id (sorted): missing now →
     `{userId, kind: list name, id, reason: "removed", at}`;
   - an id of `m` still there but with an address in the previous `al`: if the current entry's `a` differs from that
     address (a new individual address), → `{userId, kind: "m", id, reason: "replaced", address: the OLD address, at}`
     (and nothing more for this id);
   - otherwise an id still there whose hash is in the previous `vk` (or `v`, see above) and differs now: an `e` id that is in the previous
     `y` but not in the current one (the year is hidden now) → `{userId, kind: "e", id, reason: "reduced", at}`; any
     other → `{userId, kind, id, reason: "replaced", at}` (without the value: delete the old one, keep the new one);
   - then each previous name part of `n` (order `g f m p s c lf nn ad pg pf pr ab`): missing now → `{userId, kind:
     "n", id: the part, reason: "removed", at}`; still there with a different hash → the same with `reason:
     "replaced"`.
   `at` is the pull's `at`.
4. Not withdrawals: a new entry or name part, a changed type, label or preferred mark of an entry, a field of the
   request that is now `declined` (its entry's own rule covers it, so it is not reported twice).

**The next state:** for each customer of the result (once), not in `removed`: the fingerprint of the card, or, if
`contact` is null, the previous fingerprint (if any). Customers who were removed or are no longer in the result are
dropped, so the state holds no one who stopped sharing.

**Order** (as for removals, §7): save the next state only after the result was handed over (returned to the caller,
or written to disk). An error before that keeps the old state, and the same values are reported again with the next
pull: handle them idempotently. The libraries save it at the end of `pull()`, or, with `pull(confirm=false)`, in
`confirmRemovals(pull)` / `confirm_removed(pull)`.

**Retention:** a client that keeps removals or withdrawn values in a log of its own (as the bridge does, `README.md`)
deletes each entry within the deletion period of the business terms (clause 3.3: 30 days after it was received),
together with its copies. The bridge stamps each entry with the time it was logged (`logged`) and deletes entries
older than 30 days on start, after each pull and when a log is read; its numbers `n` keep growing (the highest one is
kept), so a caller asking `after=<n>` is not confused by the gap. Whoever reads such a log must take what it needs
within these 30 days.

### 8.2 Public keys in a card

A customer may show public OpenPGP keys and S/MIME certificates (API `docs/pgp-keys-draft.md`) in the list `pk` of
the card (not `k`: that is the account kind). Entries as in the other lists (`id`, `t`, `g` only in the customer's own
profile), with `t` `OpenPGP` or `SMIME`; `fp` the fingerprint, upper-case hex without spaces (OpenPGP: 40 characters
for v4, 64 for v6; S/MIME: SHA-256 of the certificate's DER); `ky` the key as stored: OpenPGP ASCII armor (optional),
S/MIME the certificate as PEM (required); `u` an https link where the key is published (optional). The customer's
client checked them before saving: `fp` matches `ky`. Signatures are not checked: user IDs, expiry and subject are
hints, the fingerprint is the trust anchor. The libraries read them (Kotlin `PublicKeys`, Python
`monster_business.keys`).

**Security check:** keys are checked against rules the server publishes as data: `GET /api/crypto-policy` returns
`{v: 1, version, rules, texts, sig, fp}`, `sig` the attestation key's signature (§6, the pinned key) with context
`monster-crypto-policy` and 32 zero bytes over the canonical JSON of the file without `sig` and `fp`. A file that does
not check is ignored. Each library ships a copy (`crypto-policy.json`) and uses the newer `version` of the two. A rule
holds conditions only (`kind`, `alg`, `bitsBelow`, `curves`, `hash`, `keyVersion`, `validityDaysOver`,
`expiresWithinDays`, `noPostQuantum`) and `level` (`insecure`, `weak`, `note`), `reason`, `source`; a rule with a
field the client does not know never matches. Kotlin `CryptoPolicy`, Python `monster_business.cryptopolicy`;
vectors `vectors/pgp-vectors.json`.

### 8.3 Addressing, business and family fields in a card

A customer may show more fields to the company's group (API `docs/profile-more-draft.md`). In a card (a group's view):
- in the name object: `n.pr` pronouns, `n.ab` "about me" (several lines), `n.nn` the nickname and `n.ad` the form of
  address (`formal` | `informal`) the customer chose for this group;
- the flag `pf: true` on the one preferred entry of `p`, `m`, `im`; `t` `Invoice` on addresses and mail;
- a date with the year hidden from this group comes as `--MM-DD`;
- lists with `id` (withdrawals, §8.1): `lg` `{c, lv}` languages (BCP 47 code, level `native` | `fluent` | `basic`),
  `bk` / `wl` `{u, l?}` booking and wishlist links (https), `tx` `{t, v, co?, l?}` business identifiers (`VAT`,
  `TaxNumber` with `co`, `Register` with the court in `l`, `Custom` with `l`), `rl` `{t, nm, l?}` relations (names only),
  `sz` `{t, v, sy?, l?}` sizes;
- single objects without `id`: `rh` `{d, tz, x?}` reachable hours in the customer's time zone (`d` as an address's
  opening hours) and `aw` `{x, until?, c?}` an away notice (only while it lasts). Neither is reported as withdrawn:
  they are not values to delete but notes that change.

The shared `Contact` of the Kotlin library reads them (`reachability`, `awayActive`, `normalizeVat`, `vatParts`);
vectors `vectors/profile-more-vectors.json` (a copy of the API's `dev/profile-more-vectors.json`).

## 9. Webhooks

If the company set a webhook in the portal, the server calls it when something changes:
- **Request:** `POST <url>` with the body `{"type": "update" | "inbox", "at": "<ISO time>"}`.
- **Signature:** the header `X-Monster-Signature` holds the lower-case hex HMAC-SHA256 of the **raw body bytes**, keyed
  with the secret's UTF-8 bytes.

**Checking it:**
1. Refuse to check with an **empty secret**: anyone can compute a signature made with it (the libraries raise an
   error; a webhook without a secret is a configuration mistake, not an unsigned call to accept).
2. Compare the signature in constant time.
3. Refuse a body whose `at` is more than 10 minutes away from now.
4. Then pull.

A signed call can be sent again by whoever saw it while it is recent. That only triggers one more pull; to take each
call once, remember the bodies of the last 10 minutes (`Webhooks.Seen`, Python `WebhookSeen`).

The call carries no ids and no personal data. It is retried 3 times, and comes at most once per 10 seconds per company.

## 10. Routes

All are `POST` with a JSON body, except `GET /api/verify/key` and `GET /api/business/request`.

| Route | Use |
|---|---|
| `/api/b/v1/login` | §4.2 |
| `/api/v2/list/get`, `/api/v2/list/put` | §5 |
| `/api/v2/keys` | §5.4 |
| `/api/v2/sync`, `/api/v2/views/read` | §8. 402 `credit_low` while the company's credit is overdrawn |
| `/api/v2/account/data` | §7 |
| `/api/v2/consent/add` | §7 |
| `GET /api/verify/key` | §6 |
| `GET /api/business/request?id=<id>` | §5.3: whose data request a `shared` event answers (public) |
| `/api/account/logout` | ends the session (`/api/logout` is the same) |

These are also open to API keys, but not used by the pull:
- `/api/v2/business/usage`: the metering counters;
- `/api/v2/business/state`;
- `/api/v2/inbox/post`;
- `/api/v2/mailboxes/revoke`;
- `GET /api/v2/photos/blob/<id>`: photos, sealed with the key in the view's `ph`; not covered here yet.

**The stand-in server of the vectors** answers these routes from `scenario.server` in the vectors:
- `list/put` does compare-and-set on `version`, raises it by 1 and removes the `applied` inbox entries;
- `keys` returns the requested bundles, with no rotations and no `gone`;
- `sync` returns the upserts of the requested mailboxes;
- `views/read` returns the requested views;
- `consent/add` records its body;
- `GET /api/business/request?id=<id>` returns `scenario.server.requests[id]`, or 404.

`BusinessVectorsTest.Stand` and `check_vectors.py` (class `Stand`) implement it in a few lines.

## 11. Test vectors

`vectors/business-v1.json` (all keys random, belonging to nobody):

| Part | Checks |
|---|---|
| `apiKey` | the key's parts, `auth`, `wrapKey`, the login body |
| `login` | AK from `wrap`; the identity seed; the derived X-Wing, Ed25519 and ML-DSA seeds; the bundle and its fingerprint |
| `derived`, `profile`, `list` | `derive()` and the Aead blobs with their AADs |
| `inboxEvent` | opening a signed box: sender fingerprint, signature frame, plaintext |
| `mailboxKey`, `view` | the group key and the card, the view's AAD |
| `attestation` | key, statement (version 2, `user` = its `u`, `level`), hash, signature, a few `N()` cases; `notAccepted`: a statement checked for another account (`user`), one about someone else copied over, and one of version 1, all level 0 |
| `attestation.maildomain` | a `maildomain` attestation for an address (`value`, `matchKey`, `user`), level 1 at `now`; `notAccepted`: one older than 366 days, one about another account, one on an address at another domain, all level 0; `matchKeys`: addresses and their domain keys (`null`: none) |
| `consentName` | an unsigned box. The recipient's seed is given, so you can open your own. |
| `webhook` | a signature |
| `negative` | a forged event (signed by someone else), a box under the wrong context, a view under the wrong key version, a changed webhook body: all must fail |
| `scenario` | a whole pull, described below |
| `withdrawn` | withdrawn values (§8.1): `cases` of a previous state (`null`: none) and a pull's result (`current`), with the values to report (`expect`, in this order) and the state to keep (`next`): an entry removed, name parts removed, an individual address replaced, a card unavailable, the first pull, a customer removed, the newer lists, public keys, the lists of §8.3 |

`vectors/profile-more-vectors.json` (a copy of the API's `dev/profile-more-vectors.json`): the fields of §8.3 as the
shared `Contact` cleans, renders and reads them (`ProfileMoreVectorsTest`).

`vectors/pgp-vectors.json` (a copy of the API's `dev/pgp-vectors.json`): public keys and certificates (§8.2) with
their facts, the security check's results against `crypto-policy.json` at `now`, refusals, the rule evaluator, and
profiles with keys.

**The scenario:** the server's state before the pull is in `scenario.server`; what must come out is in
`scenario.expect`. `scenario.now` is the time to count attestation ages against (§6, `maildomain`).
- **The inbox:** a forged event, Anna's answer to a data request, the same answer replayed, and Ben leaving.
- **Expected:**
  - Anna is a customer, with her mail address at level 1 and her name at level 0 (it carries Mallory's eID mark and an
    old version-1 mark);
  - four customers who shared before, each with an aliased mail entry `m1` (`{id, t, al: 1}` in the view):
    - Clara: `pa` fills in her address with a `maildomain` attestation: level 1;
    - Dora: the same, but the attestation is older than 366 days: level 0 (the address is still shown);
    - Emil: the attestation names Mallory's account: level 0;
    - Fritz: no `pa` in his mailbox key: `m1` is left out of his card (its field is level 0), his other mail entry stays;
  - the vectors' attestation key stands in for the pinned one;
  - Ben is reported as removed, and his notice is confirmed;
  - all four inbox entries are applied;
  - the list holds the expected `in`, `fps` and `ev`;
  - a field unknown to company clients (`x-web`) is kept unchanged.

The events carry `t` in the year 2100, so the vectors never become too old.

`withdrawnKeyed` in the same file: the state with keyed hashes (§8.1): `accountKeyHex`, the `stateKeyHex` derived
from it, and cases like those of `withdrawn` (a first pull, a replaced value, a state of the earlier form).

`vectors/inbox-vectors.json`: `now` and `me` to use; `text[]` (`{in, max, out}`); `read[]` (a plaintext as `text`,
`hex` or `repeat` = prefix + fill × count (+ then × count) + suffix, and the cleaned `event` or null); `apply[]`
(`{team, requests, sender, list, event, cleaned, result, after}`: clean the event, then apply it for that sender with
those data requests as yours); `tidy[]` (`{list, after}`). A port passes when every case gives the same JSON.

**Not covered yet:** rotation chains (§5.4), earlier identities (`oxk`, `oid`; the shared conversion vector is in the web's test/e2e/oldkeys.test.js, the app's OldKeysTest and python/tests/test_oldkeys.py), the rollback mark, photos.

## 12. Security checklist

- **Login:** the bundle derived from the opened identity equals `publicKey` (§4.2).
- **Signatures:** every signed box is checked against the **pinned** key of the claimed sender. Both halves of the
  signature must verify.
- **Inbox events:**
  - size and nesting are checked before a JSON parser sees an event; each entry has its own guard (§5.3);
  - an event speaks only for its sender (`o` or `m` checked against the sender);
  - `shared` only when you asked for it (a data request of **your** account, looked up); nothing a stranger sends
    becomes a customer or stays in the list;
  - replays and old events are dropped (§5.3);
  - `ref` and the answered levels are the customer's claims (§5.3).
- **Webhooks:** never checked with an empty secret (§9).
- **Key changes:** without a valid rotation chain, a changed key is not used, and nothing waits on it silently.
- **List:** the rollback mark is kept on disk; unknown fields are written back unchanged.
- **Mailbox keys:** they must be signed by the customer (pinned key), not by your own identities.
- **Removals:** confirmed only after they were handed over; never dropped unconfirmed (§7).
- **Withdrawn values:** the state is saved only after they were handed over; it holds ids, letters and individual
  addresses, never whole cards; a damaged state fails closed (§8.1).
- **One customer at a time:** a broken or hostile entry makes that customer unavailable, it never stops the pull.
- **Views:** they open only under the view id and key version they belong to.
- **Attestations:** checked against the **pinned** attestation key; only statements of version 2 naming the customer's
  own account (`u`) count; `maildomain` only for a year after `at`.
- **Individual addresses:** taken only from `pa` of the customer-signed mailbox key; an aliased entry without one is
  left out.
- **Keys and data:**
  - the API key, AK and the identity seed stay in memory or in a secret store, never in logs;
  - decrypted customer data are personal data under the GDPR in your systems;
  - delete them when a removal comes, unless the law requires keeping them, and delete a withdrawn value (§8.1).
- **Transport:** HTTPS only, no redirects, retries only on 502/503 and network errors.

## 13. Versions

- **Version 1 (2026-12-13):** this document; `business-v1.json`; library `monster-business` 1.0.0; Python package
  `mycontact-monster-business` 1.0.0.
- **Version 1.1 (2026-12-13):** attestation statements of version 2 (`u`, §6), only these count, and only for the
  customer they name; the attestation key is pinned (§6). `business-v1.json` regenerated (same file name, same layout;
  new keys, v2 statements, `attestation.notAccepted`). Library `monster-business` 1.1.0, Python package 1.1.0.
  - **1.1.0 (2026-12-13)**, security review of 2026-12-13 (B1, B19 and):
    - removals are confirmed only after the pull succeeded and are never dropped (`pull(confirm=false)` with
      `confirmRemovals` / `confirm_removed`);
    - a customer with a broken or hostile entry is reported as unavailable instead of stopping the pull;
    - numbers out of range are refused;
    - the Java library accepts only mailbox keys the customer signed;
    - `FileMarks` fails on a damaged file;
    - the bridge listens on 127.0.0.1 outside Docker, has request timeouts, skips damaged lines of its removal log
      and writes it without following links;
    - `verify_webhook` returns False on a malformed header;
    - logout goes to `/api/account/logout`.
- **Version 1.2 (2026-12-13):** individual mail addresses. A customer's mailbox key may carry
  `pa = {"<entry id>": {a, vf}}`, the customer's own address for this company; the view then holds that mail entry as
  `{id, t, al: 1}`. Clients fill it in from `pa`, or leave it out without one (§8 step 4). New attestation type
  `maildomain` (method `catchall`, level 1): for a mail field, the match key is the address's domain, and it holds for
  366 days after `at` (§6). Clients that ignore both keep working: they show the aliased entry without an address (or
  not at all) and count it as 0. `business-v1.json` regenerated (same file name, same layout plus `scenario.now`,
  `attestation.maildomain` and four more customers). Library `monster-business` 1.2.0, Python package 1.2.0.
- **Version 1.3 (2026-12-13):** withdrawn values (§8.1). The pull's result gets `withdrawn`
  (`[{userId, kind, id, reason, address?, at}]`), computed on the client from a small state kept with the rollback
  mark; the server and its data are unchanged. `business-v1.json` gets a `withdrawn` section (the rest is unchanged).
  Library `monster-business` 1.3.0 (`Pull.withdrawn`, `Withdrawals`, `confirmRemovals(pull)`, the bridge's
  `GET /withdrawn`), Python package 1.3.0 (`Pull.withdrawn`, `withdrawn()`, `next_state()`, `confirm_removed(pull)`).
  Clients that ignore it keep working; the business terms still ask the company to delete withdrawn values.
  - **Library 1.4.0:** the bridge's logs keep an entry 30 days after it was logged (§8.1, Retention; entries get
    `logged`), and `Bridge.stop()` ends its threads.
    Earlier identities in the list are kept as `oxk` (decryption key and bundle, no seed; §5.3), read in both forms
    and written as `oxk`; `Identity.decryptOnly` (Python `Identity.decrypt_only`).
  - **Library 1.5.0:** own contacts carry their address books in `b` (§5.2); list writes drop `ob` entries of
    contacts already carrying `b`. Needed by monster-proxy 0.4.0 (editing own contacts); no change for company clients.
  - **Library 1.6.0:** the profile's new lists `sm` (social media), `im` (messengers), `ba` (bank accounts), `pa`
    (payment handles), more dates in `e` and the name fields `nn`, `pg`, `pf` (§8.1: withdrawn values cover the new
    lists). Unknown lists were ignored before, so older clients keep working without them. monster-proxy 0.5.0 reads
    and writes them in vCards.
  - **Library 1.7.0:** public keys `pk` (OpenPGP and S/MIME, §8.2; `PublicKeys`, `CryptoPolicy` with the signed rule
    file, self-signatures checked), the addressing, business and family fields (§8.3), a tolerant check of received
    views (`Contact.cleanReceived`), and the findings of the security review of 2026-12-15. Withdrawn values (security review 2026-12-14 A6) also cover `o`, `w`, `cp`, `rh`, `aw`
    and the name parts `lf nn ad pg pf pr ab`, and report a value changed under the same id (`replaced`) and a hidden
    year (`reduced`); the state gets `v` and `y` (§8.1). `business-v1.json`: the `withdrawn` section has three more
    cases and the new state fields in `next`.

  - **Library 1.8.0** (security review of 2026-12-15, part 3: M1 to M27): the inbox rules (§5.3:
    size and nesting caps before parsing, every field cleaned, `shared` only when asked for, every entry leaves the
    inbox, the pending parts capped; `vectors/inbox-vectors.json`, shared with the web and the apps); JSON from others
    is read with a nesting cap everywhere; the withdrawal state has keyed hashes (`vk`, §8.1; `withdrawnKeyed` in
    `business-v1.json`); webhooks refuse an empty secret and can be taken once (`Webhooks.Seen`, `WebhookSeen`, §9);
    OpenPGP self-signatures are read more strictly (§8.2; `pgp-selfsig-vectors.json`); the bridge answers `/health`
    without the version to callers without the token and bounds its connections. `scenario.server.requests` is new in
    `business-v1.json` (the stand-in's answer to `GET /api/business/request`).

A change that breaks existing clients gets a new version of this document and of the vectors. New event types or
list fields don't count as breaking: §5.3 and §5.5 already say what to do with unknown ones.
