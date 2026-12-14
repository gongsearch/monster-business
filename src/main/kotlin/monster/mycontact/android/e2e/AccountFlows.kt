package monster.mycontact.android.e2e

import monster.mycontact.crypto.AccountKeys
import monster.mycontact.crypto.Box
import monster.mycontact.crypto.Credentials
import monster.mycontact.crypto.Identity
import monster.mycontact.crypto.Recovery
import org.json.JSONObject
import java.util.UUID

/** The keys of an account while it is in use: AK and the identity (docs/e2e-spec.md §3.1). */
class Keys(val userId: String, val accountKey: ByteArray, val identity: Identity)

/**
 * The account flows of a client (docs/e2e-spec.md §4, §12), as the web's src/crypto/account.js: what is computed for
 * sign-up, login, a new password, and a new recovery key. No network here.
 */
object AccountFlows {

    /** Argon2id parameters as the server stores them: {salt, m, t, p}. */
    fun kdfJson(p: Credentials.Params): JSONObject =
        JSONObject().put("salt", B64.enc(p.salt())).put("m", p.memoryKib()).put("t", p.iterations()).put("p", p.parallelism())

    /** A new password: {auth, kdf, keyWrap}. params: Argon2id parameters (tests use lower ones). */
    fun passwordFields(password: String, userId: String, accountKey: ByteArray, params: Credentials.Params = Credentials.newParams()): JSONObject {
        val master = Credentials.master(password, params)
        return JSONObject()
            .put("auth", B64.enc(Credentials.authKey(master)))
            .put("kdf", kdfJson(params))
            .put("keyWrap", B64.enc(Credentials.wrapAccountKey(accountKey, Credentials.wrapKey(master), userId)))
    }

    class RecoveryFields(val fields: JSONObject, val split: Recovery.Split)

    /** A new recovery key. mode "mail": R_escrow boxed to the escrow, R_mail for the mail; "self": the user keeps R. */
    fun recoveryFields(mode: String, userId: String, accountKey: ByteArray, escrowKey: ByteArray?): RecoveryFields {
        val split = Recovery.split()
        val fields = JSONObject().put("recovery", mode).put("recoveryWrap", B64.enc(Recovery.wrap(accountKey, split.key(), userId)))
        if (mode == "mail") {
            fields.put("escrowBox", B64.enc(Box.seal(escrowKey ?: error("no escrow key"), "escrow:$userId", split.escrowPart())))
            fields.put("recoveryLink", B64.url(split.mailPart()))
        }
        return RecoveryFields(fields, split)
    }

    class NewKeys(val keys: Keys, val split: Recovery.Split, val fields: JSONObject)

    private fun newKeys(userId: String, password: String, mode: String, escrowKey: ByteArray?, params: Credentials.Params): NewKeys {
        val accountKey = AccountKeys.newKey()
        val identity = Identity.generate()
        val fields = passwordFields(password, userId, accountKey, params)
        val rec = recoveryFields(mode, userId, accountKey, escrowKey)
        fields.put("identity", B64.enc(identity.wrap(accountKey, userId)))
            .put("publicKey", B64.enc(identity.bundle().encoded()))
            .put("akVerifier", B64.enc(AccountKeys.verifier(accountKey)))
        for (k in rec.fields.keys()) fields.put(k, rec.fields.get(k))
        return NewKeys(Keys(userId, accountKey, identity), rec.split, fields)
    }

    /** Sign-up (§4.2): the body of v2/signup without captcha and language. */
    fun signup(email: String, password: String, mode: String, escrowKey: ByteArray?, params: Credentials.Params = Credentials.newParams()): Pair<NewKeys, JSONObject> {
        val k = newKeys(UUID.randomUUID().toString(), password, mode, escrowKey, params)
        return k to JSONObject(k.fields.toString()).put("email", email).put("userid", k.keys.userId)
    }

    class LoginKeys(val auth: ByteArray, val wrapKey: ByteArray)

    /** Login, step 1 (§4.3): from the pre-login answer and the password. Refuses parameters below what clients accept. */
    fun loginKeys(pre: JSONObject, password: String): LoginKeys {
        val params = Credentials.Params(B64.dec(pre.getString("salt")), pre.getInt("m"), pre.getInt("t"), pre.getInt("p"))
        if (!params.acceptable()) throw SecurityException("weak_kdf")
        val master = Credentials.master(password, params)
        return LoginKeys(Credentials.authKey(master), Credentials.wrapKey(master))
    }

    /** Login, step 2: AK and the identity from the v2/login answer (the identity must match the published key). */
    fun openAccount(answer: JSONObject, wrapKey: ByteArray): Keys {
        val userId = answer.getString("userid")
        val accountKey = Credentials.unwrapAccountKey(B64.dec(answer.getString("keyWrap")), wrapKey, userId)
        return openIdentity(userId, accountKey, answer.getString("identity"), answer.getString("publicKey"))
    }

    fun openIdentity(userId: String, accountKey: ByteArray, identityWrap: String, publicKey: String): Keys {
        val identity = Identity.unwrap(B64.dec(identityWrap), accountKey, userId)
        if (B64.enc(identity.bundle().encoded()) != publicKey) throw SecurityException("identity_mismatch")
        return Keys(userId, accountKey, identity)
    }

    /**
     * Keys that can read but not sign (the local proxy, API repo docs/local-proxy-draft.md §3.1): the identity is only
     * the X-Wing private key, which must match the published bundle; any signing throws.
     */
    fun openDecryptOnly(userId: String, accountKey: ByteArray, xwingKey: ByteArray, publicKey: String): Keys {
        val identity = try {
            Identity.decryptOnly(xwingKey, Identity.PublicBundle(B64.dec(publicKey)))
        } catch (e: IllegalArgumentException) {
            throw SecurityException("identity_mismatch")
        }
        return Keys(userId, accountKey, identity)
    }
}
