package monster.mycontact.android.e2e

import monster.mycontact.android.api.ApiException
import monster.mycontact.crypto.Recovery
import org.json.JSONObject

/** How the e2e code reaches the server: a JSON POST on the account's session (Api, or a test client). */
fun interface Transport {
    fun post(path: String, body: JSONObject): JSONObject
}

/** A successful login: the keys and what the device keeps of them (docs/e2e-spec.md §3.1). */
/** recovery: the account's way of recovery, "mail" or "self" (null from servers before 2026-12-08). */
/** totpDevice: the token that lets this device log in again without a code (two-factor login, server TwoFactor). */
class LoginResult(val keys: Keys, val auth: ByteArray, val identityWrap: String, val publicKey: String, val recovery: String? = null,
    val totpDevice: String? = null)

/**
 * Account flows with the server (docs/e2e-spec.md §4, §12), as the web's src/e2e/session.js. Errors as the old routes
 * gave them: ApiException(401, "login_failed"), (403, "not_verified"), (429, ...).
 */
object Session {

    /**
     * The escrow's X-Wing key. A release build pins it (BuildConfig.ESCROW_XWING): a server that hands out another one
     * is refused, since recovery mails and deposits are made for it (§9).
     */
    fun escrowKey(t: Transport, pinned: String?): ByteArray {
        val served = t.post("/api/account/v2/escrow_key", JSONObject()).optString("xwing")
        if (!pinned.isNullOrEmpty() && served != pinned) throw SecurityException("escrow_key_changed")
        return B64.dec(served)
    }

    /**
     * Login with the password (§4.3). Accounts of the old kind are gone (2026-12-08): every account has keys.
     */
    fun login(t: Transport, email: String, password: String, pinnedEscrow: String?, lang: String? = null, totp: String? = null): LoginResult {
        // the keys of a login waiting for its code (rc 5): the code is asked without deriving them again
        val tag = email + "\u0000" + B64.enc(java.security.MessageDigest.getInstance("SHA-256").digest(password.toByteArray()))
        val k = pending?.takeIf { totp != null && it.first == tag }?.second ?: run {
            val pre = t.post("/api/account/prelogin", JSONObject().put("email", email))
            AccountFlows.loginKeys(pre, password)
        }
        val body = JSONObject().put("email", email).put("auth", B64.enc(k.auth))
        // a login with a code asks to be remembered: the app logs in again by itself when its session ends
        if (totp != null) body.put("totp", totp).put("remember", true)
        val answer = t.post("/api/account/v2/login", body)
        val rc = answer.optInt("rc", -1)
        pending = if (rc == 5 || rc == 6) tag to k else null
        failOn(rc)
        val keys = AccountFlows.openAccount(answer, k.wrapKey)
        return LoginResult(keys, k.auth, answer.getString("identity"), answer.getString("publicKey"), Json.str(answer, "recovery"), Json.str(answer, "totpDevice"))
    }

    @Volatile
    private var pending: Pair<String, AccountFlows.LoginKeys>? = null

    /**
     * A new recovery key in the given way (decided 2026-12-08: an account with a self-kept code may switch to recovery
     * by mail after a key change), with the password and a proof of AK. {rc, code?}: 0 done (code: a new self-kept
     * code), 1 wrong password.
     */
    fun setRecoveryMode(c: Ctx, email: String, password: String, mode: String, pinnedEscrow: String?, lang: String?): JSONObject {
        if (c.acting != null) throw ApiException(403, "acting")
        val pre = c.t.post("/api/account/prelogin", JSONObject().put("email", email))
        if (Json.str(pre, "salt") == null || pre.optInt("v", 2) == 1) return JSONObject().put("rc", 1)
        val auth = AccountFlows.loginKeys(pre, password).auth
        val rec = AccountFlows.recoveryFields(mode, c.userId, c.keys.accountKey, if (mode == "mail") escrowKey(c.t, pinnedEscrow) else null)
        val body = JSONObject().put("email", email).put("currentAuth", B64.enc(auth)).put("akProof", B64.enc(monster.mycontact.crypto.AccountKeys.proof(c.keys.accountKey)))
        for (k in rec.fields.keys()) body.put(k, rec.fields.get(k))
        if (lang != null) body.put("lang", lang)
        val r = c.t.post("/api/account/v2/recovery/mode", body)
        if (r.optInt("rc", -1) != 0) return JSONObject().put("rc", r.optInt("rc", -1))
        return JSONObject().put("rc", 0).apply { if (mode == "self") put("code", monster.mycontact.crypto.Recovery.code(rec.split.key())) }
    }

    /** A new session with the kept auth key (after the session expired); the keys stay as they are. */
    fun relogin(t: Transport, email: String, auth: ByteArray, totpDevice: String? = null) {
        val body = JSONObject().put("email", email).put("auth", B64.enc(auth))
        if (totpDevice != null) body.put("totpDevice", totpDevice)
        failOn(t.post("/api/account/v2/login", body).optInt("rc", -1))
    }

    private fun failOn(rc: Int) {
        when (rc) {
            0 -> return
            2 -> throw ApiException(403, "not_verified")
            5 -> throw ApiException(401, "totp_needed") // two-factor login: the code from the authenticator app
            6 -> throw ApiException(401, "totp_wrong")
            429 -> throw ApiException(429, "too_many_attempts")
            else -> throw ApiException(401, "login_failed")
        }
    }

    /**
     * Sign-up (§4.2): {rc, code?} as the old route answered rc (0 ok, 2 the address is taken). mode "self": code is the
     * recovery code to show (the server mails nothing).
     */
    fun signup(t: Transport, email: String, password: String, mode: String, captchaToken: String?, lang: String?, pinnedEscrow: String?): JSONObject {
        repeat(3) {
            val (k, body) = AccountFlows.signup(email, password, mode, if (mode == "mail") escrowKey(t, pinnedEscrow) else null)
            captchaToken?.let { body.put("captchaToken", it) }
            lang?.let { body.put("lang", it) }
            val r = t.post("/api/account/v2/signup", body)
            val rc = r.optInt("rc", 1)
            if (rc == 4) return@repeat // the random id was taken
            val out = JSONObject().put("rc", rc)
            if (rc == 0 && mode == "self") out.put("code", Recovery.code(k.split.key()))
            return out
        }
        return JSONObject().put("rc", 1)
    }

    /** A new password with the current one (§4.4); the other sessions end. rc 0 ok, 1 the current one is wrong. */
    fun changePassword(t: Transport, keys: Keys, email: String, oldPassword: String, newPassword: String): Pair<Int, ByteArray?> {
        val old = AccountFlows.loginKeys(t.post("/api/account/prelogin", JSONObject().put("email", email)), oldPassword)
        val f = AccountFlows.passwordFields(newPassword, keys.userId, keys.accountKey)
        val r = t.post("/api/account/v2/password", JSONObject().put("email", email).put("auth", B64.enc(old.auth))
            .put("newAuth", f.getString("auth")).put("kdf", f.getJSONObject("kdf")).put("keyWrap", f.getString("keyWrap")))
        return r.optInt("rc", 1) to (if (r.optInt("rc", 1) == 0) B64.dec(f.getString("auth")) else null)
    }
}
