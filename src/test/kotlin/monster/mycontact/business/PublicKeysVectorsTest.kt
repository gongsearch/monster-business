package monster.mycontact.business

import monster.mycontact.android.e2e.B64
import monster.mycontact.android.e2e.Contact
import monster.mycontact.android.e2e.CryptoPolicy
import monster.mycontact.android.e2e.Json
import monster.mycontact.android.e2e.PublicKeys
import monster.mycontact.crypto.Identity

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

/**
 * Public OpenPGP keys and S/MIME certificates (PROTOCOL.md §8.2): vectors/pgp-vectors.json (a copy of the API repo's
 * dev/pgp-vectors.json, which the web, the app and the Python package run too) against the shared PublicKeys,
 * CryptoPolicy and Contact.
 */
class PublicKeysVectorsTest {
    private val v = JSONObject(File("vectors/pgp-vectors.json").readText())
    private val now = v.getLong("now")

    private fun input(c: JSONObject): Any = if (c.has("inputB64")) B64.dec(c.getString("inputB64")) else c.getString("input")

    private fun part(k: PublicKeys.KeyPart) = JSONObject().put("alg", k.alg).put("bits", k.bits ?: JSONObject.NULL).put("curve", k.curve ?: JSONObject.NULL)

    private fun facts(f: CryptoPolicy.Facts) = JSONObject().put("kind", f.kind).put("keyVersion", f.keyVersion ?: JSONObject.NULL)
        .put("hash", f.hash ?: JSONObject.NULL).put("validityDays", f.validityDays ?: JSONObject.NULL).put("expires", f.expires ?: JSONObject.NULL)
        .put("postQuantum", f.postQuantum).put("keys", Json.array(f.keys.map { part(it) }))

    private fun verdict(r: CryptoPolicy.Verdict) = JSONObject().put("level", r.level ?: JSONObject.NULL).put("reasons", Json.array(r.reasons.map { it.reason }))

    private fun same(name: String, expected: Any?, actual: Any?) {
        assertEquals(name, Json.canonical(expected), Json.canonical(actual))
    }

    @Test
    fun openpgp() {
        val policy = CryptoPolicy.builtIn()
        assertEquals(v.getString("policyVersion"), policy.getString("version"))
        for (c in Json.objects(v.getJSONArray("openpgp"))) {
            val name = c.getString("name")
            if (c.has("refused")) {
                try {
                    PublicKeys.readOpenPgp(input(c), c.optString("fp"))
                    fail("$name: not refused")
                } catch (e: PublicKeys.KeyException) {
                    assertEquals(name, c.getString("refused"), e.reason)
                }
                continue
            }
            val r = PublicKeys.readOpenPgp(input(c), c.optString("fp"))
            val x = c.getJSONObject("expect")
            val k = r.key
            assertEquals(name, x.getString("fp"), r.fp)
            assertEquals(name, x.getString("ky"), r.ky)
            assertEquals(name, x.getInt("version"), k.version)
            assertEquals(name, x.getLong("created"), k.created)
            assertEquals(name, x.opt("expires").takeIf { it != JSONObject.NULL }?.let { (it as Number).toLong() }, k.expires)
            same(name, x.getJSONArray("userIds"), Json.array(k.userIds))
            same(name, x.getJSONArray("mails"), Json.array(k.mails))
            assertEquals(name, x.getString("alg"), k.primary.alg)
            assertEquals(name, x.getString("name"), k.primary.name)
            assertEquals(name, x.opt("hash").takeIf { it != JSONObject.NULL }, k.hash)
            same(name, x.getJSONArray("subkeys"), Json.array(k.subkeys.map {
                JSONObject().put("version", it.version).put("created", it.created).put("alg", it.part.alg).put("name", it.part.name)
                    .put("bits", it.part.bits ?: JSONObject.NULL).put("curve", it.part.curve ?: JSONObject.NULL).put("pq", it.part.pq).put("fp", it.fp)
            }))
            val f = CryptoPolicy.keyFacts(k)
            same(name, x.getJSONObject("facts"), facts(f))
            same(name, x.getJSONObject("policy"), verdict(CryptoPolicy.evaluate(policy, f, now)))
            same(name + " shown", x.optJSONObject("shown") ?: x.getJSONObject("policy"), verdict(CryptoPolicy.keyVerdict(policy, k, now)))
            assertEquals(name + " revoked", x.optBoolean("revoked", false), k.revoked)
            assertEquals(name + " unchecked", x.optBoolean("unchecked", false), k.unchecked)
            assertEquals(name + " expiryConfirmed", x.optBoolean("expiryConfirmed", true), k.expiryConfirmed)
            assertEquals(name + " stable", r.ky, PublicKeys.readOpenPgp(r.ky).ky)
            val entry = JSONObject().put("t", PublicKeys.OPENPGP).put("fp", r.fp).put("ky", r.ky)
            same(name, x.getJSONArray("warnings"), Json.array(PublicKeys.warnings(entry, null, now).map { it.key }))
        }
    }

    @Test
    fun smime() {
        val policy = CryptoPolicy.builtIn()
        for (c in Json.objects(v.getJSONArray("smime"))) {
            val name = c.getString("name")
            if (c.has("refused")) {
                try {
                    PublicKeys.readCertificate(input(c), c.optString("fp"))
                    fail("$name: not refused")
                } catch (e: PublicKeys.KeyException) {
                    assertEquals(name, c.getString("refused"), e.reason)
                }
                continue
            }
            val r = PublicKeys.readCertificate(input(c), c.optString("fp"))
            val x = c.getJSONObject("expect")
            val cert = r.cert
            assertEquals(name, x.getString("fp"), r.fp)
            assertEquals(name, x.getString("ky"), r.ky)
            same(name, x.getJSONObject("subject"), JSONObject().put("CN", cert.subjectCn ?: JSONObject.NULL).put("O", cert.subjectO ?: JSONObject.NULL))
            same(name, x.getJSONObject("issuer"), JSONObject().put("CN", cert.issuerCn ?: JSONObject.NULL).put("O", cert.issuerO ?: JSONObject.NULL))
            same(name, x.getJSONArray("mails"), Json.array(cert.mails))
            assertEquals(name, x.getLong("notBefore"), cert.notBefore)
            assertEquals(name, x.getLong("notAfter"), cert.notAfter)
            assertEquals(name, x.getLong("validityDays"), cert.validityDays)
            assertEquals(name, x.getBoolean("forMail"), cert.forMail)
            assertEquals(name, x.getBoolean("selfSigned"), cert.selfSigned)
            assertEquals(name, x.getString("alg"), cert.key.alg)
            assertEquals(name, x.getString("name"), cert.key.name)
            assertEquals(name, x.opt("hash").takeIf { it != JSONObject.NULL }, cert.hash)
            val f = CryptoPolicy.certFacts(cert)
            same(name, x.getJSONObject("facts"), facts(f))
            same(name, x.getJSONObject("policy"), verdict(CryptoPolicy.evaluate(policy, f, now)))
            val entry = JSONObject().put("t", PublicKeys.SMIME).put("fp", r.fp).put("ky", r.ky)
            same(name, x.getJSONArray("warnings"), Json.array(PublicKeys.warnings(entry, null, now).map { it.key }))
        }
    }

    @Test
    fun evaluator() {
        for (c in Json.objects(v.getJSONArray("evaluator"))) {
            val f = c.getJSONObject("facts")
            val keys = Json.objects(f.getJSONArray("keys")).map {
                PublicKeys.KeyPart(it.getString("alg"), it.getString("alg"), (it.opt("bits") as? Number)?.toInt(), it.opt("curve") as? String, false)
            }
            val facts = CryptoPolicy.Facts(f.getString("kind"), (f.opt("keyVersion") as? Number)?.toInt(), f.opt("hash") as? String,
                (f.opt("validityDays") as? Number)?.toLong(), (f.opt("expires") as? Number)?.toLong(), f.getBoolean("postQuantum"), keys)
            val r = CryptoPolicy.evaluate(JSONObject().put("rules", c.getJSONArray("rules")), facts, now)
            val out = JSONObject().put("level", r.level ?: JSONObject.NULL).put("reasons", Json.array(r.reasons.map {
                JSONObject().put("level", it.level).put("reason", it.reason).put("source", it.source ?: JSONObject.NULL)
            }))
            same(c.getString("name"), c.getJSONObject("expect"), out)
        }
    }

    /** The profile as the vectors write it: empty lists left out, the name object always there. */
    private fun compact(p: JSONObject): JSONObject {
        val out = JSONObject()
        for (k in p.keys()) {
            val value = p.get(k)
            if (value is JSONArray && value.length() == 0) continue
            out.put(k, value)
        }
        return out
    }

    @Test
    fun profiles() {
        for (c in Json.objects(v.getJSONArray("profiles"))) {
            val name = c.getString("name")
            val p = Contact.cleanProfile(c.getJSONObject("in"))
            val ok = Contact.validate(p)
            if (c.optBoolean("refused")) {
                assertFalse(name, ok)
                continue
            }
            assertTrue(name, ok)
            Contact.normalize(p)
            same(name, c.getJSONObject("out"), compact(p))
        }
        val view = v.getJSONObject("view")
        assertEquals(view.getString("out"), Contact.renderView(view.getJSONObject("profile"), view.getString("group")))
    }

    @Test
    fun problemsAndNames() {
        assertEquals(PublicKeys.PRIVATE, PublicKeys.problem(JSONObject().put("t", "OpenPGP").put("fp", "-----BEGIN PGP PRIVATE KEY BLOCK-----")))
        assertNull(PublicKeys.problem(JSONObject().put("t", "OpenPGP").put("fp", "8726 2f46 9a77 8bc6 7918 5f8c 9653 bb98 c800 5424")))
        assertEquals("8726 2F46 9A77 8BC6 7918 5F8C 9653 BB98 C800 5424", PublicKeys.groupFp("87262f469a778bc679185f8c9653bb98c8005424"))
        assertEquals("Ann-Lee-9653BB98C8005424.asc", PublicKeys.fileName("Ann Lee", "87262F469A778BC679185F8C9653BB98C8005424", "OpenPGP"))
        assertNotNull(CryptoPolicy.reasonText(CryptoPolicy.builtIn(), "dsa", "de"))
        assertEquals("DSA ist veraltet und sollte nicht mehr verwendet werden.", CryptoPolicy.reasonText(CryptoPolicy.builtIn(), "dsa", "de-DE"))
        assertEquals("x", CryptoPolicy.reasonText(CryptoPolicy.builtIn(), "x", "de"))
        assertTrue(CryptoPolicy.compareVersions("2026-12-14.2", "2026-12-14.10") < 0)
        assertTrue(CryptoPolicy.compareVersions("2026-12-15.1", "2026-12-14.10") > 0)
    }

    @Test
    fun builtInPolicy() {
        val p = CryptoPolicy.builtIn()
        assertEquals("2026-12-14.1", p.getString("version"))
        assertTrue(p.getJSONArray("rules").length() > 0)
    }

    @Test
    fun signedPolicy() {
        val sp = v.getJSONObject("signedPolicy")
        val key = Identity.PublicBundle(B64.dec(sp.getString("attestationKey")))
        val ok = CryptoPolicy.verifyPolicy(sp.getJSONObject("file"), key)
        assertNotNull(ok)
        assertFalse(ok!!.has("sig") || ok.has("fp"))
        assertNull(CryptoPolicy.verifyPolicy(sp.getJSONObject("tampered"), key))
    }
}
