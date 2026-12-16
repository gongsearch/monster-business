package monster.mycontact.business

import monster.mycontact.android.e2e.B64
import monster.mycontact.android.e2e.Json
import monster.mycontact.android.e2e.PgpSignatures
import monster.mycontact.android.e2e.PublicKeys
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * A key's own signatures beyond verifying (security review M17): pgp-selfsig-vectors.json (creation time, expiration,
 * critical subpackets, back-signatures of signing subkeys; made by dev/make_pgp_selfsig_vectors.py, the Python
 * package runs the same file) against PgpSignatures.verify.
 */
class PgpSelfSignaturesTest {
    private val v = JSONObject(File("vectors/pgp-selfsig-vectors.json").readText())
    private val now = v.getLong("now")

    private fun verify(c: JSONObject, at: Long = now) = PgpSignatures.verify(PublicKeys.parseKey(B64.dec(c.getString("inputB64"))).structure, at)

    @Test
    fun cases() {
        val cases = Json.objects(v.getJSONArray("cases"))
        assertTrue(cases.size >= 20)
        for (c in cases) {
            val r = verify(c)
            val got = JSONObject().put("userIds", Json.array(r.userIds)).put("subkeys", Json.array(r.subkeys.map { it.fp }))
                .put("revoked", r.revoked).put("unchecked", r.unchecked)
            assertEquals(c.getString("name"), Json.canonical(c.getJSONObject("expect")), Json.canonical(got))
        }
    }

    /** The certification of the second user ID expires 30 days after its creation: shown before, not after. */
    @Test
    fun expiryFollowsTheClock() {
        val c = Json.objects(v.getJSONArray("cases")).first { it.getString("name").startsWith("expired certification") }
        val created = PublicKeys.parseKey(B64.dec(c.getString("inputB64"))).created
        assertEquals(2, verify(c, created + 29 * 86400L).userIds.size)
        assertEquals(1, verify(c, created + 30 * 86400L).userIds.size)
    }
}
