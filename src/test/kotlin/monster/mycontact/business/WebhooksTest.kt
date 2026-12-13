package monster.mycontact.business

import monster.mycontact.crypto.Kdf
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

class WebhooksTest {
    private fun sign(secret: String, body: ByteArray) = Kdf.hmacSha256(secret.toByteArray(), body).joinToString("") { "%02x".format(it) }

    @Test
    fun signedAndFresh() {
        val body = """{"type":"update","at":"${Instant.now()}"}""".toByteArray()
        assertTrue(Webhooks.verify("s3cret", body, sign("s3cret", body)))
        assertTrue(Webhooks.verify("s3cret", body, sign("s3cret", body).uppercase()))
        assertFalse(Webhooks.verify("other", body, sign("s3cret", body)))
        assertFalse(Webhooks.verify("s3cret", body, null))
    }

    @Test
    fun oldCallsAreRefused() {
        val body = """{"type":"update","at":"2026-01-01T00:00:00Z"}""".toByteArray()
        assertFalse(Webhooks.verify("s3cret", body, sign("s3cret", body)))
    }

    @Test
    fun notAKey() {
        assertThrows(IllegalArgumentException::class.java) { MonsterBusiness.login("mcm_short.x") }
    }
}
