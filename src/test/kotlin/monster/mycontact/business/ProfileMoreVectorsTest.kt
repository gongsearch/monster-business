package monster.mycontact.business

import monster.mycontact.android.e2e.Contact
import monster.mycontact.android.e2e.Json
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.time.Instant

/**
 * Addressing, business and family fields (the API's docs/profile-more-draft.md): vectors/profile-more-vectors.json (a
 * copy of the API repo's dev/profile-more-vectors.json, which the web and the app run too) against the shared Contact:
 * what customers' cards may hold (cleaning, views, reachability, VAT IDs, languages, time zones).
 */
class ProfileMoreVectorsTest {
    private val v = JSONObject(File("vectors/profile-more-vectors.json").readText())

    private fun compact(p: JSONObject): JSONObject {
        val out = JSONObject()
        for (k in p.keys()) {
            val value = p.get(k)
            if (k != "n" && value is JSONArray && value.length() == 0) continue
            out.put(k, value)
        }
        return out
    }

    @Test
    fun clean() {
        for (c in Json.objects(v.getJSONArray("clean"))) {
            val p = Contact.cleanProfile(c.getJSONObject("in"))
            val ok = Contact.validate(p)
            if (c.optBoolean("refused")) {
                assertFalse(c.getString("name"), ok)
                continue
            }
            assertTrue(c.getString("name"), ok)
            c.optJSONArray("groups")?.let { Contact.upgradeProfile(p, Json.strings(it)) }
            Contact.normalize(p, c.getString("today"))
            assertEquals(c.getString("name"), Json.canonical(c.getJSONObject("out")), Json.canonical(compact(p)))
        }
    }

    @Test
    fun view() {
        for (c in Json.objects(v.getJSONArray("view"))) {
            assertEquals(c.getString("name"), c.getString("out"), Contact.renderView(c.getJSONObject("profile"), c.getString("group"), today = c.getString("today")))
        }
    }

    @Test
    fun simple() {
        for (c in Json.objects(v.getJSONArray("simple"))) {
            if (c.has("records")) {
                assertEquals(c.getString("name"), Json.strings(c.getJSONArray("plain")), Contact.plainGroups(Json.objects(c.getJSONArray("records"))))
                continue
            }
            val p = JSONObject(c.getJSONObject("profile").toString())
            assertEquals(c.getString("name"), c.getBoolean("perGroup"), Contact.perGroupAddressing(p))
            // a save never widens (K5): what is saved is the profile as it is
            assertEquals(c.getString("name"), Json.canonical(c.getJSONObject("saved")), Json.canonical(p))
            val group = Json.str(c, "newGroup") ?: continue
            val created = if (c.has("newGroupKind")) p else Contact.joinNewGroup(p, Json.strings(c.getJSONArray("groups")), group)
            assertEquals(c.getString("name"), Json.canonical(c.getJSONObject("created")), Json.canonical(created))
        }
    }

    @Test
    fun reachAndHours() {
        for (c in Json.objects(v.getJSONArray("reach"))) {
            val r = Contact.reachability(c.getJSONObject("rh"), Instant.parse(c.getString("now")).toEpochMilli(), c.getString("readerTz"))
            val out = c.optJSONObject("out")
            if (out == null) {
                assertEquals(c.getString("note"), null, r)
                continue
            }
            val now = out.opt("now").takeIf { it != JSONObject.NULL } as Boolean?
            assertEquals(c.getString("note"), Contact.Reach(now, out.getString("time"), out.getInt("day"), out.getBoolean("otherZone")), r)
        }
        for (c in Json.objects(v.getJSONArray("hours"))) assertEquals(c.getString("text"), Contact.hoursText(c.getJSONArray("d")))
        for (c in Json.objects(v.getJSONArray("hoursRead"))) {
            assertEquals(c.getString("text"), c.optJSONArray("d")?.let { Json.canonical(it) }, Contact.parseHoursText(c.getString("text"))?.let { Json.canonical(it) })
        }
        for (c in Json.objects(v.getJSONArray("away"))) assertEquals(c.toString(), c.getBoolean("active"), Contact.awayActive(c.getJSONObject("aw"), c.getString("today")))
    }

    @Test
    fun vatLanguagesZones() {
        for (c in Json.objects(v.getJSONArray("vat"))) {
            assertEquals(c.toString(), c.getBoolean("ok"), Contact.validVat(c.getString("in")))
            assertEquals(c.toString(), c.getString("norm"), Contact.normalizeVat(c.getString("in")))
            assertEquals(c.toString(), c.optJSONArray("vies")?.let { Json.strings(it) }, Contact.vatParts(c.getString("in")))
        }
        for (c in Json.objects(v.getJSONArray("languages"))) {
            assertEquals(c.toString(), c.opt("out").takeIf { it != JSONObject.NULL }, Contact.normalizeLanguage(c.getString("in")))
        }
        for (c in Json.objects(v.getJSONArray("timeZones"))) assertEquals(c.toString(), c.getBoolean("ok"), Contact.validTimeZone(c.getString("in")))
    }
}
