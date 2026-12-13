package monster.mycontact.android.api

import java.io.IOException

/** The server answered with an error: HTTP status and its error code (e.g. "invite_invalid"). Plain JVM (monster-business). */
class ApiException(val status: Int, val code: String?, val body: org.json.JSONObject? = null) : IOException("HTTP $status" + (code?.let { ": $it" } ?: ""))
