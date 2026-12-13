package monster.mycontact.android.e2e

/**
 * Keys built into the client rather than taken from the server: the team account and its key fingerprint (security
 * review). The app sets them from BuildConfig (MonsterApp), the company library (monster-business) for production.
 * Empty: no pin (development servers).
 */
object Pins {
    @Volatile
    var teamAccount: String = ""

    @Volatile
    var teamFp: String = ""
}
