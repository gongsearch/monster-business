package monster.mycontact.android.e2e

/**
 * Keys built into the client rather than taken from the server: the team account and its key fingerprint (security
 * review). The app sets them from BuildConfig (MonsterApp), the company library (monster-business) for production.
 * The team pins empty: no pin (development servers).
 */
object Pins {
    @Volatile
    var teamAccount: String = ""

    @Volatile
    var teamFp: String = ""

    /** The production server's attestation key (it signs attestations and company statements), base64 fingerprint. */
    const val ATTESTATION_PRODUCTION = "pV6+dYqHCycn1iQMg/Rpuh7qI99mH0+RZtk2x3jijro="

    /** The local development server's attestation key. */
    const val ATTESTATION_DEVELOPMENT = "HGaJ4ZKDmdCCJr7dO6tE6cGF0jP6bjnmSTY+eFoUsOg="

    /**
     * The attestation key fingerprints accepted (security review B19): a list, so a new key can be added before the
     * old one goes. Never empty: production unless set otherwise (the app's debug builds add the development key).
     */
    @Volatile
    var attestationFps: List<String> = listOf(ATTESTATION_PRODUCTION)
}
