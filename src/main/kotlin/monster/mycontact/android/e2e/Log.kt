package monster.mycontact.android.e2e

/**
 * The log of the e2e code, without Android: the app sends it to android.util.Log (MonsterApp), the company library
 * (monster-business) to java.util.logging. Same calls as android.util.Log.
 */
object Log {
    fun interface Sink {
        fun log(level: Char, tag: String, message: String, error: Throwable?)
    }

    @Volatile
    var sink: Sink = Sink { level, tag, message, error ->
        val logger = java.util.logging.Logger.getLogger(tag)
        val l = when (level) {
            'e' -> java.util.logging.Level.SEVERE
            'w' -> java.util.logging.Level.WARNING
            'i' -> java.util.logging.Level.INFO
            else -> java.util.logging.Level.FINE
        }
        logger.log(l, message, error)
    }

    fun e(tag: String, message: String, error: Throwable? = null): Int = 0.also { sink.log('e', tag, message, error) }
    fun w(tag: String, message: String, error: Throwable? = null): Int = 0.also { sink.log('w', tag, message, error) }
    fun w(tag: String, error: Throwable?): Int = 0.also { sink.log('w', tag, error?.toString() ?: "", error) }
    fun i(tag: String, message: String, error: Throwable? = null): Int = 0.also { sink.log('i', tag, message, error) }
    fun d(tag: String, message: String, error: Throwable? = null): Int = 0.also { sink.log('d', tag, message, error) }
}
