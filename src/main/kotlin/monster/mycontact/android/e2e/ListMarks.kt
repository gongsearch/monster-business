package monster.mycontact.android.e2e

import monster.mycontact.crypto.AccountKeys

/**
 * The list's own counter (lv, inside the sealed list) and the highest one this device has seen, as the web's list.js:
 * the server could otherwise hand out an older copy of the list, or none, and with it older pins (§9). Kept per account
 * and account key (a start-over or key change begins anew); the app keeps them in its preferences (MonsterApp), the
 * tests in memory.
 */
object ListMarks {
    interface Store {
        fun get(name: String): Long?
        fun put(name: String, value: Long)
        fun remove(name: String)
    }

    @Volatile
    var store: Store = object : Store {
        private val memory = java.util.concurrent.ConcurrentHashMap<String, Long>()
        override fun get(name: String): Long? = memory[name]
        override fun put(name: String, value: Long) {
            memory[name] = value
        }
        override fun remove(name: String) {
            memory.remove(name)
        }
    }

    fun name(c: Ctx): String = "listmark." + c.userId + "." + B64.enc(AccountKeys.derive(c.keys.accountKey, "list-mark").copyOf(12)).replace('+', '-').replace('/', '_')

    fun get(c: Ctx): Long? = store.get(name(c))

    /**
     * A restore the user started with the password writes an older list on purpose: the mark is dropped; returns it, so
     * that the restored list goes on above it.
     */
    @Synchronized
    fun restart(c: Ctx): Long? {
        val n = name(c)
        val before = store.get(n)
        store.remove(n)
        return before
    }

    @Synchronized
    fun raise(c: Ctx, lv: Long) {
        val n = name(c)
        val before = store.get(n)
        if (before == null || before < lv) store.put(n, lv)
    }
}
