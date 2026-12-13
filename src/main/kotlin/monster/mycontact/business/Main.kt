package monster.mycontact.business

import monster.mycontact.android.e2e.ListMarks
import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import kotlin.system.exitProcess

/**
 * The command line:
 *
 *     MONSTER_API_KEY=mcm_… java -jar monster-business.jar pull [--out customers.json] [--state DIR]
 *     MONSTER_API_KEY=mcm_… MONSTER_BRIDGE_TOKEN=… java -jar monster-business.jar serve [--port 8080] [--host 0.0.0.0] [--state DIR]
 *
 * `pull` prints {at, customers, removed} as JSON (the same as the Python package and tools/monster-business in the web
 * repository). `serve` runs the bridge (Bridge, the Docker image). MONSTER_URL selects another server (development).
 * The state directory keeps the list's rollback mark (and the bridge's removal log); default $MONSTER_STATE_DIR or
 * ~/.local/state/monster-business.
 */
object Main {
    @JvmStatic
    fun main(args: Array<String>) {
        val key = System.getenv("MONSTER_API_KEY")
        val command = args.firstOrNull()
        if (command !in setOf("pull", "serve") || key.isNullOrBlank()) usage()
        fun option(name: String): String? = args.indexOf(name).takeIf { it >= 0 }?.let { args.getOrNull(it + 1) ?: usage() }
        val state = option("--state")?.let { File(it) } ?: FileMarks.defaultDirectory()
        val server = System.getenv("MONSTER_URL")?.takeIf { it.isNotBlank() } ?: MonsterBusiness.SERVER
        try {
            ListMarks.store = FileMarks(state)
            if (command == "serve") {
                val token = System.getenv("MONSTER_BRIDGE_TOKEN") ?: ""
                val port = (option("--port") ?: System.getenv("PORT") ?: "8080").toInt()
                val host = option("--host") ?: "0.0.0.0"
                Bridge(key!!.trim(), server, token, state).start(host, port)
                System.err.println("monster-business bridge ${MonsterBusiness.VERSION} on $host:$port")
                return
            }
            val out = option("--out")
            MonsterBusiness.login(key!!, server).use { monster ->
                val text = monster.pull().toJson().toString(2) + "\n"
                if (out == null) print(text) else write(File(out), text)
            }
        } catch (e: Exception) {
            System.err.println("monster-business: " + (e.message ?: e.toString()))
            exitProcess(1)
        }
    }

    /** Readable by the owner only: the file holds customers' data. */
    private fun write(file: File, text: String) {
        val path = file.toPath()
        Files.deleteIfExists(path)
        try {
            Files.createFile(path, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
        } catch (_: UnsupportedOperationException) {
            Files.createFile(path)
        }
        Files.writeString(path, text)
    }

    private fun usage(): Nothing {
        System.err.println("usage: MONSTER_API_KEY=mcm_… java -jar monster-business.jar pull [--out file.json] [--state DIR]")
        System.err.println("       MONSTER_API_KEY=mcm_… MONSTER_BRIDGE_TOKEN=… java -jar monster-business.jar serve [--port 8080] [--host 0.0.0.0] [--state DIR]")
        exitProcess(2)
    }
}
