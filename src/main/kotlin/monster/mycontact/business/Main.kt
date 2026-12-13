package monster.mycontact.business

import monster.mycontact.android.e2e.ListMarks
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions
import kotlin.system.exitProcess

/**
 * The command line:
 *
 *     MONSTER_API_KEY=mcm_… java -jar monster-business.jar pull [--out customers.json] [--state DIR]
 *     MONSTER_API_KEY=mcm_… MONSTER_BRIDGE_TOKEN=… java -jar monster-business.jar serve [--port 8080] [--host 127.0.0.1] [--state DIR]
 *
 * `pull` prints {at, customers, removed, withdrawn} as JSON (the same as the Python package and tools/monster-business in the web
 * repository). `serve` runs the bridge (Bridge, the Docker image); it listens on --host, else $MONSTER_BRIDGE_HOST, else
 * 127.0.0.1 (the Docker image sets 0.0.0.0). MONSTER_URL selects another server (development).
 * The state directory keeps the list's rollback mark, the state for withdrawn values (and the bridge's logs); default $MONSTER_STATE_DIR or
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
                val host = option("--host") ?: System.getenv("MONSTER_BRIDGE_HOST")?.takeIf { it.isNotBlank() } ?: "127.0.0.1"
                Bridge(key!!.trim(), server, token, state).start(host, port)
                System.err.println("monster-business bridge ${MonsterBusiness.VERSION} on $host:$port")
                return
            }
            val out = option("--out")
            MonsterBusiness.login(key!!, server).use { monster ->
                // the removals are confirmed, and the state for withdrawn values saved, only once the result is written
                // out (PROTOCOL.md §7, §8.1)
                val pull = monster.pull(false)
                val text = pull.toJson().toString(2) + "\n"
                if (out == null) {
                    print(text)
                    System.out.flush()
                    if (System.out.checkError()) throw java.io.IOException("the result could not be written")
                } else {
                    write(File(out), text)
                }
                try {
                    monster.confirmRemovals(pull)
                } catch (e: Exception) {
                    System.err.println("monster-business: not confirmed yet, removals and withdrawn values come again with the next pull: " + (e.message ?: e.toString()))
                }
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
        Files.writeString(path, text, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.SYNC)
    }

    private fun usage(): Nothing {
        System.err.println("usage: MONSTER_API_KEY=mcm_… java -jar monster-business.jar pull [--out file.json] [--state DIR]")
        System.err.println("       MONSTER_API_KEY=mcm_… MONSTER_BRIDGE_TOKEN=… java -jar monster-business.jar serve [--port 8080] [--host 127.0.0.1] [--state DIR]")
        exitProcess(2)
    }
}
