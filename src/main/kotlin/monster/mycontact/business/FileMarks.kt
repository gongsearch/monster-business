package monster.mycontact.business

import monster.mycontact.android.e2e.ListMarks
import org.json.JSONObject
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions

/**
 * Keeps the list's rollback mark (PROTOCOL.md §5.1) in a small JSON file (mode 600), so that a command run now and then
 * still notices an older list. The same file as the Python package's FileMarks: list-marks.json in the directory.
 */
class FileMarks(directory: File) : ListMarks.Store {
    private val file = File(directory, "list-marks.json")

    init {
        directory.mkdirs()
    }

    private fun read(): JSONObject = try {
        JSONObject(file.readText())
    } catch (_: Exception) {
        JSONObject()
    }

    @Synchronized
    override fun get(name: String): Long? = read().opt(name).let { (it as? Number)?.toLong() }

    @Synchronized
    override fun put(name: String, value: Long) {
        write(read().put(name, value))
    }

    @Synchronized
    override fun remove(name: String) {
        write(read().also { it.remove(name) })
    }

    private fun write(data: JSONObject) {
        val tmp = File(file.parentFile, ".list-marks." + System.nanoTime())
        try {
            Files.createFile(tmp.toPath(), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
        } catch (_: UnsupportedOperationException) {
            tmp.createNewFile()
        }
        tmp.writeText(data.toString())
        Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
    }

    companion object {
        /** $MONSTER_STATE_DIR, else $XDG_STATE_HOME/monster-business, else ~/.local/state/monster-business. */
        @JvmStatic
        fun defaultDirectory(): File {
            System.getenv("MONSTER_STATE_DIR")?.takeIf { it.isNotBlank() }?.let { return File(it) }
            val base = System.getenv("XDG_STATE_HOME")?.takeIf { it.isNotBlank() } ?: (System.getProperty("user.home") + "/.local/state")
            return File(base, "monster-business")
        }
    }
}
