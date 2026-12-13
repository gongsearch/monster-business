package monster.mycontact.business

import monster.mycontact.android.e2e.ListMarks
import org.json.JSONException
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.nio.file.NoSuchFileException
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
        privateDirectory(directory)
    }

    /**
     * The marks; empty only if the file does not exist yet. An unreadable or damaged file fails (closed): taking it as
     * empty would switch the rollback protection off and drop the other accounts' marks with the next write.
     */
    private fun read(): JSONObject {
        val text = try {
            Files.readString(file.toPath())
        } catch (_: NoSuchFileException) {
            return JSONObject()
        } catch (e: IOException) {
            throw IllegalStateException("The rollback marks in $file cannot be read: ${e.message}", e)
        }
        return try {
            JSONObject(text)
        } catch (e: JSONException) {
            throw IllegalStateException("The rollback marks in $file are damaged; fix or remove the file to start anew (the protection begins again).", e)
        }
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
        /** Creates the directory (and missing parents) readable by the owner only (700); an existing one is left as is. */
        @JvmStatic
        fun privateDirectory(directory: File) {
            if (directory.isDirectory) return
            try {
                Files.createDirectories(directory.toPath(), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
            } catch (_: UnsupportedOperationException) {
                Files.createDirectories(directory.toPath())
            }
        }

        /** $MONSTER_STATE_DIR, else $XDG_STATE_HOME/monster-business, else ~/.local/state/monster-business. */
        @JvmStatic
        fun defaultDirectory(): File {
            System.getenv("MONSTER_STATE_DIR")?.takeIf { it.isNotBlank() }?.let { return File(it) }
            val base = System.getenv("XDG_STATE_HOME")?.takeIf { it.isNotBlank() } ?: (System.getProperty("user.home") + "/.local/state")
            return File(base, "monster-business")
        }
    }
}
