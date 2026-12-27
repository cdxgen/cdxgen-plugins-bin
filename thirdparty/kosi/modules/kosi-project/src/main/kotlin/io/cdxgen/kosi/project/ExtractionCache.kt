package io.cdxgen.kosi.project

import java.io.IOException
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions
import java.security.MessageDigest

/**
 * Where kosi keeps the class files it extracts (`classes.jar` of an AAR, the
 * modules of a JDK image) so that later runs find them.
 *
 * It is one directory per user below [temp], which on many systems every
 * user can write. A jar found there decides what the analysis sees, so the
 * directory is used only when it is a real directory, belongs to the user
 * running kosi and nobody else may write to it. Otherwise the run extracts
 * into a new private directory, which is removed when kosi exits.
 */
class ExtractionCache(private val temp: Path) {

    private val root: Path? by lazy {
        try {
            open()
        } catch (_: IOException) {
            null
        }
    }

    /** The directory for one [kind] of extracted file, or null when nothing can be written. */
    fun directory(kind: String): Path? {
        val dir = root?.resolve(kind) ?: return null
        return try {
            Files.createDirectories(dir)
        } catch (_: IOException) {
            null
        }
    }

    private fun open(): Path {
        // Made by this process, so its owner is the user the directory below
        // has to belong to, whatever name or id that user has.
        val own = Files.createTempDirectory(temp, "kosi-")
        val shared = temp.resolve("kosi-" + userName())
        val usable = try {
            create(shared)
            isPrivate(shared, own)
        } catch (_: IOException) {
            false
        }
        if (usable) {
            Files.deleteIfExists(own)
            return shared
        }
        Runtime.getRuntime().addShutdownHook(Thread { own.toFile().deleteRecursively() })
        return own
    }

    private fun create(dir: Path) {
        try {
            if (hasPermissions(temp)) {
                Files.createDirectory(dir, PosixFilePermissions.asFileAttribute(OWNER_ONLY))
            } else {
                Files.createDirectory(dir)
            }
        } catch (_: FileAlreadyExistsException) {
            // [isPrivate] decides about what is there.
        }
    }

    private fun isPrivate(dir: Path, own: Path): Boolean {
        if (!Files.isDirectory(dir, NOFOLLOW_LINKS)) return false
        if (Files.getOwner(dir, NOFOLLOW_LINKS) != Files.getOwner(own, NOFOLLOW_LINKS)) return false
        return !hasPermissions(dir) ||
            Files.getPosixFilePermissions(dir, NOFOLLOW_LINKS).none { it in WRITE_BY_OTHERS }
    }

    private fun hasPermissions(path: Path): Boolean =
        Files.getFileStore(path).supportsFileAttributeView(PosixFileAttributeView::class.java)

    private fun userName(): String =
        System.getProperty("user.name").orEmpty()
            .map { if (it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it in "._-") it else '_' }
            .joinToString("").ifEmpty { "user" }

    companion object {
        private val OWNER_ONLY = PosixFilePermissions.fromString("rwx------")
        private val WRITE_BY_OTHERS = setOf(PosixFilePermission.GROUP_WRITE, PosixFilePermission.OTHERS_WRITE)

        /** The one below `java.io.tmpdir`. */
        val SYSTEM: ExtractionCache by lazy { ExtractionCache(Path.of(System.getProperty("java.io.tmpdir"))) }

        /**
         * Names what was extracted from [file]: a file that changed on disk
         * gets another name and is extracted again.
         */
        fun stamp(file: Path): String {
            val path = file.toAbsolutePath().normalize()
            val identity = "$path|${Files.size(path)}|${Files.getLastModifiedTime(path).toMillis()}"
            return MessageDigest.getInstance("SHA-256").digest(identity.toByteArray())
                .joinToString("") { "%02x".format(it) }.substring(0, 24)
        }

        /**
         * Writes [target] through a temporary file beside it and moves that
         * into place, so a name that exists is always a complete file.
         */
        fun publish(target: Path, write: (Path) -> Unit) {
            Files.createDirectories(target.parent)
            val temp = Files.createTempFile(target.parent, "partial-", ".tmp")
            try {
                write(temp)
                try {
                    Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE)
                } catch (_: AtomicMoveNotSupportedException) {
                    Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING)
                }
            } finally {
                Files.deleteIfExists(temp)
            }
        }
    }
}
