package io.cdxgen.kosi.front

import com.intellij.openapi.vfs.StandardFileSystems
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.openapi.vfs.VirtualFileManager
import com.intellij.psi.ClassFileViewProvider
import com.intellij.psi.PsiClass
import com.intellij.psi.PsiElementFinder
import com.intellij.psi.PsiJavaFile
import com.intellij.psi.PsiManager
import com.intellij.psi.impl.compiled.ClsFileImpl
import com.intellij.psi.impl.java.stubs.PsiJavaFileStub
import com.intellij.psi.search.GlobalSearchScope
import com.intellij.psi.stubs.PsiFileStubImpl
import java.nio.file.Path

/**
 * Finds the classes of Kotlin libraries for Java code. The platform reads a
 * class file that Kotlin compiled as Kotlin source, which has no Java class,
 * so `new OkHttpClient()` in a Java file would name nothing. The class file
 * itself has everything Java sees of it.
 */
internal class KotlinLibraryClasses(private val manager: PsiManager, jars: List<Path>) : PsiElementFinder() {

    private val roots: List<VirtualFile> by lazy {
        val files = VirtualFileManager.getInstance().getFileSystem(StandardFileSystems.JAR_PROTOCOL)
        jars.mapNotNull { files.findFileByPath("$it!/") }
    }
    private val packages = HashMap<String, List<VirtualFile>>()
    private val classes = HashMap<String, PsiClass?>()

    @Synchronized
    override fun findClass(qualifiedName: String, scope: GlobalSearchScope): PsiClass? {
        val names = qualifiedName.split('.')
        // The outermost class has a file named after it, and the others are inside.
        for (at in names.indices) {
            val outer = topLevel(names.take(at).joinToString("/"), names[at]) ?: continue
            return names.drop(at + 1).fold(outer as PsiClass?) { klass, name -> klass?.innerClasses?.firstOrNull { it.name == name } }
        }
        return null
    }

    override fun findClasses(qualifiedName: String, scope: GlobalSearchScope): Array<PsiClass> =
        findClass(qualifiedName, scope)?.let { arrayOf(it) } ?: PsiClass.EMPTY_ARRAY

    private fun topLevel(packagePath: String, name: String): PsiClass? {
        if (name.isEmpty()) return null
        return classes.getOrPut("$packagePath/$name") {
            val directories = packages.getOrPut(packagePath) { roots.mapNotNull { if (packagePath.isEmpty()) it else it.findFileByRelativePath(packagePath) } }
            directories.firstNotNullOfOrNull { it.findChild("$name.class") }?.let { read(it) }
        }
    }

    private fun read(file: VirtualFile): PsiClass? = try {
        (ClsFileImpl.buildFileStub(file, file.contentsToByteArray()) as? PsiJavaFileStub)?.let { JavaView(ClassFileViewProvider(manager, file), it) }
            ?.classes?.singleOrNull()?.takeIf { it.hasAnnotation("kotlin.Metadata") }
    } catch (_: Exception) {
        null
    }

    /** A class file with the Java declarations in it, whatever the platform reads such a file as. */
    private class JavaView(provider: ClassFileViewProvider, private val declarations: PsiJavaFileStub) : ClsFileImpl(provider) {
        init {
            @Suppress("UNCHECKED_CAST")
            (declarations as PsiFileStubImpl<PsiJavaFile>).psi = this
        }

        override fun getStub() = declarations
    }
}
