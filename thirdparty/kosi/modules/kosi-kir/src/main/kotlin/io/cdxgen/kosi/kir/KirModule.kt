package io.cdxgen.kosi.kir

/**
 * One lowered function: signature facts the call graph and taint engine
 * need (02-ARCHITECTURE.md §4), plus the CFG body. `syntheticCause` marks
 * members the lowering synthesized rather than read from source (`copy` and
 * `componentN` of a data class, accessor bodies of delegated properties) so
 * synthetic evidence stays attributable.
 *
 * added the facts dispatch resolution needs, all resolved through the
 * compiler's own symbols at lowering time and compiler-free from here on:
 * `supertypes` are the enclosing class's direct supertype FQNs, `ownerFlags`
 * its kind/modality facts (`sealed`, `interface`, `enum`, `object`,
 * `companion`, `final`, `open`, `abstract`, `fun-interface`) — the sealed
 * narrowing and the exactness rules both read these. A function whose symbol
 * facts could not be computed carries empty facts; the graph then treats it
 * as open (never as exact), because missing evidence must narrow dispatch
 * toward MORE candidates, never fewer.
 */
data class KirFunction(
    val canonicalName: String,
    val jvmDescriptor: String?,
    val purl: String,
    val file: String,
    val line: Int,
    val column: Int,
    val params: List<KirParam>,
    val returnType: String?,
    val modifiers: Set<String>,
    val visibility: String,
    val enclosingClass: String?,
    val overrides: List<String>,
    val overriddenBy: List<String>,
    val annotations: List<String>,
    val syntheticCause: String? = null,
    val body: KirBody?,
    val supertypes: List<String> = emptyList(),
    val ownerFlags: Set<String> = emptySet(),

    /** RESOLVED annotation FQNs of the enclosing class (`@RestController` on
     *  the class makes every handler method inside it a framework root). */
    val ownerAnnotations: List<String> = emptyList(),

    /**
     * Declared visibility of the enclosing class: a public member of an
     * internal class is not public API, and `--roots exported` reads this.
     */
    val ownerVisibility: String? = null,

    /**
     * The class whose initialization runs this function: the class a property
     * initializer, an `init` block or a primary constructor belongs to, for an
     * instance of a class as for an object. For a file's top-level properties
     * it is the JVM class of the file (`demo.MainKt`), and for the static
     * initializers of a Java class and the entries of an enum the class name
     * with `.<clinit>` after it. Null for a function that is called by name.
     */
    val initializes: String? = null,
    /** What running this function also runs without a call instruction in its body. */
    val implicitCalls: List<KirImplicitCall> = emptyList(),
    /** The objects the function gives to library code. */
    val handedValues: List<KirHandedValue> = emptyList(),
) {
    /**
     * The full name of the enclosing class, with the package that
     * [enclosingClass] leaves out: two packages can each have a class of one name.
     */
    val ownerClass: String? = enclosingClass?.let { chain ->
        val owner = canonicalName.substringBeforeLast('.')
        val start = ".$canonicalName".lastIndexOf(".$chain.")
        when {
            owner == chain || owner.endsWith(".$chain") -> owner
            start < 0 -> chain
            else -> canonicalName.take(start + chain.length)
        }
    }
}

/**
 * An object that a function gives to a library: as an argument, as the
 * receiver of a library function, as the value of a library property, or as
 * the result of a function that a library calls. The library may call the
 * members that the class of the object has for the types of the library. The
 * call graph reads these. The data flow does not.
 */
data class KirHandedValue(
    /** The class or interface the source knows the object by. */
    val type: String,
    /** True when the object is an instance of [type] itself and of no class that extends it. */
    val isExact: Boolean,
    /**
     * The library type the library knows the object by. Null for a parameter
     * of any type, when [type] is a class of the project.
     */
    val seenAs: String?,
    val line: Int = KIR_NO_LINE,
    /**
     * The name of the library function that is called on the object. A class
     * with a function of its own for it runs that one, and no library code
     * gets the object. Null for an argument or a result.
     */
    val called: String? = null,
)

/**
 * A call the source implies and does not write as one: the accessor behind a
 * property read or write, or the initialization ([KirFunction.initializes])
 * of the object, file or class a name belongs to. The latter has the kind
 * [CallKind.CONSTRUCTOR] and names the class in [fqn]; it may name one that
 * has nothing to initialize. The call graph reads these calls. The data flow
 * does not, because the reads and writes are instructions of the body already.
 */
data class KirImplicitCall(
    val fqn: String,
    val descriptor: String?,
    val kind: CallKind,
    val line: Int = KIR_NO_LINE,
    /**
     * For a function every class inherits, such as `kotlin.Any.toString`: the
     * class of the value it is called on. The call then means that function
     * of the class and of those that extend it. For an initialization: the
     * same name again when a lambda or a function reference becomes an
     * instance of this interface.
     */
    val receiverType: String? = null,
)

/**
 * Source line of the construct, 1-based; 0 when the lowering has none. Carried
 * by the three instructions that become call-graph edges so edge evidence
 * names a line (03-SCHEMA.md edge.line).
 */
const val KIR_NO_LINE: Int = 0

data class KirParam(
    /** `%<n>`, in declaration order; the dispatch/extension receiver is first when present. */
    val register: String,
    val name: String?,
    /** The type reference's SOURCE TEXT (may be a short name, may carry generics). */
    val type: String?,
    val receiver: Boolean,
    /**
     * The parameter's RESOLVED class-type FQN, the same notation
     * [supertypes][KirFunction.supertypes] uses; null when the type did not
     * resolve to a class (primitive, type parameter, unresolved). Where
     * [type] is what the source SAYS, this is what the compiler decided it
     * IS — the DI binding reader needs the second (a `@Binds fun x(impl:
     * JdbcStore): AuditStore` written with imports is a workspace-class
     * fact only when resolved).
     */
    val resolvedType: String? = null,
    /**
     * Fully-qualified annotations ON THE PARAMETER, sorted. Framework
     * semantics live here: `@RequestParam`, `@PathVariable`, `@RequestBody`,
     * `@QueryParam` say WHICH parameters of a handler carry attacker input
     * and which are injected dependencies. Without them the taint engine
     * could only seed EVERY parameter of an endpoint handler, which taints
     * the injected repository beside the query string.
     */
    val annotations: List<String> = emptyList(),
)

/**
 * A CFG body: an ordered list of basic blocks. The first block is the
 * entry; a block without a terminating instruction falls through to the
 * NEXT block in list order, which is why order is part of the CFG.
 */
data class KirBody(val blocks: List<KirBlock>)

data class KirBlock(
    val id: String,
    val entry: Boolean,
    val instructions: List<KirIns>,
)

/** A whole lowered module: functions in canonical-name order. */
data class KirModule(val functions: List<KirFunction>) {

    /**
     * The module without the functions for computed default values
     * ([DEFAULT_VALUE]) whose code is also in the body of the function that has
     * them. Only the call graph needs both, because a call of an override runs
     * the value and not that body. Any other reader would see the code twice.
     */
    fun withoutRepeatedDefaults(): KirModule {
        val withBody = functions.filter { it.body != null }.mapTo(HashSet()) { it.canonicalName to it.jvmDescriptor }
        val repeated = functions.filter { DEFAULT_VALUE in it.canonicalName && (it.canonicalName.substringBefore(DEFAULT_VALUE) to it.jvmDescriptor) in withBody }
            .mapTo(HashSet()) { it.canonicalName }
        return KirModule(functions.filter { it.canonicalName.substringBefore("\$lambda") !in repeated })
    }

    companion object {
        /** Between the name of a function and that of the parameter in the name of the function for a computed default value. */
        const val DEFAULT_VALUE = "\$default\$"

        /**
         * `kir 2` adds the dispatch facts ([KirFunction.supertypes],
         * [KirFunction.ownerFlags]) and call-site lines. The reader accepts
         * exactly its own format version; dumps do not survive format bumps.
         */
        const val FORMAT = "kir 2"
    }
}
