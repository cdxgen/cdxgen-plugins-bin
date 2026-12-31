package io.cdxgen.kosi.kir

/**
 * Reads back what [KirWriter] wrote. The pair is the `kir dump` round-trip:
 * dump, re-read, dump again must be byte-identical, so the reader accepts
 * exactly the writer's grammar — no bare-name leniency the writer never
 * exercises, no default values the writer never omits.
 */
object KirReader {

    class KirFormatException(message: String, line: Int) : RuntimeException("line $line: $message")

    fun read(text: String): KirModule {
        val cursor = Cursor(text.lines())
        cursor.expect(KirModule.FORMAT)
        val functions = mutableListOf<KirFunction>()
        while (!cursor.atEnd()) {
            functions.add(readFunction(cursor))
        }
        return KirModule(functions)
    }

    private fun readFunction(cursor: Cursor): KirFunction {
        val canonicalName = cursor.expect("function ").removePrefix("function ").let { unq(it) }
        var jvmDescriptor: String? = null
        var purl = ""
        var file = ""
        var line = 0
        var column = 0
        var enclosing: String? = null
        var visibility = ""
        var modifiers = emptySet<String>()
        var annotations = emptyList<String>()
        var overrides = emptyList<String>()
        var overriddenBy = emptyList<String>()
        var supertypes = emptyList<String>()
        var ownerFlags = emptySet<String>()
        var ownerAnnotations = emptyList<String>()
        var ownerVisibility: String? = null
        var synthetic: String? = null
        var returnType: String? = null
        var initializes: String? = null
        val implicitCalls = mutableListOf<KirImplicitCall>()
        val handedValues = mutableListOf<KirHandedValue>()
        val params = mutableListOf<KirParam>()
        var blocks = mutableListOf<KirBlock>()
        var current: MutableList<KirIns>? = null

        loop@ while (!cursor.atEnd()) {
            val text = cursor.peek()
            when {
                text.startsWith("function ") -> break@loop
                text.startsWith("  jvm ") -> jvmDescriptor = unqn(text.removePrefix("  jvm "))
                text.startsWith("  purl ") -> purl = unq(text.removePrefix("  purl "))
                text.startsWith("  at ") -> {
                    val rest = text.removePrefix("  at ")
                    val (fileToken, after) = quotedToken(rest)
                    file = unq(fileToken)
                    line = after.substringBefore(' ').toInt()
                    column = after.substringAfter(' ').toInt()
                }
                text.startsWith("  enclosing ") -> enclosing = unqn(text.removePrefix("  enclosing "))
                text.startsWith("  visibility ") -> visibility = unq(text.removePrefix("  visibility "))
                text.startsWith("  modifiers ") -> modifiers = splitList(text.removePrefix("  modifiers ")).toSet()
                text.startsWith("  annotations ") -> annotations = splitList(text.removePrefix("  annotations "))
                text.startsWith("  overrides ") -> overrides = splitList(text.removePrefix("  overrides "))
                text.startsWith("  overriddenBy ") -> overriddenBy = splitList(text.removePrefix("  overriddenBy "))
                text.startsWith("  supertypes ") -> supertypes = splitList(text.removePrefix("  supertypes "))
                text.startsWith("  ownerflags ") -> ownerFlags = splitList(text.removePrefix("  ownerflags ")).toSet()
                text.startsWith("  ownerannotations ") ->
                    ownerAnnotations = splitList(text.removePrefix("  ownerannotations "))
                text.startsWith("  ownervisibility ") -> ownerVisibility = unqn(text.removePrefix("  ownervisibility "))
                text.startsWith("  synthetic ") -> synthetic = unqn(text.removePrefix("  synthetic "))
                text.startsWith("  returns ") -> returnType = unqn(text.removePrefix("  returns "))
                text.startsWith("  initializes ") -> initializes = unq(text.removePrefix("  initializes "))
                text.startsWith("  implicit ") -> {
                    val receiverType = text.substringAfter(KirWriter.RECEIVER_TYPE, "").ifEmpty { null }?.let { unq(it) }
                    val call = readIns("%0 = call " + text.removePrefix("  implicit ").substringBefore(KirWriter.RECEIVER_TYPE)) as? KirCall
                        ?: throw KirFormatException("cannot parse implicit call '${text.take(60)}'", cursor.lineNo)
                    implicitCalls.add(KirImplicitCall(call.callee.fqn, call.callee.descriptor, call.callee.kind, call.line, receiverType))
                }
                text.startsWith("  hands ") -> {
                    val (line, isExact, names) = text.removePrefix("  hands ").split(' ', limit = 3)
                    val (type, more) = quotedToken(names)
                    val (seenAs, called) = quotedToken(more)
                    handedValues.add(KirHandedValue(unq(type), isExact.toBoolean(), unqn(seenAs), line.toInt(), unqn(called)))
                }
                text.startsWith("  param ") -> {
                    val rest = text.removePrefix("  param ")
                    params.add(
                        KirParam(
                            register = rest.substringBefore(' '),
                            name = unqn(quotedToken(rest.substringAfter(" name=")).first),
                            type = unqn(quotedToken(rest.substringAfter(" type=")).first),
                            resolvedType = if (" resolved=" in rest) {
                                unqn(quotedToken(rest.substringAfter(" resolved=")).first)
                            } else {
                                null
                            },
                            receiver = rest.substringAfter(" receiver=").substringBefore(' ') == "true",
                            annotations = if (" annotations=" in rest) {
                                splitList(rest.substringAfter(" annotations="))
                            } else {
                                emptyList()
                            },
                        ),
                    )
                }
                text.startsWith("  block ") -> {
                    val header = text.removePrefix("  block ")
                    current = mutableListOf()
                    blocks.add(KirBlock(header.substringBefore(' '), header.endsWith(" entry"), current))
                }
                text.startsWith("    ") -> {
                    val ins = readIns(text.trim())
                        ?: throw KirFormatException("cannot parse instruction '${text.take(60)}'", cursor.lineNo)
                    val sink = current
                        ?: throw KirFormatException("instruction before any block", cursor.lineNo)
                    sink.add(ins)
                }
                else -> throw KirFormatException("unexpected line '${text.take(40)}'", cursor.lineNo)
            }
            cursor.advance()
        }
        return KirFunction(
            canonicalName = canonicalName,
            jvmDescriptor = jvmDescriptor,
            purl = purl,
            file = file,
            line = line,
            column = column,
            params = params,
            returnType = returnType,
            modifiers = modifiers,
            visibility = visibility,
            enclosingClass = enclosing,
            overrides = overrides,
            overriddenBy = overriddenBy,
            annotations = annotations,
            syntheticCause = synthetic,
            body = if (blocks.isEmpty()) null else KirBody(blocks),
            supertypes = supertypes,
            ownerFlags = ownerFlags,
            ownerAnnotations = ownerAnnotations,
            ownerVisibility = ownerVisibility,
            initializes = initializes,
            implicitCalls = implicitCalls,
            handedValues = handedValues,
        )
    }

    /**
     * Keyword-first parse: either the line is `reg = op ...` (the first
     * token is a register) or it starts with an opcode that carries no
     * result prefix (`fieldset %0 %0.count = t1` puts spaces in the LHS).
     */
    private fun readIns(text: String): KirIns? {
        val firstToken = text.substringBefore(' ')
        if (firstToken !in NO_RESULT_OPS && firstToken != "dynamic" && isRegister(firstToken) && text.contains(" = ")) {
            val opRest = text.substringAfter(" = ")
            val op = opRest.substringBefore(' ')
            val rest = opRest.substringAfter(' ', missingDelimiterValue = "")
            return parseWithResult(op, firstToken, rest)
        }
        if (firstToken in NO_RESULT_OPS) {
            return parseNoResult(firstToken, text.substringAfter(' ', missingDelimiterValue = ""))
        }
        // `dynamic` is the one opcode that may appear without a result.
        if (firstToken == "dynamic") {
            // The result-less spelling carries the writer's ` line=N` suffix
            // too; parsing it without splitLine read `(a) line=12` as the
            // argument list, and `kir dump` failed its round-trip on every
            // tree with a statement-position unresolved call (httpbin).
            return parseDynamic(null, text.substringAfter(' ', missingDelimiterValue = ""))
        }
        return null
    }

    private fun parseDynamic(result: String?, text: String): KirDynamicCall {
        val (withImported, line) = splitLine(text)
        val importedStatic = " imported-static=" in withImported
        val importedKey = if (importedStatic) " imported-static=" else " imported="
        val rest = withImported.substringBefore(importedKey)
        val imported = if (importedKey in withImported) {
            withImported.substringAfter("$importedKey(").substringBefore(")").split(',').filter { it.isNotEmpty() }
        } else {
            emptyList()
        }
        val body = rest.substringBefore(" typeargs=")
        val name = unq(body.substringBefore(" recv=").substringBefore(" args="))
        val recv = if (" recv=" in body) body.substringAfter(" recv=").substringBefore(" args=") else null
        val args = if (" args=" in body) {
            body.substringAfter(" args=(").removeSuffix(")").split(',').filter { it.isNotEmpty() }
        } else {
            emptyList()
        }
        val typeArgs = if (" typeargs=" in rest) {
            rest.substringAfter(" typeargs=(").substringBefore(")").split(',').filter { it.isNotEmpty() }
        } else {
            emptyList()
        }
        return KirDynamicCall(result, name, recv, args, line, typeArgs, imported, importedStatic)
    }

    private val NO_RESULT_OPS = setOf("store", "fieldset", "indexset", "branch", "return", "throw", "suspend")

    private fun isRegister(token: String): Boolean =
        token.startsWith("%") || (token.startsWith("t") && token.drop(1).all { it.isDigit() } && token.length > 1) ||
            token.startsWith("v")

    private fun parseNoResult(head: String, rest: String): KirIns? = when (head) {
        "store" -> {
            val target = rest.substringBefore(" = ")
            KirStore(target, rest.substringAfter(" = "))
        }
        "fieldset" -> {
            val receiver = rest.substringBefore(' ')
            val after = rest.substringAfter(' ')
            KirFieldSet(receiver, readPath(after.substringBefore(" = ")), after.substringAfter(" = "))
        }
        "indexset" -> {
            val pair = rest.substringBefore(" = ").split(' ')
            KirIndexSet(pair[0], pair[1], rest.substringAfter(" = "))
        }
        "branch" -> KirBranch(
            rest.substringBefore(' '),
            rest.substringAfter("then=").substringBefore(' '),
            rest.substringAfter("else="),
        )
        "return" -> KirReturn(rest.takeIf { it.isNotEmpty() })
        "throw" -> KirThrow(rest)
        "suspend" -> KirSuspendPoint(rest)
        else -> null
    }

    private fun parseWithResult(head: String, reg: String, rest: String): KirIns? = when (head) {
        "assign" -> KirAssign(reg, rest)
        "load" -> KirLoad(reg, readConst(rest))
        "fieldget" -> KirFieldGet(reg, rest.substringBefore(' '), readPath(rest.substringAfter(' ')))
        "indexget" -> {
            val parts = rest.split(' ')
            KirIndexGet(reg, parts[0], parts[1])
        }
        "call" -> {
            val (rest2, line) = splitLine(rest)
            val fqn = unq(rest2.substringBefore(" kind="))
            val kind = rest2.substringAfter(" kind=").substringBefore(" desc=").let { kindByName(it) }
            val desc = unqn(
                rest2.substringAfter(" desc=").substringBefore(" samctor").substringBefore(" recv=")
                    .substringBefore(" args=").substringBefore(" typeargs="),
            )
            val samCtor = " samctor" in rest2
            val recv = if (" recv=" in rest2) {
                rest2.substringAfter(" recv=").substringBefore(" args=").substringBefore(" typeargs=")
            } else {
                null
            }
            val args = if (" args=" in rest2) {
                rest2.substringAfter(" args=(").substringBefore(")").split(',').filter { it.isNotEmpty() }
            } else {
                emptyList()
            }
            val typeArgs = if (" typeargs=" in rest2) {
                rest2.substringAfter(" typeargs=(").substringBefore(")").split(',').filter { it.isNotEmpty() }
            } else {
                emptyList()
            }
            KirCall(reg, KirCallee(fqn, desc, kind, samCtor), recv, args, line, typeArgs)
        }
        "dynamic" -> parseDynamic(reg, rest)
        "new" -> {
            val (rest2, line) = splitLine(rest)
            val type = unq(rest2.substringBefore(" args="))
            val args = if (" args=" in rest2) {
                rest2.substringAfter(" args=(").removeSuffix(")").split(',').filter { it.isNotEmpty() }
            } else {
                emptyList()
            }
            KirNew(reg, type, args, line)
        }
        "phi" -> {
            val inputs = rest.removePrefix("[").removeSuffix("]")
                .split(' ').filter { it.isNotEmpty() }.associate {
                    it.substringBefore('=') to it.substringAfter('=')
                }
            KirPhi(reg, inputs)
        }
        "concat" -> KirStringConcat(reg, splitQuotedArgs(rest.substringAfter("args=(").removeSuffix(")")))
        "lambda" -> {
            val fn = unq(rest.substringBefore(" args="))
            val captures = if (" args=" in rest) {
                rest.substringAfter(" args=(").removeSuffix(")").split(',').filter { it.isNotEmpty() }
            } else {
                emptyList()
            }
            KirLambda(reg, fn, captures)
        }
        "elvis" -> KirElvis(reg, rest.substringBefore(" fallback="), rest.substringAfter(" fallback="))
        // `safecall` is gone with KirSafeCall: no tier ever emitted
        // one, so no existing dump carries the opcode and there is nothing
        // to read back. An old dump that did would fail as an unknown
        // opcode rather than silently drop an instruction.
        "cast" -> {
            val value = rest.substringBefore(" as ")
            val afterAs = rest.substringAfter(" as ")
            KirCast(reg, value, unq(afterAs.substringBefore(" checked")), checked = afterAs.endsWith(" checked"))
        }
        "typeof" -> KirTypeCheck(reg, rest.substringBefore(" is "), unq(rest.substringAfter(" is ")))
        else -> null
    }

    private fun kindByName(name: String): CallKind =
        CallKind.entries.firstOrNull { it.name.lowercase() == name }
            ?: throw KirFormatException("unknown call kind '$name'", 0)

    /**
     * `... args=(a,b) line=12` -> text without the line token, and the line
     * (0 when absent — the writer omits it for positionless instructions).
     */
    private fun splitLine(text: String): Pair<String, Int> {
        val marker = " line="
        val idx = text.lastIndexOf(marker)
        if (idx < 0) return text to 0
        val line = text.substring(idx + marker.length).toIntOrNull()
            ?: throw KirFormatException("bad line token '${text.substring(idx)}'", 0)
        return text.substring(0, idx) to line
    }

    private fun readConst(text: String): KirConstant = when {
        text == "null" -> KirConstant.Null
        text.startsWith("int ") -> KirConstant.IntConst(text.removePrefix("int ").toLong())
        text.startsWith("float ") -> KirConstant.FloatConst(text.removePrefix("float ").toDouble())
        text.startsWith("bool ") -> KirConstant.Bool(text.removePrefix("bool ") == "true")
        else -> KirConstant.Str(unq(text))
    }

    /** `base.a.b[]` -> AccessPath(base, [Field(a), Field(b), Index]) */
    private fun readPath(text: String): AccessPath {
        val base = text.substringBefore('.')
        val elements = mutableListOf<AccessPath.Element>()
        var rest = text.removePrefix(base)
        while (rest.isNotEmpty()) {
            when {
                rest.startsWith(".*") -> {
                    elements.add(AccessPath.Element.Star)
                    rest = rest.removePrefix(".*")
                }
                rest.startsWith("[]") -> {
                    elements.add(AccessPath.Element.Index)
                    rest = rest.removePrefix("[]")
                }
                rest.startsWith(".") -> {
                    var field = rest.removePrefix(".")
                    var end = field.length
                    for ((offset, c) in field.withIndex()) {
                        if (c == '.' || c == '*' || c == '[') {
                            end = offset
                            break
                        }
                    }
                    field = field.substring(0, end)
                    elements.add(AccessPath.Element.Field(field))
                    rest = rest.removePrefix(".").removePrefix(field)
                }
                else -> throw KirFormatException("bad access path '$text'", 0)
            }
        }
        return AccessPath(base, elements)
    }

    private fun splitList(text: String): List<String> {
        val out = mutableListOf<String>()
        var i = 0
        while (i < text.length) {
            if (text[i] == '"') {
                var j = i + 1
                while (j < text.length && (text[j] != '"' || text[j - 1] == '\\')) j++
                out.add(unq(text.substring(i, j + 1)))
                i = j + 2
            } else {
                var j = i
                while (j < text.length && text[j] != ' ') j++
                out.add(unq(text.substring(i, j)))
                i = j + 1
            }
        }
        return out.filter { it.isNotEmpty() }
    }

    /** The writer's `null` literal for nullable fields. */
    private fun unqn(text: String): String? = if (text == "null") null else unq(text)

    /** A comma list whose items may be JSON-quoted (and then hold commas). */
    private fun splitQuotedArgs(text: String): List<String> {
        val out = mutableListOf<String>()
        var i = 0
        while (i < text.length) {
            if (text[i] == '"') {
                var j = i + 1
                while (j < text.length && !(text[j] == '"' && text[j - 1] != '\\')) j++
                out.add(unq(text.substring(i, j + 1)))
                i = j + 1
            } else {
                val j = text.indexOf(',', i).let { if (it < 0) text.length else it }
                text.substring(i, j).takeIf { it.isNotEmpty() }?.let { out.add(it) }
                i = j
            }
            if (i < text.length && text[i] == ',') i++
        }
        return out
    }

    /** First token of [text]; a JSON-quoted token may span spaces. Returns token + remainder. */
    private fun quotedToken(text: String): Pair<String, String> {
        if (!text.startsWith('"')) {
            return text.substringBefore(' ') to text.substringAfter(' ', missingDelimiterValue = "")
        }
        var i = 1
        while (i < text.length) {
            if (text[i] == '"' && text[i - 1] != '\\') break
            i++
        }
        return text.substring(0, i + 1) to text.substring(i + 2, text.length)
    }

    fun unq(text: String): String {
        if (!text.startsWith('"')) return text
        val body = text.removePrefix("\"").removeSuffix("\"")
        return body
            .replace("\\n", "\n")
            .replace("\\r", "\r")
            .replace("\\t", "\t")
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
    }

    private class Cursor(lines: List<String>) {
        private val numbered = lines.mapIndexed { index, line -> index + 1 to line }.filter { it.second.isNotBlank() }
        private var pos = 0

        val lineNo: Int get() = numbered.getOrNull(pos)?.first ?: 0

        fun atEnd(): Boolean = pos >= numbered.size

        fun peek(): String {
            if (atEnd()) throw KirFormatException("unexpected end of input", lineNo)
            return numbered[pos].second
        }

        fun advance() {
            pos++
        }

        fun expect(prefix: String): String {
            val text = peek()
            if (!text.startsWith(prefix)) {
                throw KirFormatException("expected '$prefix', got '${text.take(40)}'", lineNo)
            }
            advance()
            return text
        }
    }
}
