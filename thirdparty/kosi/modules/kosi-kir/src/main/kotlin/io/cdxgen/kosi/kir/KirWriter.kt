package io.cdxgen.kosi.kir

/**
 * Deterministic text dump of a [KirModule] (`kir dump`). The format is the
 * round-trip contract: `KirReader.read(KirWriter.write(m))` rebuilds an
 * equal module, so dump -> read -> dump is byte-identical — that equality is
 * what makes dumps diffable and goldenable.
 *
 * Layout: one declaration per line, two-space indented, registers unquoted
 * (they cannot contain whitespace by construction), free-form names quoted
 * with JSON escaping. Modules print functions in canonical-name order, and
 * writers never consult a map iteration order that the reader could not
 * reproduce.
 */
object KirWriter {

    /** Before the receiver type of an implicit call, at the end of its line. */
    internal const val RECEIVER_TYPE = " on="

    fun write(module: KirModule): String {
        val sink = java.io.StringWriter()
        write(module, sink)
        return sink.toString()
    }

    /**
     * Streams the module's KIR text into [out], one function at a time; the
     * bytes are the ones [write] returns. The round-trip gate reads the dump
     * back whole, so the CLI keeps that one in memory by design.
     */
    fun write(module: KirModule, out: Appendable) {
        out.appendLine(KirModule.FORMAT)
        for (function in module.functions.sortedBy { it.canonicalName }) {
            writeFunction(out, function)
        }
    }

    private fun writeFunction(out: Appendable, f: KirFunction) {
        out.appendLine("function ${q(f.canonicalName)}")
        out.appendLine("  jvm ${qn(f.jvmDescriptor)}")
        out.appendLine("  purl ${q(f.purl)}")
        out.appendLine("  at ${q(f.file)} ${f.line} ${f.column}")
        out.appendLine("  enclosing ${qn(f.enclosingClass)}")
        out.appendLine("  visibility ${q(f.visibility)}")
        out.appendLine("  modifiers ${f.modifiers.sorted().joinToString(" ") { q(it) }}")
        out.appendLine("  annotations ${f.annotations.sorted().joinToString(" ") { q(it) }}")
        out.appendLine("  overrides ${f.overrides.sorted().joinToString(" ") { q(it) }}")
        out.appendLine("  overriddenBy ${f.overriddenBy.sorted().joinToString(" ") { q(it) }}")
        out.appendLine("  supertypes ${f.supertypes.sorted().joinToString(" ") { q(it) }}")
        out.appendLine("  ownerflags ${f.ownerFlags.sorted().joinToString(" ") { q(it) }}")
        out.appendLine("  ownerannotations ${f.ownerAnnotations.sorted().joinToString(" ") { q(it) }}")
        out.appendLine("  ownervisibility ${qn(f.ownerVisibility)}")
        out.appendLine("  synthetic ${qn(f.syntheticCause)}")
        out.appendLine("  returns ${qn(f.returnType)}")
        // Emitted only when present, like the optional parts of a call.
        f.initializes?.let { out.appendLine("  initializes ${q(it)}") }
        for (call in f.implicitCalls) {
            out.appendLine("  implicit ${writeCall(KirCallee(call.fqn, call.descriptor, call.kind), null, emptyList())}${lineSuffix(call.line)}" +
                call.receiverType?.let { RECEIVER_TYPE + q(it) }.orEmpty())
        }
        for (value in f.handedValues) {
            out.appendLine("  hands ${value.line} ${value.isExact} ${q(value.type)} ${qn(value.seenAs)} ${qn(value.called)}")
        }
        for (p in f.params) {
            out.appendLine(
                "  param ${p.register} name=${qn(p.name)} type=${qn(p.type)} resolved=${qn(p.resolvedType)} receiver=${p.receiver}" +
                    if (p.annotations.isEmpty()) {
                        ""
                    } else {
                        " annotations=" + p.annotations.sorted().joinToString(" ") { q(it) }
                    },
            )
        }
        val body = f.body ?: return
        for ((index, block) in body.blocks.withIndex()) {
            out.appendLine("  block ${block.id}${if (index == 0) " entry" else ""}")
            for (ins in block.instructions) {
                out.appendLine("    ${writeIns(ins)}")
            }
        }
    }

    private fun writeIns(ins: KirIns): String = when (ins) {
        is KirAssign -> "${ins.result} = assign ${ins.source}"
        is KirLoad -> "${ins.result} = load ${writeConst(ins.constant)}"
        is KirStore -> "store ${ins.target} = ${ins.value}"
        is KirFieldGet -> "${ins.result} = fieldget ${ins.receiver} ${writePath(ins.path)}"
        is KirFieldSet -> "fieldset ${ins.receiver} ${writePath(ins.path)} = ${ins.value}"
        is KirIndexGet -> "${ins.result} = indexget ${ins.receiver} ${ins.index}"
        is KirIndexSet -> "indexset ${ins.receiver} ${ins.index} = ${ins.value}"
        is KirCall ->
            lhs(ins.result) + "call " + writeCall(ins.callee, ins.receiver, ins.args) +
                writeTypeArgs(ins.typeArguments) + lineSuffix(ins.line)
        is KirDynamicCall ->
            lhs(ins.result) + "dynamic " + q(ins.name) + writeRecvArgs(ins.receiver, ins.args) +
                writeTypeArgs(ins.typeArguments) + writeImported(ins.importedCallees, ins.importedStatic) + lineSuffix(ins.line)
        is KirNew -> "${ins.result} = new ${qn(ins.type)}${writeArgs(ins.args)}${lineSuffix(ins.line)}"
        is KirPhi ->
            "${ins.result} = phi [" + ins.inputs.entries.sortedBy { it.key }.joinToString(" ") { "${it.key}=${it.value}" } + "]"
        is KirBranch -> "branch ${ins.condition} then=${ins.thenBlock} else=${ins.elseBlock}"
        is KirReturn -> ins.value?.let { "return $it" } ?: "return"
        is KirThrow -> "throw ${ins.exception}"
        is KirSuspendPoint -> "suspend ${ins.result}"
        // A concat part is a register OR literal template text, and literal
        // text can hold the list's own separator (`"data:...;base64,$b"`):
        // literal parts are always quoted so the list reads back.
        is KirStringConcat -> "${ins.result} = concat args=(" + ins.parts.joinToString(",") { part ->
            if (isRegisterToken(part)) part else forceQuote(part)
        } + ")"
        is KirLambda -> "${ins.result} = lambda ${q(ins.function)}${writeArgs(ins.captures)}"
        is KirElvis -> "${ins.result} = elvis ${ins.value} fallback=${ins.fallback}"
        is KirCast ->
            "${ins.result} = cast ${ins.value} as ${qn(ins.type)}${if (ins.checked) " checked" else ""}"
        is KirTypeCheck -> "${ins.result} = typeof ${ins.value} is ${qn(ins.type)}"
    }

    private fun lhs(result: String?): String = result?.let { "$it = " } ?: ""

    /** Call-site lines ride the three edge-producing instructions; 0 is omitted. */
    private fun lineSuffix(line: Int): String = if (line == 0) "" else " line=$line"

    private fun writeCall(callee: KirCallee, receiver: String?, args: List<String>): String =
        "${q(callee.fqn)} kind=${callee.kind.name.lowercase()} desc=${qn(callee.descriptor)}" +
            // Emitted only when true, so every call without one is unchanged.
            (if (callee.samConstructor) " samctor" else "") +
            writeRecvArgs(receiver, args)

    private fun writeRecvArgs(receiver: String?, args: List<String>): String =
        (receiver?.let { " recv=$it" } ?: "") + writeArgs(args)

    private fun writeArgs(args: List<String>): String =
        if (args.isEmpty()) "" else " args=(" + args.joinToString(",") + ")"

    /** Emitted only when present, so every call without one is unchanged. */
    private fun writeTypeArgs(typeArguments: List<String>): String =
        if (typeArguments.isEmpty()) "" else " typeargs=(" + typeArguments.joinToString(",") + ")"

    private fun writeImported(callees: List<String>, static: Boolean): String =
        if (callees.isEmpty()) "" else (if (static) " imported-static=(" else " imported=(") + callees.joinToString(",") + ")"

    private fun writePath(path: AccessPath): String =
        path.base + path.elements.joinToString("") { element ->
            when (element) {
                is AccessPath.Element.Field -> ".${element.name}"
                is AccessPath.Element.Index -> "[]"
                is AccessPath.Element.Star -> ".*"
            }
        }

    private fun writeConst(constant: KirConstant): String = when (constant) {
        is KirConstant.Str -> q(constant.value)
        is KirConstant.IntConst -> "int ${constant.value}"
        is KirConstant.FloatConst -> "float ${constant.value}"
        is KirConstant.Bool -> "bool ${constant.value}"
        is KirConstant.Null -> "null"
    }

    /** Nullable fields print the literal `null`; q("") prints the empty quotes. */
    fun qn(text: String?): String = text?.let { q(it) } ?: "null"

    /** JSON-style quoting for any free-form name. */
    /** The register spelling the reader recognises (`%n`, `tN`, `v...`). */
    fun isRegisterToken(token: String): Boolean =
        token.startsWith("%") || (token.startsWith("t") && token.length > 1 && token.drop(1).all { it.isDigit() }) ||
            token.startsWith("v")

    private fun forceQuote(text: String): String {
        val escaped = text
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\n", "\\n")
            .replace("\r", "\\r")
            .replace("\t", "\\t")
        return "\"$escaped\""
    }

    fun q(text: String?): String {
        if (text != null && text.isNotEmpty() && !text.any { it.isWhitespace() || it == '"' || it == '#' }) {
            return text
        }
        val escaped = text.orEmpty()
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\n", "\\n")
            .replace("\r", "\\r")
            .replace("\t", "\\t")
        return "\"$escaped\""
    }
}
