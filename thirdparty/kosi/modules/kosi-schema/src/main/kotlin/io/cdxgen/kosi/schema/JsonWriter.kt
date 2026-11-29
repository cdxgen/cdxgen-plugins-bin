package io.cdxgen.kosi.schema

import java.io.Writer
import java.math.BigDecimal
import java.math.RoundingMode

/**
 * Hand-rolled streaming JSON writer. No kotlinx.serialization, no reflection.
 *
 * Determinism contract (the reason this class exists):
 *  - object members are emitted sorted by key (byte-wise, locale-independent);
 *  - array order is the order the caller emits, which every producer keeps
 *    sorted by the canonical ordering of its collection;
 *  - doubles are rounded to 6 decimal places, trailing zeros stripped, always
 *    with a dot decimal separator;
 *  - the output is minified unless [pretty] is set, which uses a two-space
 *    indent.
 *
 * Emitters write each object's members in that sorted order, and a member
 * that arrives out of order throws [IllegalArgumentException] in both modes
 * below, so an emitter's unit tests on a buffered writer catch the same
 * mistake a streaming writer would hit at run time.
 *
 * A writer built with a [sink] streams: each value is written through as soon
 * as it is complete, so the document is never held in memory and the peak
 * stays at the largest single element. A writer built without a sink buffers
 * the document, and [render] hands it back whole; tests and the few outputs
 * that exist to be read back in memory do that.
 *
 * Duplicate keys are a programmer error and throw. Pretty output is byte for
 * byte what [prettify] produces for the same minified document.
 *
 * Convention for `writeJson(w, key)` emitters: a type renders itself with
 * `beginObject(key)` / `endObject()`, so a caller nests it under a report key
 * by passing the key, or inside an array by leaving the key null.
 */
class JsonWriter(private val pretty: Boolean = false, private val sink: Writer? = null) {

    private sealed interface Node {
        fun render(): String
    }

    private class ObjectNode : Node {
        /** Buffered: the rendered members, in the sorted order they arrived. */
        val members = LinkedHashMap<String, String>()

        /** The last key that arrived, for the sorted-order check. */
        var lastKey: String? = null

        /** Streaming: whether any member has been emitted. */
        var wrote = false

        override fun render(): String {
            if (members.isEmpty()) return "{}"
            val out = StringBuilder("{")
            var first = true
            for ((key, value) in members) {
                if (!first) out.append(',')
                first = false
                appendQuoted(out, key).append(':').append(value)
            }
            return out.append('}').toString()
        }
    }

    private class ArrayNode : Node {
        val items = mutableListOf<String>()

        /** Streaming: whether any item has been emitted. */
        var wrote = false

        override fun render(): String =
            if (items.isEmpty()) "[]" else items.joinToString(prefix = "[", postfix = "]", separator = ",")
    }

    private class Frame(val key: String?, val node: Node)

    private val stack = ArrayDeque<Frame>()

    /** Streaming: how many containers are open; their brackets sit one shallower. */
    private var depth = 0

    fun beginObject(key: String? = null) {
        checkTopLevel()
        if (streaming) {
            memberPrefix(key)
            emit("{")
            stack.addLast(Frame(key, ObjectNode()))
            depth++
        } else {
            stack.addLast(Frame(key, ObjectNode()))
        }
    }

    fun endObject() {
        if (streaming) {
            val frame = popFrame<ObjectNode>()
            depth--
            val node = frame.node as ObjectNode
            if (node.wrote) newlineIndent(depth)
            emit("}")
        } else {
            val frame = popFrame<ObjectNode>()
            commit(frame.key, frame.node.render())
        }
    }

    fun beginArray(key: String? = null) {
        checkTopLevel()
        if (streaming) {
            memberPrefix(key)
            emit("[")
            stack.addLast(Frame(key, ArrayNode()))
            depth++
        } else {
            stack.addLast(Frame(key, ArrayNode()))
        }
    }

    fun endArray() {
        if (streaming) {
            val frame = popFrame<ArrayNode>()
            depth--
            val node = frame.node as ArrayNode
            if (node.wrote) newlineIndent(depth)
            emit("]")
        } else {
            val frame = popFrame<ArrayNode>()
            commit(frame.key, frame.node.render())
        }
    }

    fun str(key: String, value: String?) = commit(key, if (value == null) "null" else renderString(value))

    fun str(value: String) = commit(null, renderString(value))

    fun num(key: String, value: Long) = commit(key, value.toString())

    fun num(key: String, value: Int) = commit(key, value.toLong().toString())

    fun num(value: Long) = commit(null, value.toString())

    fun dbl(key: String, value: Double) = commit(key, formatDouble(value))

    fun dbl(value: Double) = commit(null, formatDouble(value))

    fun bool(key: String, value: Boolean) = commit(key, if (value) "true" else "false")

    fun bool(value: Boolean) = commit(null, if (value) "true" else "false")

    fun nul(key: String) = commit(key, "null")

    /** Renders the finished document. Exactly one top-level value is expected. */
    fun render(): String {
        check(sink == null) { "a streaming writer has no in-memory document; finish with finish()" }
        check(stack.isEmpty()) { "unbalanced writer: ${stack.size} frame(s) still open" }
        check(root != null) { "nothing written" }
        return if (pretty) prettify(root!!) else root!!
    }

    /**
     * Flushes the destination of a streaming writer. Call once the document
     * is complete; everything buffered on the way reaches its consumer here.
     */
    fun finish() {
        check(sink != null) { "finish() belongs to a streaming writer; buffered writers call render()" }
        check(stack.isEmpty()) { "unbalanced writer: ${stack.size} frame(s) still open" }
        check(root != null) { "nothing written" }
        sink.flush()
    }

    // ---- internals -------------------------------------------------------

    private var root: String? = null

    private val streaming: Boolean
        get() = sink != null

    private fun checkTopLevel() {
        check(stack.isNotEmpty() || root == null) { "more than one top-level value" }
    }

    /**
     * The prefix a member of the enclosing object or the next item of the
     * enclosing array begins with: the comma, the pretty newline and indent,
     * and for a member the key and its colon. A container member runs this
     * when it begins, a scalar member when it is committed.
     */
    private fun memberPrefix(key: String?) {
        val frame = stack.lastOrNull()
        if (frame == null) {
            check(root == null) { "more than one top-level value" }
            root = ""
            return
        }
        when (val node = frame.node) {
            is ObjectNode -> {
                val name = checkMemberKey(node, key)
                if (node.wrote) emit(",")
                if (pretty) newlineIndent(depth)
                emit(renderString(name))
                emit(if (pretty) ": " else ":")
                node.wrote = true
            }
            is ArrayNode -> {
                check(key == null) { "array items must not carry a key" }
                if (node.wrote) emit(",")
                if (pretty) newlineIndent(depth)
                node.wrote = true
            }
        }
    }

    private fun commit(key: String?, rendered: String) {
        if (streaming) {
            memberPrefix(key)
            emit(rendered)
            return
        }
        val frame = stack.lastOrNull()
        if (frame == null) {
            check(root == null) { "more than one top-level value" }
            root = rendered
            return
        }
        when (val node = frame.node) {
            is ObjectNode -> {
                node.members[checkMemberKey(node, key)] = rendered
            }
            is ArrayNode -> {
                check(key == null) { "array items must not carry a key" }
                node.items.add(rendered)
            }
        }
    }

    /**
     * Admits [key] as the next member of [node]: it must be present, new, and
     * sort after the member before it. A buffered writer checks when the
     * member is committed and a streaming writer when it begins, which is the
     * same sequence, because a container member is the only open frame of its
     * parent from its begin to its end.
     */
    private fun checkMemberKey(node: ObjectNode, key: String?): String {
        val name = checkNotNull(key) { "object member without key" }
        val last = node.lastKey
        require(last != name) { "duplicate key: $name" }
        require(last == null || last < name) {
            "object keys must arrive in sorted order: \"$last\" then \"$name\""
        }
        node.lastKey = name
        return name
    }

    private fun emit(text: String) {
        val s = sink ?: return
        s.write(text)
    }

    private fun newlineIndent(until: Int) {
        if (!pretty) return
        val s = sink ?: return
        s.write("\n")
        repeat(until) { s.write("  ") }
    }

    private inline fun <reified T : Node> popFrame(): Frame {
        val frame = stack.removeLast()
        check(frame.node is T) {
            "unbalanced begin/end: closing ${T::class.simpleName} over ${frame.node::class.simpleName}"
        }
        return frame
    }

    companion object {
        /** Deterministic double rendering: 6 dp, HALF_UP, trailing zeros stripped. */
        fun formatDouble(value: Double): String {
            require(value.isFinite()) { "non-finite double is not representable in JSON" }
            return BigDecimal(value)
                .setScale(6, RoundingMode.HALF_UP)
                .stripTrailingZeros()
                .toPlainString()
        }

        fun renderString(s: String): String = appendQuoted(StringBuilder(), s).toString()

        fun appendQuoted(sb: StringBuilder, s: String): StringBuilder {
            sb.append('"')
            for (c in s) {
                when {
                    c == '"' -> sb.append("\\\"")
                    c == '\\' -> sb.append("\\\\")
                    c == '\n' -> sb.append("\\n")
                    c == '\r' -> sb.append("\\r")
                    c == '\t' -> sb.append("\\t")
                    c == '\b' -> sb.append("\\b")
                    c.code == 12 -> sb.append("\\f")
                    c.code < 32 -> sb.append("\\u").append(String.format("%04x", c.code))
                    else -> sb.append(c)
                }
            }
            return sb.append('"')
        }

        /** Re-indents a minified document with a two-space indent (for --pretty). */
        fun prettify(minified: String): String {
            val out = StringBuilder(minified.length * 2)
            var indent = 0
            var inString = false
            var escaped = false
            var i = 0
            fun newlineIndent() {
                out.append('\n')
                repeat(indent) { out.append("  ") }
            }
            while (i < minified.length) {
                val c = minified[i]
                when {
                    inString -> {
                        out.append(c)
                        if (escaped) {
                            escaped = false
                        } else if (c == '\\') {
                            escaped = true
                        } else if (c == '"') {
                            inString = false
                        }
                    }
                    c == '"' -> {
                        inString = true
                        out.append(c)
                    }
                    c == '{' || c == '[' -> {
                        val close = if (c == '{') '}' else ']'
                        out.append(c)
                        if (nextMeaningful(minified, i) == close) {
                            // An empty container is written inline. The input's
                            // own closing bracket must be CONSUMED here: leaving
                            // `i` on it (`i++` then `continue`, with
                            // the loop's own `i++` skipped) re-entered the close
                            // arm and emitted a second bracket, so every report
                            // with an empty array — that is, every report —
                            // came out of `--pretty` as invalid JSON.
                            out.append(close)
                            i = minified.indexOf(close, i + 1) + 1
                            continue
                        }
                        indent++
                        newlineIndent()
                    }
                    c == '}' || c == ']' -> {
                        indent = (indent - 1).coerceAtLeast(0)
                        newlineIndent()
                        out.append(c)
                    }
                    c == ',' -> {
                        out.append(c)
                        newlineIndent()
                    }
                    c == ':' -> out.append(": ")
                    else -> out.append(c)
                }
                i++
            }
            return out.toString()
        }

        private fun nextMeaningful(s: String, from: Int): Char {
            for (i in from + 1 until s.length) {
                if (s[i] != ' ') return s[i]
            }
            return ' '
        }
    }
}
