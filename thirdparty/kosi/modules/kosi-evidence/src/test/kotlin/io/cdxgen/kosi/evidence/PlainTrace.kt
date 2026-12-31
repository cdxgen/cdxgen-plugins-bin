package io.cdxgen.kosi.evidence

import io.cdxgen.kosi.kir.AccessPath
import io.cdxgen.kosi.kir.CallKind
import io.cdxgen.kosi.kir.KirAssign
import io.cdxgen.kosi.kir.KirCall
import io.cdxgen.kosi.kir.KirConstant
import io.cdxgen.kosi.kir.KirDynamicCall
import io.cdxgen.kosi.kir.KirFieldGet
import io.cdxgen.kosi.kir.KirFieldSet
import io.cdxgen.kosi.kir.KirIns
import io.cdxgen.kosi.kir.KirLoad
import io.cdxgen.kosi.kir.KirNew
import io.cdxgen.kosi.kir.KirReturn
import io.cdxgen.kosi.kir.KirStore
import io.cdxgen.kosi.kir.uses
import io.cdxgen.kosi.models.PatternMatcher

/**
 * The search of [NativeBoundary.trace] in its plain form: it keeps no result
 * and collects every name and constant. It says what the kept results must be.
 */
internal class PlainTrace(private val limit: Int) {

    class TooLong : RuntimeException()

    var steps = 0

    class Provenance {
        val registers = mutableSetOf<String>()
        val constants = mutableSetOf<Long>()
        val strings = mutableSetOf<String>()
        val extentOf = mutableSetOf<String>()
        val sources = mutableMapOf<String, Int>()
        val allocs = mutableMapOf<String, Int>()
        val news = mutableSetOf<String>()
        val paramTypes = mutableSetOf<String>()
        val addressApis = mutableMapOf<String, Int>()
        var arithmetic = false
        var arenaGlobal = false
        var arenaScoped = false
        var addressFieldRef = false
        var rawAddress = false
        var rawAddressSite = 0
    }

    fun trace(facts: NativeBoundary.FunctionFacts, register: String, depth: Int = 0): Provenance {
        val out = Provenance()
        out.registers.add(register)
        if (depth >= NativeBoundary.TRACE_DEPTH_CAP) return out
        val defs = facts.defs[register].orEmpty()
        if (defs.isEmpty()) {
            facts.function.params.firstOrNull { it.register == register }?.type?.let { out.paramTypes.add(it) }
            return out
        }
        for ((_, ins) in defs) {
            if (++steps > limit) throw TooLong()
            merge(out, traceIns(facts, ins, depth, mutableSetOf(register)))
        }
        return out
    }

    private fun merge(out: Provenance, from: Provenance) {
        out.registers.addAll(from.registers)
        out.constants.addAll(from.constants)
        out.strings.addAll(from.strings)
        out.extentOf.addAll(from.extentOf)
        for ((api, line) in from.sources) out.sources.putIfAbsent(api, line)
        for ((api, line) in from.allocs) out.allocs.putIfAbsent(api, line)
        out.news.addAll(from.news)
        out.paramTypes.addAll(from.paramTypes)
        for ((api, line) in from.addressApis) out.addressApis.putIfAbsent(api, line)
        if (from.arithmetic) out.arithmetic = true
        if (from.arenaGlobal) out.arenaGlobal = true
        if (from.arenaScoped) out.arenaScoped = true
        if (from.addressFieldRef) out.addressFieldRef = true
        if (from.rawAddress) {
            out.rawAddress = true
            if (out.rawAddressSite == 0 || from.rawAddressSite in 1 until out.rawAddressSite) {
                out.rawAddressSite = from.rawAddressSite
            }
        }
    }

    private fun traceIns(facts: NativeBoundary.FunctionFacts, ins: KirIns, depth: Int, seen: MutableSet<String>): Provenance {
        val out = Provenance()
        if (depth >= NativeBoundary.TRACE_DEPTH_CAP) return out
        fun deeper(register: String): Provenance {
            if (register in seen) return Provenance()
            seen.add(register)
            return trace(facts, register, depth + 1)
        }
        when (ins) {
            is KirLoad -> when (val constant = ins.constant) {
                is KirConstant.IntConst -> out.constants.add(constant.value)
                is KirConstant.Str -> out.strings.add(constant.value)
                else -> {}
            }

            is KirFieldGet -> {
                val first = ins.path.elements.firstOrNull()
                if (first is AccessPath.Element.Field && first.name in NativeBoundary.EXTENT_FIELD_NAMES) {
                    out.extentOf.add(ins.receiver)
                } else {
                    merge(out, deeper(ins.receiver))
                }
            }

            is KirCall -> {
                val api = NativeBoundary.inventory.match(ins.callee.fqn)
                when (api?.kind) {
                    "extent" -> {
                        val receiver: String? = ins.receiver
                        if (receiver != null && ins.callee.fqn.substringAfterLast('.') in NativeBoundary.EXTENT_CALL_NAMES) {
                            out.extentOf.add(receiver)
                        } else if (receiver != null) {
                            merge(out, deeper(receiver))
                        }
                    }

                    "arena-global" -> out.arenaGlobal = true
                    "arena-scoped" -> out.arenaScoped = true
                    "address-family" -> out.addressApis[api.name] = ins.line

                    "buffer-alloc", "alloc" -> {
                        out.allocs[api.name] = ins.line
                        if (api.kind == "buffer-alloc") out.news.add(api.name)
                        val lenIndex = api.roles["len"]?.minus(1)
                        if (lenIndex != null) {
                            val arg = ins.args.getOrNull(lenIndex)
                            if (arg != null) out.constants.addAll(deeper(arg).constants)
                        }
                    }

                    "field-declare" -> {
                        if (ins.args.any { prov -> deeper(prov).strings.any { it.trim('"') == NativeBoundary.ADDRESS_FIELD } }) {
                            out.addressFieldRef = true
                        }
                    }

                    "field-offset" -> {
                        if (ins.args.any { deeper(it).addressFieldRef }) out.addressFieldRef = true
                    }

                    "field-read" -> {
                        val receiver: String? = ins.receiver
                        if (receiver != null && deeper(receiver).addressFieldRef) {
                            out.rawAddress = true
                            out.rawAddressSite = ins.line
                        }
                    }

                    else -> {
                        for (use in ins.uses) merge(out, deeper(use))
                        when {
                            ins.callee.kind == CallKind.OPERATOR &&
                                NativeBoundary.OPERATORS.any { ins.callee.fqn.substringAfterLast('.').startsWith(it) } ->
                                out.arithmetic = true

                            NativeBoundary.sourcePatterns.any { PatternMatcher.matches(it, ins.callee.fqn) } ->
                                out.sources[ins.callee.fqn] = ins.line
                        }
                        if (api?.kind == "read" && ins.args.size >= 2 && (out.paramTypes + out.news.map { it.removePrefix("ByteBuffer.").let { name -> if (name == it) it else "ByteBuffer" } }).any { it.substringAfterLast('.').lowercase() in BUFFERS } && out.addressFieldRef) {
                            out.rawAddress = true
                            out.rawAddressSite = ins.line
                        }
                    }
                }
            }

            is KirDynamicCall -> {
                val api = NativeBoundary.inventory.matchDynamic(ins)
                when (api?.kind) {
                    "kn-alloc", "kn-stable-create" -> out.allocs[api.name] = ins.line
                    "address-family" -> out.addressApis[api.name] = ins.line
                    else -> for (use in ins.uses) merge(out, deeper(use))
                }
            }

            is KirNew -> {
                out.news.add(ins.type)
                for (use in ins.uses) merge(out, deeper(use))
            }

            else -> for (use in ins.uses) merge(out, deeper(use))
        }
        return out
    }

    fun escapes(facts: NativeBoundary.FunctionFacts, register: String): Boolean {
        for ((_, ins) in facts.instructions) {
            when (ins) {
                is KirFieldSet -> if (shallowRegisters(facts, ins.value).contains(register)) return true
                is KirReturn -> ins.value?.let { value ->
                    if (shallowRegisters(facts, value).contains(register)) return true
                }

                else -> {}
            }
        }
        return false
    }

    private fun shallowRegisters(facts: NativeBoundary.FunctionFacts, register: String): Set<String> {
        val out = mutableSetOf(register)
        val queue = ArrayDeque<String>()
        queue.add(register)
        while (queue.isNotEmpty()) {
            for ((_, ins) in facts.defs[queue.removeFirst()].orEmpty()) {
                val source = when (ins) {
                    is KirAssign -> ins.source
                    is KirStore -> ins.value
                    else -> null
                } ?: continue
                if (out.add(source)) queue.add(source)
            }
        }
        return out
    }

    private companion object {
        /** The buffer types among the generated ones. */
        val BUFFERS = setOf("bytebuffer", "byte[]")
    }
}
