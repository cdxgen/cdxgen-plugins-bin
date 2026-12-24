package io.cdxgen.kosi.crypto

import io.cdxgen.kosi.kir.KirBlock
import io.cdxgen.kosi.kir.KirCall
import io.cdxgen.kosi.kir.KirConstant
import io.cdxgen.kosi.kir.KirDynamicCall
import io.cdxgen.kosi.kir.KirFunction
import io.cdxgen.kosi.kir.KirLoad
import io.cdxgen.kosi.kir.KirModule
import io.cdxgen.kosi.kir.KirNew
import io.cdxgen.kosi.kir.KirValueFolder
import io.cdxgen.kosi.models.CryptoMappingModels
import io.cdxgen.kosi.models.CryptoMappings
import io.cdxgen.kosi.models.EndpointsPack
import io.cdxgen.kosi.schema.CryptoAsset
import io.cdxgen.kosi.schema.CryptoFinding
import io.cdxgen.kosi.schema.CryptoMaterial
import io.cdxgen.kosi.schema.CryptoOperation
import io.cdxgen.kosi.schema.Position

/**
 * The crypto/CBOM collector. Transform strings and algorithm names are
 * resolved through the shipped mapping table DATA — the collector invents no
 * family, no mode, no padding and no finding. `AES` alone is reported as
 * `AES` without a mode or padding, because the JCA's defaults are the JCA's
 * business, not something kosi should assert about the code; a transform
 * whose parts cannot all be proved is `resolution: unresolved`.
 *
 * Secret MATERIAL is detected BY NAME and published as a name, a kind, a
 * file and a position — never a value. The same name rule feeds the flow
 * engine's `hardcoded-secret` literal sources (the pack's data), whose
 * slices to `crypto-asset`/`insecure-tls` sinks are the crypto-flow slices
 * the bench counts from `dataFlow.slices[]`.
 */
object CryptoCollector {

    class Input(
        val module: KirModule,
        val sourceTexts: Map<String, String>,
        val configValues: Map<String, String>,
        val configKeys: Set<String>,
        /** How the calls that choose an algorithm wrote that argument, read from source. */
        val algorithmArguments: Map<AlgorithmCallSite, AlgorithmArgument> = emptyMap(),
    )

    data class Result(
        val assets: List<CryptoAsset>,
        val operations: List<CryptoOperation>,
        val materials: List<CryptoMaterial>,
        val findings: List<CryptoFinding>,
        val protocols: List<String>,
        val libraries: List<String>,
        /** Mode/padding extraction counts per FORM (literal, const, template, config). */
        val modePaddingByForm: Map<String, Pair<Int, Int>>,
    )

    fun collect(
        input: Input,
        mappings: CryptoMappings = CryptoMappingModels.loadBuiltin(),
        endpointPack: EndpointsPack = io.cdxgen.kosi.models.EndpointModels.loadBuiltin(),
    ): Result {
        val folder = KirValueFolder(
            module = input.module,
            constValues = ConstTable.fromSources(input.sourceTexts),
            configReaders = endpointPack.configReaders.map { it.pattern to it.argument },
            configTable = input.configValues,
        )
        val assets = mutableListOf<CryptoAsset>()
        val operations = mutableListOf<CryptoOperation>()
        val materials = mutableListOf<CryptoMaterial>()
        val findings = mutableListOf<CryptoFinding>()
        val protocols = sortedSetOf<String>()
        val libraries = sortedSetOf<String>()
        // form -> (extracted, total) for Cipher transforms.
        val modePaddingByForm = sortedMapOf(
            FORM_LITERAL to (0 to 0),
            FORM_CONST to (0 to 0),
            FORM_TEMPLATE to (0 to 0),
            FORM_CONFIG to (0 to 0),
        )

        val functions = input.module.functions.sortedWith(
            compareBy({ it.canonicalName }, { it.jvmDescriptor ?: "" }, { it.file }, { it.line }),
        )

        val tracking = GeneratorTracking.of(input.module, functions, folder) { fn, block, index, call ->
            call.args.firstOrNull()
                ?.let { folder.valueAt(fn, block, index, it)?.value }
                ?.let { mappings.algorithm(it)?.name ?: it }
        }
        // ECGenParameterSpec constructors whose curve went to the generator
        // they initialise; they get no second asset of their own.
        val attachedSpecs: MutableSet<KirCall> = java.util.Collections.newSetFromMap(java.util.IdentityHashMap())
        val calls = CallContext(input, folder, mappings, tracking, attachedSpecs, assets, operations, findings, protocols, modePaddingByForm)

        for (fn in functions) {
            val body = fn.body ?: continue
            for (block in body.blocks) {
                for ((index, ins) in block.instructions.withIndex()) {
                    when (ins) {
                        is KirCall -> calls.collect(fn, block, index, ins)

                        is KirDynamicCall -> calls.collectUnresolved(fn, block, index, ins)

                        is KirLoad -> {
                            // Material by name: a literal stored into a
                            // material-named local or parameter.
                            val name = literalSourceName(fn, block, index, ins) ?: continue
                            val category = MaterialNames.categoryOf(name)
                            materials.add(
                                CryptoMaterial(
                                    name = name,
                                    kind = category,
                                    filePath = fn.file,
                                    position = Position(fn.file, fn.line, fn.line),
                                ),
                            )
                        }

                        else -> {}
                    }
                }
            }
            // Library detection: which crypto libraries the body actually calls.
            for (block in body.blocks) {
                for (ins in block.instructions) {
                    if (ins !is KirCall) continue
                    CryptoLibraries.nameOf(ins.callee.fqn)?.let { libraries.add(it) }
                }
            }
            // A custom TrustManager whose check methods accept everything.
            collectTrustAll(fn, findings)
        }

        calls.collectUnattachedCurves()

        // Android Keystore: KeyStore.getInstance("AndroidKeyStore") arrives
        // as an ordinary call; the "AndroidKeyStore" mapping row carries
        // the keystore family.

        return Result(
            assets = assets,
            operations = operations,
            materials = materials.distinctBy { it.name to it.filePath to it.position.line },
            findings = findings,
            protocols = protocols.toList(),
            libraries = libraries.toList(),
            modePaddingByForm = modePaddingByForm.mapValues { it.value },
        )
    }

    // ---- the JCA/JCE entry points --------------------------------------------

    private class CallContext(
        private val input: Input,
        private val folder: KirValueFolder,
        private val mappings: CryptoMappings,
        private val tracking: GeneratorTracking,
        private val attachedSpecs: MutableSet<KirCall>,
        private val assets: MutableList<CryptoAsset>,
        private val operations: MutableList<CryptoOperation>,
        private val findings: MutableList<CryptoFinding>,
        private val protocols: MutableSet<String>,
        private val modePaddingByForm: MutableMap<String, Pair<Int, Int>>,
    ) {
        /** ECGenParameterSpec constructors seen, reported unless a generator takes them. */
        private val curveSpecs = mutableListOf<Pair<KirCall, CryptoAsset>>()

        /** Asset names of the current generator that a parameter spec chose. */
        private val chosenBySpec = mutableSetOf<String>()

        fun collect(fn: KirFunction, block: KirBlock, index: Int, ins: KirCall) {
            val fqn = ins.callee.fqn
            val service = JcaService.ofGetInstance(fqn)
            if (service != null) {
                val argument = argumentAt(fn, ins.line, "getInstance")
                collectGetInstance(service, fn, block, index, ins, ins.args.firstOrNull(), ins.line, argument)
                return
            }
            // Constructor-shaped evidence arrives as resolved CONSTRUCTOR
            // calls: named EC curve specs and PBEKeySpec iteration counts.
            if (ins.callee.kind == io.cdxgen.kosi.kir.CallKind.CONSTRUCTOR) {
                if (fqn.endsWith("ECGenParameterSpec")) {
                    curveAsset(fn, block, index, ins)?.let {
                        curveSpecs.add(ins to it.withArgument(argumentAt(fn, ins.line, "ECGenParameterSpec")))
                    }
                } else if (fqn.endsWith("PBEKeySpec")) {
                    collectPbeIterations(fn, block, index, ins, findings)
                }
            }
            collectJwtSignWith(fn, block, index, ins, argumentAt(fn, ins.line, "signWith"), assets)
        }

        private fun argumentAt(fn: KirFunction, line: Int, name: String): AlgorithmArgument? =
            input.algorithmArguments[AlgorithmCallSite(fn.file, line, name)]

        /**
         * A `getInstance` of a class the attached JDK does not have (KDF
         * before JDK 25, KEM before JDK 21) stays unresolved; the file's
         * imports still name the class.
         */
        fun collectUnresolved(fn: KirFunction, block: KirBlock, index: Int, ins: KirDynamicCall) {
            if (ins.name != "getInstance" || !ins.importedStatic) return
            val service = ins.importedCallees.firstNotNullOfOrNull { JcaService.ofGetInstance(it) } ?: return
            val argument = argumentAt(fn, ins.line, "getInstance")
            collectGetInstance(service, fn, block, index, null, ins.args.firstOrNull(), ins.line, argument)
        }

        fun collectUnattachedCurves() {
            for ((constructor, asset) in curveSpecs) {
                if (constructor !in attachedSpecs) assets.add(asset)
            }
        }

        private fun collectGetInstance(
            service: JcaService,
            fn: KirFunction,
            block: KirBlock,
            index: Int,
            site: KirCall?,
            nameRegister: String?,
            line: Int,
            argument: AlgorithmArgument?,
        ) {
            val folded = nameRegister?.let { folder.valueAt(fn, block, index, it) }
            val value = folded?.value
            val position = Position(fn.file, if (line > 0) line else fn.line, fn.line)
            val found = when (service) {
                JcaService.CIPHER,
                JcaService.MESSAGE_DIGEST,
                JcaService.MAC,
                JcaService.SIGNATURE,
                JcaService.SECRET_KEY_FACTORY,
                JcaService.SSL_CONTEXT,
                JcaService.KEY_STORE,
                -> listOf(assetFor(value, service, folded?.status, mappings))

                // What these state about a key size is what the code passes
                // to them, never the table's default for the algorithm.
                JcaService.KEY_FACTORY,
                JcaService.KEY_AGREEMENT,
                JcaService.KEM,
                JcaService.KDF,
                -> listOf(assetFor(value, service, folded?.status, mappings).copy(keySizeBits = null))

                JcaService.KEY_GENERATOR,
                JcaService.KEY_PAIR_GENERATOR,
                JcaService.ALGORITHM_PARAMETER_GENERATOR,
                -> generatedAssets(fn, assetFor(value, service, folded?.status, mappings).copy(keySizeBits = null), site)
            }.distinct().map {
                // A parameter set named by its spec was chosen there, and
                // carries that spec's argument already.
                if (it.name in chosenBySpec) it else it.withArgument(argument)
            }

            if (service == JcaService.CIPHER) {
                val form = formOf(folded?.status)
                val counts = modePaddingByForm[form] ?: (0 to 0)
                val extracted = found.any { it.mode != null || it.padding != null }
                modePaddingByForm[form] = counts.first + (if (extracted) 1 else 0) to counts.second + 1
            }
            for (asset in found) {
                assets.add(asset)
                for (finding in findingsFor(asset, service, mappings)) {
                    findings.add(
                        CryptoFinding(
                            code = finding,
                            severity = "high",
                            message = findingMessage(finding, asset),
                            asset = asset.name,
                            filePath = fn.file,
                            position = position,
                            algorithmArgumentKind = asset.algorithmArgumentKind,
                            algorithmArgumentKey = asset.algorithmArgumentKey,
                        ),
                    )
                }
            }
            // The size of a generator, so that a reader can tell which of two
            // RSA assets was made where; elsewhere it is a table default.
            val stated = found.map {
                Triple(it.name, it.keySizeBits.takeIf { service.configure != null }, it.curve) to
                    (it.algorithmArgumentKind to it.algorithmArgumentKey)
            }.distinctBy { it.first }
            for ((operation, chosen) in stated) {
                val (name, keySizeBits, curve) = operation
                operations.add(
                    CryptoOperation(
                        kind = service.op,
                        asset = name,
                        function = fn.canonicalName,
                        modulePath = "",
                        filePath = fn.file,
                        position = position,
                        keySizeBits = keySizeBits,
                        curve = curve,
                        algorithmArgumentKind = chosen.first,
                        algorithmArgumentKey = chosen.second,
                    ),
                )
            }
            if (service == JcaService.SSL_CONTEXT && value != null) {
                val algorithm = mappings.algorithm(value)
                if (algorithm?.family == "tls") protocols.add(algorithm.name)
            }
        }

        /**
         * A generator's assets: one for each distinct size or parameter set
         * its `initialize`/`init` calls state, so two branches with two
         * sizes report both rather than one of them.
         */
        private fun generatedAssets(fn: KirFunction, base: CryptoAsset, site: KirCall?): List<CryptoAsset> {
            chosenBySpec.clear()
            val sizings = site?.let { tracking.sizingsOf(it) }.orEmpty()
            if (sizings.isEmpty()) return listOf(base)
            val algorithm = mappings.algorithm(base.name)
            return sizings.map { (sizing, constructor) ->
                val specName = sizing.specName
                if (specName == null) {
                    return@map base.copy(keySizeBits = sizing.keySizeBits)
                }
                // A parameter set (`X25519` on an `XDH` generator) names the
                // algorithm; a curve belongs to an elliptic-curve generator.
                val parameterSet = mappings.algorithm(specName)
                    ?.takeIf { it.name == algorithm?.name || it.name in algorithm?.parameterSets.orEmpty() }
                if (parameterSet != null) {
                    constructor?.let { attachedSpecs.add(it) }
                    val named = base.copy(
                        name = parameterSet.name,
                        algorithmFamily = parameterSet.family,
                        primitive = parameterSet.primitive,
                    )
                    if (parameterSet.name == base.name) return@map named
                    chosenBySpec.add(parameterSet.name)
                    return@map named.withArgument(
                        if (constructor != null) {
                            argumentAt(fn, constructor.line, constructor.callee.fqn.substringAfterLast('.'))
                        } else {
                            // A static field: the `initialize` calls that
                            // took it must all say the same.
                            tracking.configuredAt(site!!, specName)
                                .map { argumentAt(fn, it, "initialize") ?: argumentAt(fn, it, "init") }
                                .distinct().singleOrNull()
                        },
                    )
                }
                val curve = mappings.curve(specName)?.takeIf { algorithm?.name in EC_ALGORITHMS }
                    ?: return@map base
                constructor?.let { attachedSpecs.add(it) }
                base.copy(curve = curve.name, keySizeBits = curve.keySizeBits)
            }
        }

        /** Named EC curves: the curve is reported only when the literal names a table row. */
        private fun curveAsset(fn: KirFunction, block: KirBlock, index: Int, ins: KirCall): CryptoAsset? {
            val folded = ins.args.firstOrNull()?.let { folder.valueAt(fn, block, index, it) }
            val curve = folded?.value?.let { mappings.curve(it) } ?: return null
            val ec = mappings.algorithm("EC")
            return CryptoAsset(
                name = "EC",
                algorithmFamily = ec?.family,
                primitive = ec?.primitive,
                mode = null,
                padding = null,
                keySizeBits = curve.keySizeBits,
                curve = curve.name,
                position = null,
                resolution = "literal",
                operation = "KeyPairGenerator",
                form = FORM_LITERAL,
            )
        }
    }

    /**
     * JWT `signWith(algorithm)`: the algorithm names out of the enum member
     * the argument reads (`SignatureAlgorithm.NONE` -> `none`), which the
     * mapping table carries as the jwt family row with its finding.
     */
    private fun collectJwtSignWith(
        fn: KirFunction,
        block: KirBlock,
        index: Int,
        ins: KirCall,
        argument: AlgorithmArgument?,
        assets: MutableList<CryptoAsset>,
    ) {
        if (ins.callee.fqn.substringAfterLast('.') != "signWith") return
        val algReg = ins.args.firstOrNull() ?: return
        for (i in index - 1 downTo 0) {
            val candidate = block.instructions.getOrNull(i) ?: continue
            if (candidate is io.cdxgen.kosi.kir.KirFieldGet && candidate.result == algReg) {
                val member = (candidate.path.elements.lastOrNull() as? io.cdxgen.kosi.kir.AccessPath.Element.Field)?.name ?: return
                val name = when {
                    member.equals("NONE", ignoreCase = true) -> "none"
                    else -> member
                }
                assets.add(
                    CryptoAsset(
                        name = name,
                        algorithmFamily = "jwt",
                        primitive = "signature",
                        mode = null,
                        padding = null,
                        keySizeBits = null,
                        curve = null,
                        position = null,
                        resolution = "literal",
                        operation = "JwtSign",
                        form = FORM_LITERAL,
                    ).withArgument(argument),
                )
                return
            }
        }
    }

    private fun CryptoAsset.withArgument(argument: AlgorithmArgument?): CryptoAsset =
        copy(algorithmArgumentKind = argument?.kind, algorithmArgumentKey = argument?.key)

    /** The syntactic form the value was read in (the per-form gate's key). */
    private fun formOf(status: KirValueFolder.ValueStatus?): String = when (status) {
        KirValueFolder.ValueStatus.LITERAL -> FORM_LITERAL
        KirValueFolder.ValueStatus.FOLDED_CONST -> FORM_CONST
        KirValueFolder.ValueStatus.FOLDED_TEMPLATE -> FORM_TEMPLATE
        KirValueFolder.ValueStatus.CONFIG -> FORM_CONFIG
        KirValueFolder.ValueStatus.ENV -> FORM_CONFIG
        else -> FORM_UNRESOLVED
    }

    /**
     * The transform/algorithm mapping resolved for a folded value, or a
     * structural parse. JCA names are case insensitive and have aliases, so
     * a name the table knows is reported in the table's spelling.
     */
    private fun assetFor(
        value: String?,
        service: JcaService,
        status: KirValueFolder.ValueStatus?,
        mappings: CryptoMappings,
    ): CryptoAsset {
        if (value == null) {
            return CryptoAsset(
                name = service.op,
                algorithmFamily = null,
                primitive = null,
                mode = null,
                padding = null,
                keySizeBits = null,
                curve = null,
                position = null,
                resolution = "unresolved",
                operation = service.op,
            )
        }
        val transform = mappings.transforms.firstOrNull { it.transform.equals(value, ignoreCase = true) }
        val resolution = when (status) {
            KirValueFolder.ValueStatus.LITERAL -> "literal"
            KirValueFolder.ValueStatus.FOLDED_CONST, KirValueFolder.ValueStatus.FOLDED_TEMPLATE -> "folded"
            KirValueFolder.ValueStatus.CONFIG -> "config"
            KirValueFolder.ValueStatus.ENV -> "env"
            else -> "unresolved"
        }
        if (transform != null) {
            return CryptoAsset(
                name = transform.transform,
                algorithmFamily = transform.family,
                primitive = transform.primitive,
                mode = transform.mode,
                padding = transform.padding,
                keySizeBits = null,
                curve = null,
                position = null,
                resolution = resolution,
                operation = service.op,
                form = formOf(status),
            )
        }
        // Structural parse through the vocabularies, then the algorithm
        // table. Only a Cipher transformation has segments: the slash in
        // `SHA-512/256` is part of the name. An unknown algorithm still
        // reports its name.
        val segments = if (service == JcaService.CIPHER) value.split('/') else listOf(value)
        val algorithm = mappings.algorithm(segments.first())
        val mode = segments.getOrNull(1)?.let { part ->
            mappings.modeVocabulary.firstOrNull { it.equals(part, ignoreCase = true) }
        }
        val padding = segments.getOrNull(2)?.let { part ->
            mappings.paddingVocabulary.firstOrNull { it.equals(part, ignoreCase = true) }
        }
        val spelled = listOf(algorithm?.name ?: segments.first()) +
            segments.drop(1).mapIndexed { i, part -> (if (i == 0) mode else padding) ?: part }
        return CryptoAsset(
            name = spelled.joinToString("/"),
            algorithmFamily = algorithm?.family,
            primitive = algorithm?.primitive,
            mode = mode,
            padding = padding,
            keySizeBits = algorithm?.keySizeBits,
            curve = null,
            position = null,
            resolution = resolution,
            operation = service.op,
            form = formOf(status),
        )
    }

    /** Findings carried by the mapping rows this asset matched, and the weak-key rule. */
    private fun findingsFor(asset: CryptoAsset, service: JcaService, mappings: CryptoMappings): List<String> {
        if (asset.resolution == "unresolved") return emptyList()
        val out = mutableListOf<String>()
        mappings.transforms.firstOrNull { it.transform == asset.name }?.let { out.addAll(it.findings) }
        val name = if (service == JcaService.CIPHER) asset.name.substringBefore('/') else asset.name
        val algorithm = mappings.algorithm(name)
        algorithm?.let { out.addAll(it.findings) }
        if (asset.mode == "ECB") out.add("ecb-mode")
        val bits = asset.keySizeBits
        val minimum = algorithm?.minKeySizeBits
        // Only a size the code states counts: a table default proves nothing.
        if (service.configure != null && bits != null && minimum != null && bits < minimum) out.add("weak-key")
        return out.distinct()
    }

    private fun findingMessage(finding: String, asset: CryptoAsset): String = when (finding) {
        "ecb-mode" -> "ECB mode provides no semantic security; the same plaintext block always encrypts to the same ciphertext block"
        "weak-digest" -> "${asset.name} is a broken or deprecated hash and must not be used in new designs"
        "weak-cipher" -> "${asset.name} is a deprecated cipher; prefer AES in an authenticated mode"
        "weak-key" -> "${asset.name} is configured with a ${asset.keySizeBits}-bit key, below the 2048-bit minimum"
        "insecure-tls-version" -> "${asset.name} is a deprecated TLS protocol version"
        "jwt-alg-none" -> "JWT signed with alg=none carries no integrity protection"
        "trust-all-manager" -> "an X509TrustManager whose check methods accept every certificate disables certificate validation"
        "predictable-random" -> "java.util.Random is not cryptographically strong; key or token material from it is predictable"
        "low-iteration-pbkdf2" -> "PBKDF2 iteration count below the shipped minimum weakens the derived key"
        else -> finding
    }

    /** PBEKeySpec(pass, salt, iterations, ...): only a PROVABLE constant counts. */
    private fun collectPbeIterations(
        fn: KirFunction,
        block: KirBlock,
        index: Int,
        ins: KirCall,
        findings: MutableList<CryptoFinding>,
    ) {
        val iterationArg = ins.args.getOrNull(2) ?: return
        val iterations = constantInt(block, index, iterationArg) ?: return
        val mappings = CryptoMappingModels.loadBuiltin()
        if (iterations < mappings.pbkdf2MinIterations) {
            findings.add(
                CryptoFinding(
                    code = "low-iteration-pbkdf2",
                    severity = "medium",
                    message = "PBKDF2 runs $iterations iteration(s), below the shipped minimum ${mappings.pbkdf2MinIterations}",
                    asset = "PBKDF2WithHmacSHA256",
                    filePath = fn.file,
                    position = Position(fn.file, fn.line, fn.line),
                ),
            )
        }
    }

    private fun constantInt(block: KirBlock, index: Int, register: String): Int? {
        for (i in index - 1 downTo 0) {
            val ins = block.instructions.getOrNull(i) ?: continue
            if (ins is KirLoad && ins.result == register) {
                return when (val constant = ins.constant) {
                    is KirConstant.IntConst -> constant.value.toInt()
                    // The dump/reader round-trip renders numeric constants
                    // as their text; a numeric text is still a provable int.
                    is KirConstant.Str -> constant.value.removeSurrounding("\"").toIntOrNull()
                    else -> null
                }
            }
        }
        return null
    }

    /** An X509TrustManager whose check methods have empty bodies: trust-everything. */
    private fun collectTrustAll(fn: KirFunction, findings: MutableList<CryptoFinding>) {
        if (fn.syntheticCause != null) return
        val isTrustManager = fn.supertypes.any { it.substringAfterLast('.').contains("X509TrustManager") } ||
            fn.ownerAnnotations.isEmpty() && fn.supertypes.isEmpty() && false
        if (!isTrustManager) return
        val check = fn.canonicalName.substringAfterLast('.')
        if (check !in setOf("checkServerTrusted", "checkClientTrusted")) return
        val instructions = fn.body?.blocks?.sumOf { it.instructions.size } ?: return
        if (instructions == 0) {
            findings.add(
                CryptoFinding(
                    code = "trust-all-manager",
                    severity = "critical",
                    message = "${fn.canonicalName} accepts every certificate: the check body is empty",
                    asset = null,
                    filePath = fn.file,
                    position = Position(fn.file, fn.line, fn.line),
                ),
            )
        }
    }

    /** The material name a literal load feeds, when its target matches the material name rule. */
    private fun literalSourceName(fn: KirFunction, block: KirBlock, index: Int, ins: KirLoad): String? {
        // Find the store of this register (same block, below the load).
        for (j in index + 1 until block.instructions.size) {
            val candidate = block.instructions.getOrNull(j) ?: continue
            if (candidate is io.cdxgen.kosi.kir.KirStore && candidate.value == ins.result) {
                val name = candidate.target.removePrefix("v")
                return if (MaterialNames.matches(name)) name else null
            }
            if ((candidate as? io.cdxgen.kosi.kir.KirAssign)?.result == ins.result) return null
        }
        // A parameter-bound literal: the load feeds a parameter store.
        return null
    }
}

internal object MaterialNames {

    private val PATTERN = Regex(
        """(?i).*(password|passwd|pwd|secret|apikey|api[_-]?key|token|private[_-]?key|signing[_-]?key|encryption[_-]?key).*""",
    )

    fun matches(name: String): Boolean = PATTERN.matches(name)

    /** The material kind the name suggests (name-shaped evidence, never the value). */
    fun categoryOf(name: String): String = when {
        name.contains("password", true) || name.contains("passwd", true) || name.contains("pwd", true) -> "password"
        name.contains("token", true) -> "token"
        else -> "key"
    }
}

internal object CryptoLibraries {
    private val LIBRARIES = listOf(
        "org.bouncycastle" to "BouncyCastle",
        "com.google.crypto.tink" to "Tink",
        "io.jsonwebtoken" to "jjwt",
        "com.nimbusds.jose" to "nimbus-jose-jwt",
        "com.auth0.jwt" to "java-jwt",
        "org.springframework.security" to "spring-security-crypto",
    )

    fun nameOf(calleeFqn: String): String? =
        LIBRARIES.firstOrNull { calleeFqn.startsWith(it.first) }?.second
}

private val EC_ALGORITHMS = setOf("EC", "ECDH", "ECDSA")

internal const val FORM_LITERAL = "literal"
internal const val FORM_CONST = "const"
internal const val FORM_TEMPLATE = "template"
internal const val FORM_CONFIG = "config"
internal const val FORM_UNRESOLVED = "unresolved"

/** Workspace `const val` name -> value, only for names with a UNIQUE value. */
object ConstTable {
    private val PATTERN = Regex(
        """(?:\bconst\s+val\s+|\bpublic\s+static\s+final\s+String\s+|\bstatic\s+final\s+String\s+)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)"""",
    )

    // Keyed by the `const val` NAME — deliberately name-unique: a
    // name holding two values anywhere is ambiguous and is REFUSED below,
    // never guessed.
    fun fromSources(sourceTexts: Map<String, String>): Map<String, String> {
        val byName = HashMap<String, MutableSet<String>>()
        for (text in sourceTexts.values) {
            for (match in PATTERN.findAll(text)) {
                byName.getOrPut(match.groupValues[1]) { mutableSetOf() }.add(match.groupValues[2])
            }
        }
        return byName.filterValues { it.size == 1 }.mapValues { (_, vs) -> vs.first() }
    }
}
