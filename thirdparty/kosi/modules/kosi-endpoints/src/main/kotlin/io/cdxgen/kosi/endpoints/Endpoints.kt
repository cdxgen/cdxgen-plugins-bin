package io.cdxgen.kosi.endpoints

import io.cdxgen.kosi.kir.KirCall
import io.cdxgen.kosi.kir.KirDynamicCall
import io.cdxgen.kosi.kir.uses
import io.cdxgen.kosi.kir.KirLambda
import io.cdxgen.kosi.kir.KirFunction
import io.cdxgen.kosi.kir.KirModule
import io.cdxgen.kosi.kir.KirStore
import io.cdxgen.kosi.kir.KirValueFolder
import io.cdxgen.kosi.models.EndpointsPack
import io.cdxgen.kosi.schema.ApiEndpoint
import io.cdxgen.kosi.schema.SafeFiles
import io.cdxgen.kosi.schema.Position
import io.cdxgen.kosi.schema.RoutingAnnotation
import io.cdxgen.kosi.schema.ServiceRef
import io.cdxgen.kosi.schema.UrlEvidence
import java.nio.file.Path

/**
 * The facade: inbound endpoints, outbound services and URL evidence from
 * one deterministic pass over the lowered module, the resolved declaration
 * annotations, the config table and the Android manifests. Ids are assigned
 * after sorting — two runs on one input produce byte-identical arrays.
 */
object Endpoints {

    data class Result(
        val apiEndpoints: List<ApiEndpoint>,
        val services: List<ServiceRef>,
        val urls: List<UrlEvidence>,
        /** Endpoint handlers whose parameter is a taint source when the run asks for it. */
        val sourceHandlers: Map<String, String>,
        /** Config-derived values: total and how many resolved (the gate's two counts). */
        val configValuesTotal: Int,
        val configValuesResolved: Int,
        /** Repositories whose CRUD surface depends on an unknown spring-data-commons generation. */
        val repositoriesCrudUnknown: List<String> = emptyList(),
    )

    data class Attribution(
        /** Absolute file path -> (relativePath, modulePath). */
        val byAbsoluteFilePath: Map<String, Pair<String, String>>,
        val purlByModulePath: Map<String, String>,
        /** The library of a class. Null or empty when it is not certain. */
        val libraryPurl: (String) -> String? = { null },
    )

    /** A type the run read: canonical name, its ROOT-RELATIVE file, and its supertypes. */
    /**
     * An analysed type: its supertypes, its declaration kind (`class`,
     * `interface`, `object`, ..; empty when unknown) and modifiers
     * (`abstract`). The kind orders a hierarchy search the way Spring's does
     * (a type's interfaces before its superclass); `abstract` says a type is
     * never a component itself.
     */
    data class TypeDeclaration(
        val canonicalName: String,
        val file: String,
        val supertypes: List<String>,
        val kind: String = "",
        val modifiers: Set<String> = emptySet(),
    )

    fun analyze(
        module: KirModule,
        root: Path,
        sourceTexts: Map<String, String>,
        annotationValues: Map<String, List<EndpointDetector.DeclAnnotation>>,
        attribution: Attribution,
        includeManifests: Boolean,
        /**
         * Resolved dependency coordinates (`group:artifact:version`). Some
         * routes exist because a dependency is PRESENT and for no other
         * reason — Actuator's tree, springdoc's `/v3/api-docs` — with no
         * handler anywhere in the application's source.
         */
        dependencyCoordinates: Set<String> = emptySet(),
        /**
         * The canonical names of every declaration the run read —
         * Kotlin AND Java, types and members alike. A manifest names a
         * class; whether that class was READ is the only honest basis for
         * `substantiated`, and the KIR alone cannot answer it because Java
         * declarations never enter it.
         */
        analysedDeclarations: Set<String> = emptySet(),
        /**
         * The pack to detect with. Production always loads the builtin; the
         * liveness gate re-runs THIS analysis once per removed pack
         * entry over the SAME captured inputs, so an entry no fixture's
         * report depends on is a mechanical fact, not an anecdote.
         */
        pack: EndpointsPack = io.cdxgen.kosi.models.EndpointModels.loadBuiltin(),
        /**
         * When non-null, every value the consumers ask the folder
         * for is counted here with its failure reason — the depth report's
         * value-resolution table. Production passes null and pays nothing.
         */
        foldStats: KirValueFolder.FoldStats? = null,
        /**
         * `false` restores the earlier block-local scan — the depth
         * report's baseline column measures both ways over one capture.
         */
        crossBlock: Boolean = true,
        /**
         * Every TYPE the run read with its supertypes. A Spring Data
         * repository is usually an interface with no body — `interface
         * CustomerRepository : CrudRepository<Customer, Long>` — and a type
         * with no members owns no function, so the KIR alone never sees it.
         */
        typeDeclarations: List<TypeDeclaration> = emptyList(),
        /** File (root-relative) -> two-segment roots of the packages it imports. */
        importRootsByFile: Map<String, Set<String>> = emptyMap(),
    ): Result {
        val configTable = ConfigResolver.load(root)
        // `value` is null for a key the config files DISAGREE about: known
        // key, unprovable value, so it is absent from the fold table and the
        // site publishes `unresolved` with the key named. The `!!` that
        // stood here was safe only while nothing could ever be ambiguous —
        // the same read one layer up (`configValuesForCrypto`) has always
        // used `mapNotNull` on the value, and two readers of one nullable
        // field disagreeing about whether it can be null is the shape the
        // rule is about.
        val configValues = configTable.keys()
            .mapNotNull { key -> configTable[key]?.value?.let { key to it } }
            .toMap()
        val constValues = ConstTable.fromSources(sourceTexts)
        // Reference-valued annotation arguments fold ONCE, each in its own
        // file's scope, so every reader (paths, media types, verbs) sees the
        // same answer; one that does not fold stays a marked reference.
        val constScope = ConstTable.scoped(sourceTexts)
        val folded = foldReferences(annotationValues, constScope)
        val folder = KirValueFolder(
            module = module,
            constValues = constValues,
            // A constant READ in code resolves in the reading function's own
            // scope too: its file's imports and package, its classes.
            constLookup = { fn, reference -> constScope.resolve(reference, fn.file, fn.canonicalName.substringBefore('$')) },
            configReaders = pack.configReaders.map { it.pattern to it.argument },
            configTable = configValues,
            statsSink = foldStats,
            crossBlock = crossBlock,
        )
        val lambdaLinks = buildLambdaLinks(module)

        // ---- inbound endpoints -----------------------------------------------
        val candidates = EndpointDetector.detect(
            EndpointDetector.Input(
                module = module,
                annotationValues = folded,
                folder = folder,
                lambdaLinks = lambdaLinks,
                importRootsByFile = importRootsByFile,
                typeDeclarations = typeDeclarations,
                configValues = configValues,
            ),
            pack,
        )
        val manifests = if (includeManifests) AndroidManifestParser.parse(root) else emptyList()
        val manifestCandidates = manifestEndpoints(module, manifests, pack, analysedDeclarations)
        val unreadRegistrations = mutableListOf<EndpointDetector.Candidate>()
        val webXmlCandidates = webXmlEndpoints(module, WebXmlParser.parse(root) + registrationMappings(module, pack, folder, unreadRegistrations), pack, root) +
            unreadRegistrations
        val crudUnknown = mutableListOf<String>()
        val modules = ModuleConfigs(root, configTable)
        val handled = candidates.mapTo(HashSet()) { it.framework }
        val implicitCandidates = implicitEndpoints(module, pack, dependencyCoordinates, configTable, handled) +
            repositoryEndpoints(module, pack, folded, typeDeclarations, dependencyCoordinates, crudUnknown, modules)

        // The DEPLOYMENT base path. A handler's annotation or DSL call names
        // a path relative to the application; what a client actually calls
        // is that path under the context path the deployment configures.
        // Reporting `/users` for an app served at `/api/users` is a wrong
        // URL, not a partial one — and the value is sitting in the same
        // application.properties the config table already read.
        // Resolved per MODULE: a multi-module build is several deployments,
        // and one app's `server.servlet.context-path` is not its sibling's.
        // digital-restaurant sets `spring.data.rest.base-path: /api/query`
        // in its query modules only; read repo-wide, it was either applied
        // to every command module's handlers or refused as ambiguous.
        val dataRestBases = DataRestBases(module, pack, folder, modules)
        val protos = ProtoServices(root)
        // A base path declared in CODE: JAX-RS puts it on an `Application`
        // subclass. Per MODULE, like the config keys — one module's
        // `@ApplicationPath` is not its sibling's.
        fun applicationPathFor(framework: io.cdxgen.kosi.models.FrameworkModel, file: String?): String? {
            if (framework.applicationPathAnnotations.isEmpty()) return null
            val module = modules.moduleRootOf(file)
            return folded.values.asSequence().flatten()
                .filter { ann -> framework.applicationPathAnnotations.any { EndpointDetector.matches(ann.fqn, it) } }
                .filter { ann -> modules.moduleRootOf(ann.file) == module }
                .map { it.value?.trim()?.removeSurrounding("\"").orEmpty() }
                .firstOrNull { it.isNotEmpty() && it != "/" }
        }
        val codeBases = CodeBasePaths(module, folder, modules, importRootsByFile)
        val all = (candidates + manifestCandidates + webXmlCandidates + implicitCandidates + handshakeEndpoints(module, pack, folder))
            .map { candidate -> if (candidate.dataRestBase) dataRestBases.compose(candidate) else candidate }
            .map { candidate -> servingFacts(candidate, pack, module, folded, modules) }
            .map { candidate -> if (candidate.transport == "grpc") protos.rpcPath(candidate) else candidate }
            .flatMap { candidate -> listOf(candidate) + alsoServedAt(candidate, pack, modules) }
            .map { candidate ->
                val framework = pack.frameworks.firstOrNull { it.id == candidate.framework }
                if (framework == null || candidate.transport != null) return@map candidate
                val file = candidate.position?.filename
                val prefix = deploymentBasePath(
                    framework, modules.tableFor(file),
                    applicationPath = { applicationPathFor(framework, file) },
                    codeBasePath = { codeBases.base(framework, file) },
                )
                val conflict = codeBases.conflict(framework, file)?.takeIf { CODE_BASE_PATH_TOKEN in framework.basePathKeys.flatten() }
                // An EMPTY template is a route whose path kosi could not name
                // (regex, unfolded, unresolved); prefixing it would invent
                // the base path itself as a served route.
                val based = if (prefix.isEmpty() || candidate.pathTemplate.isEmpty()) candidate
                else candidate.copy(pathTemplate = joinPaths(prefix, candidate.pathTemplate))
                if (conflict != null && based.pathUnresolved == null) based.copy(pathUnresolved = conflict) else based
            }
            .map { candidate -> withTransportParameters(candidate, module, pack, folder, folded) }
            .map { candidate -> withMediaAndAuthentication(candidate, module, pack, folder, lambdaLinks, folded) }
            .flatMap { candidate ->
                EndpointDetector.expandOptionalSegments(candidate.pathTemplate).map { path ->
                    if (path == candidate.pathTemplate) candidate
                    else candidate.copy(pathTemplate = path, pathParameters = EndpointDetector.pathParametersOf(path))
                }
            }
            .sortedWith(compareBy({ it.framework }, { it.pathTemplate }, { it.handlerSymbol }, { it.position?.filename.orEmpty() }))

        val apiEndpoints = all.mapIndexed { index, candidate ->
            val at = relPosition(candidate.position, attribution)
            val modulePath = candidate.position?.let { attribution.byAbsoluteFilePath[it.filename]?.second } ?: ""
            ApiEndpoint(
                id = "ep-" + (index + 1).toString().padStart(6, '0'),
                framework = candidate.framework,
                httpMethods = candidate.httpMethods,
                pathTemplate = candidate.pathTemplate,
                pathParameters = candidate.pathParameters,
                queryParameters = candidate.queryParameters,
                consumes = candidate.consumes,
                produces = candidate.produces,
                authentication = candidate.authentication,
                substantiated = candidate.substantiated ?: true,
                handlerSymbol = candidate.handlerSymbol,
                handlerCanonicalName = candidate.handlerSymbol,
                modulePath = modulePath,
                purl = attribution.purlByModulePath[modulePath] ?: "",
                position = at,
                exported = candidate.exported,
                permissions = candidate.permissions,
                deepLinkHosts = candidate.deepLinkHosts,
                reachableSources = emptyList(),
                sliceIds = emptyList(),
                foundBy = candidate.foundBy,
                pathUnresolved = candidate.pathUnresolved,
                anyMethod = candidate.anyMethod,
                transport = candidate.transport,
                routedBy = candidate.routedBy.mapNotNull { annotation ->
                    annotation.position?.let { RoutingAnnotation(annotation.fqn, attribution.libraryPurl(annotation.fqn)?.ifEmpty { null }, it) }
                }.distinct(),
            )
        }

        // ---- outbound services and URLs ---------------------------------------
        val outbounds = OutboundDetector.detect(module, folder, pack, folded)
        val services = outbounds.mapIndexed { index, outbound ->
            val modulePath = attribution.byAbsoluteFilePath[outbound.position.filename]?.second ?: ""
            ServiceRef(
                id = "svc-" + (index + 1).toString().padStart(6, '0'),
                name = serviceName(outbound),
                // A value kosi could not name (`<unresolved>`, a key-less
                // `${env}`) is not an endpoint: published as one, every such
                // service shared it, and a consumer joining url rows by
                // endpoint value (cdxgen) pooled every unresolved call site
                // under each of them (atom-tools#95 review).
                endpoints = listOfNotNull(outbound.endpoint ?: outbound.raw.takeUnless { it in OutboundDetector.NAMELESS_RAW }),
                authenticated = null,
                xTrustBoundary = null,
                protocol = outbound.protocol,
                clientLibrary = outbound.clientLibrary,
                clientPurl = attribution.byAbsoluteFilePath[outbound.position.filename]?.second
                    ?.let { attribution.purlByModulePath[it] } ?: "",
                resolution = outbound.resolution,
                position = relPosition(outbound.position, attribution) ?: outbound.position,
                sliceIds = emptyList(),
            )
        }
        val urls = outbounds.map { outbound ->
            val filePair = attribution.byAbsoluteFilePath[outbound.position.filename]
            UrlEvidence(
                url = outbound.endpoint ?: outbound.raw,
                raw = outbound.raw,
                resolution = outbound.resolution,
                kind = outbound.protocol,
                enclosingSymbol = outbound.enclosingSymbol,
                modulePath = filePair?.second ?: "",
                filePath = filePair?.first ?: outbound.position.filename,
                position = relPosition(outbound.position, attribution) ?: outbound.position,
            )
        }

        // ---- the config-resolution gate's two counts ---------------------------
        // The denominator is the values whose source is CONFIG-DERIVED (a
        // `${key}` template or a config-reader call); a literal is neither.
        val configDerived = outbounds.filter { it.resolution == "config" || it.raw.contains("\${") }
        val configResolved = configDerived.filter { it.resolution == "config" }

        return Result(
            apiEndpoints = apiEndpoints,
            services = services,
            urls = urls,
            sourceHandlers = apiEndpoints
                .filter { it.handlerSymbol.isNotEmpty() }
                .associate { it.handlerCanonicalName to SOURCE_CATEGORY },
            configValuesTotal = configDerived.size,
            configValuesResolved = configResolved.size,
            repositoriesCrudUnknown = crudUnknown.sorted(),
        )
    }

    /**
     * The handler's URL parameters, added to a candidate after detection.
     *
     * One pass over every candidate rather than one per detection branch,
     * because the question is the same whichever way the route was found: a
     * servlet mapped in `web.xml` reads `getParameter("q")` exactly as an
     * annotated one does. The route's own template is passed in because it
     * is what settles a `merged` reader's transport — which is only knowable
     * here, after the base path has been composed and the path normalised.
     */
    private fun withTransportParameters(
        candidate: EndpointDetector.Candidate,
        module: KirModule,
        pack: EndpointsPack,
        folder: KirValueFolder,
        annotationValues: Map<String, List<EndpointDetector.DeclAnnotation>>,
    ): EndpointDetector.Candidate {
        if (candidate.handlerSymbol.isEmpty()) return candidate
        val framework = pack.frameworks.firstOrNull { it.id == candidate.framework } ?: return candidate
        // The handler in the candidate's OWN file: one canonical name can be
        // a handler in each of several app modules.
        val file = candidate.position?.filename
        val fn = module.functions.firstOrNull {
            it.canonicalName == candidate.handlerSymbol && (file == null || sameFile(it.file, file))
        } ?: return candidate
        val read = EndpointDetector.transportParameters(fn, framework, folder, candidate.pathTemplate)
        val declaredByAnnotation = EndpointDetector.annotatedParameters(fn, framework) { param ->
            EndpointDetector.declaredIn(annotationValues[fn.canonicalName + "#" + param].orEmpty(), fn.file)
        }
        // The template's own variables stay authoritative for the path: a
        // route declares `{id}` whether or not the handler ever reads it.
        val path = (candidate.pathParameters + read.path + declaredByAnnotation.path).distinct().sorted()
        val query = (candidate.queryParameters + read.query + declaredByAnnotation.query).distinct().sorted()
        return candidate.copy(pathParameters = path, queryParameters = query)
    }

    /** The category an endpoint handler's parameters carry when the run asks for endpoint sources. */
    const val SOURCE_CATEGORY = "untrusted-input"

    /**
     * A candidate's `consumes`/`produces`/`authentication`, filled from the
     * same places the frameworks themselves read them. These three
     * lists were `emptyList()` on every endpoint kosi had ever emitted —
     * the information was in annotations the detector already loaded, and
     * in Ktor's case in the ENCLOSING call, and nothing looked at either.
     *
     *  - ANNOTATED frameworks: the handler's own annotations first, then
     *    the owning class's (a class-level `@RequestMapping(consumes=..)`
     *    covers every handler Spring would route to it).
     *  - DSL frameworks: authentication sits on the nesting chain —
     *    `authenticate("basic") { get { .. } }` — collected by walking the
     *    same lambda links the route prefixes use. Media annotations do not
     *    exist for a bare DSL route (the handler is a lambda with no
     *    annotations), so an honest empty stays empty.
     *
     * A framework the pack gives no media/auth annotations to reports empty
     * lists — empty because nothing declares them, which is the truth, not
     * a gap nobody has looked at.
     */
    private fun withMediaAndAuthentication(
        candidate: EndpointDetector.Candidate,
        module: KirModule,
        pack: EndpointsPack,
        folder: KirValueFolder,
        lambdaLinks: Map<String, EndpointDetector.LambdaLink>,
        annotationValues: Map<String, List<EndpointDetector.DeclAnnotation>>,
    ): EndpointDetector.Candidate {
        val framework = pack.frameworks.firstOrNull { it.id == candidate.framework }
        if (framework == null) return candidate
        val handler = candidate.handlerSymbol
        val owner = handler.substringBeforeLast('.')
        val file = candidate.position?.filename
        val handlerAnnotations = if (handler.isNotEmpty()) EndpointDetector.declaredIn(annotationValues[handler].orEmpty(), file) else emptyList()
        val ownerAnnotations = if (handler.isNotEmpty()) EndpointDetector.declaredIn(annotationValues[owner].orEmpty(), file) else emptyList()

        val consumes = sortedSetOf<String>()
        val produces = sortedSetOf<String>()
        val authentication = sortedSetOf<String>()
        // Media kinds are resolved as a SET across the framework's patterns
        // first: Spring's method-level composed annotation (@GetMapping)
        // REPLACES the class default (@RequestMapping) for its kind — and
        // matching each pattern independently would append the class default
        // beside the method's own, which Spring never routes.
        for (kind in listOf(io.cdxgen.kosi.models.KIND_CONSUMES, io.cdxgen.kosi.models.KIND_PRODUCES)) {
            val patterns = framework.mediaAnnotations.filter { it.kind == kind }
            if (patterns.isEmpty()) continue
            val target = when (kind) {
                io.cdxgen.kosi.models.KIND_CONSUMES -> consumes
                else -> produces
            }
            val methodValues = patterns.flatMap { media ->
                handlerAnnotations.filter { EndpointDetector.matches(it.fqn, media.pattern) }
                    .flatMap { mediaValuesOf(it, media) }
            }
            if (methodValues.isNotEmpty()) {
                target.addAll(methodValues)
            } else {
                target.addAll(
                    patterns.flatMap { media ->
                        ownerAnnotations.filter { EndpointDetector.matches(it.fqn, media.pattern) }
                            .flatMap { mediaValuesOf(it, media) }
                    },
                )
            }
        }
        for (auth in framework.authenticationAnnotations) {
            val hit = handlerAnnotations.firstOrNull { EndpointDetector.matches(it.fqn, auth.pattern) }
                ?: ownerAnnotations.firstOrNull { EndpointDetector.matches(it.fqn, auth.pattern) }
                ?: continue
            // An array-valued requirement (`@RolesAllowed(["a","b"])`) names
            // every entry; a single constant falls back to the plain value.
            val declared = hit.namedValues["value"] ?: listOfNotNull(hit.value)
            authentication.add(if (declared.isEmpty()) auth.scheme else "${auth.scheme}(${declared.joinToString(",")})")
        }
        authentication.addAll(authenticationChain(handler, framework, module, folder, lambdaLinks))
        if (consumes.isEmpty() && produces.isEmpty() && authentication.isEmpty()) return candidate
        return candidate.copy(
            consumes = consumes.toList(),
            produces = produces.toList(),
            authentication = authentication.toList(),
        )
    }

    /**
     * The media types one annotation declares: the NAMED argument the pack
     * names (Spring's `consumes = [...]`), or the annotation's positional
     * value arguments when the pack names none (JAX-RS's
     * `@Consumes("application/json")`).
     */
    private fun mediaValuesOf(
        annotation: EndpointDetector.DeclAnnotation?,
        media: io.cdxgen.kosi.models.MediaAnnotation,
    ): List<String> {
        annotation ?: return emptyList()
        if (media.argument.isNotEmpty()) {
            return annotation.namedValues[media.argument].orEmpty()
        }
        // The positional `value` arguments: namedValues carries a `value`
        // entry when written as `Consumes(value = [...])`, and the bare
        // positional form reduces to the single carried value.
        val named = annotation.namedValues["value"]
        if (named != null) return named
        return listOfNotNull(annotation.value)
    }

    /**
     * Authentication a DSL route inherits from its ENCLOSING nesting calls:
     * Ktor's `authenticate("basic") { get("/x") { .. } }` puts the handler
     * two lambda hops from the call that names the scheme. The walk is the
     * one [EndpointDetector] uses for route prefixes, over the same links,
     * collecting any hop whose creating call is the framework's
     * authentication wrapper.
     */
    private fun authenticationChain(
        handlerCanonical: String,
        framework: io.cdxgen.kosi.models.FrameworkModel,
        module: KirModule,
        folder: KirValueFolder,
        lambdaLinks: Map<String, EndpointDetector.LambdaLink>,
    ): List<String> {
        if (framework.authenticationDsl.isEmpty() || handlerCanonical.isEmpty()) return emptyList()
        val out = mutableListOf<String>()
        var current: String? = handlerCanonical
        var hops = 0
        while (current != null && hops < 8) {
            hops++
            val link = lambdaLinks[current] ?: break
            val call = link.creationCall
            val name = EndpointDetector.callName(call)
            if (name != null && framework.authenticationDsl.any { it.substringAfterLast('.') == name }) {
                val parent = module.functions.firstOrNull { it.canonicalName == link.parentFunction }
                val block = parent?.body?.blocks?.firstOrNull { it.instructions.any { it === call } }
                val index = block?.instructions?.indexOfFirst { it === call } ?: -1
                val args = when (call) {
                    is KirCall -> call.args
                    is KirDynamicCall -> call.args
                    else -> emptyList()
                }
                val folded = if (parent != null && block != null && index >= 0) {
                    args.firstOrNull()?.let { folder.valueAt(parent, block, index, it) }?.value
                } else {
                    null
                }
                out.add(if (folded.isNullOrEmpty()) name!! else "$name($folded)")
            }
            current = link.parentFunction
        }
        return out.reversed()
    }

    /**
     * The filter chain's handler. A filter serves EVERY verb, so its
     * candidate carries no method list — the empty list here is the honest
     * answer, not a missing one.
     */
    private const val DO_FILTER = "doFilter"

    private fun relPosition(position: Position?, attribution: Attribution): Position? {
        position ?: return null
        val rel = attribution.byAbsoluteFilePath[position.filename]?.first ?: position.filename
        return Position(rel, position.line, position.column)
    }

    private fun serviceName(outbound: OutboundDetector.Outbound): String {
        val value = outbound.endpoint ?: outbound.raw
        return when (outbound.protocol) {
            "jdbc" -> value.substringBefore(';').substringBefore('?')
            "http", "https" -> value.substringAfter("://").substringBefore('/').ifEmpty { value }
            else -> value
        }.ifEmpty { outbound.clientLibrary }
    }

    /**
     * The component's lifecycle entry, resolved against the workspace: an
     * activity publishes onCreate, a service onStartCommand, a receiver
     * onReceive, a provider query. A component whose class carries no such
     * method in the workspace publishes an EMPTY handler symbol — the
     * unresolved half of the resolved-handler denominator.
     */
    /**
     * Servlets mapped in `WEB-INF/web.xml` rather than by annotation. The
     * descriptor names the class and its URL patterns; the HTTP methods
     * come from the handler methods that class actually declares, read out
     * of the KIR — so a servlet that implements only `doGet` publishes a
     * GET route and not the whole verb set.
     */
    /**
     * Routes with no handler in source.
     *
     * Two kinds, both real attack surface and both invisible to a scanner
     * that only reads handlers:
     *
     *  - DEPENDENCY-implied: Actuator's endpoints and springdoc's API
     *    documents exist because the artifact is on the classpath. They are
     *    among the most probed paths on any Spring deployment, and kosi
     *    reported none of them.
     *  - REPOSITORY-implied: Spring Data REST exposes every repository
     *    interface as a collection resource named after the entity, with the
     *    full verb set, without anyone writing a controller.
     *
     * Both are published with `foundBy = "implicit"`, so a consumer can tell
     * a route that was read from code apart from one inferred from a
     * dependency.
     */
    private fun implicitEndpoints(
        module: KirModule,
        pack: EndpointsPack,
        dependencyCoordinates: Set<String>,
        configTable: ConfigResolver.ConfigTable,
        handledFrameworks: Set<String> = emptySet(),
    ): List<EndpointDetector.Candidate> {
        val out = mutableListOf<EndpointDetector.Candidate>()
        for (framework in pack.frameworks) {
            val present = framework.dependencyMarkers.any { marker ->
                dependencyCoordinates.any { it.contains(marker) }
            } || (framework.implicitWhenHandled && framework.id in handledFrameworks)
            if (present) {
                // The configured base REPLACES the framework's default —
                // Actuator served at `/ops` answers `/ops/health`, never
                // `/ops/actuator/health`.
                val base = framework.implicitBasePathKeys
                    .firstNotNullOfOrNull { key -> configTable[key]?.value?.trim()?.takeIf { it.isNotEmpty() } }
                    ?: framework.implicitBasePathDefault
                // EXPOSURE: Spring Boot exposes "only the health endpoint"
                // over HTTP unless `exposure.include` names more (`*` = all);
                // `exclude` wins. Every Actuator route used to be published
                // on every app with the starter — /env, /heapdump included.
                fun ids(key: String?): Set<String>? = key?.let { k ->
                    configTable[k]?.value?.split(',')?.map { it.trim().removeSurrounding("\"") }?.filter { it.isNotEmpty() }?.toSet()
                }
                val include = ids(framework.implicitExposureIncludeKey) ?: framework.implicitExposureDefault.toSet()
                val exclude = ids(framework.implicitExposureExcludeKey).orEmpty()
                fun exposed(id: String) = ("*" in include || id in include) && id !in exclude && "*" !in exclude
                val anyExposed = framework.implicitRoutes.any { r -> r.id.let { it != null && it != DISCOVERY_ID && exposed(it) } }
                for (route in framework.implicitRoutes) {
                    val id = route.id
                    val enabledKey = route.enabledKey
                    val pathKey = route.pathKey
                    if (id == DISCOVERY_ID) { if (!anyExposed) continue }
                    else if (id != null && !exposed(id)) continue
                    if (enabledKey != null && configTable[enabledKey]?.value?.trim() == "false") continue
                    if (!route.enabledByDefault && (enabledKey == null || configTable[enabledKey]?.value?.trim() != "true")) continue
                    // Per-endpoint path mapping (`path-mapping.health=healthz`)
                    // renames that endpoint's first segment.
                    val mapped = id?.let { framework.implicitPathMappingPrefix?.let { p -> configTable[p + id]?.value?.trim() } }
                    val routePath = when {
                        pathKey != null -> (configTable[pathKey]?.value?.trim()?.takeIf { it.isNotEmpty() } ?: route.path.removeSuffix(route.pathSuffix)) + route.pathSuffix
                        mapped != null -> "/" + mapped.trim('/') + route.path.removePrefix("/$id")
                        else -> route.path
                    }
                    val absolute = pathKey != null
                    out.add(
                        EndpointDetector.Candidate(
                            framework = framework.id,
                            httpMethods = route.methods,
                            pathTemplate = EndpointDetector.normalizePath(if (absolute) routePath else joinPaths(base, routePath)),
                            pathParameters = emptyList(),
                            handlerSymbol = "",
                            foundBy = "implicit",
                            position = null,
                            exported = true,
                            permissions = emptyList(),
                            deepLinkHosts = emptyList(),
                        ),
                    )
                }
            }
        }
        return out
    }

    /**
     * The same handler over a WebSocket upgrade, where the framework serves
     * one and config names its path ([io.cdxgen.kosi.models.FrameworkModel.servedAlsoAtKey]).
     * An unprovable value (profile-only, conflicting files) is published
     * with `pathUnresolved`, never dropped and never guessed.
     */
    private fun alsoServedAt(candidate: EndpointDetector.Candidate, pack: EndpointsPack, modules: ModuleConfigs): List<EndpointDetector.Candidate> {
        val framework = pack.frameworks.firstOrNull { it.id == candidate.framework } ?: return emptyList()
        val key = framework.servedAlsoAtKey ?: return emptyList()
        if (candidate.foundBy == "implicit") return emptyList()
        val configured = modules.tableFor(candidate.position?.filename)[key] ?: return emptyList()
        val path = configured.value?.trim()?.takeIf { it.isNotEmpty() }
        return listOf(
            candidate.copy(
                httpMethods = listOf("GET"),
                pathTemplate = path?.let { EndpointDetector.normalizePath(it) } ?: "",
                pathParameters = path?.let { EndpointDetector.pathParametersOf(it) } ?: emptyList(),
                pathUnresolved = if (path == null) "$key: no value a default run serves (set only by a non-default profile, or config files of one precedence disagree)" else candidate.pathUnresolved,
            ),
        )
    }

    /**
     * What SERVES a candidate, from the pack: a non-HTTP transport, the one
     * path every handler of a single-endpoint framework answers at
     * (GraphQL), or a cloud function's HTTP trigger.
     */
    private fun servingFacts(
        candidate: EndpointDetector.Candidate,
        pack: EndpointsPack,
        module: KirModule,
        annotationValues: Map<String, List<EndpointDetector.DeclAnnotation>>,
        modules: ModuleConfigs,
    ): EndpointDetector.Candidate {
        val framework = pack.frameworks.firstOrNull { it.id == candidate.framework } ?: return candidate
        var out = candidate
        if (framework.transport.isNotEmpty()) out = out.copy(transport = framework.transport)
        val file = candidate.position?.filename
        // An implicit route (GraphiQL, the schema printer) names its own
        // path; only HANDLERS are served at the framework's one endpoint.
        framework.servedAtDefault?.takeIf { candidate.foundBy != "implicit" }?.let { default ->
            val table = modules.tableFor(file)
            val configured = framework.servedAtKeys.firstNotNullOfOrNull { key -> table[key] }
            val path = when {
                configured == null -> default
                configured.value == null -> default.also {
                    out = out.copy(pathUnresolved = "${configured.key}: no value a default run serves (set only by a non-default profile, or config files of one precedence disagree)")
                }
                else -> configured.value.trim()
            }
            out = out.copy(
                pathTemplate = EndpointDetector.normalizePath(path),
                pathParameters = EndpointDetector.pathParametersOf(path),
                httpMethods = framework.servedAtMethods,
            )
        }
        if (framework.functionHttpTriggers.isNotEmpty()) {
            val fn = module.functions.firstOrNull {
                it.canonicalName == candidate.handlerSymbol && (file == null || sameFile(it.file, file))
            }
            val trigger = fn?.params?.firstNotNullOfOrNull { param ->
                if (param.annotations.none { a -> framework.functionHttpTriggers.any { EndpointDetector.matches(a, it) } }) return@firstNotNullOfOrNull null
                EndpointDetector.declaredIn(annotationValues[fn.canonicalName + "#" + param.name].orEmpty(), fn.file)
                    .firstOrNull { ann -> framework.functionHttpTriggers.any { EndpointDetector.matches(ann.fqn, it) } }
                    ?: EndpointDetector.DeclAnnotation("", null, 0)
            }
            if (trigger == null) {
                // A queue, timer or blob trigger: the function is real, and
                // it is not an HTTP route.
                return out.copy(transport = "function", pathTemplate = "", pathParameters = emptyList(), httpMethods = emptyList())
            }
            val route = trigger.namedValues["route"]?.firstOrNull()?.takeIf { it.isNotEmpty() } ?: candidate.pathTemplate.trimStart('/')
            val prefix = functionRoutePrefix(framework, modules.moduleRootOf(file))
            val path = EndpointDetector.normalizePath(joinPaths(prefix, route).let { if (it.startsWith("/")) it else "/$it" })
            val methods = trigger.namedValues["methods"].orEmpty()
                .map { it.substringAfterLast('.').uppercase() }
                .filter { it in setOf("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT") }
                .distinct()
            out = out.copy(
                pathTemplate = path,
                pathParameters = EndpointDetector.pathParametersOf(path),
                httpMethods = methods,
                anyMethod = methods.isEmpty(),
                routedBy = out.routedBy + trigger,
            )
        }
        return out
    }

    /** `host.json`'s route prefix for the module, else the framework's default. */
    private fun functionRoutePrefix(framework: io.cdxgen.kosi.models.FrameworkModel, moduleRoot: Path): String {
        val hostJson = moduleRoot.resolve("host.json")
        if (framework.functionRoutePrefixHostKey.isEmpty() || !SafeFiles.isRegularFile(hostJson)) {
            return framework.functionRoutePrefixDefault
        }
        return try {
            var node: io.cdxgen.kosi.schema.JsonValue? = io.cdxgen.kosi.schema.JsonReader.parse(SafeFiles.readString(hostJson) ?: return framework.functionRoutePrefixDefault)
            for (segment in framework.functionRoutePrefixHostKey.split('.')) {
                node = (node as? io.cdxgen.kosi.schema.JsonObj)?.members?.get(segment)
            }
            (node as? io.cdxgen.kosi.schema.JsonStr)?.value ?: framework.functionRoutePrefixDefault
        } catch (_: Exception) {
            framework.functionRoutePrefixDefault
        }
    }

    /**
     * gRPC's wire path is `/{Service-Name}/{method name}` (grpc
     * PROTOCOL-HTTP2.md), and Service-Name INCLUDES the proto package:
     * `/helloworld.Greeter/SayHello`. Only the `.proto` states the package
     * and the method's exact name (the Kotlin stub lower-cases its first
     * letter), so the project's `.proto` files are read — as text, like
     * every build input. A service no `.proto` declares keeps a best-effort
     * path and says so in `pathUnresolved`.
     */
    internal class ProtoServices(root: Path) {
        private class Service(val pkg: String, val rpcs: List<String>)

        private val services: Map<String, List<Service>> = run {
            val out = HashMap<String, MutableList<Service>>()
            val files = runCatching {
                java.nio.file.Files.walk(root).use { s ->
                    s.filter { it.toString().endsWith(".proto") && SafeFiles.isRegularFile(it) }.sorted().toList()
                }
            }.getOrDefault(emptyList())
            for (file in files) {
                val text = SafeFiles.readString(file).orEmpty()
                    .replace(Regex("""//[^\n]*"""), "").replace(Regex("""/\*.*?\*/""", RegexOption.DOT_MATCHES_ALL), "")
                val pkg = Regex("""\bpackage\s+([\w.]+)\s*;""").find(text)?.groupValues?.get(1).orEmpty()
                for (m in Regex("""\bservice\s+(\w+)\s*\{""").findAll(text)) {
                    val body = text.substring(m.range.last + 1).let { rest ->
                        var depth = 1; var k = 0
                        while (k < rest.length && depth > 0) { if (rest[k] == '{') depth++ else if (rest[k] == '}') depth--; k++ }
                        rest.substring(0, k)
                    }
                    val rpcs = Regex("""\brpc\s+(\w+)\s*\(""").findAll(body).map { it.groupValues[1] }.toList()
                    out.getOrPut(m.groupValues[1]) { mutableListOf() }.add(Service(pkg, rpcs))
                }
            }
            out
        }

        fun rpcPath(candidate: EndpointDetector.Candidate): EndpointDetector.Candidate {
            val parts = candidate.pathTemplate.trim('/').split('/')
            if (parts.size != 2) return candidate
            val (service, method) = parts
            val declared = services[service].orEmpty()
            val match = declared.singleOrNull()
            val rpc = match?.rpcs?.firstOrNull { it.equals(method, ignoreCase = true) }
            return when {
                match != null && rpc != null -> {
                    val name = if (match.pkg.isEmpty()) service else "${match.pkg}.$service"
                    candidate.copy(pathTemplate = "/$name/$rpc")
                }
                declared.size > 1 -> candidate.copy(
                    pathTemplate = "/$service/" + method.replaceFirstChar { it.uppercaseChar() },
                    pathUnresolved = "${declared.size} .proto files declare a service named $service; its package is ambiguous",
                )
                else -> candidate.copy(
                    pathTemplate = "/$service/" + method.replaceFirstChar { it.uppercaseChar() },
                    pathUnresolved = "no .proto in the tree declares service $service with this rpc; the package prefix and the " +
                        "method's exact name are not proven",
                )
            }
        }
    }

    /**
     * Config tables per build MODULE: the nearest directory at or above a
     * file that holds a build script, bounded by the analysed root. A file
     * with no module above it, and a candidate with no file, read the
     * root's table — which is what every lookup read before.
     */
    internal class ModuleConfigs(private val root: Path, private val rootTable: ConfigResolver.ConfigTable) {
        private val absoluteRoot = root.toAbsolutePath().normalize()
        private val tables = HashMap<Path, ConfigResolver.ConfigTable>()
        private val moduleOf = HashMap<String, Path>()

        fun moduleRootOf(file: String?): Path {
            if (file == null) return absoluteRoot
            return moduleOf.getOrPut(file) {
                val path = Path.of(file).let { if (it.isAbsolute) it else absoluteRoot.resolve(it) }.normalize()
                var dir: Path? = path.parent
                while (dir != null && dir.startsWith(absoluteRoot)) {
                    if (BUILD_SCRIPTS.any { SafeFiles.isRegularFile(dir!!.resolve(it)) }) return@getOrPut dir
                    if (dir == absoluteRoot) break
                    dir = dir.parent
                }
                absoluteRoot
            }
        }

        private val buildTexts = HashMap<Path, String?>()

        /**
         * Whether the build scripts from [file]'s module up to the analysed
         * root declare any of [markers] (artifact-name substrings). With no
         * build script anywhere on that chain, the resolved classpath
         * [coordinates] decide.
         */
        fun declaresDependency(file: String?, markers: List<String>, coordinates: Set<String>): Boolean {
            var dir: Path? = moduleRootOf(file)
            var sawBuildScript = false
            while (dir != null && dir.startsWith(absoluteRoot)) {
                val text = buildTexts.getOrPut(dir) {
                    BUILD_SCRIPTS.map { dir!!.resolve(it) }.filter { SafeFiles.isRegularFile(it) }
                        .takeIf { it.isNotEmpty() }
                        ?.joinToString("\n") { SafeFiles.readString(it).orEmpty() }
                }
                if (text != null) {
                    sawBuildScript = true
                    if (markers.any { text.contains(it) }) return true
                }
                if (dir == absoluteRoot) break
                dir = dir.parent
            }
            return !sawBuildScript && coordinates.any { c -> markers.any { c.contains(it) } }
        }

        fun tableFor(file: String?): ConfigResolver.ConfigTable {
            val module = moduleRootOf(file)
            if (module == absoluteRoot) return rootTable
            return tables.getOrPut(module) { ConfigResolver.load(module) }
        }

        private companion object {
            val BUILD_SCRIPTS = listOf("build.gradle.kts", "build.gradle", "pom.xml")
        }
    }

    /**
     * The Spring Data REST base path, per module. Spring applies the
     * `spring.data.rest.base-path` property and then every
     * `RepositoryRestConfigurer`, so a folded `setBasePath` argument wins
     * over the key. What cannot be proven — two config files in one module
     * disagreeing, a setter argument that does not fold, two setters with
     * different values — is NOT guessed: the path stays relative and
     * [EndpointDetector.Candidate.pathUnresolved] names why.
     */
    internal class DataRestBases(
        module: KirModule,
        private val pack: EndpointsPack,
        folder: KirValueFolder,
        private val modules: ModuleConfigs,
    ) {
        private class Setter(val value: String?, val detail: String)

        private val settersByModule: Map<Path, List<Setter>> = buildMap<Path, MutableList<Setter>> {
            val patterns = pack.frameworks.flatMap { it.dataRestBasePathSetters }
            if (patterns.isEmpty()) return@buildMap
            for (fn in module.functions) {
                val body = fn.body ?: continue
                for (block in body.blocks) {
                    for ((index, ins) in block.instructions.withIndex()) {
                        if (ins !is KirCall) continue
                        if (patterns.none { EndpointDetector.matches(ins.callee.fqn, it) }) continue
                        val arg = ins.args.firstOrNull()
                        val folded = arg?.let { folder.valueAt(fn, block, index, it) }
                        val proven = folded?.value?.takeIf {
                            folded.status == KirValueFolder.ValueStatus.LITERAL ||
                                folded.status == KirValueFolder.ValueStatus.FOLDED_CONST ||
                                folded.status == KirValueFolder.ValueStatus.FOLDED_TEMPLATE ||
                                folded.status == KirValueFolder.ValueStatus.CONFIG
                        }
                        val at = "${fn.canonicalName}:${if (ins.line > 0) ins.line else fn.line}"
                        getOrPut(modules.moduleRootOf(fn.file)) { mutableListOf() }.add(Setter(proven, at))
                    }
                }
            }
        }

        private val resolved = HashMap<Path, Pair<String, String?>>()

        /** (base, unresolved reason) for the module [file] belongs to. */
        fun baseFor(file: String?, framework: String): Pair<String, String?> {
            val module = modules.moduleRootOf(file)
            return resolved.getOrPut(module) {
                val setters = settersByModule[module].orEmpty()
                if (setters.isNotEmpty()) {
                    val unfolded = setters.firstOrNull { it.value == null }
                    val values = setters.mapNotNull { it.value }.distinct()
                    return@getOrPut when {
                        unfolded != null -> "" to "setBasePath argument did not fold at ${unfolded.detail}"
                        values.size > 1 -> "" to "setBasePath is called with ${values.size} different values in one module"
                        else -> values.single() to null
                    }
                }
                val keys = pack.frameworks.firstOrNull { it.id == framework }?.dataRestBasePathKeys.orEmpty()
                val table = modules.tableFor(file)
                for (key in keys) {
                    val entry = table[key] ?: continue
                    val value = entry.value?.trim() ?: return@getOrPut "" to "$key: no value a default run serves (set only by a non-default profile, or config files of one precedence disagree)"
                    return@getOrPut value to null
                }
                "" to null
            }
        }

        fun compose(candidate: EndpointDetector.Candidate): EndpointDetector.Candidate {
            val (base, unresolved) = baseFor(candidate.position?.filename, candidate.framework)
            val path = EndpointDetector.normalizePath(joinPaths(base, candidate.pathTemplate))
            return candidate.copy(
                pathTemplate = path,
                pathParameters = EndpointDetector.pathParametersOf(path),
                pathUnresolved = unresolved ?: candidate.pathUnresolved,
            )
        }
    }

    /**
     * Spring Data REST repository resources: one collection route, one item
     * route and one search route per exported query method, with the verbs
     * [FrameworkModel.repositoryRoutes] assigns and the repository's own
     * `exported = false` declarations removing the verbs they back.
     */
    private fun repositoryEndpoints(
        module: KirModule,
        pack: EndpointsPack,
        annotationValues: Map<String, List<EndpointDetector.DeclAnnotation>>,
        typeDeclarations: List<TypeDeclaration>,
        dependencyCoordinates: Set<String>,
        crudUnknown: MutableList<String>,
        modules: ModuleConfigs,
    ): List<EndpointDetector.Candidate> {
        val out = mutableListOf<EndpointDetector.Candidate>()
        // spring-data-commons 3.0 split PagingAndSortingRepository off
        // CrudRepository: before it, extending the former brought save,
        // findById and delete; from it, only the paged findAll.
        fun generationOf(framework: io.cdxgen.kosi.models.FrameworkModel): Int? {
            val artifact = framework.repositoryGenerationArtifact ?: return null
            // `group:artifact:version` from a resolved pin, or the jar's own
            // file name (`spring-data-commons-2.6.4.jar`) for an explicit
            // classpath entry that carries no coordinate.
            val fileVersion = Regex("^" + Regex.escape(artifact.substringAfter(':')) + "-(\\d+)\\.")
            return dependencyCoordinates.firstNotNullOfOrNull { coordinate ->
                if (coordinate.startsWith("$artifact:")) {
                    coordinate.removePrefix("$artifact:").substringBefore('.').toIntOrNull()
                } else {
                    fileVersion.find(coordinate)?.groupValues?.get(1)?.toIntOrNull()
                }
            }
        }
        for (framework in pack.frameworks) {
            if (framework.repositorySupertypes.isEmpty()) continue
            val commonsMajor = generationOf(framework)
            fun isRepository(supertypes: List<String>) =
                supertypes.any { st -> framework.repositorySupertypes.any { EndpointDetector.matches(st, it) } }
            // (canonical name, file) -> the file as the KIR spells it when a
            // member of the type lowered, else the root-relative spelling.
            val repositories = sortedMapOf<Pair<String, String>, List<String>>(compareBy({ it.first }, { it.second }))
            for (fn in module.functions) {
                if (!isRepository(fn.supertypes)) continue
                val owner = fn.canonicalName.substringBeforeLast('.')
                val existing = repositories.keys.firstOrNull { it.first == owner && sameFile(it.second, fn.file) }
                if (existing == null) repositories[owner to fn.file] = fn.supertypes
            }
            for (type in typeDeclarations) {
                if (!isRepository(type.supertypes)) continue
                if (repositories.keys.none { it.first == type.canonicalName && sameFile(it.second, type.file) }) {
                    repositories[type.canonicalName to type.file] = type.supertypes
                }
            }
            for ((key, supertypes) in repositories) {
                val (repository, file) = key
                // Spring Data REST exports a repository only where its
                // starter is on the module's classpath: a data-jdbc or
                // data-jpa module's CrudRepository serves no HTTP route.
                // Publishing one there made 37 spurious endpoints in the
                // corpus. The module's (or an enclosing) build script is the
                // evidence, read as text; classpath coordinates stand in only
                // for a tree with no build script at all.
                if (framework.repositoryDependencyMarkers.isNotEmpty() &&
                    !modules.declaresDependency(file, framework.repositoryDependencyMarkers, dependencyCoordinates)
                ) continue
                // The framework's own repository types (an in-source stub, a
                // decompiled dependency) are the supertypes, not resources.
                if (framework.repositorySupertypes.any { EndpointDetector.matches(repository, it) }) continue
                val resource = EndpointDetector.declaredIn(annotationValues[repository].orEmpty(), file)
                    .firstOrNull { ann -> framework.repositoryResourceAnnotations.any { EndpointDetector.matches(ann.fqn, it) } }
                if (resource?.namedValues?.get("exported")?.firstOrNull() == "false") continue
                val collection = resource?.namedValues?.get("path")?.firstOrNull()?.trim()?.trim('/')?.takeIf { it.isNotEmpty() }
                    ?: collectionNameOf(repository.substringAfterLast('.'))
                val declared = module.functions.filter { fn ->
                    fn.canonicalName.substringBeforeLast('.') == repository && sameFile(fn.file, file)
                }
                val hidden = mutableSetOf<String>()
                val searchPaths = sortedMapOf<String, String>()
                for (fn in declared) {
                    val name = fn.canonicalName.substringAfterLast('.')
                    val rest = EndpointDetector.declaredIn(annotationValues[fn.canonicalName].orEmpty(), fn.file)
                        .firstOrNull { ann -> framework.repositoryMethodAnnotations.any { EndpointDetector.matches(ann.fqn, it) } }
                    if (rest?.namedValues?.get("exported")?.firstOrNull() == "false") {
                        hidden.add(name)
                        continue
                    }
                    if (fn.body == null && name !in framework.repositoryCrudMethods && "override" !in fn.modifiers) {
                        searchPaths[name] = rest?.namedValues?.get("path")?.firstOrNull()?.trim()?.trim('/')
                            ?.takeIf { it.isNotEmpty() } ?: name
                    }
                }
                // Which backing methods the repository HAS. A CRUD supertype
                // brings them all; a paging-only one brings them only in the
                // generations whose paging type still extended the CRUD one.
                val paging = framework.repositoryPagingSupertypes
                val markers = framework.repositoryMarkerSupertypes
                fun isMarker(st: String) = markers.any { EndpointDetector.matches(st, it) }
                val crudSupertype = supertypes.any { st ->
                    framework.repositorySupertypes.any { EndpointDetector.matches(st, it) } &&
                        paging.none { EndpointDetector.matches(st, it) } && !isMarker(st)
                }
                val pagingSupertype = supertypes.any { st -> paging.any { EndpointDetector.matches(st, it) } }
                val all = framework.repositoryRoutes.flatMap { it.backedBy }.toSet()
                val available: Set<String> = when {
                    crudSupertype -> all
                    // The bare MARKER (`Repository<T, ID>`, Spring Data's
                    // "selectively exposing CRUD methods"): only what the
                    // interface itself declares exists.
                    !pagingSupertype -> emptySet()
                    commonsMajor != null && commonsMajor < framework.repositoryPagingCrudBelowMajor -> all
                    else -> {
                        if (commonsMajor == null) crudUnknown.add(repository)
                        framework.repositoryPagingMethods.toSet()
                    }
                } + declared.map { it.canonicalName.substringAfterLast('.') }
                val position = Position(
                    declared.firstOrNull()?.file ?: file,
                    declared.minOfOrNull { it.line } ?: 1,
                    1,
                )
                fun add(path: String, methods: List<String>, handler: String) {
                    if (methods.isEmpty()) return
                    val template = EndpointDetector.normalizePath(path)
                    out.add(
                        EndpointDetector.Candidate(
                            framework = framework.id,
                            httpMethods = methods,
                            pathTemplate = template,
                            pathParameters = EndpointDetector.pathParametersOf(template),
                            handlerSymbol = handler,
                            foundBy = "implicit",
                            position = position,
                            exported = true,
                            permissions = emptyList(),
                            deepLinkHosts = emptyList(),
                            dataRestBase = framework.dataRestBasePathMarkers.isNotEmpty(),
                        ),
                    )
                }
                for ((routePath, routes) in framework.repositoryRoutes.groupBy { it.path }.toSortedMap()) {
                    val served = routes.filter { route ->
                        route.backedBy.isEmpty() || route.backedBy.any { it in available && it !in hidden }
                    }
                    add("/$collection$routePath", served.map { it.method }.distinct(), repository)
                }
                if (searchPaths.isNotEmpty()) {
                    add("/$collection/search", listOf("GET"), repository)
                    for ((name, path) in searchPaths) add("/$collection/search/$path", listOf("GET"), "$repository.$name")
                }
            }
        }
        return out
    }

    internal fun sameFile(a: String, b: String): Boolean =
        EndpointDetector.declaredIn(listOf(EndpointDetector.DeclAnnotation("", null, 0, file = a)), b).isNotEmpty()

    /**
     * Spring Data REST's default collection name: the repository's entity,
     * lower-camel, pluralised the way its own `EvoInflector` does for the
     * regular cases (`OrderRepository` -> `orders`, `CategoryRepository` ->
     * `categories`). An irregular plural is NOT guessed at; the regular form
     * is reported and named as implicit.
     */
    internal fun collectionNameOf(repositoryName: String): String {
        val entity = repositoryName.removeSuffix("Repository").removeSuffix("Repo")
        if (entity.isEmpty()) return repositoryName.lowercase()
        val lower = entity.replaceFirstChar { it.lowercaseChar() }
        return when {
            lower.endsWith("y") && lower.length > 1 && lower[lower.length - 2] !in "aeiou" ->
                lower.dropLast(1) + "ies"
            lower.endsWith("s") || lower.endsWith("x") || lower.endsWith("ch") || lower.endsWith("sh") ->
                lower + "es"
            else -> lower + "s"
        }
    }

    /** SockJS protocol 0.3.3 URLs under a SockJS-enabled prefix, with the verbs each serves. */
    private val SOCKJS_ROUTES = listOf(
        "/info" to listOf("GET", "OPTIONS"),
        "/iframe.html" to listOf("GET"),
        "/websocket" to listOf("GET"),
        "/{server}/{session}/{transport}" to listOf("GET", "POST"),
    )

    /**
     * WebSocket handshakes registered in code (see
     * [io.cdxgen.kosi.models.HandshakeRegistration]): one GET endpoint per
     * folded path. The handler is the handler instance's class when the
     * call passes one (`addHandler(EchoHandler(), "/echo")`), else the
     * registering function itself, which is where the route is declared.
     * `.withSockJS()` anywhere on the registration's call chain adds the
     * SockJS transports under the same path.
     */
    private fun handshakeEndpoints(module: KirModule, pack: EndpointsPack, folder: KirValueFolder): List<EndpointDetector.Candidate> {
        val out = mutableListOf<EndpointDetector.Candidate>()
        for (framework in pack.frameworks) {
            if (framework.handshakeRegistrations.isEmpty()) continue
            for (fn in module.functions) {
                val all = fn.body?.blocks.orEmpty().flatMap { b -> b.instructions.mapIndexed { i, ins -> Triple(b, i, ins) } }
                for ((block, index, ins) in all) {
                    val name = when (ins) {
                        is KirCall -> ins.callee.fqn
                        is KirDynamicCall -> ins.name
                        else -> continue
                    }
                    val row = framework.handshakeRegistrations.firstOrNull { r ->
                        if (ins is KirCall) r.pattern == name else r.pattern.substringAfterLast('.') == name
                    } ?: continue
                    val args = (ins as? KirCall)?.args ?: (ins as KirDynamicCall).args
                    val result = (ins as? KirCall)?.result ?: (ins as KirDynamicCall).result
                    val pathArgs = args.drop(row.pathArgumentStart)
                    val paths = pathArgs.mapNotNull { folder.valueAt(fn, block, index, it)?.value }
                    if (paths.size < pathArgs.size || pathArgs.isEmpty()) {
                        out += EndpointDetector.Candidate(
                            framework = framework.id, httpMethods = listOf("GET"), pathTemplate = "", pathParameters = emptyList(),
                            handlerSymbol = fn.canonicalName, foundBy = "dsl", position = Position(fn.file, fn.line, fn.line),
                            exported = null, permissions = null, deepLinkHosts = null,
                            pathUnresolved = "${row.pattern.substringAfterLast('.')} registers a WebSocket handshake at a path that does not fold to a constant",
                        )
                    }
                    if (paths.isEmpty()) continue
                    val handlerClass = row.handlerArgument.takeIf { it >= 0 }?.let { args.getOrNull(it) }?.let { reg ->
                        (all.firstOrNull { (_, _, d) -> d is KirCall && d.result == reg }?.third as? KirCall)
                            ?.takeIf { it.callee.kind == io.cdxgen.kosi.kir.CallKind.CONSTRUCTOR }?.callee?.fqn
                    }
                    val handler = handlerClass?.let { cls ->
                        listOf("handleTextMessage", "handleBinaryMessage", "handleMessage", "afterConnectionEstablished")
                            .map { "$cls.$it" }.firstOrNull { c -> module.functions.any { it.canonicalName == c } } ?: cls
                    } ?: fn.canonicalName
                    // Follow the fluent chain for `.withSockJS()`.
                    var sockJs = false
                    var current = result
                    var hops = 0
                    while (current != null && hops++ < 8 && row.sockJs != null) {
                        val next = all.firstOrNull { (_, _, c) -> (c as? KirCall)?.receiver == current || (c as? KirDynamicCall)?.receiver == current }?.third ?: break
                        val nextName = (next as? KirCall)?.callee?.fqn?.substringAfterLast('.') ?: (next as? KirDynamicCall)?.name
                        if (nextName == row.sockJs) { sockJs = true; break }
                        current = (next as? KirCall)?.result ?: (next as? KirDynamicCall)?.result
                    }
                    for (path in paths) {
                        val routes = listOf("" to listOf("GET")) + if (sockJs) SOCKJS_ROUTES else emptyList()
                        for ((suffix, methods) in routes) {
                            val served = EndpointDetector.normalizePath(joinPaths(path, suffix))
                            out += EndpointDetector.Candidate(
                                framework = framework.id,
                                httpMethods = methods,
                                pathTemplate = served,
                                pathParameters = Regex("\\{([^}/]+)}").findAll(served).map { it.groupValues[1] }.toList(),
                                handlerSymbol = handler,
                                foundBy = "dsl",
                                position = Position(fn.file, fn.line, fn.line),
                                exported = null,
                                permissions = null,
                                deepLinkHosts = null,
                            )
                        }
                    }
                }
            }
        }
        return out
    }

    /**
     * Servlets and filters registered IN CODE, as the servlet mappings a
     * web.xml would declare. The pattern is Spring Boot's
     * `ServletRegistrationBean(ReportServlet(), "/reports")`, with the
     * bean's later `addUrlMappings(..)`/`setUrlMappings(listOf(..))` calls,
     * directly or inside `apply { }`/`also { }`. The servlet CLASS is the
     * constructor call passed as the first argument. A servlet held in a
     * variable of an interface type, or a pattern that does not fold, is
     * not guessed at, and no endpoint is published for it.
     */
    private fun registrationMappings(
        module: KirModule,
        pack: EndpointsPack,
        folder: KirValueFolder,
        unread: MutableList<EndpointDetector.Candidate>,
    ): List<WebXmlParser.ServletMapping> {
        val servletFramework = pack.frameworks.firstOrNull { it.registrationBeans.isNotEmpty() }?.id ?: "servlet"
        val rows = pack.frameworks.flatMap { it.registrationBeans }
        if (rows.isEmpty()) return emptyList()
        val out = mutableListOf<WebXmlParser.ServletMapping>()
        val byName = module.functions.associateBy { it.canonicalName }
        fun instructions(fn: KirFunction) = fn.body?.blocks.orEmpty().flatMap { b -> b.instructions.mapIndexed { i, ins -> Triple(b, i, ins) } }
        fun strings(fn: KirFunction, block: io.cdxgen.kosi.kir.KirBlock, index: Int, reg: String): List<String> {
            folder.valueAt(fn, block, index, reg)?.value?.let { return listOf(it) }
            // `setUrlMappings(listOf("/a", "/b"))`
            val built = instructions(fn).firstOrNull { (_, _, ins) -> ins is KirCall && ins.result == reg }?.third as? KirCall ?: return emptyList()
            if (built.callee.fqn.substringAfterLast('.') !in setOf("listOf", "setOf", "arrayOf", "mutableListOf")) return emptyList()
            return built.args.mapNotNull { a -> folder.valueAt(fn, block, index, a)?.value }
        }
        for (fn in module.functions) {
            val all = instructions(fn)
            for ((block, index, ins) in all) {
                val ctor = ins as? KirCall ?: continue
                if (ctor.callee.kind != io.cdxgen.kosi.kir.CallKind.CONSTRUCTOR) continue
                val row = rows.firstOrNull { it.pattern == ctor.callee.fqn } ?: continue
                val servletClass = ctor.args.firstOrNull()?.let { a ->
                    (all.firstOrNull { (_, _, d) -> d is KirCall && d.result == a }?.third as? KirCall)
                        ?.takeIf { it.callee.kind == io.cdxgen.kosi.kir.CallKind.CONSTRUCTOR }?.callee?.fqn
                }
                fun unreadRegistration(reason: String) {
                    unread += EndpointDetector.Candidate(
                        framework = servletFramework, httpMethods = emptyList(), pathTemplate = "", pathParameters = emptyList(),
                        handlerSymbol = servletClass ?: fn.canonicalName, foundBy = "dsl",
                        position = Position(fn.file, fn.line, fn.line), exported = null, permissions = null, deepLinkHosts = null,
                        pathUnresolved = reason,
                    )
                }
                val patterns = ctor.args.drop(1).flatMap { strings(fn, block, index, it) }.toMutableList()
                var unfolded = ctor.args.drop(1).count { strings(fn, block, index, it).isEmpty() && folder.valueAt(fn, block, index, it)?.value == null && !isBooleanLoad(all, it) }
                val aliases = mutableSetOf<String>().apply { ctor.result?.let(::add) }
                all.forEach { (_, _, s) -> if (s is KirStore && s.value in aliases) aliases.add(s.target) }
                for ((b, i, call) in all) {
                    if (call !is KirCall || call.receiver !in aliases) continue
                    val name = call.callee.fqn.substringAfterLast('.')
                    if (name in row.mappingMethods) call.args.forEach { patterns += strings(fn, b, i, it) }
                    // `bean.apply { addUrlMappings("/x") }`: the mapping call's
                    // receiver is the lambda's receiver (or its parameter for `also`).
                    // The stdlib scope functions are INLINED: `apply` lowers as
                    // an argument-less call followed by its body, whose calls
                    // on the implicit receiver carry no receiver register.
                    // Those following calls, up to the next registration
                    // constructor, are this bean's.
                    if (name in setOf("apply", "also", "run", "let", "with") && call.args.isEmpty()) {
                        for (k in i + 1 until b.instructions.size) {
                            val next = b.instructions[k] as? KirCall ?: continue
                            if (next.callee.kind == io.cdxgen.kosi.kir.CallKind.CONSTRUCTOR && rows.any { it.pattern == next.callee.fqn }) break
                            if (next.receiver == null && next.callee.fqn.substringBeforeLast('.') == row.pattern &&
                                next.callee.fqn.substringAfterLast('.') in row.mappingMethods
                            ) {
                                next.args.forEach { patterns += strings(fn, b, k, it) }
                            }
                        }
                    }
                    if (name in setOf("apply", "also", "run", "let")) {
                        val lambda = call.args.lastOrNull()?.let { a -> all.firstOrNull { (_, _, l) -> l is io.cdxgen.kosi.kir.KirLambda && l.result == a }?.third as? io.cdxgen.kosi.kir.KirLambda }
                        val body = lambda?.let { byName[it.function] } ?: continue
                        val bodyAll = instructions(body)
                        val selves = mutableSetOf("%r0", "%p0")
                        bodyAll.forEach { (_, _, s) -> if (s is KirStore && s.value in selves) selves.add(s.target) }
                        for ((lb, li, inner) in bodyAll) {
                            if (inner is KirCall && (inner.receiver in selves || inner.receiver == null) &&
                                inner.callee.fqn.substringAfterLast('.') in row.mappingMethods &&
                                inner.callee.fqn.substringBeforeLast('.') == row.pattern
                            ) {
                                inner.args.forEach { patterns += strings(body, lb, li, it) }
                            }
                        }
                    }
                }
                if (servletClass == null) {
                    unreadRegistration("${row.pattern.substringAfterLast('.')} registers a ${row.kind} kosi cannot name (not a constructor call)")
                    continue
                }
                if (unfolded > 0) unreadRegistration("${row.pattern.substringAfterLast('.')} maps $servletClass at a url pattern that does not fold to a constant")
                if (patterns.isEmpty()) {
                    if (unfolded == 0) unreadRegistration("${row.pattern.substringAfterLast('.')} maps $servletClass at no url pattern kosi could read")
                    continue
                }
                out += WebXmlParser.ServletMapping(
                    file = fn.file,
                    className = servletClass,
                    urlPatterns = patterns.distinct(),
                    kind = if (row.kind == "filter") WebXmlParser.KIND_FILTER else WebXmlParser.KIND_SERVLET,
                    foundBy = "dsl",
                )
            }
        }
        return out
    }

    private fun isBooleanLoad(all: List<Triple<io.cdxgen.kosi.kir.KirBlock, Int, io.cdxgen.kosi.kir.KirIns>>, reg: String): Boolean =
        all.any { (_, _, ins) -> ins is io.cdxgen.kosi.kir.KirLoad && ins.result == reg && ins.constant is io.cdxgen.kosi.kir.KirConstant.Bool }

    private fun webXmlEndpoints(
        module: KirModule,
        mappings: List<WebXmlParser.ServletMapping>,
        pack: EndpointsPack,
        root: Path,
    ): List<EndpointDetector.Candidate> {
        if (mappings.isEmpty()) return emptyList()
        // The SERVLET shape — class-declared routes dispatched to
        // convention-named methods — not merely "has handler names": Ratpack
        // names `handle` too, and the first such framework in pack order
        // took every web.xml mapping and matched none of its classes.
        val servlet = pack.frameworks.firstOrNull {
            it.handlerMethodNames.isNotEmpty() && it.classMappingAnnotations.isNotEmpty()
        } ?: return emptyList()
        // The descriptor's own authentication requirements: a
        // `<security-constraint>` names url-patterns and the roles that may
        // reach them — servlet spec 13.8 matching, exact / prefix / extension
        // — and every descriptor endpoint whose pattern matches carries the
        // requirement. The XML was already parsed for mappings; the
        // constraint element had been parsed past.
        val constraints = WebXmlParser.securityConstraints(root)
        val out = mutableListOf<EndpointDetector.Candidate>()
        for (mapping in mappings) {
            // A filter's handler is `doFilter` and nothing else; a servlet's
            // is any of the verb methods but NOT doFilter, or a servlet that
            // happened to define one would publish its routes twice.
            val names = servlet.handlerMethodNames.filter {
                if (mapping.kind == WebXmlParser.KIND_FILTER) it.name == DO_FILTER else it.name != DO_FILTER
            }
            val handlers = module.functions.filter { fn ->
                fn.syntheticCause == null &&
                    fn.canonicalName.substringBeforeLast('.') == mapping.className &&
                    names.any { it.name == fn.canonicalName.substringAfterLast('.') }
            }
            for (fn in handlers) {
                val named = names.firstOrNull { it.name == fn.canonicalName.substringAfterLast('.') }
                val methods = named?.methods.orEmpty()
                for (pattern in mapping.urlPatterns) {
                    val auth = constraints
                        .filter { c -> c.urlPatterns.any { cp -> urlPatternMatches(pattern, cp) } }
                        .map { c ->
                            when {
                                c.denyAll -> "security-constraint(denied)"
                                c.roles == listOf("*") -> "security-constraint(authenticated)"
                                else -> "security-constraint(${c.roles.joinToString(",")})"
                            }
                        }
                        .distinct()
                        .sorted()
                    out.add(
                        EndpointDetector.Candidate(
                            framework = servlet.id,
                            httpMethods = methods,
                            pathTemplate = EndpointDetector.normalizePath(pattern),
                            pathParameters = emptyList(),
                            handlerSymbol = fn.canonicalName,
                            foundBy = mapping.foundBy,
                            position = io.cdxgen.kosi.schema.Position(fn.file, fn.line, fn.line),
                            exported = true,
                            permissions = emptyList(),
                            deepLinkHosts = emptyList(),
                            authentication = auth,
                            anyMethod = methods.isEmpty() && named?.anyMethod == true,
                        ),
                    )
                }
            }
        }
        return out
    }

    /**
     * Servlet url-pattern matching (spec 13.8.2): a path MAPPED endpoint
     * (`/legacy` + wildcard) is constrained by a constraint pattern that is
     * an EXACT match or a PREFIX of it (`/legacy` + wildcard covers
     * `/legacy/report`); an EXTENSION mapping (star-dot form) matches a
     * constraint pattern of the same extension or the catch-all root
     * wildcard. Both sides are descriptor patterns, so the comparison is
     * pattern-to-pattern with the stricter (more specific) mapping winning:
     * a constraint on `/legacy` + wildcard constrains the endpoint mapped
     * at `/legacy/report`.
     */
    internal fun urlPatternMatches(mapping: String, constraint: String): Boolean {
        if (constraint == "/*") return true
        if (mapping == constraint) return true
        val constraintPrefix = constraint.removeSuffix("/*")
        if (constraint.endsWith("/*")) {
            if (mapping.startsWith("$constraintPrefix/")) return true
            // `/legacy/*` also covers the exact path `/legacy` itself.
            if (mapping == constraintPrefix) return true
        }
        if (constraint.startsWith("*.")) {
            if (mapping.endsWith(constraint.removePrefix("*"))) return true
            // Both patterns name the same extension.
            if (mapping.startsWith("*.") && mapping.removePrefix("*.") == constraint.removePrefix("*.")) return true
        }
        return false
    }

    /**
     * `Outer$Inner` (the manifest and Java spelling) and `Outer.Inner`
     * (the Kotlin one) are two spellings of ONE class. Comparing them
     * literally left every nested component unmatched — 37 of dagger's 42
     * unsubstantiated component names are nested test activities whose
     * class kosi had read.
     */
    private fun flatten(name: String): String = name.replace('$', '.')

    private fun manifestEndpoints(
        module: KirModule,
        manifests: List<AndroidManifestParser.Manifest>,
        pack: EndpointsPack,
        analysedDeclarations: Set<String>,
    ): List<EndpointDetector.Candidate> {
        val android = pack.frameworks.firstOrNull { it.kind == "manifest" } ?: return emptyList()
        val components = android.manifestComponents
        val analysedFlat = analysedDeclarations.mapTo(HashSet()) { flatten(it) }
        val out = mutableListOf<EndpointDetector.Candidate>()
        for (manifest in manifests) {
            for (component in manifest.components) {
                if (component.kind !in components && component.kind != "activity-alias") continue
                val lifecycle = lifecycleHandler(component.kind, module, component.className, analysedDeclarations)
                // The component's CLASS being among the analysed
                // declarations is what "kosi read this" means. A class that
                // was read but declares no lifecycle override (it inherits
                // the framework's) is substantiated WITHOUT a handler —
                // "read it, it overrides nothing" is a measurement, and
                // the rule only forbids passing "did not look" off as a
                // finding.
                val classRead = flatten(component.className) in analysedFlat
                out.add(
                    EndpointDetector.Candidate(
                        framework = android.id,
                        httpMethods = emptyList(),
                        pathTemplate = component.actions.firstOrNull()
                            ?: component.className.substringAfterLast('.'),
                        pathParameters = emptyList(),
                        handlerSymbol = lifecycle,
                        foundBy = "manifest",
                        position = Position(manifest.file, 1, 1),
                        exported = component.exported,
                        permissions = component.permissions.ifEmpty { null },
                        deepLinkHosts = component.deepLinkHosts.ifEmpty { null },
                        substantiated = classRead || lifecycle.isNotEmpty(),
                    ),
                )
            }
        }
        return out
    }

    private fun lifecycleHandler(
        kind: String,
        module: KirModule,
        className: String,
        analysedDeclarations: Set<String>,
    ): String {
        val methodNames = when (kind) {
            "activity", "activity-alias" -> listOf("onCreate")
            "service" -> listOf("onStartCommand", "onCreate")
            "receiver" -> listOf("onReceive")
            "provider" -> listOf("query")
            else -> return ""
        }
        val flatClass = flatten(className)
        val simple = flatClass.substringAfterLast('.')
        for (methodName in methodNames) {
            val found = module.functions.firstOrNull { fn ->
                fn.enclosingClass != null && fn.canonicalName.endsWith(".$methodName") && (
                    fn.enclosingClass == simple ||
                        flatten(fn.canonicalName).startsWith("$flatClass.") ||
                        flatClass.endsWith("." + flatten(fn.enclosingClass!!))
                    )
            } ?: continue
            return found.canonicalName
        }
        // The KIR holds Kotlin only, so a Java component's lifecycle
        // method was invisible here and a Java-only Android module reported
        // every component with an empty handler. The declaration table
        // holds both languages; it is the same fact, read where it exists.
        for (methodName in methodNames) {
            val exact = "$className.$methodName"
            if (exact in analysedDeclarations) return exact
            val found = analysedDeclarations.firstOrNull { flatten(it) == flatten(exact) } ?: continue
            return found
        }
        return ""
    }

    private fun buildLambdaLinks(module: KirModule): Map<String, EndpointDetector.LambdaLink> {
        val links = HashMap<String, EndpointDetector.LambdaLink>()
        for (fn in module.functions) {
            for (block in fn.body?.blocks.orEmpty()) {
                for (ins in block.instructions) {
                    val lambda = ins as? KirLambda ?: continue
                    val creation = block.instructions.firstOrNull { candidate ->
                        (candidate is KirCall || candidate is KirDynamicCall) && lambda.result in candidate.uses
                    } ?: continue
                    links[lambda.function] = EndpointDetector.LambdaLink(fn.canonicalName, creation)
                }
            }
        }
        return links
    }
    /**
     * The DEPLOYMENT base path a framework's routes are served under, from
     * its own [io.cdxgen.kosi.models.FrameworkModel.basePathKeys]: each group
     * is a set of alternatives (first key set wins), and the groups COMPOSE
     * in order — Spring MVC serves `server.servlet.context-path` +
     * `spring.mvc.servlet.path` + the mapping; Quarkus `quarkus.http.root-path`
     * + (`quarkus.rest.path` or `@ApplicationPath`) + the resource path. A
     * key belongs to ITS framework: a Micronaut context path is not a gRPC
     * or Azure prefix, which one repo-wide first-match list made it.
     * [APPLICATION_PATH_TOKEN] in a group stands for the framework's
     * `applicationPathAnnotations` value, consulted after the group's keys
     * (the property takes precedence over the annotation).
     */
    internal fun deploymentBasePath(
        framework: io.cdxgen.kosi.models.FrameworkModel,
        table: ConfigResolver.ConfigTable,
        applicationPath: () -> String? = { null },
        codeBasePath: () -> String? = { null },
    ): String {
        var base = ""
        for (group in framework.basePathKeys) {
            val value = group.firstNotNullOfOrNull { key ->
                when (key) {
                    APPLICATION_PATH_TOKEN -> applicationPath()
                    CODE_BASE_PATH_TOKEN -> codeBasePath()
                    else -> table[key]?.value?.trim()?.takeIf { it.isNotEmpty() && it != "/" }
                }
            }
            if (value != null) base = joinPaths(base, value)
        }
        return base
    }

    const val APPLICATION_PATH_TOKEN = "@applicationPath"

    /** A base path written in code; see [io.cdxgen.kosi.models.FrameworkModel.codeBasePathProperties]. */
    const val CODE_BASE_PATH_TOKEN = "@codeBasePath"

    /**
     * Base paths written IN CODE, per (framework, module): every write of a
     * [io.cdxgen.kosi.models.FrameworkModel.codeBasePathProperties] property
     * in a file that imports the framework, folded. One distinct value is
     * the module's base; two are two apps whose routes kosi cannot assign,
     * so the base is unproven (see [conflict]) and never picked.
     */
    internal class CodeBasePaths(
        private val module: KirModule,
        private val folder: KirValueFolder,
        private val modules: ModuleConfigs,
        private val importRootsByFile: Map<String, Set<String>>,
    ) {
        /** What one module's code says: folded values, unfolded writes, app-creation sites. */
        private data class Scan(val values: Set<String>, val writes: Int, val unfolded: Int, val sites: Int)

        private val cache = HashMap<Pair<String, Path?>, Scan>()

        private fun scan(framework: io.cdxgen.kosi.models.FrameworkModel, file: String?): Scan {
            if (framework.codeBasePathProperties.isEmpty()) return Scan(emptySet(), 0, 0, 0)
            val moduleRoot = modules.moduleRootOf(file)
            return cache.getOrPut(framework.id to moduleRoot) {
                val roots = with(EndpointDetector) { framework.dslPackages() }
                val out = sortedSetOf<String>()
                var writes = 0
                var unfolded = 0
                var sites = 0
                for (fn in module.functions) {
                    if (modules.moduleRootOf(fn.file) != moduleRoot) continue
                    val imports = importRootsByFile.entries.firstOrNull { (k, _) -> sameFile(k, fn.file) }?.value.orEmpty()
                    if (roots.none { it in imports }) continue
                    for (block in fn.body?.blocks.orEmpty()) {
                        for ((index, ins) in block.instructions.withIndex()) {
                            val site = when (ins) {
                                is KirCall -> ins.callee.fqn in framework.codeBasePathSites
                                is KirDynamicCall -> framework.codeBasePathSites.any { it.substringAfterLast('.') == ins.name }
                                else -> false
                            }
                            if (site) sites++
                            val set = ins as? io.cdxgen.kosi.kir.KirFieldSet ?: continue
                            val name = (set.path.elements.lastOrNull() as? io.cdxgen.kosi.kir.AccessPath.Element.Field)?.name ?: continue
                            if (name !in framework.codeBasePathProperties) continue
                            writes++
                            val value = folder.valueAt(fn, block, index, set.value)?.value?.trim()
                            if (value == null) unfolded++ else if (value.isNotEmpty() && value != "/") out += value
                        }
                    }
                }
                Scan(out, writes, unfolded, sites)
            }
        }

        /** The module's base path, only when every app the module creates is proven to use it. */
        fun base(framework: io.cdxgen.kosi.models.FrameworkModel, file: String?): String? =
            scan(framework, file).takeIf { conflict(framework, file) == null }?.values?.singleOrNull()

        /**
         * Why the base is unproven: two values in one module, a write whose
         * value does not fold, or more apps created than base-path writes
         * (one app's context path is not its sibling's).
         */
        fun conflict(framework: io.cdxgen.kosi.models.FrameworkModel, file: String?): String? {
            val s = scan(framework, file)
            val property = framework.codeBasePathProperties.joinToString("/")
            return when {
                s.values.size > 1 -> "$property is set to ${s.values.joinToString(" and ")} in one module; which app serves this route is not decided"
                s.unfolded > 0 -> "$property is set in code to a value that does not fold to a constant"
                s.writes > 0 && s.sites > s.writes -> "$property is set for ${s.writes} of the ${s.sites} apps this module creates; which app serves this route is not decided"
                else -> null
            }
        }
    }

    /** The implicit route that lists the exposed endpoints (Actuator's `/actuator`): served when any is exposed. */
    const val DISCOVERY_ID = "_links"

    /** `/api` + `/users` -> `/api/users`, with no doubled or missing slash. */
    internal fun joinPaths(base: String, path: String): String {
        if (base.isEmpty() || base == "/") return path
        val left = base.removeSuffix("/")
        val right = path.removePrefix("/")
        val prefix = if (left.startsWith("/")) left else "/$left"
        return if (right.isEmpty()) prefix else "$prefix/$right"
    }

    /**
     * Every annotation argument WRITTEN AS A REFERENCE — a constant
     * (`@GetMapping(Paths.USERS)`), a template (`@Controller("${API}/x")`) or
     * a concatenation (`API + "/x"`) the resolver could not evaluate (no jar,
     * or a library constant) — folded in its own file's scope, inside the
     * annotated declaration [values]' key names. A value that does not fold
     * stays in [EndpointDetector.DeclAnnotation.references], and a path
     * reader reports it unresolved instead of publishing its text.
     */
    internal fun foldReferences(
        values: Map<String, List<EndpointDetector.DeclAnnotation>>,
        scope: ConstTable.Scope,
    ): Map<String, List<EndpointDetector.DeclAnnotation>> = values.mapValues { (key, annotations) ->
        val enclosing = key.substringBefore('#')
        annotations.map { ann ->
            if (ann.references.isEmpty()) return@map ann
            val unfolded = HashSet<String>()
            fun fold(value: String): String {
                if (value !in ann.references) return value
                return scope.evaluate(value, ann.file, enclosing) ?: value.also { unfolded += it }
            }
            ann.copy(value = ann.value?.let(::fold), namedValues = ann.namedValues.mapValues { (_, vs) -> vs.map(::fold) }, references = unfolded)
        }
    }

}

/**
 * Workspace constants (`const val`, Java `static final String` fields and
 * interface constants) and the values they fold to.
 *
 * Two views. [fromSources] is keyed by the bare NAME (and `Owner.NAME`) for
 * the KIR value folder, which reads a `const val` by its last access-path
 * element. [scoped] is keyed by FULLY-QUALIFIED name and resolves a reference
 * the way the compiler does — the enclosing classes (a companion's members),
 * the file's explicit imports, its own package, its star imports — and never
 * falls back to a same-named constant somewhere else: `LibPaths.USERS` from a
 * library the run cannot see is unresolved, never `Local.USERS`
 * (atom-tools#95 review).
 */
object ConstTable {
    private val PATTERN = Regex(
        """(?:\bconst\s+val\s+|\bpublic\s+static\s+final\s+String\s+|\bstatic\s+final\s+String\s+)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"$\\]*)"(?=[ \t]*(?:$|;|}|//))""",
        RegexOption.MULTILINE,
    )

    /**
     * A `const val` whose initializer is not one plain literal: another
     * constant, a concatenation (`API + "/users"`) or a template
     * (`"$API/users"`, `"${Paths.API}/users"`). Kotlin folds these at compile
     * time, and route constants are routinely built this way (atom-tools#95).
     * The initializer runs to the end of the line.
     */
    private val COMPOSED = Regex("""\bconst\s+val\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*String\s*)?=\s*([^\n;]+)""")

    /**
     * A Java `String` field: `static final` in a class, or any field of an
     * interface (implicitly `public static final`). Its initializer runs to
     * the `;`; Java has no string templates, so `$` is a plain character.
     */
    private val JAVA_FIELD = Regex("""((?:\b(?:public|protected|private|static|final)\s+)*)String\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;{}]+);""")

    private val PACKAGE = Regex("""^\s*package\s+([A-Za-z_][\w.]*)""", RegexOption.MULTILINE)
    private val IMPORT = Regex("""^\s*import\s+(static\s+)?([A-Za-z_][\w.]*?)(\.\*)?(?:\s+as\s+([A-Za-z_]\w*))?\s*;?\s*$""", RegexOption.MULTILINE)

    /** One declared constant: its file, package, owner chain within the package, name, and literal or expression. */
    private data class Declared(val file: String, val pkg: String, val owner: String?, val name: String, val raw: String, val java: Boolean)

    /** What a file's names resolve through. */
    internal data class FileScope(val pkg: String, val imports: Map<String, String>, val stars: List<String>, val java: Boolean)

    private fun declarations(sourceTexts: Map<String, String>): List<Declared> {
        val out = mutableListOf<Declared>()
        for ((file, text) in sourceTexts) {
            val java = file.endsWith(".java")
            val pkg = PACKAGE.find(text)?.groupValues?.get(1).orEmpty()
            val spans = braceSpans(text)
            if (java) {
                for (match in JAVA_FIELD.findAll(text)) {
                    val at = spanAt(spans, match.range.first) ?: continue
                    // A FIELD: directly in a named class/interface body, not a
                    // local in a method body.
                    if (at.chain == null || !at.named) continue
                    val modifiers = match.groupValues[1]
                    if (!at.isInterface && !("static" in modifiers && "final" in modifiers)) continue
                    out += Declared(file, pkg, at.chain, match.groupValues[2], UNEVALUATED + match.groupValues[3].trim(), java = true)
                }
                continue
            }
            val literalStarts = HashSet<Int>()
            for (match in PATTERN.findAll(text)) {
                literalStarts.add(match.range.first)
                out += Declared(file, pkg, spanAt(spans, match.range.first)?.chain, match.groupValues[1], match.groupValues[2], java = false)
            }
            for (match in COMPOSED.findAll(text)) {
                if (match.range.first in literalStarts) continue
                val initializer = match.groupValues[2].substringBefore("//").trim()
                out += Declared(file, pkg, spanAt(spans, match.range.first)?.chain, match.groupValues[1], UNEVALUATED + initializer, java = false)
            }
        }
        return out
    }

    // Keyed by the `const val` NAME — deliberately name-unique: a
    // name mapping to two values anywhere is ambiguous and is REFUSED below
    // (filterValues size == 1), never guessed, so the non-unique key is the
    // mechanism, not a defect.
    fun fromSources(sourceTexts: Map<String, String>): Map<String, String> {
        val byName = HashMap<String, MutableSet<String>>()
        for (d in declarations(sourceTexts)) {
            byName.getOrPut(d.name) { mutableSetOf() }.add(d.raw)
            // `Holder.PATH` names its owner, so it stays unique where the bare
            // name is not (two objects each declaring PATH).
            val owner = d.owner?.substringAfterLast('.')
            if (owner != null) byName.getOrPut("$owner.${d.name}") { mutableSetOf() }.add(d.raw)
        }
        fun unique(key: String) = byName[key]?.singleOrNull()?.takeIf { !it.startsWith(UNEVALUATED) }
        // Fold to a fixpoint: each pass evaluates the expressions whose
        // references all have a unique value already. A cycle or an unknown
        // reference never folds, and its name stays out; a name declared as
        // a literal in one place and an expression in another keeps both,
        // and is refused unless they agree.
        fixpoint(byName.values) { expression ->
            evaluate(expression, templates = true) { reference ->
                val parts = reference.split('.')
                (if (parts.size >= 2) unique(parts.takeLast(2).joinToString(".")) else null) ?: unique(parts.last())
            }
        }
        return byName.filterValues { vs -> vs.size == 1 && !vs.first().startsWith(UNEVALUATED) }.mapValues { (_, vs) -> vs.first() }
    }

    /** The FQN-keyed view; see the class comment. */
    class Scope internal constructor(
        private val values: Map<String, String>,
        /** Every declared FQN, folded or not: an ambiguous one still shadows an outer scope. */
        private val declared: Set<String>,
        private val files: Map<String, FileScope>,
    ) {
        private val scopeByFile = HashMap<String, FileScope?>()

        private fun scopeOf(file: String?): FileScope? = file?.let { f ->
            scopeByFile.getOrPut(f) {
                files[f] ?: files.entries.firstOrNull { (k, _) -> sameFile(k, f) }?.value
            }
        }

        /**
         * The value [expression] folds to — a (qualified) constant name, a
         * string template or a `+` concatenation, as written in [file] inside
         * the declaration [enclosing] (a canonical name; its enclosing classes
         * are searched first). Null when any part does not fold.
         */
        fun evaluate(expression: String, file: String?, enclosing: String?): String? {
            val scope = scopeOf(file)
            return evaluate(expression, templates = scope?.java != true) { resolve(it, scope, enclosing, declared::contains, values::get) }
        }

        /** The value one reference names, or null. */
        fun resolve(reference: String, file: String?, enclosing: String?): String? =
            resolve(reference, scopeOf(file), enclosing, declared::contains, values::get)
    }

    fun scoped(sourceTexts: Map<String, String>): Scope {
        val files = sourceTexts.mapValues { (file, text) -> fileScopeOf(file, text) }
        val byFqn = HashMap<String, MutableSet<String>>()
        // Each expression folds in its OWN declaration's scope.
        val context = HashMap<Pair<String, String>, Declared>()
        for (d in declarations(sourceTexts)) {
            val fqn = listOf(d.pkg, d.owner.orEmpty(), d.name).filter { it.isNotEmpty() }.joinToString(".")
            byFqn.getOrPut(fqn) { mutableSetOf() }.add(d.raw)
            if (d.raw.startsWith(UNEVALUATED)) context[fqn to d.raw] = d
        }
        fun unique(key: String) = byFqn[key]?.singleOrNull()?.takeIf { !it.startsWith(UNEVALUATED) }
        var changed = true
        var passes = 0
        while (changed && passes++ < 16) {
            changed = false
            for ((fqn, values) in byFqn) {
                for (expression in values.filter { it.startsWith(UNEVALUATED) }) {
                    val d = context[fqn to expression] ?: continue
                    val scope = files[d.file]
                    val enclosing = listOf(d.pkg, d.owner.orEmpty()).filter { it.isNotEmpty() }.joinToString(".").ifEmpty { null }
                    val value = evaluate(expression.removePrefix(UNEVALUATED), templates = !d.java) { reference ->
                        resolve(reference, scope, enclosing, byFqn::containsKey, ::unique)
                    } ?: continue
                    values.remove(expression)
                    values.add(value)
                    changed = true
                }
            }
        }
        val final = byFqn.filterValues { vs -> vs.size == 1 && !vs.first().startsWith(UNEVALUATED) }.mapValues { (_, vs) -> vs.first() }
        return Scope(final, byFqn.keys.toHashSet(), files)
    }

    private fun fileScopeOf(file: String, text: String): FileScope {
        val imports = HashMap<String, String>()
        val stars = mutableListOf<String>()
        for (m in IMPORT.findAll(text)) {
            val name = m.groupValues[2]
            if (m.groupValues[3].isNotEmpty()) stars += name else imports[m.groupValues[4].ifEmpty { name.substringAfterLast('.') }] = name
        }
        return FileScope(PACKAGE.find(text)?.groupValues?.get(1).orEmpty(), imports, stars, file.endsWith(".java"))
    }

    /**
     * Kotlin's order for a name used in [enclosing] (Java's is the same for
     * these shapes): the enclosing classes, innermost first (a companion's
     * members are its class's); an explicit import, which shadows the package
     * and names a library when the table does not hold it; the file's own
     * package; the star imports, only when exactly one of them holds it.
     * `Companion` segments are dropped: `C1.Companion.X` is `C1.X`.
     */
    private fun resolve(
        reference: String,
        scope: FileScope?,
        enclosing: String?,
        declared: (String) -> Boolean,
        value: (String) -> String?,
    ): String? {
        // The FIRST scope that declares the name decides, folded or not: a
        // name it holds ambiguously (or not yet folded) never falls through
        // to a same-named constant further out.
        fun lookup(key: String): String? = value(key)
        fun holds(key: String) = declared(key)
        val ref = reference.split('.').filter { it != "Companion" }.joinToString(".")
        if (ref.isEmpty()) return null
        val head = ref.substringBefore('.')
        val pkg = scope?.pkg.orEmpty()
        var owner = enclosing?.takeIf { pkg.isEmpty() || it.startsWith("$pkg.") }
        while (owner != null && owner.length > pkg.length) {
            if (holds("$owner.$ref")) return lookup("$owner.$ref")
            owner = owner.substringBeforeLast('.', "").ifEmpty { null }
        }
        if (scope != null) {
            scope.imports[head]?.let { imported -> return lookup(imported + ref.removePrefix(head)) }
            val local = if (pkg.isEmpty()) ref else "$pkg.$ref"
            if (holds(local)) return lookup(local)
            val starred = scope.stars.map { "$it.$ref" }.filter(::holds)
            if (starred.isNotEmpty()) return starred.singleOrNull()?.let(::lookup)
        }
        // Already fully qualified (`com.acme.Paths.USERS`).
        return if ('.' in ref) lookup(ref) else null
    }

    private fun fixpoint(sets: Collection<MutableSet<String>>, eval: (String) -> String?) {
        var changed = true
        var passes = 0
        while (changed && passes++ < 16) {
            changed = false
            for (values in sets) {
                for (expression in values.filter { it.startsWith(UNEVALUATED) }) {
                    val value = eval(expression.removePrefix(UNEVALUATED)) ?: continue
                    values.remove(expression)
                    values.add(value)
                    changed = true
                }
            }
        }
    }

    private val OWNER = Regex("""\b(?:object|class|interface)\s+([A-Za-z_][A-Za-z0-9_]*)""")
    private val COMPANION = Regex("""\bcompanion\s+object\s*(?:([A-Za-z_][A-Za-z0-9_]*)\s*)?\{""")

    /** One brace span: its owner chain (null outside every named body), and whether it IS a named body. */
    private class Span(val range: IntRange, val chain: String?, val named: Boolean, val isInterface: Boolean)

    /** The innermost span containing [offset]. */
    private fun spanAt(spans: List<Span>, offset: Int): Span? =
        spans.filter { offset in it.range }.minByOrNull { it.range.last - it.range.first }

    /**
     * Every brace span in [text], with the dotted chain of named
     * `object`/`class`/`interface` bodies it sits in. A companion object's
     * members are named through the enclosing class (`C1.IN_COMPANION`), so
     * its span carries that chain. A class header may carry a primary
     * constructor with defaults (`class C(val a: String = "x") {`), so the
     * body brace is found past balanced parentheses. Braces inside strings,
     * characters and comments are skipped.
     */
    private fun braceSpans(text: String): List<Span> {
        val opens = HashMap<Int, Pair<String, Boolean>>()
        for (m in OWNER.findAll(text)) {
            val body = bodyBraceAfter(text, m.range.last + 1) ?: continue
            opens[body] = m.groupValues[1] to (m.value.startsWith("interface"))
        }
        val companions = COMPANION.findAll(text).mapTo(HashSet()) { it.range.last }
        val out = mutableListOf<Span>()
        data class Open(val at: Int, val chain: String?, val named: Boolean, val isInterface: Boolean)
        val stack = ArrayDeque<Open>()
        var i = 0
        while (i < text.length) {
            val c = text[i]
            when {
                text.startsWith("//", i) -> { i = text.indexOf('\n', i).let { if (it < 0) text.length else it }; continue }
                text.startsWith("/*", i) -> { i = text.indexOf("*/", i + 2).let { if (it < 0) text.length else it + 2 }; continue }
                text.startsWith("\"\"\"", i) -> { i = text.indexOf("\"\"\"", i + 3).let { if (it < 0) text.length else it + 3 }; continue }
                c == '"' -> {
                    i++
                    while (i < text.length && text[i] != '"' && text[i] != '\n') { if (text[i] == '\\') i++; i++ }
                }
                c == '\'' -> { i = (text.indexOf('\'', i + 1 + if (text.getOrNull(i + 1) == '\\') 1 else 0)).let { if (it < 0) i else it } }
                c == '{' -> {
                    val enclosing = stack.lastOrNull()?.chain
                    val open = when {
                        i in companions -> Open(i, enclosing, named = enclosing != null, isInterface = false)
                        opens[i] != null -> {
                            val (name, iface) = opens.getValue(i)
                            Open(i, if (enclosing == null) name else "$enclosing.$name", named = true, isInterface = iface)
                        }
                        else -> Open(i, enclosing, named = false, isInterface = false)
                    }
                    stack.addLast(open)
                }
                c == '}' -> stack.removeLastOrNull()?.let { o -> out.add(Span(o.at..i, o.chain, o.named, o.isInterface)) }
            }
            i++
        }
        return out
    }

    /** The `{` that opens the body of a class header starting at [from], past balanced `(..)` and `<..>`; null when it has none. */
    private fun bodyBraceAfter(text: String, from: Int): Int? {
        var depth = 0
        var i = from
        while (i < text.length) {
            when (text[i]) {
                '(', '<', '[' -> depth++
                ')', '>', ']' -> if (depth > 0) depth--
                '"' -> { i++; while (i < text.length && text[i] != '"' && text[i] != '\n') { if (text[i] == '\\') i++; i++ } }
                '{' -> if (depth == 0) return i
                '}', ';' -> if (depth == 0) return null
                '=' -> if (depth == 0) return null
            }
            if (depth == 0 && text.startsWith("class ", i) || depth == 0 && text.startsWith("fun ", i)) return null
            i++
        }
        return null
    }

    private fun sameFile(a: String, b: String): Boolean {
        val x = a.replace('\\', '/')
        val y = b.replace('\\', '/')
        return x == y || x.endsWith("/" + y.trimStart('/')) || y.endsWith("/" + x.trimStart('/'))
    }

    private const val UNEVALUATED = "\u0000expr:"
    private val REFERENCE = Regex("""[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*""")

    /**
     * `A + "/x"`, `"$A/x"`, `"${B.C}/x"`: literals and constants [constant]
     * resolves. [templates] is false for Java, where `$` is a character.
     */
    private fun evaluate(expression: String, templates: Boolean, constant: (String) -> String?): String? {
        val out = StringBuilder()
        var i = 0
        val e = expression.trim()
        var expectOperand = true
        while (i < e.length) {
            val c = e[i]
            when {
                c.isWhitespace() -> i++
                !expectOperand && c == '+' -> { expectOperand = true; i++ }
                // `object P { const val X = A + "/x" }` on one line: the
                // body's closing brace ends the initializer.
                !expectOperand && c == '}' -> break
                expectOperand && c == '(' -> {
                    // `(A + "/x")`: a parenthesised operand folds on its own.
                    var depth = 0
                    var j = i
                    while (j < e.length) { if (e[j] == '(') depth++ else if (e[j] == ')') { depth--; if (depth == 0) break }; j++ }
                    if (j >= e.length) return null
                    out.append(evaluate(e.substring(i + 1, j), templates, constant) ?: return null)
                    i = j + 1
                    expectOperand = false
                }
                expectOperand && c == '"' -> {
                    if (e.startsWith("\"\"\"", i)) return null
                    i++
                    while (i < e.length && e[i] != '"') {
                        when {
                            e[i] == '\\' -> return null
                            templates && e[i] == '$' && i + 1 < e.length && e[i + 1] == '{' -> {
                                val end = e.indexOf('}', i)
                                if (end < 0) return null
                                val reference = e.substring(i + 2, end).trim()
                                if (!REFERENCE.matches(reference)) return null
                                out.append(constant(reference) ?: return null)
                                i = end + 1
                            }
                            templates && e[i] == '$' && i + 1 < e.length && (e[i + 1].isLetter() || e[i + 1] == '_') -> {
                                var j = i + 1
                                while (j < e.length && (e[j].isLetterOrDigit() || e[j] == '_')) j++
                                out.append(constant(e.substring(i + 1, j)) ?: return null)
                                i = j
                            }
                            else -> out.append(e[i++])
                        }
                    }
                    if (i >= e.length) return null
                    i++
                    expectOperand = false
                }
                expectOperand && (c.isLetter() || c == '_') -> {
                    val match = REFERENCE.matchAt(e, i) ?: return null
                    out.append(constant(match.value) ?: return null)
                    i += match.value.length
                    expectOperand = false
                }
                else -> return null
            }
        }
        return if (expectOperand) null else out.toString()
    }
}
