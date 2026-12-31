package io.cdxgen.kosi.schema

/** An annotation of a framework that routes requests to a function. */
data class RoutingAnnotation(
    /** The full name of the framework's annotation, also when the code uses one of its own that carries it. */
    val name: String,
    /** Null when the library is not certain. */
    val libraryPurl: String?,
    /** Where the code has the annotation, or its own one that carries it. */
    val position: Position,
) {
    fun writeJson(w: JsonWriter) {
        w.beginObject()
        if (libraryPurl != null) w.str("libraryPurl", libraryPurl)
        w.str("name", name)
        position.writeJson(w, "position")
        w.endObject()
    }

    companion object {
        val COMPARATOR = compareBy<RoutingAnnotation>({ it.position.filename }, { it.position.line }, { it.position.column }, { it.name })
    }
}

/** ApiEndpoint — inbound HTTP/gRPC/GraphQL/Android entry points. */
data class ApiEndpoint(
    val id: String,
    val framework: String,
    val httpMethods: List<String>,
    val pathTemplate: String,
    val pathParameters: List<String>,
    val queryParameters: List<String>,
    val consumes: List<String>,
    val produces: List<String>,
    val authentication: List<String>,
    val handlerSymbol: String,
    val handlerCanonicalName: String,
    val modulePath: String,
    val purl: String,
    val position: Position?,
    val exported: Boolean?,
    val permissions: List<String>?,
    val deepLinkHosts: List<String>?,
    val reachableSources: List<String>,
    val sliceIds: List<String>,
    /**
     * How the endpoint was found — `annotation`, `dsl`, `manifest` or
     * `config`. A reviewer answers "why does kosi think this is an entry
     * point" with this field, so it travels on every endpoint.
     */
    val foundBy: String = "annotation",
    /**
     * Does the handler EXIST in the analysed code? A manifest
     * endpoint names a class the AndroidManifest declares; when no analysed
     * declaration matches (a library activity, or a run that discovered no
     * sources — dagger published 53 of them beside `no-sources`), the
     * endpoint is still a real manifest claim but kosi READ nothing of its
     * behaviour: `substantiated=false` says "did not look", never "found".
     */
    val substantiated: Boolean = true,
    /**
     * Present only when [pathTemplate] is known to be INCOMPLETE: the
     * deployment sets a base path kosi could not prove (config files in one
     * module disagree, a setter argument did not fold). The value names
     * why. Absent means the template is the full served path as far as the
     * analysed sources and config say.
     */
    val pathUnresolved: String? = null,
    /**
     * Present (true) only when the framework serves EVERY HTTP method at
     * this route — `@RequestMapping` without `method`, a servlet filter,
     * Vert.x `route()`. [httpMethods] is then empty by design; an empty list
     * WITHOUT this flag is a method kosi could not resolve.
     */
    val anyMethod: Boolean = false,
    /**
     * Present only for an endpoint NOT served over HTTP: `messaging`,
     * `grpc`, `android`, `function`. Absent means HTTP.
     */
    val transport: String? = null,
    /** The annotations that made kosi list the endpoint. Empty when no annotation did. */
    val routedBy: List<RoutingAnnotation> = emptyList(),
) {
    fun writeJson(w: JsonWriter, key: String? = null) {
        // Members arrive in the sorted order the writer contract promises,
        // which is also the order the bytes had when objects sorted them at
        // render time.
        w.beginObject(key)
        if (anyMethod) w.bool("anyMethod", true)
        w.beginArray("authentication")
        for (a in authentication.sorted()) w.str(a)
        w.endArray()
        w.beginArray("consumes")
        for (c in consumes.sorted()) w.str(c)
        w.endArray()
        w.beginArray("deepLinkHosts")
        for (d in (deepLinkHosts ?: emptyList()).sorted()) w.str(d)
        w.endArray()
        if (exported != null) w.bool("exported", exported) else w.nul("exported")
        w.str("foundBy", foundBy)
        w.str("framework", framework)
        w.str("handlerCanonicalName", handlerCanonicalName)
        w.str("handlerSymbol", handlerSymbol)
        w.beginArray("httpMethod")
        for (m in httpMethods.sorted()) w.str(m)
        w.endArray()
        w.str("id", id)
        w.str("modulePath", modulePath)
        w.beginArray("pathParameters")
        for (p in pathParameters.sorted()) w.str(p)
        w.endArray()
        w.str("pathTemplate", pathTemplate)
        if (pathUnresolved != null) w.str("pathUnresolved", pathUnresolved)
        w.beginArray("permissions")
        for (p in (permissions ?: emptyList()).sorted()) w.str(p)
        w.endArray()
        position?.writeJson(w, "position")
        w.beginArray("produces")
        for (p in produces.sorted()) w.str(p)
        w.endArray()
        w.str("purl", purl)
        w.beginArray("queryParameters")
        for (q in queryParameters.sorted()) w.str(q)
        w.endArray()
        w.beginArray("reachableSources")
        for (r in reachableSources.sorted()) w.str(r)
        w.endArray()
        if (routedBy.isNotEmpty()) {
            w.beginArray("routedBy")
            for (r in routedBy.sortedWith(RoutingAnnotation.COMPARATOR)) r.writeJson(w)
            w.endArray()
        }
        w.beginArray("sliceIds")
        for (s in sliceIds.sorted()) w.str(s)
        w.endArray()
        w.bool("substantiated", substantiated)
        if (transport != null) w.str("transport", transport)
        w.endObject()
    }

    companion object {
        val COMPARATOR = compareBy<ApiEndpoint>({ it.pathTemplate }, { it.handlerSymbol }, { it.id })
        val FOUND_BY = setOf("annotation", "dsl", "manifest", "config")
    }
}

/** ServiceRef — outbound dependencies, cdxgen services[]-shaped. */
data class ServiceRef(
    val id: String,
    val name: String,
    val endpoints: List<String>,
    val authenticated: Boolean?,
    val xTrustBoundary: Boolean?,
    val protocol: String,
    val clientLibrary: String,
    val clientPurl: String,
    val resolution: String,
    val position: Position?,
    val sliceIds: List<String>,
) {
    fun writeJson(w: JsonWriter, key: String? = null) {
        w.beginObject(key)
        if (authenticated != null) w.bool("authenticated", authenticated) else w.nul("authenticated")
        w.str("clientLibrary", clientLibrary)
        w.str("clientPurl", clientPurl)
        w.beginArray("endpoints")
        for (e in endpoints.sorted()) w.str(e)
        w.endArray()
        w.str("id", id)
        w.str("name", name)
        position?.writeJson(w, "position")
        w.str("protocol", protocol)
        w.str("resolution", resolution)
        w.beginArray("sliceIds")
        for (s in sliceIds.sorted()) w.str(s)
        w.endArray()
        if (xTrustBoundary != null) w.bool("x-trust-boundary", xTrustBoundary) else w.nul("x-trust-boundary")
        w.endObject()
    }

    companion object {
        val COMPARATOR = compareBy<ServiceRef>({ it.name }, { it.id })
    }
}

/** UrlEvidence — resolved and unresolved URL/host/JDBC strings. */
data class UrlEvidence(
    val url: String,
    val raw: String,
    val resolution: String,
    val kind: String,
    val enclosingSymbol: String,
    val modulePath: String,
    val filePath: String,
    val position: Position,
) {
    fun writeJson(w: JsonWriter, key: String? = null) {
        w.beginObject(key)
        w.str("enclosingSymbol", enclosingSymbol)
        w.str("filePath", filePath)
        w.str("kind", kind)
        w.str("modulePath", modulePath)
        position.writeJson(w, "position")
        w.str("raw", raw)
        w.str("resolution", resolution)
        w.str("url", url)
        w.endObject()
    }

    companion object {
        val COMPARATOR = compareBy<UrlEvidence>({ it.url }, { it.filePath }, { it.position.line })
        const val RESOLUTION_LITERAL = "literal"
        const val RESOLUTION_FOLDED = "folded"
        const val RESOLUTION_CONFIG = "config"
        const val RESOLUTION_ENV = "env"
        const val RESOLUTION_UNRESOLVED = "unresolved"
    }
}
