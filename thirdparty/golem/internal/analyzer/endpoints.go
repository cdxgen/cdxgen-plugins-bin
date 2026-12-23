package analyzer

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

var literalURLPattern = regexp.MustCompile(`(?i)\b(?:https?|grpc|grpcs|ws|wss)://[^\s"'<>` + "`" + `]+`)

var httpMethodNames = map[string]string{
	"GET": "GET", "POST": "POST", "PUT": "PUT", "PATCH": "PATCH", "DELETE": "DELETE", "HEAD": "HEAD", "OPTIONS": "OPTIONS",
	"Get": "GET", "Post": "POST", "Put": "PUT", "Patch": "PATCH", "Delete": "DELETE", "Head": "HEAD", "Options": "OPTIONS",
	"Handle": "", "HandleFunc": "", "Any": "ANY", "All": "ANY", "Use": "MIDDLEWARE",
}

type endpointFacts struct {
	endpoints []model.APIEndpoint
	urls      []model.ExternalURL
	// handlerLiterals joins a registration call site's position to an
	// inline func-literal handler written there, so the signature extractor
	// can enrich endpoints that resolve to no named function.
	handlerLiterals map[string]*ast.FuncLit
}

type endpointCallClassification struct {
	kind       string
	framework  string
	method     string
	path       string
	pathArg    int
	handlerArg int
	props      map[string]string
}

func (a *Analyzer) endpointFactsForPackage(pkg *packages.Package) endpointFacts {
	var facts endpointFacts
	for _, file := range pkg.Syntax {
		if file == nil {
			continue
		}
		fileFacts := a.endpointFactsForFile(pkg, file)
		facts.endpoints = append(facts.endpoints, fileFacts.endpoints...)
		facts.urls = append(facts.urls, fileFacts.urls...)
		for key, lit := range fileFacts.handlerLiterals {
			if facts.handlerLiterals == nil {
				facts.handlerLiterals = map[string]*ast.FuncLit{}
			}
			facts.handlerLiterals[key] = lit
		}
	}
	facts.endpoints = dedupeEndpoints(facts.endpoints)
	facts.urls = dedupeExternalURLs(facts.urls)
	// Enrich each endpoint with handler-signature evidence (path/query
	// parameters, request body, response type). This runs after dedup so
	// the handler body walk happens once per distinct endpoint.
	extractor := newHandlerSignatureExtractor(pkg, facts.handlerLiterals)
	for idx := range facts.endpoints {
		extractor.enrich(&facts.endpoints[idx])
	}
	return facts
}

func (a *Analyzer) endpointFactsForFile(pkg *packages.Package, file *ast.File) endpointFacts {
	facts := endpointFacts{}
	prefixByIdent := map[string]string{}
	// P-auth: the authentication middleware each route group carries, keyed
	// by the variable the group was assigned to, and the middleware attached
	// to a receiver through `Use(...)`.
	authByIdent := map[string][]string{}
	useByIdent := map[string][]string{}
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			a.recordRouteGroups(pkg.TypesInfo, x, prefixByIdent)
			a.recordGroupAuth(x, authByIdent)
		case *ast.ValueSpec:
			a.recordRouteGroupValues(pkg.TypesInfo, x, prefixByIdent)
			a.recordGroupAuthValues(x, authByIdent)
		case *ast.CallExpr:
			a.recordUseMiddleware(x, useByIdent)
			a.recordRouteBlock(pkg.TypesInfo, x, prefixByIdent)
			if ep, handlerExpr, ok := a.endpointForCall(pkg, x, prefixByIdent, authByIdent, useByIdent); ok {
				facts.endpoints = append(facts.endpoints, ep)
				if lit, ok := handlerExpr.(*ast.FuncLit); ok {
					if facts.handlerLiterals == nil {
						facts.handlerLiterals = map[string]*ast.FuncLit{}
					}
					facts.handlerLiterals[endpointPositionKey(ep.Range)] = lit
				}
			}
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				facts.urls = append(facts.urls, a.urlsForLiteral(pkg, x)...)
			}
		}
		return true
	})
	return facts
}

func (a *Analyzer) recordRouteGroups(info *types.Info, stmt *ast.AssignStmt, groups map[string]string) {
	for i, rhs := range stmt.Rhs {
		call, ok := rhs.(*ast.CallExpr)
		if !ok || i >= len(stmt.Lhs) {
			continue
		}
		ident, ok := stmt.Lhs[i].(*ast.Ident)
		if !ok || ident.Name == "_" {
			continue
		}
		if prefix, ok := a.groupPrefixForCall(info, call, groups); ok {
			groups[groupKey(info, ident)] = prefix
		}
	}
}

func (a *Analyzer) recordRouteGroupValues(info *types.Info, spec *ast.ValueSpec, groups map[string]string) {
	for i, rhs := range spec.Values {
		call, ok := rhs.(*ast.CallExpr)
		if !ok || i >= len(spec.Names) || spec.Names[i] == nil {
			continue
		}
		if prefix, ok := a.groupPrefixForCall(info, call, groups); ok {
			groups[groupKey(info, spec.Names[i])] = prefix
		}
	}
}

// recordGroupAuth records the authentication middleware a group assignment
// carries: `api := r.Group("/api", RequireAuth)`.
func (a *Analyzer) recordGroupAuth(stmt *ast.AssignStmt, groupAuth map[string][]string) {
	for i, rhs := range stmt.Rhs {
		call, ok := rhs.(*ast.CallExpr)
		if !ok || i >= len(stmt.Lhs) {
			continue
		}
		ident, ok := stmt.Lhs[i].(*ast.Ident)
		if !ok || ident.Name == "_" {
			continue
		}
		if decls, ok := a.groupAuthForCall(call, groupAuth); ok {
			groupAuth[ident.Name] = decls
		}
	}
}

func (a *Analyzer) recordGroupAuthValues(spec *ast.ValueSpec, groupAuth map[string][]string) {
	for i, rhs := range spec.Values {
		call, ok := rhs.(*ast.CallExpr)
		if !ok || i >= len(spec.Names) || spec.Names[i] == nil {
			continue
		}
		if decls, ok := a.groupAuthForCall(call, groupAuth); ok {
			groupAuth[spec.Names[i].Name] = decls
		}
	}
}

func (a *Analyzer) groupAuthForCall(call *ast.CallExpr, groupAuth map[string][]string) ([]string, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil {
		return nil, false
	}
	// gin/fiber `Group(prefix, handlers...)`, echo `Group(prefix, m...)`,
	// iris `Party(prefix, handlers...)`, and chi's `With(middlewares...)`
	// which returns a router rather than taking a prefix.
	switch sel.Sel.Name {
	case "Group", "Party", "With":
	default:
		return nil, false
	}
	base := ""
	if ident, ok := sel.X.(*ast.Ident); ok {
		base = ident.Name
	}
	receiverAuth := append([]string(nil), groupAuth[base]...)
	args := call.Args
	if sel.Sel.Name != "With" && len(args) > 0 {
		// The first argument is the path prefix, not middleware.
		args = args[1:]
	}
	decls := dedupeAuth(append(receiverAuth, authFromExprs(args)...))
	if len(decls) == 0 {
		return nil, false
	}
	return decls, true
}

// recordUseMiddleware records `r.Use(RequireAuth)` against its receiver.
// gin, echo, chi and fiber all spell this the same way.
func (a *Analyzer) recordUseMiddleware(call *ast.CallExpr, useAuth map[string][]string) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil || sel.Sel.Name != "Use" || len(call.Args) == 0 {
		return
	}
	ident, ok := sel.X.(*ast.Ident)
	if !ok {
		return
	}
	if found := authFromExprs(call.Args); len(found) > 0 {
		useAuth[ident.Name] = dedupeAuth(append(useAuth[ident.Name], found...))
	}
}

func (a *Analyzer) groupPrefixForCall(info *types.Info, call *ast.CallExpr, groups map[string]string) (string, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel == nil || len(call.Args) == 0 {
		return "", false
	}
	if sel.Sel.Name != "Group" && sel.Sel.Name != "Party" {
		return "", false
	}
	prefix, ok := stringLiteral(call.Args[0])
	if !ok {
		return "", false
	}
	return joinRoutePath(a.routePrefix(info, sel.X, groups), prefix), true
}

// routePrefix is the path prefix of the router an expression names: a variable
// a group was assigned to, or a chain such as r.Group("/a").Group("/b"), in
// which With and Use keep the prefix of their receiver.
func (a *Analyzer) routePrefix(info *types.Info, router ast.Expr, groups map[string]string) string {
	switch x := ast.Unparen(router).(type) {
	case *ast.Ident:
		return groups[groupKey(info, x)]
	case *ast.CallExpr:
		if prefix, ok := a.groupPrefixForCall(info, x, groups); ok {
			return prefix
		}
		if sel, ok := x.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "With" || sel.Sel.Name == "Use") {
			return a.routePrefix(info, sel.X, groups)
		}
	}
	return ""
}

// recordRouteBlock gives the router parameter of a route block its prefix:
// chi and fiber r.Route("/prefix", func(r Router) { ... }), and chi
// r.Group(func(r Router) { ... }), which keeps the prefix it has.
func (a *Analyzer) recordRouteBlock(info *types.Info, call *ast.CallExpr, groups map[string]string) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || len(call.Args) == 0 {
		return
	}
	prefix := ""
	switch {
	case sel.Sel.Name == "Route" && len(call.Args) == 2:
		if prefix, ok = stringLiteral(call.Args[0]); !ok {
			return
		}
	case sel.Sel.Name == "Group" && len(call.Args) == 1:
	default:
		return
	}
	block, ok := call.Args[len(call.Args)-1].(*ast.FuncLit)
	if !ok || len(block.Type.Params.List) != 1 || len(block.Type.Params.List[0].Names) != 1 {
		return
	}
	groups[groupKey(info, block.Type.Params.List[0].Names[0])] = joinRoutePath(a.routePrefix(info, sel.X, groups), prefix)
}

// groupKey tells variables of the same name apart, such as the router
// parameter of a nested route block.
func groupKey(info *types.Info, ident *ast.Ident) string {
	if info != nil {
		if object := info.ObjectOf(ident); object != nil {
			return fmt.Sprintf("%s@%d", ident.Name, object.Pos())
		}
	}
	return ident.Name
}

// handlerFunction names the declared function a handler expression refers
// to, the way the call graph names its node, through a conversion such as
// http.HandlerFunc(f).
func handlerFunction(pkg *packages.Package, expr ast.Expr) string {
	if expr == nil || pkg.TypesInfo == nil {
		return ""
	}
	expr = ast.Unparen(expr)
	if call, ok := expr.(*ast.CallExpr); ok && len(call.Args) == 1 {
		if tv, ok := pkg.TypesInfo.Types[call.Fun]; ok && tv.IsType() {
			return handlerFunction(pkg, call.Args[0])
		}
	}
	var ident *ast.Ident
	switch x := expr.(type) {
	case *ast.Ident:
		ident = x
	case *ast.SelectorExpr:
		ident = x.Sel
	default:
		return ""
	}
	if function, ok := pkg.TypesInfo.Uses[ident].(*types.Func); ok {
		return function.FullName()
	}
	return ""
}

// endpointForCall recognizes one route-registration (or listener / RPC
// registration) call. It returns the call's handler argument expression so
// inline func literals can be joined back to the endpoint by position.
func (a *Analyzer) endpointForCall(pkg *packages.Package, call *ast.CallExpr, groups map[string]string, groupAuth map[string][]string, useAuth map[string][]string) (model.APIEndpoint, ast.Expr, bool) {
	name, receiver := callSelectorName(call)
	if name == "" {
		return model.APIEndpoint{}, nil, false
	}
	symbol := a.endpointCallSymbol(pkg, call)
	framework := endpointFramework(symbol, name)
	classification, ok := classifyEndpointCall(symbol, name, framework, len(call.Args))
	if !ok {
		return model.APIEndpoint{}, nil, false
	}
	framework = classification.framework
	method := classification.method
	pathArg := classification.pathArg
	handlerArg := classification.handlerArg
	kind := classification.kind
	path := classification.path
	props := classification.props

	if path == "" && pathArg >= 0 && len(call.Args) > pathArg {
		path, _ = stringLiteral(call.Args[pathArg])
	}
	// Compose the group prefix before the empty-path guard so idiomatic
	// group-root registrations like `users.GET("", handler)` resolve to the
	// group's prefix instead of being dropped as pathless. Gin, chi, echo,
	// iris, and fiber all support this pattern. Receivers with no known
	// group still yield an empty path and are filtered below.
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		path = joinRoutePath(a.routePrefix(pkg.TypesInfo, sel.X, groups), path)
	}
	if path == "" && kind != "http-listener" && kind != "rpc-service" {
		return model.APIEndpoint{}, nil, false
	}
	// gin and fiber declare `GET(path string, handlers ...HandlerFunc)` and
	// run the handlers in order, so the ENDPOINT is the last argument and
	// everything before it is middleware. A fixed handler index named the
	// first middleware as the handler on every guarded route.
	if shapeForFramework(framework).handlerLast && len(call.Args) > handlerArg {
		handlerArg = len(call.Args) - 1
	}
	handler := ""
	var handlerExpr ast.Expr
	if len(call.Args) > handlerArg {
		handlerExpr = call.Args[handlerArg]
		handler = exprEndpointName(handlerExpr)
	}
	auth, authSource := authForRoute(framework, receiver, call, handlerArg, groupAuth, useAuth[receiver])
	r := a.nodeRange(call)
	scheme, host, cleanPath, cleanURL := endpointAddressParts(kind, path)
	if cleanPath != "" {
		path = cleanPath
	}
	id := stableID(pkg.ID, "endpoint", kind, method, path, handler, r.Start.Filename, fmt.Sprint(r.Start.Line), fmt.Sprint(r.Start.Column))
	if a.registrations == nil {
		a.registrations = map[string]token.Pos{}
	}
	a.registrations[id] = call.Lparen
	// Without the SSA form only a handler named at the call is known.
	var handlers []string
	if function := handlerFunction(pkg, handlerExpr); function != "" {
		handlers = []string{function}
	}
	return model.APIEndpoint{HandlerFunctions: handlers, ID: id, Kind: kind, Framework: framework, Method: method, Path: path, Host: host, Scheme: scheme, URL: cleanURL, Handler: handler, PackagePath: pkg.PkgPath, UsageScope: fileRole(r.Start.Filename), Range: r, Properties: cleanProperties(props), Authentication: auth, AuthenticationSource: authSource}, handlerExpr, true
}

func classifyEndpointCall(symbol, name, framework string, argCount int) (endpointCallClassification, bool) {
	classification := endpointCallClassification{
		kind:       "http-route",
		framework:  framework,
		method:     "",
		path:       "",
		pathArg:    0,
		handlerArg: 1,
		props:      map[string]string{},
	}
	switch {
	case strings.Contains(symbol, "net/http.HandleFunc") || strings.Contains(symbol, "net/http.Handle") || name == "HandleFunc" || name == "Handle":
		classification.framework = firstNonEmpty(framework, "net/http")
	case strings.Contains(symbol, "ListenAndServe") || name == "ListenAndServe" || name == "ListenAndServeTLS":
		classification.kind = "http-listener"
		classification.framework = firstNonEmpty(framework, "net/http")
		classification.handlerArg = 1
		classification.props["listener"] = "true"
		if name == "ListenAndServeTLS" {
			classification.props["tls"] = "true"
		}
	case strings.Contains(symbol, "grpc-gateway") && strings.Contains(name, "Register"):
		classification.framework = firstNonEmpty(framework, "grpc-gateway")
		classification.method = "ANY"
		classification.path = name
		classification.pathArg = -1
		classification.handlerArg = 0
		if argCount > 0 {
			classification.handlerArg = argCount - 1
		}
	case strings.Contains(symbol, "Register") && strings.Contains(symbol, "Server"):
		classification.kind = "rpc-service"
		classification.framework = firstNonEmpty(framework, "grpc")
		classification.path = name
		classification.method = "RPC"
		classification.pathArg = -1
		classification.handlerArg = 1
	case framework == "connectrpc" && strings.Contains(strings.ToLower(name), "handler"):
		classification.kind = "rpc-service"
		classification.framework = "connectrpc"
		classification.path = name
		classification.method = "RPC"
		classification.pathArg = -1
		classification.handlerArg = 0
		if argCount > 0 {
			classification.handlerArg = argCount - 1
		}
	case framework == "fasthttp" && (strings.Contains(symbol, "ListenAndServe") || name == "ListenAndServeTLS"):
		classification.kind = "http-listener"
		classification.framework = "fasthttp"
		classification.handlerArg = 1
		classification.props["listener"] = "true"
	case isFrameworkRouteName(name):
		if (framework == "" || framework == "net/http") && isTitleCaseHTTPMethod(name) {
			return endpointCallClassification{}, false
		}
		classification.method = httpMethodNames[name]
		if classification.method == "" {
			if name == "Router" {
				classification.method = "ANY"
			} else {
				classification.method = strings.ToUpper(name)
			}
		}
	default:
		return endpointCallClassification{}, false
	}
	return classification, true
}

func isTitleCaseHTTPMethod(name string) bool {
	switch name {
	case "Get", "Post", "Put", "Patch", "Delete", "Head", "Options":
		return true
	default:
		return false
	}
}

func callSelectorName(call *ast.CallExpr) (string, string) {
	switch fun := call.Fun.(type) {
	case *ast.SelectorExpr:
		receiver := ""
		if ident, ok := fun.X.(*ast.Ident); ok {
			receiver = ident.Name
		}
		return fun.Sel.Name, receiver
	case *ast.Ident:
		return fun.Name, ""
	default:
		return "", ""
	}
}

func (a *Analyzer) endpointCallSymbol(pkg *packages.Package, call *ast.CallExpr) string {
	if pkg == nil || pkg.TypesInfo == nil || call == nil {
		return ""
	}
	switch fun := call.Fun.(type) {
	case *ast.SelectorExpr:
		if obj := pkg.TypesInfo.Uses[fun.Sel]; obj != nil {
			return objectSymbolName(obj)
		}
	case *ast.Ident:
		if obj := pkg.TypesInfo.Uses[fun]; obj != nil {
			return objectSymbolName(obj)
		}
	}
	return ""
}

func objectSymbolName(obj types.Object) string {
	if obj == nil {
		return ""
	}
	if obj.Pkg() != nil {
		return obj.Pkg().Path() + "." + obj.Name()
	}
	return obj.Name()
}

func endpointFramework(symbol string, name string) string {
	lower := strings.ToLower(symbol + " " + name)
	switch {
	case strings.Contains(lower, "github.com/gin-gonic/gin"):
		return "gin"
	case strings.Contains(lower, "github.com/go-chi/chi"):
		return "chi"
	case strings.Contains(lower, "github.com/gorilla/mux"):
		return "gorilla/mux"
	case strings.Contains(lower, "github.com/labstack/echo"):
		return "echo"
	case strings.Contains(lower, "github.com/gofiber/fiber"):
		return "fiber"
	case strings.Contains(lower, "github.com/grpc-ecosystem/grpc-gateway"):
		return "grpc-gateway"
	case strings.Contains(lower, "connectrpc.com/connect"):
		return "connectrpc"
	case strings.Contains(lower, "github.com/valyala/fasthttp"):
		return "fasthttp"
	case strings.Contains(lower, "github.com/kataras/iris"):
		return "iris"
	case strings.Contains(lower, "github.com/beego/beego"):
		return "beego"
	case strings.Contains(lower, "github.com/gobuffalo/buffalo"):
		return "buffalo"
	case strings.Contains(lower, "github.com/99designs/gqlgen") || strings.Contains(lower, "graphql"):
		return "graphql"
	case strings.Contains(lower, "google.golang.org/grpc") || strings.Contains(name, "Register"):
		return "grpc"
	case strings.Contains(lower, "net/http"):
		return "net/http"
	default:
		return ""
	}
}

func isFrameworkRouteName(name string) bool {
	if _, ok := httpMethodNames[name]; ok {
		return true
	}
	upper := strings.ToUpper(name)
	_, ok := httpMethodNames[upper]
	return ok || name == "HandleFunc" || name == "Handle" || name == "Methods" || name == "Path" || name == "PathPrefix" || name == "Router"
}

func stringLiteral(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	v, err := strconvUnquote(lit.Value)
	return v, err == nil
}

func strconvUnquote(s string) (string, error) {
	if unquoted, err := strconv.Unquote(s); err == nil {
		return unquoted, nil
	}
	return strings.Trim(s, "\"`"), nil
}

func exprEndpointName(expr ast.Expr) string {
	switch x := expr.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return exprString(x)
	case *ast.FuncLit:
		return "func literal"
	case *ast.CallExpr:
		for i := len(x.Args) - 1; i >= 0; i-- {
			argName := exprEndpointName(x.Args[i])
			if argName != "" && argName != "func literal" {
				return argName
			}
		}
		name, _ := callSelectorName(x)
		return name
	default:
		return exprString(expr)
	}
}

func joinRoutePath(base string, part string) string {
	if base == "" {
		if part == "" {
			return ""
		}
		if strings.HasPrefix(part, "/") || strings.Contains(part, "://") || strings.HasPrefix(part, ":") {
			return part
		}
		return "/" + part
	}
	if part == "" || part == "/" {
		return base
	}
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(part, "/")
}

func endpointAddressParts(kind string, raw string) (scheme string, host string, path string, cleanURL string) {
	if raw == "" {
		return "", "", "", ""
	}
	if strings.Contains(raw, "://") {
		u, ok := sanitizeURL(raw)
		if !ok {
			return "", "", raw, ""
		}
		parsed, _ := url.Parse(u)
		return parsed.Scheme, parsed.Host, parsed.Path, u
	}
	if kind == "http-listener" {
		return "http", strings.TrimSpace(raw), "", ""
	}
	return "", "", raw, ""
}

func (a *Analyzer) urlsForLiteral(pkg *packages.Package, lit *ast.BasicLit) []model.ExternalURL {
	value, ok := stringLiteral(lit)
	if !ok || value == "" {
		return nil
	}
	var out []model.ExternalURL
	for _, match := range literalURLPattern.FindAllString(value, -1) {
		clean, ok := sanitizeURL(match)
		if !ok {
			continue
		}
		parsed, err := url.Parse(clean)
		if err != nil || parsed.Host == "" {
			continue
		}
		r := a.nodeRange(lit)
		out = append(out, model.ExternalURL{ID: stableID(pkg.ID, "external-url", clean, r.Start.Filename, fmt.Sprint(r.Start.Line), fmt.Sprint(r.Start.Column)), URL: clean, Scheme: parsed.Scheme, Host: parsed.Host, Path: parsed.Path, PackagePath: pkg.PkgPath, UsageScope: fileRole(r.Start.Filename), Range: r})
	}
	return out
}

func sanitizeURL(raw string) (string, bool) {
	raw = strings.TrimRight(strings.TrimSpace(raw), `.,);]}`)
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", false
	}
	parsed.User = nil
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String(), true
}

func cleanProperties(props map[string]string) map[string]string {
	if len(props) == 0 {
		return nil
	}
	return props
}

func servicesFromEndpointFacts(endpoints []model.APIEndpoint, urls []model.ExternalURL) []model.ServiceEvidence {
	byKey := map[string]*model.ServiceEvidence{}
	for _, ep := range endpoints {
		name := firstNonEmpty(ep.Host, ep.Framework, "http-service")
		kind := "server"
		key := kind + "|" + ep.PackagePath + "|" + name
		service := byKey[key]
		if service == nil {
			service = &model.ServiceEvidence{ID: stableID("service", key), Name: name, Kind: kind, Host: ep.Host, Scheme: ep.Scheme, PackagePath: ep.PackagePath, Properties: map[string]string{"evidence": "api-endpoint"}}
			byKey[key] = service
		}
		service.Endpoints = append(service.Endpoints, model.ServiceEndpoint{EndpointID: ep.ID, Method: ep.Method, Path: ep.Path, URL: ep.URL, Properties: map[string]string{"framework": ep.Framework, "handler": ep.Handler}})
	}
	for _, external := range urls {
		name := external.Host
		kind := "external"
		key := kind + "|" + external.Scheme + "|" + name
		service := byKey[key]
		if service == nil {
			service = &model.ServiceEvidence{ID: stableID("service", key), Name: name, Kind: kind, Host: external.Host, Scheme: external.Scheme, PackagePath: external.PackagePath, Properties: map[string]string{"evidence": "external-url"}}
			byKey[key] = service
		}
		service.Endpoints = append(service.Endpoints, model.ServiceEndpoint{URL: external.URL, Path: external.Path})
	}
	services := make([]model.ServiceEvidence, 0, len(byKey))
	for _, service := range byKey {
		sort.Slice(service.Endpoints, func(i, j int) bool {
			return service.Endpoints[i].Method+service.Endpoints[i].Path+service.Endpoints[i].URL < service.Endpoints[j].Method+service.Endpoints[j].Path+service.Endpoints[j].URL
		})
		services = append(services, *service)
	}
	sort.Slice(services, func(i, j int) bool { return services[i].ID < services[j].ID })
	return services
}

func dedupeEndpoints(in []model.APIEndpoint) []model.APIEndpoint {
	seen := map[string]bool{}
	out := make([]model.APIEndpoint, 0, len(in))
	for _, ep := range in {
		key := ep.Kind + "\x00" + ep.Framework + "\x00" + ep.Method + "\x00" + ep.Path + "\x00" + ep.Handler + "\x00" + ep.Range.Start.Filename + "\x00" + fmt.Sprint(ep.Range.Start.Line)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ep)
	}
	return out
}

func dedupeExternalURLs(in []model.ExternalURL) []model.ExternalURL {
	seen := map[string]bool{}
	out := make([]model.ExternalURL, 0, len(in))
	for _, u := range in {
		key := u.URL + "\x00" + u.Range.Start.Filename + "\x00" + fmt.Sprint(u.Range.Start.Line)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, u)
	}
	return out
}
