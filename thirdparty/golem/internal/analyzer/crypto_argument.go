package analyzer

import (
	gocrypto "crypto"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"strings"
	"unicode"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

// This file states how the algorithm of one use was chosen
// (algorithmArgumentKind, cdxgen/cdxgen#4968).
//
// Most catalog functions name their algorithm (sha256.New), and their uses are
// literal. Where the algorithm is fixed by the API but the size, curve,
// parameter set or hash is an argument (rsa.GenerateKey, ecdsa.GenerateKey,
// hmac.New), the kind describes that argument. Where a key selects them
// (ecdsa.SignASN1, a signing certificate), it describes the argument of the
// call that generated the key, or the key parameter itself.
//
// An argument is judged as written at the call first, and otherwise followed
// on the SSA form inside the enclosing function, its closures and package
// variables. It is never followed into another function: a call result is
// unknown, and a parameter is a parameter. One source that cannot be followed
// leaves the use without a kind.

const (
	argLiteral       = "literal"
	argConstant      = "constant"
	argConfiguration = "configuration"
	argParameter     = "parameter"
	argConditional   = "conditional"
)

type argumentRole int

const (
	roleSize argumentRole = iota
	roleCurve
	roleParameterSet
	roleHash
	roleKey
)

// receiverArgument selects the method receiver, lastArgument the last one.
const (
	receiverArgument = -1
	lastArgument     = -2
)

type selectingArgument struct {
	index int
	role  argumentRole
}

// selectingArguments are the catalog symbols whose call does not name all of
// the algorithm. Every other algorithm symbol does.
var selectingArguments = map[string]selectingArgument{
	"crypto/rsa.GenerateKey":                  {lastArgument, roleSize},
	"crypto/rsa.GenerateMultiPrimeKey":        {lastArgument, roleSize},
	"crypto/ecdsa.GenerateKey":                {0, roleCurve},
	"crypto/ecdsa.SignASN1":                   {1, roleKey},
	"crypto/ecdsa.Sign":                       {1, roleKey},
	"crypto/ecdsa.PrivateKey.Sign":            {receiverArgument, roleKey},
	"crypto/ecdsa.Verify":                     {0, roleKey},
	"crypto/ecdsa.VerifyASN1":                 {0, roleKey},
	"crypto/ecdsa.ParseRawPrivateKey":         {0, roleCurve},
	"crypto/ecdsa.ParseUncompressedPublicKey": {0, roleCurve},
	"crypto/rsa.SignPKCS1v15":                 {1, roleKey},
	"crypto/rsa.SignPSS":                      {1, roleKey},
	"crypto/rsa.Sign":                         {receiverArgument, roleKey},
	"crypto/rsa.VerifyPKCS1v15":               {0, roleKey},
	"crypto/rsa.VerifyPSS":                    {0, roleKey},
	"crypto/rsa.EncryptOAEP":                  {2, roleKey},
	"crypto/rsa.EncryptOAEPWithOptions":       {1, roleKey},
	"crypto/rsa.EncryptPKCS1v15":              {1, roleKey},
	"crypto/rsa.DecryptOAEP":                  {2, roleKey},
	"crypto/rsa.DecryptPKCS1v15":              {1, roleKey},
	"crypto/rsa.DecryptPKCS1v15SessionKey":    {1, roleKey},
	"crypto/rsa.Decrypt":                      {receiverArgument, roleKey},
	"crypto/ecdh.GenerateKey":                 {receiverArgument, roleCurve},
	"crypto/ecdh.NewPrivateKey":               {receiverArgument, roleCurve},
	"crypto/ecdh.NewPublicKey":                {receiverArgument, roleCurve},
	"crypto/ecdh.ECDH":                        {receiverArgument, roleKey},
	"crypto/hpke.DHKEM":                       {0, roleCurve},
	"crypto/mldsa.GenerateKey":                {0, roleParameterSet},
	"crypto/mldsa.NewPrivateKey":              {0, roleParameterSet},
	"crypto/mldsa.NewPublicKey":               {0, roleParameterSet},
	"crypto/mldsa.Sign":                       {receiverArgument, roleKey},
	"crypto/mldsa.SignDeterministic":          {receiverArgument, roleKey},
	"crypto/mldsa.Verify":                     {0, roleKey},
	"crypto/hmac.New":                         {0, roleHash},
	"crypto/x509.CreateCertificate":           {4, roleKey},
	"crypto/x509.CreateCertificateRequest":    {2, roleKey},
	"crypto/x509.CreateRevocationList":        {3, roleKey},
	"crypto/x509.CreateCRL":                   {1, roleKey},
}

// algorithmArgument states how the algorithm of a use of symbol was chosen.
// selector is nil for a bare (dot-imported) name and call is nil when the
// function is only referred to.
func (a *Analyzer) algorithmArgument(pkg *packages.Package, symbol string, selector *ast.SelectorExpr, call *ast.CallExpr) model.AlgorithmArgument {
	var none model.AlgorithmArgument
	selecting, ok := selectingArguments[symbol]
	if selector != nil && pkg.TypesInfo != nil {
		if method, found := selectingArguments[receiverSymbol(pkg.TypesInfo.Uses[selector.Sel])]; found {
			selecting, ok = method, true
		}
	}
	if !ok {
		class, known := cryptoSymbolCatalog[symbol]
		if !known && selector != nil && pkg.TypesInfo != nil {
			class, _ = cryptoCatalogRow(pkg.TypesInfo.Uses[selector.Sel], symbol)
		}
		if class.assetType != "algorithm" {
			return none
		}
		return model.AlgorithmArgument{AlgorithmArgumentKind: argLiteral}
	}
	if call == nil || pkg.TypesInfo == nil {
		return none
	}
	// A method expression takes its receiver as the first argument, which
	// shifts the others.
	var receiver ast.Expr
	if selector != nil {
		if selection := pkg.TypesInfo.Selections[selector]; selection != nil {
			if selection.Kind() != types.MethodVal {
				return none
			}
			receiver = selector.X
		}
	}
	var instruction ssa.CallInstruction
	if a.values != nil {
		instruction = a.values.callAt(call.Lparen)
	}
	var expr ast.Expr
	var value ssa.Value
	index := selecting.index
	if index == lastArgument {
		index = len(call.Args) - 1
	}
	switch {
	case index == receiverArgument:
		expr = receiver
		if instruction != nil {
			common := instruction.Common()
			if common.IsInvoke() {
				value = common.Value
			} else if len(common.Args) > 0 {
				value = common.Args[0]
			}
		}
	case index >= 0 && index < len(call.Args):
		expr = call.Args[index]
		value = cryptoArgument(instruction, index)
	}
	if expr == nil {
		return none
	}
	if kind := writtenAtCall(pkg, expr, selecting.role); kind != "" {
		return model.AlgorithmArgument{AlgorithmArgumentKind: kind}
	}
	if value == nil {
		return none
	}
	trace := newArgumentTrace(a.values, instruction.Parent())
	if selecting.role == roleKey {
		trace.key(value, 0)
	} else {
		trace.value(value, 0, false)
	}
	return trace.argument()
}

// followsHashArgument reports whether an analysed package calls hmac.New with
// a hash that the call itself does not state.
func followsHashArgument(pkgs []*packages.Package) bool {
	for _, pkg := range pkgs {
		if pkg == nil || pkg.TypesInfo == nil || pkg.Imports["crypto/hmac"] == nil {
			continue
		}
		found := false
		for _, file := range pkg.Syntax {
			ast.Inspect(file, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok && len(call.Args) > 0 && calledSymbol(pkg, call.Fun) == "crypto/hmac.New" {
					found = found || writtenAtCall(pkg, call.Args[0], roleHash) == ""
				}
				return !found
			})
		}
		if found {
			return true
		}
	}
	return false
}

// writtenAtCall is "literal" or "constant" when the expression itself states
// the value: a literal, a named constant, a curve, parameter set or hash
// constructor. Anything else is "".
func writtenAtCall(pkg *packages.Package, expr ast.Expr, role argumentRole) string {
	if role == roleKey {
		return ""
	}
	expr = ast.Unparen(expr)
	if tv, ok := pkg.TypesInfo.Types[expr]; ok && tv.Value != nil {
		if role == roleSize && (tv.Value.Kind() != constant.Int || constant.Sign(tv.Value) <= 0) {
			return ""
		}
		return constantKind(pkg, expr)
	}
	switch x := expr.(type) {
	case *ast.CallExpr:
		if tv, ok := pkg.TypesInfo.Types[x.Fun]; ok && tv.IsType() {
			if len(x.Args) == 1 {
				return writtenAtCall(pkg, x.Args[0], role)
			}
			return ""
		}
		symbol := calledSymbol(pkg, x.Fun)
		if role == roleCurve && curveNames[symbol] != "" || role == roleParameterSet && mldsaSetNames[symbol] != "" {
			return argLiteral
		}
	case *ast.SelectorExpr:
		if role != roleHash {
			return ""
		}
		if selection := pkg.TypesInfo.Selections[x]; selection != nil {
			if selection.Kind() == types.MethodVal && isCryptoHashNew(selection.Obj()) {
				return writtenAtCall(pkg, x.X, role)
			}
			return ""
		}
		if isHashConstructor(pkg.TypesInfo.Uses[x.Sel]) {
			return argLiteral
		}
	case *ast.Ident:
		if role == roleHash && isHashConstructor(pkg.TypesInfo.Uses[x]) {
			return argLiteral
		}
	}
	return ""
}

// constantKind tells a value spelled at the call, including the constants of
// crypto and crypto/tls that name an algorithm, from any other named constant.
func constantKind(pkg *packages.Package, expr ast.Expr) string {
	kind := argLiteral
	ast.Inspect(expr, func(n ast.Node) bool {
		if ident, ok := n.(*ast.Ident); ok {
			if object, ok := pkg.TypesInfo.Uses[ident].(*types.Const); ok && !namesAlgorithm(object) {
				kind = argConstant
			}
		}
		return true
	})
	return kind
}

func namesAlgorithm(object *types.Const) bool {
	if object.Pkg() == nil {
		return false
	}
	path := object.Pkg().Path()
	return path == "crypto" || path == "crypto/tls"
}

func calledSymbol(pkg *packages.Package, fun ast.Expr) string {
	var ident *ast.Ident
	switch x := ast.Unparen(fun).(type) {
	case *ast.SelectorExpr:
		ident = x.Sel
	case *ast.Ident:
		ident = x
	default:
		return ""
	}
	return functionSymbol(pkg.TypesInfo.Uses[ident])
}

func functionSymbol(object types.Object) string {
	function, ok := object.(*types.Func)
	if !ok || function.Pkg() == nil {
		return ""
	}
	return function.Pkg().Path() + "." + function.Name()
}

// hashPackages hold the constructors that name one hash each.
var hashPackages = map[string]bool{
	"crypto/md5": true, "crypto/sha1": true, "crypto/sha256": true, "crypto/sha512": true, "crypto/sha3": true,
	"golang.org/x/crypto/md4": true, "golang.org/x/crypto/ripemd160": true, "golang.org/x/crypto/sha3": true,
}

func isHashConstructor(object types.Object) bool {
	function, ok := object.(*types.Func)
	if !ok || function.Pkg() == nil || !hashPackages[function.Pkg().Path()] || !strings.HasPrefix(function.Name(), "New") {
		return false
	}
	signature, ok := function.Type().(*types.Signature)
	return ok && signature.Recv() == nil && signature.Params().Len() == 0
}

func isCryptoHashNew(object types.Object) bool {
	return functionSymbol(object) == "crypto.New"
}

// cryptoHashSymbols spells a crypto.Hash value as the constructor of the same
// hash, so that the two spellings count as one value.
var cryptoHashSymbols = map[int64]string{
	int64(gocrypto.MD5):        "crypto/md5.New",
	int64(gocrypto.SHA1):       "crypto/sha1.New",
	int64(gocrypto.SHA224):     "crypto/sha256.New224",
	int64(gocrypto.SHA256):     "crypto/sha256.New",
	int64(gocrypto.SHA384):     "crypto/sha512.New384",
	int64(gocrypto.SHA512):     "crypto/sha512.New",
	int64(gocrypto.SHA512_224): "crypto/sha512.New512_224",
	int64(gocrypto.SHA512_256): "crypto/sha512.New512_256",
}

// argumentTrace collects the sources of one argument. Each value is looked at
// once, so the walk is linear in what it reaches.
type argumentTrace struct {
	r        *valueResolver
	function *ssa.Function
	visited  map[ssa.Value]bool
	// indexed are the maps already looked into, shared with the traces of
	// their entries so that a map holding its own entries ends.
	indexed map[ssa.Value]bool

	values     map[string]bool
	parameters map[*ssa.Parameter]bool
	keys       map[string]bool
	configured bool
	// changed is set when a constant went through a conversion or a call, so
	// it is no longer the value the source states. It only matters as the
	// default of a configuration lookup.
	changed bool
	unknown bool
}

func newArgumentTrace(r *valueResolver, function *ssa.Function) *argumentTrace {
	return &argumentTrace{r: r, function: function, visited: map[ssa.Value]bool{}, indexed: map[ssa.Value]bool{}, values: map[string]bool{}, parameters: map[*ssa.Parameter]bool{}, keys: map[string]bool{}}
}

func (t *argumentTrace) argument() model.AlgorithmArgument {
	var out model.AlgorithmArgument
	switch {
	case t.unknown:
	case t.configured:
		if len(t.parameters) > 0 {
			break
		}
		out.AlgorithmArgumentKind = argConfiguration
		// Two names, or one that is not a constant, name no single key.
		if len(t.keys) == 1 {
			for key := range t.keys {
				out.AlgorithmArgumentKey = key
			}
		}
	case t.changed:
	case len(t.parameters) > 0:
		if len(t.parameters) == 1 && len(t.values) == 0 {
			out.AlgorithmArgumentKind = argParameter
		}
	case len(t.values) == 1:
		out.AlgorithmArgumentKind = argConstant
	case len(t.values) > 1:
		out.AlgorithmArgumentKind = argConditional
	}
	return out
}

// enter reports whether v still has to be looked at.
func (t *argumentTrace) enter(v ssa.Value, depth int) bool {
	if v == nil || depth > maxValueDepth {
		t.unknown = true
		return false
	}
	if t.unknown || t.visited[v] {
		return false
	}
	t.visited[v] = true
	return true
}

// value follows a size, curve, parameter set or hash. changed is set below a
// conversion or a transforming call.
func (t *argumentTrace) value(v ssa.Value, depth int, changed bool) {
	if !t.enter(v, depth) {
		return
	}
	next := depth + 1
	switch x := v.(type) {
	case *ssa.Const:
		// Zero and nil select nothing.
		if x.Value == nil || x.Value.Kind() != constant.Int || constant.Sign(x.Value) <= 0 {
			t.unknown = true
			return
		}
		t.changed = t.changed || changed
		text := x.Value.ExactString()
		if path, ok := namedTypePath(x.Type()); ok && path == "crypto.Hash" {
			if n, exact := constant.Int64Val(x.Value); exact && cryptoHashSymbols[n] != "" {
				text = cryptoHashSymbols[n]
			}
		}
		t.values[text] = true
	case *ssa.Function:
		if !isHashConstructor(x.Object()) {
			t.unknown = true
			return
		}
		t.values[functionSymbol(x.Object())] = true
	case *ssa.MakeClosure:
		// h.New, the method value of a crypto.Hash, is chosen by h.
		bound, ok := x.Fn.(*ssa.Function)
		if !ok || len(x.Bindings) != 1 || !isCryptoHashNew(bound.Object()) {
			t.unknown = true
			return
		}
		t.value(x.Bindings[0], next, changed)
	case *ssa.Parameter:
		t.parameter(x, changed)
	case *ssa.Phi:
		for _, edge := range x.Edges {
			t.value(edge, next, changed)
		}
	case *ssa.MakeInterface:
		t.value(x.X, next, changed)
	case *ssa.ChangeInterface:
		t.value(x.X, next, changed)
	case *ssa.ChangeType:
		t.value(x.X, next, changed)
	case *ssa.Convert:
		t.value(x.X, next, true)
	case *ssa.Call:
		t.call(x, 0, next)
	case *ssa.Extract:
		switch tuple := x.Tuple.(type) {
		case *ssa.Call:
			t.call(tuple, x.Index, next)
		case *ssa.Lookup:
			if x.Index != 0 {
				t.unknown = true
				return
			}
			t.lookup(tuple, next)
		default:
			t.unknown = true
		}
	case *ssa.Lookup:
		t.lookup(x, next)
	case *ssa.UnOp:
		t.load(x, next, func(stored ssa.Value) { t.value(stored, next, changed) })
	default:
		t.unknown = true
	}
}

// parameter takes a parameter of the function making the use, or of one that
// lexically encloses it.
func (t *argumentTrace) parameter(p *ssa.Parameter, changed bool) {
	for fn := t.function; fn != nil; fn = fn.Parent() {
		if p.Parent() == fn && !changed {
			t.parameters[p] = true
			return
		}
	}
	t.unknown = true
}

// configurationReaders read a named setting. The number is the index of the
// result that holds the value.
var configurationReaders = map[string]int{
	"os.Getenv":                        0,
	"os.LookupEnv":                     0,
	"syscall.Getenv":                   0,
	"github.com/spf13/viper.Get":       0,
	"github.com/spf13/viper.GetString": 0,
	"github.com/spf13/viper.GetInt":    0,
	"github.com/spf13/viper.GetInt32":  0,
	"github.com/spf13/viper.GetInt64":  0,
	"github.com/spf13/viper.GetUint":   0,
	"github.com/spf13/viper.GetUint32": 0,
	"github.com/spf13/viper.GetUint64": 0,
}

// configurationParsers turn a setting that was read into the value used.
var configurationParsers = map[string]bool{
	"strconv.Atoi": true, "strconv.ParseInt": true, "strconv.ParseUint": true,
	"strings.ToLower": true, "strings.ToUpper": true, "strings.TrimSpace": true,
}

func (t *argumentTrace) call(call *ssa.Call, index, depth int) {
	common := call.Common()
	symbol := calleeSymbol(common)
	// A curve or parameter set constructor stands for one value.
	if name := curveNames[symbol] + mldsaSetNames[symbol]; name != "" && index == 0 {
		t.values[name] = true
		return
	}
	first := 0
	method := !common.IsInvoke() && common.StaticCallee() != nil && common.StaticCallee().Signature.Recv() != nil
	if method {
		first = 1
	}
	if result, ok := configurationReaders[symbol]; ok && result == index && first < len(common.Args) {
		// A *viper.Viper other than a fresh or the global one may be a sub
		// tree, whose key is not the whole property name.
		t.configuration(common.Args[first], !method || wholeViper(common.Args[0]))
		return
	}
	if configurationParsers[symbol] && index == 0 && len(common.Args) > 0 {
		t.value(common.Args[0], depth, true)
		return
	}
	t.unknown = true
}

func wholeViper(receiver ssa.Value) bool {
	call, ok := receiver.(*ssa.Call)
	if !ok {
		return false
	}
	symbol := calleeSymbol(call.Common())
	return symbol == "github.com/spf13/viper.New" || symbol == "github.com/spf13/viper.GetViper"
}

// configuration records one lookup. The key is the name of the setting, taken
// only from a constant and only when it reads as a name.
func (t *argumentTrace) configuration(key ssa.Value, named bool) {
	t.configured = true
	name := ""
	if c, ok := key.(*ssa.Const); ok && named && c.Value != nil && c.Value.Kind() == constant.String {
		name = constant.StringVal(c.Value)
	}
	if !settingName(name) {
		t.keys[""] = true
		return
	}
	t.keys[name] = true
}

func settingName(name string) bool {
	return name != "" && len(name) <= 128 && strings.IndexFunc(name, func(c rune) bool {
		return !unicode.IsLetter(c) && !unicode.IsDigit(c) && !strings.ContainsRune("_.-:/", c)
	}) < 0
}

// load follows a read of a variable, a field of a local struct or a flag.
func (t *argumentTrace) load(at *ssa.UnOp, depth int, follow func(ssa.Value)) {
	if at.Op != token.MUL || depth > maxValueDepth {
		t.unknown = true
		return
	}
	if name, ok := t.flagName(at.X); ok {
		t.configuration(name, true)
		return
	}
	field := wholeCell
	address := at.X
	switch x := address.(type) {
	case *ssa.Global:
		stored, ok := t.initialValues(x)
		if !ok {
			t.unknown = true
		}
		for _, value := range stored {
			follow(value)
		}
		return
	case *ssa.FieldAddr:
		field, address = x.Field, x.X
	}
	cell, ok := rootCell(address)
	if !ok {
		t.unknown = true
		return
	}
	stored, zero, ok := reachingValues(cell, field, at, false, nil)
	if !ok || zero || len(stored) == 0 {
		t.unknown = true
		return
	}
	for _, value := range stored {
		follow(value)
	}
}

// initialValues are the values of a package variable that only its
// initializer writes and no other module can.
func (t *argumentTrace) initialValues(g *ssa.Global) ([]ssa.Value, bool) {
	r := t.r
	if g.Pkg == nil || !r.localPackage(g.Pkg.Pkg) || r.globalLeaks[g] || (token.IsExported(g.Name()) && g.Pkg.Pkg.Name() != "main") {
		return nil, false
	}
	var values []ssa.Value
	for _, store := range r.globalStores[g] {
		if !isPackageInitializer(store.Parent()) || store.Parent().Name() != "init" {
			return nil, false
		}
		values = append(values, store.Val)
	}
	return values, len(values) > 0
}

// onlyUses reports whether every use of v is accepted.
func onlyUses(v ssa.Value, accept func(ssa.Instruction) bool) bool {
	for _, ref := range referrers(v) {
		if _, debug := ref.(*ssa.DebugRef); !debug && !accept(ref) {
			return false
		}
	}
	return true
}

func isLoad(instr ssa.Instruction) bool {
	load, ok := instr.(*ssa.UnOp)
	return ok && load.Op == token.MUL
}

// onlyRead reports whether every load of the pointer in g is only read
// through. The answer is kept for the next use of the same flag.
func (t *argumentTrace) onlyRead(g *ssa.Global) bool {
	read, known := t.r.readOnly[g]
	if !known {
		read = true
		for _, load := range t.r.globalLoads[g] {
			read = read && onlyUses(load, isLoad)
		}
		t.r.readOnly[g] = read
	}
	return read
}

// flagName is the name of the command-line flag a pointer belongs to, when
// the pointer is only ever read.
func (t *argumentTrace) flagName(pointer ssa.Value) (ssa.Value, bool) {
	allowed := isLoad
	if load, ok := pointer.(*ssa.UnOp); ok && load.Op == token.MUL {
		g, ok := load.X.(*ssa.Global)
		if !ok {
			return nil, false
		}
		values, ok := t.initialValues(g)
		if !ok || len(values) != 1 {
			return nil, false
		}
		if !t.onlyRead(g) {
			return nil, false
		}
		pointer = values[0]
		allowed = func(instr ssa.Instruction) bool {
			store, ok := instr.(*ssa.Store)
			return ok && store.Addr == ssa.Value(g)
		}
	}
	call, ok := pointer.(*ssa.Call)
	if !ok || !onlyUses(call, allowed) {
		return nil, false
	}
	common := call.Common()
	switch calleeSymbol(common) {
	case "flag.String", "flag.Int", "flag.Int64", "flag.Uint", "flag.Uint64":
	default:
		return nil, false
	}
	first := 0
	if common.StaticCallee().Signature.Recv() != nil {
		first = 1
	}
	if first >= len(common.Args) {
		return nil, false
	}
	return common.Args[first], true
}

// lookup takes a lookup in a map whose entries are all written where the map
// is made and that is only ever indexed: one of several known values.
func (t *argumentTrace) lookup(lookup *ssa.Lookup, depth int) {
	entries, ok := t.mapEntries(lookup.X)
	if ok && t.indexed[entries.of] {
		return
	}
	if !ok {
		t.unknown = true
		return
	}
	t.indexed[entries.of] = true
	inner := newArgumentTrace(t.r, t.function)
	inner.indexed = t.indexed
	for _, entry := range entries.values {
		inner.value(entry, depth, false)
	}
	if inner.unknown || inner.configured || inner.changed || len(inner.parameters) > 0 || len(inner.values) < 2 {
		t.unknown = true
		return
	}
	for value := range inner.values {
		t.values[value] = true
	}
}

// writtenMap is a map and the values written where it is made.
type writtenMap struct {
	of     ssa.Value
	values []ssa.Value
}

// mapEntries reads a local map, or a package map, once for all the lookups in
// it.
func (t *argumentTrace) mapEntries(m ssa.Value) (writtenMap, bool) {
	var global *ssa.Global
	if load, ok := m.(*ssa.UnOp); ok && load.Op == token.MUL {
		global, ok = load.X.(*ssa.Global)
		if !ok {
			return writtenMap{}, false
		}
		m = global
	}
	if entries, ok := t.r.maps[m]; ok {
		return entries, entries.of != nil
	}
	entries := t.readMap(m, global)
	t.r.maps[m] = entries
	return entries, entries.of != nil
}

// readMap returns the zero writtenMap when the map can change or be reached
// from elsewhere.
func (t *argumentTrace) readMap(m ssa.Value, global *ssa.Global) writtenMap {
	if global != nil {
		values, ok := t.initialValues(global)
		if !ok || len(values) != 1 {
			return writtenMap{}
		}
		for _, read := range t.r.globalLoads[global] {
			if !onlyUses(read, func(instr ssa.Instruction) bool {
				x, ok := instr.(*ssa.Lookup)
				return ok && x.X == ssa.Value(read)
			}) {
				return writtenMap{}
			}
		}
		m = values[0]
	}
	made, ok := m.(*ssa.MakeMap)
	if !ok {
		return writtenMap{}
	}
	entries := writtenMap{of: made}
	ok = onlyUses(made, func(instr ssa.Instruction) bool {
		switch x := instr.(type) {
		case *ssa.MapUpdate:
			if x.Map != ssa.Value(made) {
				return false
			}
			entries.values = append(entries.values, x.Value)
			return true
		case *ssa.Lookup:
			return global == nil && x.X == ssa.Value(made)
		case *ssa.Store:
			return global != nil && x.Addr == ssa.Value(global)
		}
		return false
	})
	if !ok || len(entries.values) == 0 {
		return writtenMap{}
	}
	return entries
}

// key follows a key to the call that generated it and on to the argument that
// selected its size, curve or parameter set.
func (t *argumentTrace) key(v ssa.Value, depth int) {
	if !t.enter(v, depth) {
		return
	}
	next := depth + 1
	var call *ssa.Call
	index := 0
	switch x := v.(type) {
	case *ssa.Parameter:
		t.parameter(x, false)
		return
	case *ssa.Phi:
		for _, edge := range x.Edges {
			t.key(edge, next)
		}
		return
	case *ssa.MakeInterface:
		t.key(x.X, next)
		return
	case *ssa.ChangeInterface:
		t.key(x.X, next)
		return
	case *ssa.ChangeType:
		t.key(x.X, next)
		return
	case *ssa.UnOp:
		t.load(x, next, func(stored ssa.Value) { t.key(stored, next) })
		return
	case *ssa.Call:
		call = x
	case *ssa.Extract:
		call, _ = x.Tuple.(*ssa.Call)
		index = x.Index
	}
	if call == nil {
		t.unknown = true
		return
	}
	common := call.Common()
	switch symbol := calleeSymbol(common); {
	case symbol == "crypto/rsa.GenerateKey" && index == 0 && len(common.Args) == 2:
		t.value(common.Args[1], next, false)
	case symbol == "crypto/ecdsa.GenerateKey" && index == 0 && len(common.Args) == 2:
		t.value(common.Args[0], next, false)
	case symbol == "crypto/mldsa.GenerateKey" && index == 0 && len(common.Args) == 1:
		t.value(common.Args[0], next, false)
	case symbol == "crypto/ecdh.GenerateKey" && index == 0 && common.IsInvoke():
		t.value(common.Value, next, false)
	case symbol == "crypto/ed25519.GenerateKey" && index == 1:
		t.values["ed25519"] = true
	case symbol == "crypto/ecdh.PublicKey" || symbol == "crypto/mldsa.PublicKey":
		if len(common.Args) != 1 {
			t.unknown = true
			return
		}
		t.key(common.Args[0], next)
	default:
		t.unknown = true
	}
}
