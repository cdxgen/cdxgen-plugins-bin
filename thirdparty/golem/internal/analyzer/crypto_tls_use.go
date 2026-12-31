package analyzer

import (
	"go/ast"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/packages"
)

// This file finds the uses of crypto/tls that are not calls of it. A program
// that builds a tls.Config, changes one or hands one to a library uses TLS,
// because net/http, gRPC and others read the settings and make the
// connection themselves. A type in a signature, a constant in a table or a
// field that is only read uses nothing.

// tlsValueTypes are the types whose values configure TLS. A value of a type
// that maps to true counts even with every field unset, because the package
// defaults then apply. The others hold a key and are empty without one.
var tlsValueTypes = map[string]bool{
	"crypto/tls.Config":                  true,
	"crypto/tls.Dialer":                  true,
	"crypto/tls.QUICConfig":              true,
	"crypto/tls.Certificate":             false,
	"crypto/tls.EncryptedClientHelloKey": false,
}

// tlsConfigureClass is one use of a TLS configuration. symbol names the type
// that is built or written, or the field or function that takes it.
func tlsConfigureClass(symbol string) cryptoClassification {
	return cryptoClassification{assetType: "protocol", name: "TLS", protocolName: "TLS", protocolType: "tls", operationType: "configure", symbol: symbol}
}

// withTLSSettings names the fields a use sets, sorted, and the client
// authentication when it is a constant of crypto/tls. The versions, groups
// and cipher suites are resolved in the tls.Config record of the same place.
func withTLSSettings(class cryptoClassification, pkg *packages.Package, values map[string]ast.Expr) cryptoClassification {
	if len(values) == 0 {
		return class
	}
	class = class.with("settings", strings.Join(sortedStrings(keysOf(values)), ","))
	if value := values["ClientAuth"]; value != nil {
		if tv := pkg.TypesInfo.Types[value]; tv.Value != nil {
			if name := constantNameOf(tv.Type, tv.Value.ExactString()); name != "" {
				class = class.with("clientAuth", name)
			}
		}
	}
	return class
}

// tlsLiteralUse is the configuration a composite literal builds, or no class.
func (a *Analyzer) tlsLiteralUse(pkg *packages.Package, lit *ast.CompositeLit) cryptoClassification {
	if pkg.TypesInfo == nil {
		return cryptoClassification{}
	}
	symbol := ""
	if path, ok := compositeLiteralTypePath(pkg, lit); ok {
		if countsEmpty, ok := tlsValueTypes[path]; ok && (countsEmpty || len(lit.Elts) > 0) {
			symbol = path
		}
	}
	values := map[string]ast.Expr{}
	for _, element := range lit.Elts {
		pair, ok := element.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		field, ok := pair.Key.(*ast.Ident)
		if !ok || isNilExpr(pkg, pair.Value) || a.deadTLSWrites[pair.Colon] {
			continue
		}
		owner, ok := literalKeyOwner(pkg, lit, field)
		if _, known := tlsValueTypes[owner]; !ok || !known {
			continue
		}
		symbol = firstNonEmptyCrypto(symbol, owner)
		values[field.Name] = pair.Value
	}
	if symbol == "" {
		return cryptoClassification{}
	}
	return withTLSSettings(tlsConfigureClass(symbol), pkg, values)
}

// emptyTLSValue reports whether a literal without elements is of a type that
// is no configuration while it is empty.
func emptyTLSValue(pkg *packages.Package, lit *ast.CompositeLit) bool {
	path, ok := compositeLiteralTypePath(pkg, lit)
	countsEmpty, known := tlsValueTypes[path]
	return ok && known && !countsEmpty
}

// tlsNewUse is the configuration made by new(tls.Config).
func tlsNewUse(pkg *packages.Package, call *ast.CallExpr) cryptoClassification {
	if !isBuiltinNew(pkg, call) {
		return cryptoClassification{}
	}
	return tlsZeroValue(pkg.TypesInfo.TypeOf(call.Args[0]))
}

// tlsVariableUse is the configuration declared by var cfg tls.Config.
func tlsVariableUse(pkg *packages.Package, spec *ast.ValueSpec) cryptoClassification {
	if pkg.TypesInfo == nil || spec.Type == nil || len(spec.Values) > 0 {
		return cryptoClassification{}
	}
	return tlsZeroValue(pkg.TypesInfo.TypeOf(spec.Type))
}

func tlsZeroValue(typ types.Type) cryptoClassification {
	if typ == nil {
		return cryptoClassification{}
	}
	if _, ok := types.Unalias(typ).(*types.Named); !ok {
		return cryptoClassification{}
	}
	path, ok := namedTypePath(typ)
	if !ok || !tlsValueTypes[path] {
		return cryptoClassification{}
	}
	return tlsConfigureClass(path)
}

func isBuiltinNew(pkg *packages.Package, call *ast.CallExpr) bool {
	ident, ok := ast.Unparen(call.Fun).(*ast.Ident)
	if !ok || ident.Name != "new" || len(call.Args) != 1 || pkg.TypesInfo == nil {
		return false
	}
	_, ok = pkg.TypesInfo.Uses[ident].(*types.Builtin)
	return ok
}

// tlsAssignmentUse is a statement that sets fields of a configuration, or
// that gives a configuration to a field of a library's type.
func (a *Analyzer) tlsAssignmentUse(pkg *packages.Package, stmt *ast.AssignStmt) cryptoClassification {
	if pkg.TypesInfo == nil {
		return cryptoClassification{}
	}
	symbol, taker := "", ""
	values := map[string]ast.Expr{}
	for i, lhs := range stmt.Lhs {
		selector, ok := ast.Unparen(lhs).(*ast.SelectorExpr)
		if !ok {
			continue
		}
		// A call with several results gives the fields values that no single
		// expression states.
		var value ast.Expr
		if len(stmt.Lhs) == len(stmt.Rhs) {
			value = stmt.Rhs[i]
		}
		owner, ok := fieldOwnerTypePath(pkg, selector)
		if !ok {
			continue
		}
		if _, known := tlsValueTypes[owner]; known {
			if !a.deadTLSWrites[selector.Sel.Pos()] {
				symbol = firstNonEmptyCrypto(symbol, owner)
				values[selector.Sel.Name] = value
			}
			continue
		}
		if a.takesTLSConfig(pkg.TypesInfo.Uses[selector.Sel], value, pkg) {
			taker = firstNonEmptyCrypto(taker, cryptoNodeSymbol(pkg, selector))
		}
	}
	switch {
	case symbol != "":
		return withTLSSettings(tlsConfigureClass(symbol), pkg, values)
	case taker != "":
		return tlsConfigureClass(taker)
	}
	return cryptoClassification{}
}

// tlsFieldUse is a configuration given to a field of a library's type in a
// literal, as in http.Server{TLSConfig: cfg}.
func (a *Analyzer) tlsFieldUse(pkg *packages.Package, pair *ast.KeyValueExpr) cryptoClassification {
	field, ok := pair.Key.(*ast.Ident)
	if !ok || pkg.TypesInfo == nil || !a.takesTLSConfig(pkg.TypesInfo.Uses[field], pair.Value, pkg) {
		return cryptoClassification{}
	}
	return tlsConfigureClass(cryptoNodeSymbol(pkg, field))
}

// takesTLSConfig reports whether object is a field of type tls.Config that a
// library declares and value a configuration for it. A literal is reported
// where it is built.
func (a *Analyzer) takesTLSConfig(object types.Object, value ast.Expr, pkg *packages.Package) bool {
	field, ok := object.(*types.Var)
	if !ok || !field.IsField() || !a.isLibrary(field.Pkg()) || !isTLSConfig(field.Type()) {
		return false
	}
	return value == nil || !isNilExpr(pkg, value) && compositeLiteralOf(value) == nil
}

// tlsArgumentUse is a configuration given to a function of a library, as in
// credentials.NewTLS(cfg).
func (a *Analyzer) tlsArgumentUse(pkg *packages.Package, call *ast.CallExpr) cryptoClassification {
	if pkg.TypesInfo == nil {
		return cryptoClassification{}
	}
	var name *ast.Ident
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.SelectorExpr:
		name = fun.Sel
	case *ast.Ident:
		name = fun
	default:
		return cryptoClassification{}
	}
	function, ok := pkg.TypesInfo.Uses[name].(*types.Func)
	if !ok || !a.isLibrary(function.Pkg()) {
		return cryptoClassification{}
	}
	signature, ok := function.Type().(*types.Signature)
	if !ok {
		return cryptoClassification{}
	}
	for i, argument := range call.Args {
		if i >= signature.Params().Len() {
			break
		}
		if isTLSConfig(signature.Params().At(i).Type()) && !isNilExpr(pkg, argument) && compositeLiteralOf(argument) == nil {
			return tlsConfigureClass(cryptoNodeSymbol(pkg, name))
		}
	}
	return cryptoClassification{}
}

// isLibrary reports whether a package is neither crypto/tls, whose calls the
// catalog holds, nor part of the analysed modules, where a configuration is
// only passed on.
func (a *Analyzer) isLibrary(pkg *types.Package) bool {
	if pkg == nil || pkg.Path() == "crypto/tls" {
		return false
	}
	loaded := a.packageByPath[pkg.Path()]
	return loaded == nil || loaded.Module == nil || !loaded.Module.Main
}

func isTLSConfig(typ types.Type) bool {
	path, ok := namedTypePath(typ)
	return ok && path == "crypto/tls.Config"
}

func isNilExpr(pkg *packages.Package, expr ast.Expr) bool {
	if expr == nil {
		return false
	}
	tv, ok := pkg.TypesInfo.Types[ast.Unparen(expr)]
	return ok && tv.IsNil()
}

// randomReaderUse returns the crypto/rand.Reader a call draws bytes from:
// io.ReadFull(rand.Reader, b), io.ReadAtLeast, io.CopyN or
// rand.Reader.Read(b). Given to a function that generates a key or signs, the
// reader is part of that use.
func randomReaderUse(pkg *packages.Package, call *ast.CallExpr) *ast.SelectorExpr {
	if pkg.TypesInfo == nil {
		return nil
	}
	var source ast.Expr
	switch symbol := calledSymbol(pkg, call.Fun); {
	case slices.Contains([]string{"io.ReadFull", "io.ReadAtLeast"}, symbol) && len(call.Args) > 0:
		source = call.Args[0]
	case symbol == "io.CopyN" && len(call.Args) > 1:
		source = call.Args[1]
	case symbol == "io.Read":
		if selector, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
			source = selector.X
		}
	}
	if source == nil {
		return nil
	}
	selector, ok := ast.Unparen(source).(*ast.SelectorExpr)
	if !ok || cryptoNodeSymbol(pkg, selector) != "crypto/rand.Reader" {
		return nil
	}
	return selector
}
