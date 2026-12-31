package analyzer

import (
	"go/ast"
	"go/constant"
	"go/types"
	"strings"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
)

// cryptoCurves are the registered named-curve identifiers: RFC 5480 section
// 2.1.1.1 for the NIST curves and RFC 8410 section 3 for X25519.
var cryptoCurves = map[string]string{
	"P-224":  "1.3.132.0.33",
	"P-256":  "1.2.840.10045.3.1.7",
	"P-384":  "1.3.132.0.34",
	"P-521":  "1.3.132.0.35",
	"X25519": "1.3.101.110",
}

const (
	rsaEncryptionOID = "1.2.840.113549.1.1.1"
	ecdhOID          = "1.3.132.1.12"
)

func copyProperties(properties map[string]string) map[string]string {
	if len(properties) == 0 {
		return nil
	}
	out := make(map[string]string, len(properties))
	for key, value := range properties {
		out[key] = value
	}
	return out
}

func (c cryptoClassification) with(key, value string) cryptoClassification {
	properties := copyProperties(c.properties)
	if properties == nil {
		properties = map[string]string{}
	}
	properties[key] = value
	c.properties = properties
	return c
}

// ecClass names the EC algorithm a curve makes of class: ECDSA-P256,
// ECDH-P384. X25519 keeps the algorithm name it already has. An ECDSA asset
// carries the OID of its curve. An ECDH asset keeps id-ecDH, with the curve
// OID in curveOid: consumers read a NIST curve OID as ECDSA.
func ecClass(class cryptoClassification, family, curve string) cryptoClassification {
	oid, ok := cryptoCurves[curve]
	if !ok {
		return class
	}
	if curve == "X25519" {
		class.name = "curveX25519"
	} else {
		class.name = family + "-" + strings.ReplaceAll(curve, "-", "")
	}
	switch {
	case curve == "X25519" || family == "ECDSA":
		class.oid = oid
	default:
		class.oid = ecdhOID
	}
	return class.with("curve", curve).with("curveOid", oid)
}

func rsaClass(class cryptoClassification, bits string) cryptoClassification {
	class.name, class.oid = "RSA-"+bits, rsaEncryptionOID
	return class.with("keySize", bits)
}

func mldsaClass(class cryptoClassification, set string) cryptoClassification {
	for _, entry := range mldsaParameterSets {
		if entry.name == set {
			class.name, class.oid = entry.name, entry.oid
			return class.with("parameterSet", set)
		}
	}
	return class
}

// keyClass is the algorithm class of one described key ("ecdsa|P-384"),
// starting from base.
func keyClass(base cryptoClassification, key string) (cryptoClassification, bool) {
	family, param, _ := strings.Cut(key, keySeparator)
	class := base
	class.assetType, class.strength = "algorithm", "strong"
	switch family {
	case "rsa":
		class.name, class.oid, class.primitive, class.strength = "rsa", "2.5.8.1.1", "signature", "acceptable"
		if param != "" {
			class = rsaClass(class, param)
		}
	case "ecdsa":
		class.name, class.oid, class.primitive = "ecdsa", "1.2.840.10045.2.1", "signature"
		if param != "" {
			class = ecClass(class, "ECDSA", param)
		}
	case "ecdh":
		class.name, class.oid, class.primitive = "ECDH", ecdhOID, "key-agree"
		if param != "" {
			class = ecClass(class, "ECDH", param)
		}
	case "ed25519":
		class.name, class.oid, class.primitive = "Ed25519", "1.3.101.112", "signature"
	case "mldsa":
		class.name, class.oid, class.primitive, class.standard = "ML-DSA", "", "signature", "FIPS 204"
		if param != "" {
			class = mldsaClass(class, param)
		}
	default:
		return base, false
	}
	return class, true
}

// cryptoArgument is one argument of the SSA call behind a source call.
func cryptoArgument(call ssa.CallInstruction, index int) ssa.Value {
	if call == nil {
		return nil
	}
	common := call.Common()
	// A static method call takes its receiver as the first argument.
	if !common.IsInvoke() {
		if callee := common.StaticCallee(); callee != nil && callee.Signature.Recv() != nil {
			index++
		}
	}
	if index < 0 || index >= len(common.Args) {
		return nil
	}
	return common.Args[index]
}

// curvesOf proves the curves of a value of an elliptic.Curve or ecdh.Curve.
func (a *Analyzer) curvesOf(value ssa.Value) ([]string, bool) {
	if a.values == nil || value == nil {
		return nil, false
	}
	return a.values.resolve(value, symbolLeaf(curveNames))
}

func (a *Analyzer) keysOf(value ssa.Value) ([]string, bool) {
	if a.values == nil || value == nil {
		return nil, false
	}
	return a.values.resolve(value, keyLeaf)
}

// bitsOf is the constant modulus length of an rsa key generation: folded by
// the type checker, or proven on the SSA form.
func (a *Analyzer) bitsOf(pkg *packages.Package, expr ast.Expr, value ssa.Value) ([]string, bool) {
	if tv, ok := pkg.TypesInfo.Types[expr]; ok && tv.Value != nil && tv.Value.Kind() == constant.Int && constant.Sign(tv.Value) > 0 {
		return []string{tv.Value.ExactString()}, true
	}
	if a.values == nil || value == nil {
		return nil, false
	}
	return a.values.resolve(value, sizeLeaf)
}

// cryptoVariants states what one use of a catalog symbol is, from what its
// call proves. A call that proves several values gives one classification
// for each; a call that proves none gives the catalog row unchanged.
func (a *Analyzer) cryptoVariants(pkg *packages.Package, symbol string, call *ast.CallExpr, class cryptoClassification) []cryptoClassification {
	single := []cryptoClassification{class}
	if call == nil || pkg.TypesInfo == nil {
		return single
	}
	var instruction ssa.CallInstruction
	if a.values != nil {
		instruction = a.values.callAt(call.Lparen)
	}
	each := func(values []string, ok bool, build func(string) cryptoClassification) []cryptoClassification {
		if !ok {
			return single
		}
		out := make([]cryptoClassification, 0, len(values))
		for _, value := range values {
			out = append(out, build(value))
		}
		return out
	}
	eachKey := func(value ssa.Value, want string) []cryptoClassification {
		keys, ok := a.keysOf(value)
		return each(keys, ok, func(key string) cryptoClassification {
			family, param, _ := strings.Cut(key, keySeparator)
			if family != want || param == "" {
				return class
			}
			switch want {
			case "rsa":
				return rsaClass(class, param)
			case "ecdsa":
				return ecClass(class, "ECDSA", param)
			}
			return ecClass(class, "ECDH", param)
		})
	}
	receiver := func() ssa.Value {
		if instruction == nil || len(instruction.Common().Args) == 0 {
			return nil
		}
		return instruction.Common().Args[0]
	}
	switch symbol {
	case "crypto/rsa.SignPKCS1v15", "crypto/rsa.SignPSS", "crypto/rsa.DecryptPKCS1v15", "crypto/rsa.DecryptPKCS1v15SessionKey":
		return eachKey(cryptoArgument(instruction, 1), "rsa")
	case "crypto/rsa.DecryptOAEP":
		return eachKey(cryptoArgument(instruction, 2), "rsa")
	case "crypto/rsa.Sign", "crypto/rsa.Decrypt":
		return eachKey(receiver(), "rsa")
	case "crypto/ecdsa.Sign":
		if isMethodCall(instruction) {
			return eachKey(receiver(), "ecdsa")
		}
		return eachKey(cryptoArgument(instruction, 1), "ecdsa")
	case "crypto/ecdsa.ParseRawPrivateKey", "crypto/ecdsa.ParseUncompressedPublicKey":
		curves, ok := a.curvesOf(cryptoArgument(instruction, 0))
		return each(curves, ok, func(curve string) cryptoClassification { return ecClass(class, "ECDSA", curve) })
	case "crypto/rsa.GenerateKey", "crypto/rsa.GenerateMultiPrimeKey":
		if len(call.Args) == 0 {
			return single
		}
		last := len(call.Args) - 1
		bits, ok := a.bitsOf(pkg, call.Args[last], cryptoArgument(instruction, last))
		return each(bits, ok, func(value string) cryptoClassification { return rsaClass(class, value) })
	case "crypto/ecdsa.GenerateKey":
		curves, ok := a.curvesOf(cryptoArgument(instruction, 0))
		return each(curves, ok, func(curve string) cryptoClassification { return ecClass(class, "ECDSA", curve) })
	case "crypto/ecdsa.SignASN1":
		return eachKey(cryptoArgument(instruction, 1), "ecdsa")
	case "crypto/ecdh.GenerateKey", "crypto/ecdh.NewPrivateKey", "crypto/ecdh.NewPublicKey":
		var curve ssa.Value
		if instruction != nil && instruction.Common().IsInvoke() {
			curve = instruction.Common().Value
		}
		curves, ok := a.curvesOf(curve)
		return each(curves, ok, func(curve string) cryptoClassification { return ecClass(class, "ECDH", curve) })
	case "crypto/hpke.DHKEM":
		curves, ok := a.curvesOf(cryptoArgument(instruction, 0))
		return each(curves, ok, func(curve string) cryptoClassification { return ecClass(class, "ECDH", curve) })
	case "crypto/ecdh.ECDH":
		return eachKey(receiver(), "ecdh")
	case "crypto/mldsa.GenerateKey", "crypto/mldsa.NewPrivateKey", "crypto/mldsa.NewPublicKey":
		// The parameter set may be named at the call; otherwise it may be
		// proven through a variable.
		if class.oid != "" || a.values == nil || cryptoArgument(instruction, 0) == nil {
			return single
		}
		sets, ok := a.values.resolve(cryptoArgument(instruction, 0), symbolLeaf(mldsaSetNames))
		return each(sets, ok, func(set string) cryptoClassification {
			if symbol == "crypto/mldsa.GenerateKey" {
				return mldsaClass(class, set)
			}
			named := mldsaClass(class, set)
			named.name = class.name
			return named
		})
	case "crypto/x509.CreateCertificate", "crypto/x509.CreateCertificateRequest":
		return a.issuingVariants(pkg, symbol, call, instruction, a.withX509Algorithm(symbol, instruction, class))
	case "crypto/x509.CheckSignature", "crypto/x509.EncryptPEMBlock":
		return []cryptoClassification{a.withX509Algorithm(symbol, instruction, class)}
	case "crypto/x509.CreateRevocationList":
		return a.revocationVariants(pkg, call, instruction, 3, a.withX509Algorithm(symbol, instruction, class))
	case "crypto/x509.CreateCRL":
		return a.revocationVariants(pkg, call, instruction, 1, class)
	case "crypto/x509.CheckSignatureFrom", "crypto/x509.CheckCRLSignature":
		if class.assetType != "certificate" {
			return []cryptoClassification{issuerUse, class}
		}
	case "crypto/tls.LoadX509KeyPair", "crypto/tls.X509KeyPair":
		return []cryptoClassification{class, cryptoSymbolCatalog["crypto/x509.ParseCertificate"]}
	}
	return single
}

func isMethodCall(call ssa.CallInstruction) bool {
	if call == nil {
		return false
	}
	callee := call.Common().StaticCallee()
	return callee != nil && callee.Signature.Recv() != nil
}

// issuerUse is the certificate a revocation list is signed or checked with.
var issuerUse = cryptoClassification{assetType: "certificate", name: "X.509 certificate", operationType: "use", materialType: "public-key"}

// revocationVariants describes a call that signs a revocation list: the use
// of the issuer's certificate and the signature, which names its algorithm
// for each key that is proven.
func (a *Analyzer) revocationVariants(pkg *packages.Package, call *ast.CallExpr, instruction ssa.CallInstruction, signer int, class cryptoClassification) []cryptoClassification {
	out := []cryptoClassification{issuerUse}
	if len(call.Args) > signer {
		for _, key := range a.signingKeys(pkg, call.Args[signer], cryptoArgument(instruction, signer)) {
			variant, ok := keyClass(class, key)
			if !ok {
				return []cryptoClassification{issuerUse, class}
			}
			family, _, _ := strings.Cut(key, keySeparator)
			out = append(out, variant.with("signerKeyType", family))
		}
	}
	if len(out) == 1 {
		out = append(out, class)
	}
	return out
}

// signingKeys describes the keys that can sign: those proven to reach the
// call, or the family the type of the argument names.
func (a *Analyzer) signingKeys(pkg *packages.Package, argument ast.Expr, value ssa.Value) []string {
	if keys, ok := a.keysOf(value); ok {
		return keys
	}
	if family := keyFamilyOfType(pkg.TypesInfo.TypeOf(argument)); family != "" {
		return []string{family + keySeparator}
	}
	return nil
}

// x509AlgorithmArguments are the crypto/x509 calls that take an algorithm as
// a constant: the argument that holds it, the template field when the
// argument is a template, and the property that reports it.
var x509AlgorithmArguments = map[string]struct {
	index    int
	field    string
	property string
}{
	"crypto/x509.CheckSignature":           {0, "", "signatureAlgorithm"},
	"crypto/x509.CreateCertificate":        {1, "SignatureAlgorithm", "signatureAlgorithm"},
	"crypto/x509.CreateCertificateRequest": {1, "SignatureAlgorithm", "signatureAlgorithm"},
	"crypto/x509.CreateRevocationList":     {1, "SignatureAlgorithm", "signatureAlgorithm"},
	"crypto/x509.EncryptPEMBlock":          {4, "", "cipher"},
}

// withX509Algorithm adds the algorithm constants that reach the call, by
// their Go names, when every one is known. An algorithm left to the package
// (UnknownSignatureAlgorithm, or a field never set) states nothing.
func (a *Analyzer) withX509Algorithm(symbol string, instruction ssa.CallInstruction, class cryptoClassification) cryptoClassification {
	selecting := x509AlgorithmArguments[symbol]
	value := cryptoArgument(instruction, selecting.index)
	if a.values == nil || value == nil {
		return class
	}
	leaf, typ := valueLeaf(constantLeaf), value.Type()
	if selecting.field != "" {
		field, ok := structField(typ, selecting.field)
		if !ok {
			return class
		}
		leaf, typ = templateLeaf(instruction, selecting.field, "0"), field.Type()
	}
	values, ok := a.values.resolve(value, leaf)
	if !ok || len(values) == 0 {
		return class
	}
	names := make([]string, 0, len(values))
	for _, number := range values {
		name := constantNameOf(typ, number)
		if name == "" || name == "UnknownSignatureAlgorithm" {
			return class
		}
		names = append(names, name)
	}
	return class.with(selecting.property, strings.Join(uniqueSorted(names), ","))
}

// structField is the named field of the struct that typ points to.
func structField(typ types.Type, name string) (*types.Var, bool) {
	index, ok := fieldIndex(typ, name)
	if !ok {
		return nil, false
	}
	return typ.Underlying().(*types.Pointer).Elem().Underlying().(*types.Struct).Field(index), true
}

// constantNameOf names the exported constant of a named type that has the
// value, as the package that declares the type writes it.
func constantNameOf(typ types.Type, value string) string {
	named, ok := types.Unalias(typ).(*types.Named)
	if !ok || named.Obj().Pkg() == nil {
		return ""
	}
	scope := named.Obj().Pkg().Scope()
	for _, name := range scope.Names() {
		if object, ok := scope.Lookup(name).(*types.Const); ok && object.Exported() && types.Identical(object.Type(), named) && object.Val().ExactString() == value {
			return name
		}
	}
	return ""
}

// issuingVariants describes a certificate-creating call: the key that signs
// and, for a certificate, whether the template is a CA.
func (a *Analyzer) issuingVariants(pkg *packages.Package, symbol string, call *ast.CallExpr, instruction ssa.CallInstruction, class cryptoClassification) []cryptoClassification {
	signer := 4
	if symbol == "crypto/x509.CreateCertificateRequest" {
		signer = 2
	}
	if len(call.Args) <= signer {
		return []cryptoClassification{class}
	}
	if symbol == "crypto/x509.CreateCertificate" && instruction != nil {
		if template := cryptoArgument(instruction, 1); template != nil && a.values != nil {
			if isCA, ok := a.values.templateCA(instruction, template); ok {
				class = class.with("isCA", isCA)
			}
		}
	}
	keys := a.signingKeys(pkg, call.Args[signer], cryptoArgument(instruction, signer))
	if len(keys) == 0 {
		return []cryptoClassification{class}
	}
	// The certificate stays an asset of its own, used here; each proven
	// signing key adds its algorithm, which carries the issuing operation.
	certificate := class
	certificate.operationType = "use"
	out := []cryptoClassification{certificate}
	for _, key := range keys {
		variant, ok := keyClass(class, key)
		if !ok {
			return []cryptoClassification{class}
		}
		variant.materialType = ""
		family, _, _ := strings.Cut(key, keySeparator)
		out = append(out, variant.with("signerKeyType", family))
	}
	return out
}

// cryptoCallIdents indexes a file's calls by the identifier that names the
// function called, so a use written bare (a dot import) or through a
// selector finds its call.
func cryptoCallIdents(file *ast.File) map[*ast.Ident]*ast.CallExpr {
	calls := map[*ast.Ident]*ast.CallExpr{}
	ast.Inspect(file, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			switch fun := ast.Unparen(call.Fun).(type) {
			case *ast.SelectorExpr:
				calls[fun.Sel] = call
			case *ast.Ident:
				calls[fun] = call
			}
		}
		return true
	})
	return calls
}

// selectorIdents are the names that are the right side of a selector, which
// the selector itself reports.
func selectorIdents(file *ast.File) map[*ast.Ident]bool {
	idents := map[*ast.Ident]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			idents[sel.Sel] = true
		}
		return true
	})
	return idents
}

// bareCryptoFunction is the catalog symbol of a function used without a
// qualifier, which only a dot import allows.
func bareCryptoFunction(pkg *packages.Package, ident *ast.Ident) (string, bool) {
	function, ok := pkg.TypesInfo.Uses[ident].(*types.Func)
	if !ok || function.Pkg() == nil {
		return "", false
	}
	symbol := function.Pkg().Path() + "." + function.Name()
	_, known := cryptoSymbolCatalog[symbol]
	return symbol, known
}

// needsCryptoValues reports whether a package of the analysed modules uses a
// package whose arguments the values of which are read on the SSA form.
func needsCryptoValues(pkgs []*packages.Package) bool {
	for _, pkg := range pkgs {
		for path := range pkg.Imports {
			switch path {
			case "crypto/rsa", "crypto/ecdsa", "crypto/ecdh", "crypto/hpke", "crypto/mldsa", "crypto/x509":
				return true
			}
		}
	}
	return false
}
