package main

//go:generate go run gen_curves.go

// registryCurve is one elliptic curve of the CycloneDX cryptography registry
// as cdxgen carries it in data/cryptography-defs.json.
type registryCurve struct {
	name string
	bits int
}

// ecCurve names an elliptic-curve key's curve from its parameters OID
// (RFC 5480, RFC 5639, GM/T 0006). Both readers use the same names:
//
//   - the five NIST curves keep their conventional names, ECDSA-P192 to
//     ECDSA-P521, whatever the registry calls them;
//   - the SM2 curve is its own key type, SM2;
//   - every other curve in the registry is ECDSA-<registry name>;
//   - an unknown OID returns ok=false.
func ecCurve(oid string) (keyName string, bits int, ok bool) {
	switch oid {
	case "1.2.840.10045.3.1.1":
		return "ECDSA-P192", 192, true
	case "1.3.132.0.33":
		return "ECDSA-P224", 224, true
	case "1.2.840.10045.3.1.7":
		return "ECDSA-P256", 256, true
	case "1.3.132.0.34":
		return "ECDSA-P384", 384, true
	case "1.3.132.0.35":
		return "ECDSA-P521", 521, true
	case "1.2.156.10197.1.301":
		return "SM2", 256, true
	}
	if curve, found := registryCurves[oid]; found {
		return "ECDSA-" + curve.name, curve.bits, true
	}
	return "", 0, false
}
