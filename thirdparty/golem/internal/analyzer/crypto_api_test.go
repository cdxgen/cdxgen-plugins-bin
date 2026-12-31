package analyzer

import (
	"go/types"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

// apiWithoutRecord lists the functions and methods of crypto/x509 and
// crypto/tls that give no record on purpose, a method with its receiver type.
// They print, compare or copy, read what a connection or a certificate
// states, or make an object that holds nothing yet. The Error, String,
// Unwrap and Context methods of every type are left out of the comparison.
var apiWithoutRecord = map[string][]string{
	"crypto/x509": {
		"CertPool.Clone", "CertPool.Equal", "CertPool.Subjects", "NewCertPool",
		"Certificate.Equal", "IsEncryptedPEMBlock",
		"ExtKeyUsage.OID", "OID.AppendBinary", "OID.AppendText", "OID.Equal", "OID.EqualASN1OID",
		"OID.MarshalBinary", "OID.MarshalText", "OID.UnmarshalBinary", "OID.UnmarshalText",
		"OIDFromASN1OID", "OIDFromInts", "ParseOID",
	},
	"crypto/tls": {
		"CipherSuiteName", "CipherSuites", "InsecureCipherSuites", "VersionName",
		"CertificateRequestInfo.SupportsCertificate", "ClientHelloInfo.SupportsCertificate",
		// The deadlines, addresses and the state of a connection. Close ends
		// a connection that another call made.
		"Conn.Close", "Conn.CloseWrite", "Conn.ConnectionState", "Conn.LocalAddr", "Conn.NetConn",
		"Conn.OCSPResponse", "Conn.RemoteAddr", "Conn.SetDeadline", "Conn.SetReadDeadline", "Conn.SetWriteDeadline",
		"QUICConn.Close", "QUICConn.ConnectionState",
		// The interface a program implements or a configuration holds.
		"ClientSessionCache.Get", "ClientSessionCache.Put",
	},
}

// exportedAPI names the exported functions and methods of a standard package
// and the catalog row each has.
func exportedAPI(t *testing.T, path string) map[string]bool {
	t.Helper()
	loaded, err := packages.Load(&packages.Config{Mode: packages.NeedName | packages.NeedTypes | packages.NeedImports | packages.NeedDeps}, path)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 1 || loaded[0].Types == nil || len(loaded[0].Errors) > 0 {
		t.Fatalf("cannot load %s: %v", path, loaded)
	}
	api := map[string]bool{}
	add := func(name string, function *types.Func) {
		if !function.Exported() || slices.Contains([]string{"Error", "String", "Unwrap", "Context"}, function.Name()) {
			return
		}
		_, api[name] = cryptoCatalogRow(function, path+"."+function.Name())
	}
	scope := loaded[0].Types.Scope()
	for _, name := range scope.Names() {
		switch object := scope.Lookup(name).(type) {
		case *types.Func:
			add(name, object)
		case *types.TypeName:
			named, ok := object.Type().(*types.Named)
			if !ok || !object.Exported() {
				continue
			}
			for method := range named.Methods() {
				add(name+"."+method.Name(), method)
			}
			if declared, ok := named.Underlying().(*types.Interface); ok {
				for method := range declared.ExplicitMethods() {
					add(name+"."+method.Name(), method)
				}
			}
		}
	}
	return api
}

// apiProblems compares the API with the catalog and the list of names that
// give no record.
func apiProblems(path string, api map[string]bool, without []string) []string {
	var problems []string
	for name, known := range api {
		listed := slices.Contains(without, name)
		switch {
		case !known && !listed:
			problems = append(problems, path+"."+name+" is not decided: give it a row in cryptoSymbolCatalog or add it to apiWithoutRecord in crypto_api_test.go")
		case known && listed:
			problems = append(problems, path+"."+name+" has a catalog row and is also listed in apiWithoutRecord")
		}
	}
	for _, name := range without {
		if _, ok := api[name]; !ok {
			problems = append(problems, path+"."+name+" is listed in apiWithoutRecord and does not exist")
		}
	}
	slices.Sort(problems)
	return problems
}

// TestCryptoAPIDecided fails when a function or method of crypto/x509 or
// crypto/tls is neither in the catalog nor listed as giving no record. It
// binds for the Go release that go.mod names, so the change that moves golem
// to a new release has to decide what that release adds. Under any other
// release the differences are only logged, because its API is not the one the
// lists were made for.
func TestCryptoAPIDecided(t *testing.T) {
	module, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	release := ""
	for line := range strings.Lines(string(module)) {
		if version, ok := strings.CutPrefix(strings.TrimSpace(line), "go "); ok {
			release = goRelease("go" + version)
		}
	}
	if release == "" {
		t.Fatal("go.mod names no Go version")
	}
	running := goRelease(runtime.Version())
	for path, without := range apiWithoutRecord {
		for _, problem := range apiProblems(path, exportedAPI(t, path), without) {
			if running == release {
				t.Error(problem)
			} else {
				t.Logf("%s, go.mod names %s: %s", running, release, problem)
			}
		}
	}
}

// goRelease is the major and minor version of a Go version: go1.27 for
// go1.27.5. It is empty for a development build.
func goRelease(version string) string {
	parts := strings.SplitN(version, ".", 3)
	if len(parts) < 2 || parts[0] != "go1" {
		return ""
	}
	minor := parts[1]
	if end := strings.IndexFunc(minor, func(r rune) bool { return r < '0' || r > '9' }); end >= 0 {
		minor = minor[:end]
	}
	return parts[0] + "." + minor
}

func TestCryptoAPIProblems(t *testing.T) {
	api := map[string]bool{"Known": true, "Listed": false, "New": false, "Both": true}
	got := apiProblems("p", api, []string{"Listed", "Both", "Gone"})
	want := []string{"p.Both has", "p.Gone is listed", "p.New is not decided"}
	if len(got) != len(want) {
		t.Fatalf("got %q", got)
	}
	for i, prefix := range want {
		if !strings.HasPrefix(got[i], prefix) {
			t.Errorf("got %q, want a text that starts with %q", got[i], prefix)
		}
	}
	for version, want := range map[string]string{"go1.27.5": "go1.27", "go1.28rc1": "go1.28", "go1.26": "go1.26", "devel go1.29-abc": ""} {
		if got := goRelease(version); got != want {
			t.Errorf("goRelease(%q) = %q, want %q", version, got, want)
		}
	}
}
