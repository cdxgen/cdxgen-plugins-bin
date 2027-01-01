package exporter

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/model"
)

func TestFileURI(t *testing.T) {
	for path, want := range map[string]string{
		`C:\src\app`:           "file:///C:/src/app",
		`\\server\share\app`:   "file://server/share/app",
		`D:/a/cdxgen/main.go`:  "file:///D:/a/cdxgen/main.go",
		`\src\without\a\drive`: "file:///src/without/a/drive",
	} {
		if got := fileURI(path); got != want {
			t.Errorf("fileURI(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestMemorySafetySARIFSourceRootOfADrivePath(t *testing.T) {
	for directory, want := range map[string]string{
		`C:\src\app`: `"uri":"file:///C:/src/app/"`,
		`C:\`:        `"uri":"file:///C:/"`,
	} {
		var out bytes.Buffer
		if err := WriteMemorySafetySARIF(&out, &model.Report{}, SARIFOptions{BaseURI: directory}, false); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), want) {
			t.Errorf("%s: the source root is not %s in %s", directory, want, out.String())
		}
	}
}

func TestSARIFLocationOnWindows(t *testing.T) {
	for filename, want := range map[string]string{
		`C:\src\app\cmd\main.go`:        "cmd/main.go",
		`c:\src\app\main.go`:            "main.go",
		`C:\Users\me\go\pkg\mod\x\x.go`: "file:///C:/Users/me/go/pkg/mod/x/x.go",
		`D:\cache\x.go`:                 "file:///D:/cache/x.go",
	} {
		location := sarifLocation(model.Position{Filename: filename}, `C:\src\app`)
		artifact := location["physicalLocation"].(map[string]any)["artifactLocation"].(map[string]any)
		if artifact["uri"] != want {
			t.Errorf("uri of %s = %v, want %s", filename, artifact["uri"], want)
		}
	}
}
