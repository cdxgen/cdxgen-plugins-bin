package main

// Warnings that a program can read.
//
// The exit status stays 0 when a part of the result is missing, because the rest
// is still useful. The caller has to be told, though, and the normal log is made
// for people: its wording changes, and --quiet turns it off. A warning with a
// code is therefore also written to stderr as a line of its own:
//
//	cdxgen-warning: <code> <JSON object>
//
// The code travels as an attribute of the log record, so that the patched Trivy
// packages can set one without importing the wrapper.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"

	"github.com/aquasecurity/trivy/pkg/log"
)

const (
	warningLinePrefix = "cdxgen-warning: "
	// warningCodeKey is also spelled out in overlay/patches.
	warningCodeKey = "cdxgen_code"

	// maxWarningsPerCode bounds the lines for one code. A hostile database can
	// have thousands of packages with the same fault.
	maxWarningsPerCode = 20
	// maxWarningValue bounds the values, which can come from the scanned image.
	maxWarningValue = 400
)

// The codes, which README.md describes. The patches use them as well.
const (
	warnDatabaseUnreadable     = "package-database-unreadable"
	warnDatabaseIncomplete     = "package-database-incomplete"
	warnPackageFilesMissing    = "package-files-missing"
	warnDependenciesIncomplete = "dependencies-incomplete"
	warnPathLookupLimit        = "path-lookup-limit"
)

// warningOutput gets the lines for programs.
var warningOutput io.Writer = os.Stderr

func warningCode(code string) slog.Attr {
	return slog.String(warningCodeKey, code)
}

// initLogger sets up the logger of Trivy, with the lines for programs on stderr.
func initLogger(debug, quiet bool) {
	log.InitLogger(debug, quiet)
	slog.SetDefault(slog.New(newWarningHandler(slog.Default().Handler(), warningOutput)))
}

// warningHandler writes the line of every record that has a code, and passes all
// records on without it. A warning that is repeated word for word is dropped:
// the wrapper reads the package databases again after Trivy.
type warningHandler struct {
	slog.Handler
	lines *warningLines
}

type warningLines struct {
	mu      sync.Mutex
	out     io.Writer
	written map[string]struct{}
	count   map[string]int
}

func newWarningHandler(next slog.Handler, out io.Writer) *warningHandler {
	return &warningHandler{Handler: next, lines: &warningLines{
		out: out, written: make(map[string]struct{}), count: make(map[string]int),
	}}
}

func (h *warningHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return level >= slog.LevelWarn || h.Handler.Enabled(ctx, level)
}

func (h *warningHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &warningHandler{Handler: h.Handler.WithAttrs(attrs), lines: h.lines}
}

func (h *warningHandler) WithGroup(name string) slog.Handler {
	return &warningHandler{Handler: h.Handler.WithGroup(name), lines: h.lines}
}

func (h *warningHandler) Handle(ctx context.Context, record slog.Record) error {
	code := ""
	plain := slog.NewRecord(record.Time, record.Level, record.Message, record.PC)
	record.Attrs(func(attr slog.Attr) bool {
		if attr.Key == warningCodeKey {
			code = attr.Value.String()
		} else {
			plain.AddAttrs(attr)
		}
		return true
	})
	if code != "" && !h.lines.write(code, plain) {
		return nil
	}
	if !h.Handler.Enabled(ctx, record.Level) {
		return nil
	}
	return h.Handler.Handle(ctx, plain)
}

// write reports whether the warning is new and below the limit for its code.
func (l *warningLines) write(code string, record slog.Record) bool {
	fields := map[string]any{"message": record.Message}
	record.Attrs(func(attr slog.Attr) bool {
		switch value := attr.Value.Resolve(); value.Kind() {
		case slog.KindInt64:
			fields[attr.Key] = value.Int64()
		default:
			fields[attr.Key] = shortened(value.String())
		}
		return true
	})
	l.mu.Lock()
	defer l.mu.Unlock()
	line := warningLine(code, fields)
	if _, ok := l.written[line]; ok || l.count[code] > maxWarningsPerCode {
		return false
	}
	l.count[code]++
	if l.count[code] > maxWarningsPerCode {
		line = warningLine(code, map[string]any{"message": "Further warnings with this code are left out"})
	} else {
		l.written[line] = struct{}{}
	}
	// One call for each line, so that it is not mixed with other output.
	_, _ = io.WriteString(l.out, line)
	return l.count[code] <= maxWarningsPerCode
}

func warningLine(code string, fields map[string]any) string {
	// Strings and integers always have a JSON form, and it has no line breaks.
	data, _ := json.Marshal(fields)
	return fmt.Sprintf("%s%s %s\n", warningLinePrefix, code, data)
}

func shortened(value string) string {
	if len(value) <= maxWarningValue {
		return value
	}
	return strings.ToValidUTF8(value[:maxWarningValue], "") + "..."
}
