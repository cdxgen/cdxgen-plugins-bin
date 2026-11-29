package exporter

import (
	"encoding"
	"encoding/json"
	"io"
	"reflect"
	"strings"
	"sync"
	"unicode"
)

// jsonStream writes a value as JSON piece by piece, producing the same bytes
// json.Encoder produces for the whole value. Structs are walked field by field
// in declaration order with the names and omitempty rules encoding/json
// derives from the `json` tags, slices are written one element at a time, and
// everything else (maps, scalars, values with their own marshalling, structs
// with embedded fields) is encoded whole through encodeIndent. Only one slice
// element or one leaf value is ever held as encoded bytes.
type jsonStream struct {
	w          io.Writer
	pretty     bool
	escapeHTML bool
}

// writeJSONStream writes v followed by the newline json.Encoder ends every
// document with.
func writeJSONStream(w io.Writer, v any, pretty bool, escapeHTML bool) error {
	s := &jsonStream{w: w, pretty: pretty, escapeHTML: escapeHTML}
	if err := s.value(reflect.ValueOf(v), 0); err != nil {
		return err
	}
	return s.write("\n")
}

func (s *jsonStream) write(text string) error {
	_, err := io.WriteString(s.w, text)
	return err
}

// newline starts a line at the given nesting depth in pretty mode and writes
// nothing in compact mode.
func (s *jsonStream) newline(depth int) error {
	if !s.pretty {
		return nil
	}
	return s.write("\n" + strings.Repeat("  ", depth))
}

// value writes v, which sits at the given nesting depth.
func (s *jsonStream) value(v reflect.Value, depth int) error {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() && v.Elem().Kind() == reflect.Struct && !hasCustomMarshal(v.Type()) {
			return s.value(v.Elem(), depth)
		}
	case reflect.Struct:
		if fields, ok := streamFields(v.Type()); ok {
			return s.object(v, fields, depth)
		}
	case reflect.Slice:
		if !v.IsNil() && streamableSlice(v.Type()) {
			return s.array(v, depth)
		}
	}
	return s.whole(v, depth)
}

// whole encodes v in one piece. An addressable value is passed by pointer, so
// a MarshalJSON or MarshalText method with a pointer receiver is used exactly
// when encoding/json would use it.
func (s *jsonStream) whole(v reflect.Value, depth int) error {
	if !v.IsValid() {
		return s.write("null")
	}
	if v.CanAddr() {
		v = v.Addr()
	}
	b, err := encodeIndent(v.Interface(), depth, s.pretty, s.escapeHTML)
	if err != nil {
		return err
	}
	_, err = s.w.Write(b)
	return err
}

func (s *jsonStream) object(v reflect.Value, fields []streamField, depth int) error {
	if err := s.write("{"); err != nil {
		return err
	}
	wrote := false
	for _, field := range fields {
		fv := v.Field(field.index)
		if field.omitEmpty && isEmptyValue(fv) {
			continue
		}
		if wrote {
			if err := s.write(","); err != nil {
				return err
			}
		}
		wrote = true
		if err := s.newline(depth + 1); err != nil {
			return err
		}
		key, err := encodeIndent(field.name, 0, false, s.escapeHTML)
		if err != nil {
			return err
		}
		if _, err := s.w.Write(key); err != nil {
			return err
		}
		separator := ":"
		if s.pretty {
			separator = ": "
		}
		if err := s.write(separator); err != nil {
			return err
		}
		if err := s.value(fv, depth+1); err != nil {
			return err
		}
	}
	if wrote {
		if err := s.newline(depth); err != nil {
			return err
		}
	}
	return s.write("}")
}

func (s *jsonStream) array(v reflect.Value, depth int) error {
	if err := s.write("["); err != nil {
		return err
	}
	n := v.Len()
	for i := 0; i < n; i++ {
		if i > 0 {
			if err := s.write(","); err != nil {
				return err
			}
		}
		if err := s.newline(depth + 1); err != nil {
			return err
		}
		if err := s.whole(v.Index(i), depth+1); err != nil {
			return err
		}
	}
	if n > 0 {
		if err := s.newline(depth); err != nil {
			return err
		}
	}
	return s.write("]")
}

// streamField is one struct member as encoding/json names it.
type streamField struct {
	index     int
	name      string
	omitEmpty bool
}

type streamFieldsEntry struct {
	fields []streamField
	ok     bool
}

var streamFieldsCache sync.Map

// streamFields lists the members encoding/json writes for struct type t, in
// declaration order: exported fields, skipping those tagged `-`, named by the
// tag or else by the Go field name. It reports false for any struct the
// walker leaves to encoding/json: one with its own marshalling, with an
// embedded field (whose promotion and conflict rules the walker does not
// reproduce), with a tag option other than omitempty, with a tag name outside
// isPlainTagName, or with two members under one name.
func streamFields(t reflect.Type) ([]streamField, bool) {
	if cached, ok := streamFieldsCache.Load(t); ok {
		entry := cached.(streamFieldsEntry)
		return entry.fields, entry.ok
	}
	fields, ok := buildStreamFields(t)
	streamFieldsCache.Store(t, streamFieldsEntry{fields: fields, ok: ok})
	return fields, ok
}

func buildStreamFields(t reflect.Type) ([]streamField, bool) {
	if hasCustomMarshal(t) {
		return nil, false
	}
	var fields []streamField
	seen := map[string]bool{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Anonymous {
			return nil, false
		}
		if !f.IsExported() {
			continue
		}
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, options, _ := strings.Cut(tag, ",")
		if name == "" {
			name = f.Name
		} else if !isPlainTagName(name) {
			return nil, false
		}
		omitEmpty := false
		for options != "" {
			var option string
			option, options, _ = strings.Cut(options, ",")
			switch option {
			case "omitempty":
				omitEmpty = true
			case "":
			default:
				return nil, false
			}
		}
		if seen[name] {
			return nil, false
		}
		seen[name] = true
		fields = append(fields, streamField{index: i, name: name, omitEmpty: omitEmpty})
	}
	return fields, true
}

var (
	jsonMarshalerType = reflect.TypeFor[json.Marshaler]()
	textMarshalerType = reflect.TypeFor[encoding.TextMarshaler]()
)

// hasCustomMarshal reports whether t, or a pointer to it, marshals itself.
func hasCustomMarshal(t reflect.Type) bool {
	if t.Implements(jsonMarshalerType) || t.Implements(textMarshalerType) {
		return true
	}
	if t.Kind() != reflect.Pointer {
		pt := reflect.PointerTo(t)
		return pt.Implements(jsonMarshalerType) || pt.Implements(textMarshalerType)
	}
	return false
}

// streamableSlice reports whether a slice of type t can be written element by
// element. A byte slice encodes as one base64 string, so it is written whole.
func streamableSlice(t reflect.Type) bool {
	if hasCustomMarshal(t) {
		return false
	}
	return t.Elem().Kind() != reflect.Uint8
}

// isEmptyValue is the omitempty test of encoding/json: empty arrays, maps,
// slices and strings, false, zero numbers, and nil interfaces and pointers.
// A struct is never empty.
func isEmptyValue(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Array, reflect.Map, reflect.Slice, reflect.String:
		return v.Len() == 0
	case reflect.Bool,
		reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr,
		reflect.Float32, reflect.Float64,
		reflect.Interface, reflect.Pointer:
		return v.IsZero()
	}
	return false
}

// isPlainTagName reports whether a tag name is one that every encoding/json
// implementation takes as written: letters, digits and the punctuation the
// original encoder accepts. The original encoder replaces any other name with
// the Go field name while the implementation built on encoding/json/v2 keeps
// or reinterprets it, so a struct carrying such a name is left to
// encoding/json.
func isPlainTagName(s string) bool {
	for _, c := range s {
		switch {
		case strings.ContainsRune("!#$%&()*+-./:;<=>?@[]^_{|}~ ", c):
		case !unicode.IsLetter(c) && !unicode.IsDigit(c):
			return false
		}
	}
	return true
}
