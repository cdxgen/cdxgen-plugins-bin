package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

// fullyPopulatedOutput sets every member of every struct the JSON walker
// walks field by field (the report envelope and its options), so the
// equality test covers each member's name and omitempty handling. Slice
// members hold elements whose contents are encoded whole. Strings carry <, >
// and & so a change in HTML escaping shows up.
// TestFullyPopulatedOutputSetsEveryField fails when the envelope gains a
// member this fixture leaves at its zero value.
func fullyPopulatedOutput() output {
	return output{
		Schema:      "schema <&>",
		Tool:        "tool <&>",
		ToolVersion: "toolVersion <&>",
		Features:    []string{"feature <&>"},
		Options:     &reportOptions{Embedded: true, ExtraDirs: []string{"/etc/<&>"}},
		Materials: []trustMaterial{
			{Kind: "ca-bundle", Path: "/etc/ssl/<&>.pem", Paths: []string{"/a", "/b"}, Name: "Root <CA> & Co"},
			{Kind: "keyring", Path: "/usr/share/keyrings/x.gpg"},
		},
		Inspections: []pathInspection{
			{Path: "/bin/<&>", Properties: []property{{Name: "cdx:trust:<&>", Value: "v<&>"}}},
		},
		HostFindings: []hostFinding{{Kind: "kernel-key", Name: "key <&>", SHA256: "00"}},
		Warnings:     []string{"warning <&>", "second"},
	}
}

func TestFullyPopulatedOutputSetsEveryField(t *testing.T) {
	var check func(v reflect.Value, path string)
	check = func(v reflect.Value, path string) {
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return
			}
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct {
			return
		}
		if _, ok := streamFields(v.Type()); !ok {
			t.Errorf("%s: %s is encoded whole by the walker; the envelope is expected to be walked field by field", path, v.Type())
			return
		}
		for i := 0; i < v.NumField(); i++ {
			field := v.Type().Field(i)
			if !field.IsExported() || field.Tag.Get("json") == "-" {
				continue
			}
			name := path + "." + field.Name
			fv := v.Field(i)
			if fv.IsZero() {
				t.Errorf("%s is at its zero value; set it in fullyPopulatedOutput", name)
				continue
			}
			check(fv, name)
		}
	}
	check(reflect.ValueOf(fullyPopulatedOutput()), "output")
}

// TestWriteJSONMatchesWholeDocumentEncoding pins the streamed report to the
// bytes one json.Encoder with HTML escaping off writes for the stamped
// report, for a fully populated report and for the empty reports the
// subcommands write when they find nothing.
func TestWriteJSONMatchesWholeDocumentEncoding(t *testing.T) {
	cases := map[string]output{
		"full":          fullyPopulatedOutput(),
		"empty":         {},
		"options-only":  {Options: &reportOptions{}},
		"empty-slices":  {Materials: []trustMaterial{}, Warnings: []string{}},
		"inspections":   {Inspections: []pathInspection{{Path: "/x"}}},
		"nil-materials": {Materials: nil, HostFindings: []hostFinding{{Kind: "k"}}},
	}
	for name, out := range cases {
		var streamed bytes.Buffer
		if err := writeJSONTo(&streamed, out); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		stamped := out
		stamped.Schema = trustInspectorSchemaVersion
		stamped.Tool = "trustinspector-cdxgen"
		stamped.ToolVersion = version
		stamped.Features = reportFeatures
		var whole bytes.Buffer
		enc := json.NewEncoder(&whole)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(stamped); err != nil {
			t.Fatal(err)
		}
		if streamed.String() != whole.String() {
			t.Fatalf("%s: streamed output differs from whole-document encoding:\nstreamed:\n%s\nwhole:\n%s", name, streamed.String(), whole.String())
		}
	}
}
