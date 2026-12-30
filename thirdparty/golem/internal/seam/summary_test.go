package seam

import "testing"

// TestSummarySizeNoticesEveryEffect checks what decides whether a recursive
// group is computed again: a second effect of a parameter that already has one
// is a change like the first.
func TestSummarySizeNoticesEveryEffect(t *testing.T) {
	summary := &FuncSummary{
		ParamReturn:         map[int][]TaintEffect{},
		ParamSink:           map[int][]SinkEffect{},
		ReceiverFieldWrites: map[string][]int{},
		Sanitizes:           map[int][]SanitizeEffect{},
	}
	invoke := func(labels LabelSet) func() {
		return func() { summary.addEffects(map[int][]LabelSet{0: {labels}}, nil) }
	}
	steps := []struct {
		name  string
		apply func()
		grows bool
	}{
		{"first sink", func() { summary.AddParamSink(0, SinkEffect{Category: "panic", SinkSymbol: "a"}) }, true},
		{"second sink of the parameter", func() { summary.AddParamSink(0, SinkEffect{Category: "panic", SinkSymbol: "b"}) }, true},
		{"known sink", func() { summary.AddParamSink(0, SinkEffect{Category: "panic", SinkSymbol: "a"}) }, false},
		{"first return", func() { summary.AddParamReturn(0, nil, []string{"x"}, "") }, true},
		{"return through another field", func() { summary.AddParamReturn(0, nil, []string{"y"}, "") }, true},
		{"second writer of a field", func() { summary.AddReceiverFieldWrite("f", 1); summary.AddReceiverFieldWrite("f", 2) }, true},
		{"callback argument", invoke(LabelSetOf(label("a", 3))), true},
		{"same argument", invoke(LabelSetOf(label("a", 3))), false},
		{"shorter route", invoke(LabelSetOf(label("a", 1))), true},
	}
	for _, step := range steps {
		before := summary.size()
		step.apply()
		if grew := summary.size() > before; grew != step.grows {
			t.Errorf("%s: grew = %v, want %v", step.name, grew, step.grows)
		}
	}
}
