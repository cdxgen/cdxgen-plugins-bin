package analyzer

import "testing"

// Both flows depend on when the engine looks at a block and on what it keeps
// of earlier looks: a field written in a loop narrows what is known about the
// struct, which must not take back a flow that was found before.
func TestDataFlowKeepsFlowsAroundLoops(t *testing.T) {
	const head = `package main

import (
	"net/http"
	"os/exec"
)

type pair struct{ A, B string }

func same(p pair) pair      { return p }
func (p pair) getA() string { return p.A }
func newPair(s string) pair { return pair{A: s} }

func main() {
	http.HandleFunc("/", handle)
	_ = http.ListenAndServe(":0", nil)
}

func handle(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	p := newPair(q)
`
	cases := map[string]string{
		"loop left by break": `	for i := 0; ; i++ {
		if i >= len(q) {
			break
		}
		p.B = q
	}
	x := p.getA()
	if len(q) > 3 {
		_ = exec.Command("sh", "-c", x).Run()
	}
}
`,
		"loop in a closure": `	b := "y"
	var o pair
	func() {
		for i := 0; i < len(q); i++ {
			if q[i] == 'z' {
				p.A = b
			}
		}
		o = same(p)
	}()
	_ = exec.Command("sh", "-c", o.getA()).Run()
}
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			hermeticGo(t)
			root := t.TempDir()
			writeTree(t, root, map[string]string{"go.mod": "module example.com/app\n\ngo 1.24\n", "main.go": head + body})
			report, err := Analyze(Options{Dir: root, DataFlowMode: "security"})
			if err != nil {
				t.Fatal(err)
			}
			if report.DataFlow == nil || len(report.DataFlow.Slices) != 1 {
				t.Fatalf("data flow = %+v, want one slice", report.DataFlow)
			}
		})
	}
}
