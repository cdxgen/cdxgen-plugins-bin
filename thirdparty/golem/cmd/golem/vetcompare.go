package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"github.com/cdxgen/cdxgen-plugins-bin/thirdparty/golem/internal/vetarm"
)

// runVetCompare runs golem's memory-safety arm and go vet's analyzers over
// the same corpus cases and writes the committed comparison document: the
// JSON record and the markdown summary under testdata/arms/.
func runVetCompare(args []string, stdout io.Writer, stderr io.Writer) error {
	flags := flag.NewFlagSet("golem vet-compare", flag.ContinueOnError)
	flags.SetOutput(stderr)
	corpusRoot := flags.String("corpus", filepath.Join("testdata", "corpus"), "corpus root directory")
	outDir := flags.String("out-dir", filepath.Join("testdata", "arms"), "directory for vet-comparison.json and vet-comparison.md")
	all := flags.Bool("all", false, "compare every corpus case, not only the ones whose annotations expect memory-safety findings")
	only := flags.String("only", "", "comma-separated case names")
	offline := flags.Bool("offline", false, offlineUsage)
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return &usageError{err: err}
	}
	document, err := vetarm.Run(vetarm.Options{
		CorpusRoot:  *corpusRoot,
		Only:        splitCSV(*only),
		All:         *all,
		ToolVersion: version,
		Log:         stderr,
		Offline:     *offline,
	})
	if err != nil {
		return err
	}
	if err := document.Write(*outDir); err != nil {
		return err
	}
	summary := document.Summary
	fmt.Fprintf(stderr, "vet-compare: %d case(s) golem=%d vet=%d agreed=%d golemOnly=%d vetOnly=%d vetUnavailable=%d vetErrored=%d; wrote %s and %s\n",
		summary.Cases, summary.GolemFindings, summary.VetFindings, summary.Agreed, summary.GolemOnly, summary.VetOnly, summary.VetUnavailable, summary.VetErrored,
		filepath.Join(*outDir, vetarm.JSONName), filepath.Join(*outDir, vetarm.MarkdownName))
	fmt.Fprintf(stdout, "wrote %s and %s\n", filepath.Join(*outDir, vetarm.JSONName), filepath.Join(*outDir, vetarm.MarkdownName))
	return nil
}
