# Lesson 11: Measuring memory-safety rules with the shared contract

## Learning objective

Run the measurement framework behind golem's, rusi's and kosi's memory-safety rules: write ground truth into a fixture with markers, scan the markers into a manifest, score a findings file with the shared scorer, watch a negative control fail a run that would otherwise pass, and understand why the advisory corpus arm exists.

## Pre-requisites

- Node.js 20+ (the scripts in `scripts/memsafe/` are plain Node, no dependencies)
- optionally golem or rusi built, if you want to score a real analyzer run; every other step works without either

## One contract, three analyzers

Go, Rust and Kotlin are memory-safe languages, and each one has a small set of places where code opts out: `unsafe`, cgo, `reflect`'s pointer methods, `syscall` memory mappings, and the `Mmap` functions in Go; `unsafe impl Send`, trait calls on values the code does not control, and unwind-carried invariant breaks in Rust; `native` methods, the FFM restricted methods, and `sun.misc.Unsafe` on the JVM. Each analyzer owns its detectors, but they emit findings in one shape, render one SARIF layout, and are measured by one scorer, so a finding can move between tools and a score can move between rounds without renaming anything.

```mermaid
flowchart TB
  subgraph scripts["scripts/memsafe/ (the shared half)"]
    S1[finding.schema.json and api-inventory.schema.json]
    S2[rules.json, the one rule registry]
    S3[golden-finding.json and golden-sarif.json]
    S4[scan-markers.js, the manifest scanner]
    S5[score.js, the scorer]
    S6[advisories.json and advisory-corpus.js]
  end
  S2 --> G[golem GOLEM-MS-*]
  S2 --> RU[rusi RUSI-MS-*]
  S2 --> KO[kosi KOSI-MS-*]
  G --> F[findings.json or SARIF]
  RU --> F
  KO --> F
  S4 --> M[manifest.json, ground truth]
  M --> SC{score.js}
  F --> SC
  SC --> O[recall, precision, F1, and the negative-control gate]
```

The analyzers compile `rules.json` in as their registry, so the rule id, its CWEs, severity, default confidence and capabilities are defined once. `validate.js` checks a finding and a SARIF document against the vendored schemas, and every analyzer's tests do the same on their own output against the same golden files.

## Run the self-tests

Everything in the directory is testable without a network:

```bash
node --test scripts/memsafe/memsafe.test.js
```

Forty-two checks run: the schemas validate the golden finding and golden SARIF, the marker scanner reads fixtures and rejects malformed markers, the scorer's gates fire on planted misses and false positives, and the advisory-arm generator builds throwaway git repositories in a temporary directory, one vulnerable commit and one fix commit each, and regenerates a corpus from them.

## Ground truth lives next to the code

A rule, its fixture and its negative control drift apart when ground truth lives in a separate file. The contract keeps it inline: a marker sits in a line comment on the same line as the code it talks about.

```rust
unsafe impl<T> Send for SharedUnbounded<T> {} // @expect rule=RUSI-MS-SEND-001 cwe=362
unsafe impl<T: Send> Send for SharedBounded<T> {} // @nofinding
```

The first line is the defect: an `unsafe impl Send` whose type parameter carries no `Send` bound. The second is the look-alike that must stay silent, and it is only a look-alike because of the bound the analyzer has to notice. Turn the fixture directory into a manifest:

```bash
node scripts/memsafe/scan-markers.js --root thirdparty/rusi/fixtures/memsafe-send \
  --lang rust --rules scripts/memsafe/rules.json --out manifest.json
# 2 expectations, 2 negative controls over 1 files -> manifest.json
```

The scanner validates every rule id against the registry and every CWE against the rule's own list, so a typo in a fixture fails here rather than scoring as a miss later. A `@nofinding` on a line that also carries an `@expect` is a scanner error.

## Score a run

The scorer reads a findings file and a manifest and prints recall, precision and F1 in total and per rule, per CWE and per capability. To see the machinery without building an analyzer, write two findings that match the two expectations above:

```bash
node scripts/memsafe/score.js findings.json --manifest manifest.json \
  --min-recall 0.9 --min-precision 0.95
# recall 1.00  precision 1.00  f1 1.00  (tp=2 fn=0 fp=0, 0 on negative controls)
```

A finding matches an expectation on the same file and rule id, within `--line-tolerance` lines, with a CWE the expectation accepts. Now the part the discipline is built around: add a third finding, a perfectly reasonable-looking hit for the unbounded shape, but placed on the bounded `SharedBounded` line that carries `@nofinding`:

```bash
node scripts/memsafe/score.js findings-fp.json --manifest manifest.json \
  --min-recall 0.9 --min-precision 0.95
# recall 1.00  precision 0.67  f1 0.80  (tp=2 fn=0 fp=1, 1 on negative controls)
#   unmatched findings:
#     src/lib.rs:42 RUSI-MS-SEND-001 cwe=362 [NEGATIVE CONTROL src/lib.rs#42]
# FAIL: precision 0.6667 < 0.95
# FAIL: 1 finding(s) on @nofinding lines
# exit status 1
```

Precision 0.67 would be a fine score for some tools, but this run fails twice over: below the gate, and on a negative control. The second failure is the point. A false positive on the look-alike means the rule cannot tell `T` from `T: Send`, which is not noise, it is the rule misreading the language. One hit on any `@nofinding` line fails the run no matter how high the other numbers are, so the scorer runs directly as a CI gate.

Capabilities explain a drop when one happens. Every rule declares what it needs to work: `interprocedural` for a flow across functions, `generic` for dispatch through a type parameter or trait object, `unwind-path` for a path only visible with unwind edges, `cgo` and `ffi` for the native boundaries. The per-capability table is the diagnosis: when an analyzer loses a pass, the rules that needed it are the rows that fall, and the rows that stay tell you the loss was real and specific rather than general rot.

## The advisory arm: real defects, not only fixtures

Hand-written fixtures prove a rule reads a shape. The advisory arm checks the harder property, that the rule finds the shape in code someone shipped and fixed. `advisories.json` is a seed table of published advisories in the memory-corruption and memory-exposure categories, one row per advisory: the id, the repository, the full fix commit SHA, the CWE, and the rule that describes the defect.

```bash
node scripts/memsafe/advisory-corpus.js --table scripts/memsafe/advisories.json \
  --root target/memsafe-advisory --out corpus-manifest.json
node scripts/memsafe/advisory-corpus.js --self-check corpus-manifest.json
```

For each row the generator fetches the fix commit with its parent and nothing more, checks out both sides as worktrees under the corpus root, and derives ground truth from the fix's diff: the first removed code line is the defect on the vulnerable side, and the same position on the fixed side becomes the negative control. Where the diff heuristic cannot isolate the defect, the row carries an explicit override, and the generator checks every derived or overridden line against the text on disk before it writes anything. A commit that no longer resolves, a fix without a parent, or ground truth that points at other text than the table recorded all abort the run with the advisory named. Nothing shrinks silently.

The seed is small and honest about it. The calamine row runs in CI and was verified end to end before it was committed: the rule fires exactly once at the recorded line on the vulnerable checkout and stays silent on the fixed one. The std `join` row is `runnable: false`, kept for the record with its ground truth intact, because no analyzer can build the std workspace today and an expectation nothing can run would drag every gate below 1.0 with nothing to score. Six other surveyed advisories are documented as left out, each with the reason: no rule models the defect, or the rule fires identically on the fixed tree, which is the beef and lock_api shape. A row that would score by coincidence, the elf_rs case, was removed rather than left to flatter the gates. The refusal to map an advisory to the nearest-sounding rule is what keeps the arm's score meaningful.

## What you learned

- ground truth lives inline as markers, so a rule, its fixture and its negative control cannot drift apart
- one negative control hit fails a run outright, because a rule that fires on its look-alike misreads the language rather than being merely noisy
- capabilities turn a score drop into a diagnosis: the rows that fell name the pass that was lost
- the advisory arm measures rules against code that really shipped a defect, and a row it cannot map honestly is left out by name
- the scorer, the schemas and the registry are shared, so the three analyzers are comparable by construction, not by convention

The contract reference is `scripts/memsafe/README.md`, and each analyzer's rules are on the [golem](GOLEM.md), [rusi](RUSI.md) and [kosi](KOSI.md) pages.
