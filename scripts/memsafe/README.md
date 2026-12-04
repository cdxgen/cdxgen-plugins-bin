# The shared memory-safety finding contract

rusi, golem and kosi each analyse one memory-safe language at the places where
the code opts out of that safety. The three analyzers emit their findings in
one shape, render one SARIF layout, and are measured against one corpus
grammar, so a finding can move between tools and a score can move between
rounds without renaming anything. This directory owns the shared half of that
contract: the finding JSON Schema, the rule registry, the golden files, the
marker scanner and the scorer. The analyzers own their detectors, which read
facts and never match source text.

Files:

| File | What it is |
| --- | --- |
| `finding.schema.json` | JSON Schema (draft-07) for one finding. The analyzers embed it and validate their own output in tests. |
| `rules.json` | The rule registry: every rule id of the three analyzers with its CWEs, kind, severity, default confidence, capabilities and message template. The analyzers compile this in; the scorer slices by it. |
| `golden-finding.json` | One canonical finding every analyzer must be able to render. |
| `golden-sarif.json` | The SARIF 2.1.0 document for that finding. An analyzer's SARIF output, with the tool identity normalised, must equal this. |
| `sarif-2.1.0-schema.json` | The official SARIF 2.1.0 schema, vendored so the tests need no network. |
| `validate.js` | A small draft-04 subset validator, plus the three checks below. |
| `scan-markers.js` | The manifest scanner: reads `@expect` and `@nofinding` markers out of fixture sources and writes a manifest. |
| `score.js` | The scorer: findings in, recall, precision and F1 out, with CI gates. |
| `memsafe.test.js` | The self-tests for all of the above. |

## The finding contract

A memory-safety finding is one JSON object:

```json
{
  "ruleId": "RUSI-MS-TRUST-001",
  "cwe": 125,
  "kind": "untrusted-trait-value-as-index",
  "severity": "medium",
  "confidence": "medium",
  "message": "get_unchecked index comes from an untrusted Borrow::borrow result in find_byte",
  "file": "src/find.rs",
  "line": 42,
  "column": 9,
  "function": "find_byte",
  "purl": "pkg:cargo/example@1.0.0",
  "flow": [
    { "file": "src/find.rs", "line": 41, "column": 12, "role": "untrusted-call", "note": "Borrow::borrow" },
    { "file": "src/find.rs", "line": 42, "column": 9, "role": "index", "note": "get_unchecked" }
  ],
  "fingerprint": "9b1d4e2a07c35f68"
}
```

`ruleId`, `cwe`, `kind`, `severity`, `confidence`, `message`, `file`, `line`,
`column`, `function`, `flow` and `fingerprint` are required; `purl` is
optional because a finding in the analysed project's own code has no package.
The fields mean:

- `ruleId` carries the analyzer prefix and the class: `RUSI-MS-PANIC-001`,
  `GOLEM-MS-PTR-002`, `KOSI-MS-FFM-001`. The registry in `rules.json` is the
  only place that maps an id to its metadata.
- `cwe` is one integer, the CWE the finding reports. A rule whose table lists
  several CWEs picks the one this finding means.
- `kind` is the rule's kind from the registry, and is what a consumer groups
  on when it does not care which analyzer found the shape.
- `severity` is `critical`, `high`, `medium` or `low`. SARIF maps critical and
  high to `error`, medium to `warning`, low to `note`.
- `confidence` is `high`, `medium` or `low`, the rule's default raised or
  lowered by the evidence the rule names in its plan.
- `message` names the API and the function involved. It never copies argument
  values, environment values or source text, following cdxgen's property
  hygiene rules; a consumer that shows the message shows nothing the analysed
  project did not already publish.
- `file` is relative to the analysed root, with forward slashes.
- `line` and `column` are 1-based.
- `function` is the canonical name of the enclosing function, the name the
  analyzer uses in its call graph.
- `flow` is an ordered list of steps, each `{file, line, column, role, note}`.
  Roles name what the step contributed, for example `breaks-invariant`,
  `may-unwind-call`, `unwind-drop`, `untrusted-call`, `guard-missing`,
  `alloc`, `free`, `escape`, `use-after-free`. `note` names the API or fact;
  it never quotes source text.
- `fingerprint` is 16 lowercase hex characters, the first 16 of the SHA-256 of
  `ruleId \0 function \0 file \0 api1,api2,...`, where the API names are the
  `note` values of the flow steps, lowercased, sorted and joined with commas.
  No line numbers go in, so a finding survives unrelated edits and a run can
  be baselined against another.

## The SARIF layout

The SARIF document has one run. `tool.driver.rules` lists only the rules that
fired, in id order, each with its `shortDescription` (`<cwe> <kind>`), a
`helpUri` pointing at the CWE entry, `defaultConfiguration.level` from the
severity mapping above, and `properties.tags` `[memory-safety, CWE-<n>, kind]`.
Each result carries `ruleId`, `ruleIndex`, `level` (from its own severity,
which a finding may differ from its rule's default), `message.text`, one
`locations` entry with `artifactLocation.uriBaseId` `%SRCROOT%` and a region,
`partialFingerprints["memorySafetyFinding/v1"]` set to the fingerprint, and the
flow as `codeFlows[0].threadFlows[0].locations[]`, one entry per step with the
step's message set to `role: note`. The golden file pins the exact shape; the
tests normalise the driver identity and compare.

## The marker grammar

Hand-written fixtures carry their ground truth inline, so a rule, its fixture
and its negative control cannot drift apart. A marker sits in a line comment
(`//` in Rust, Go, Java and Kotlin) on the same line as the code it talks
about:

```
@expect rule=<ruleId> cwe=<n> [confidence=<level>] [cap=<capability>]
@nofinding
```

`rule` and `cwe` are required on `@expect`; the rule id must exist in the
registry, and the CWE must be one the rule reports. `confidence` and `cap`
override what the scorer would take from the registry for that one expectation;
`cap` adds a capability to the rule's own list. `@nofinding` marks the
look-alike line that must stay silent. A line may carry several markers; a
`@nofinding` on a line that also carries an `@expect` is a scanner error.

The scanner walks a fixture root, reads every source file of the languages the
arm declares, and writes the manifest:

```bash
node scripts/memsafe/scan-markers.js --root thirdparty/rusi/fixtures/memsafe-send \
  --lang rust --rules scripts/memsafe/rules.json --out manifest.json
```

The manifest lists every expectation with its file and line, every negative
control, and the rule metadata each expectation needs, so the scorer never
re-reads the sources.

## The scorer

The scorer reads a findings file and a manifest and prints recall, precision
and F1, in total and per rule, per CWE and per capability:

```bash
node scripts/memsafe/score.js findings.json --manifest manifest.json \
  --min-recall 0.9 --min-precision 0.95 --json-out score.json
```

A finding matches an expectation on the same file and rule id, within
`--line-tolerance` lines (default 1), with a CWE equal to the expectation's.
Findings that match nothing count as false positives, and a false positive on a
`@nofinding` line fails the run outright no matter how high the precision is,
because the negative control is the shape a rule must not fire on. The exit
status is 1 when recall or precision is below the gates, or any negative
control was hit, so the scorer runs directly as a CI gate. `--json-out` writes
the full result, with the missed expectations and the unmatched findings, for
the round reports.

Capabilities describe what a rule needs to work, and the per-capability table
says what got harder when an analyzer loses a pass: `interprocedural` (a flow
across functions), `generic` (dispatch through a type parameter or trait
object), `unwind-path` (a path only visible with unwind edges), `cgo` (a rule
about the Go/C boundary) and `ffi` (a rule about any other native boundary).

## What the analyzers must do

Each analyzer compiles `rules.json` in as its registry, emits findings in the
shape above, renders SARIF equal to the golden modulo the tool identity, and
runs its hand-written arm through this scorer in CI. The `Done when` line of
every deliverable in the plans ends at the same place: the scorer's self-test
passes, a hand-made findings file validates against the schema, and the golden
SARIF validates against the official SARIF 2.1.0 schema. `memsafe.test.js`
runs those three checks here, where the shared files live.
