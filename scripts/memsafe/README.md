# The shared memory-safety finding contract

rusi, golem and kosi each analyse one memory-safe language at the places where
the code opts out of that safety. The three analyzers emit their findings in
one shape, render one SARIF layout, and are measured against one corpus
grammar, so a finding can move between tools and a score can move between
rounds without renaming anything. This directory owns the shared half of that
contract: the finding JSON Schema, the rule registry, the golden files, the
marker scanner, the scorer and the advisory-arm generator. The analyzers own
their detectors, which read facts and never match source text.

Files:

| File | What it is |
| --- | --- |
| `finding.schema.json` | JSON Schema (draft-07) for one finding. The analyzers embed it and validate their own output in tests. |
| `api-inventory.schema.json` | JSON Schema (draft-07) for the `--api-inventory` file of `rusi memory-safety`: the low-confidence records of the calls the stable arm matched against the unsafe API inventory. Not findings of the shared contract. |
| `rules.json` | The rule registry: every rule id of the three analyzers with its CWEs, kind, severity, default confidence, capabilities and message template. The analyzers compile this in; the scorer slices by it. |
| `golden-finding.json` | One canonical finding every analyzer must be able to render. |
| `golden-sarif.json` | The SARIF 2.1.0 document for that finding. An analyzer's SARIF output, with the tool identity normalised, must equal this. |
| `sarif-2.1.0-schema.json` | The official SARIF 2.1.0 schema, vendored so the tests need no network. |
| `validate.js` | A small draft-04 subset validator, plus the checks below. |
| `scan-markers.js` | The manifest scanner: reads `@expect` and `@nofinding` markers out of fixture sources and writes a manifest. |
| `score.js` | The scorer: findings in, recall, precision and F1 out, with CI gates. |
| `advisories.json` | The advisory-arm seed: real RustSec entries in the memory-corruption and memory-exposure categories with the upstream fix commit, the CWE and the rule each one exercises, and an optional ground-truth override. |
| `advisory-corpus.js` | The advisory-arm generator: table in, vulnerable and fixed checkouts and a manifest out, ground truth derived from the fix diff or an explicit override, with the arm's local self-check. |
| `entry.js` | The command-line entry guard the scripts share. |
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
across functions), `generic` (dispatch through a type parameter, trait
object), `unwind-path` (a path only visible with unwind edges), `cgo` (a rule
about the Go/C boundary) and `ffi` (a rule about any other native boundary).

## The advisory arm

The advisory arm measures the rules against real fixes: published advisories
with an upstream fix commit, seeded for RustSec in `advisories.json`. One row
per advisory carries the advisory id, the repository the fix landed in, the
full SHA of the fix commit, the CWE, and the id of a rule in `rules.json` that
describes the defect and reports that CWE. The rule must belong to the
analyzer that scans the table's language (`rusi` for a `rust` table), and the
generator rejects any other. A row whose defect no rule describes is left out
of the table, not mapped to the nearest rule. Advisory ids are checked against
the shape of a published id (`RUSTSEC-2020-0122`, `CVE-2020-36323`,
`GHSA-m7w4-8wp8-m2xq`) because
each one becomes a directory name.

`advisory-corpus.js` regenerates the arm's manifest from the table. For each
row it fetches the fix commit with its parent and nothing more, then puts both
sides on disk under the corpus root: `<id>/vulnerable` holds the parent commit
and `<id>/fixed` holds the fix commit, each a detached git worktree of the
fetched repository in `<id>/repo.git`. A checkout already on disk is reused
only when it holds the right commit and its origin is the row's repository.

The ground truth is derived from the fix's diff: the first removed line that is
code, or, for a pure addition, the first added code line. Comment lines, blank
lines and a declaration that only renames an identifier are skipped. The
vulnerable side lands in `expected` at that line; the fixed side is the
negative control and lands in `negatives` at the position the fix left behind
(`line` and `fixedLine` differ whenever the fix shifts the file). Git runs with
`--no-ext-diff --no-color --no-renames --diff-algorithm=myers` and explicit
`a/` and `b/` prefixes, so the diff does not depend on the reader's git
configuration.

Where that heuristic cannot find the defect, the row carries a `groundTruth`
override: `file`, `line`, `fixedLine`, `lineText`, `fixedLineText` and a
`reason`. The generator checks the override, and every derived line, against
the text of the checkouts on disk and fails when a line holds something else.

The manifest is portable. Every path in it is relative to the corpus root and
starts with the advisory's directory, as in
`CVE-2020-36323/vulnerable/library/alloc/src/str.rs`, so two advisories that
touch `src/lib.rs` never match each other's findings. Run the analyzers on
`<root>/<id>/vulnerable` and `<root>/<id>/fixed`; the scorer matches an
absolute path in a finding by its tail. Each entry in the manifest also stores
its rule and CWE, which the self-check uses for the planted false positive.

```bash
node scripts/memsafe/advisory-corpus.js --table scripts/memsafe/advisories.json \
  --root target/memsafe-advisory --out corpus-manifest.json
node scripts/memsafe/advisory-corpus.js --self-check corpus-manifest.json
```

The regeneration fails loudly instead of quietly shrinking the corpus: a
commit that no longer resolves, a repository that resolves it to a different
commit, a fix commit without a parent, a diff with no change in the arm's
language, ground truth that points at other text than the table recorded, or a
row naming a rule or CWE that is not in the registry all abort the run with the
advisory named. Nothing is written until every row produced a vulnerable and a
fixed checkout with ground truth that points at real lines.

### The seed

The seed holds two rows: the calamine row an analyzer runs in CI, and the std
row kept for the record with `runnable: false`.

| Advisory | Rule | Runnable | Ground truth |
| --- | --- | --- | --- |
| CVE-2020-36323 (std `join`) | `RUSI-MS-TRUST-002` | no | `result.set_len(len)` at line 179 of `library/alloc/src/str.rs`, `result.set_len(result_len)` at line 185 of the fixed file. |
| RUSTSEC-2021-0015 (calamine `Sectors::get`) | `RUSI-MS-PANIC-001` | yes | the `Read` call at line 253 of `src/cfb.rs`, over the tail `set_len` claimed without memory (line 249, the alternative); the fixed tree keeps the same call at line 251 as the negative control. |

The std row uses an override. The fix opens by renaming the macro the
soundness fix sits inside, and the lines after it are the macro's pattern, so
the diff heuristic lands on a line that carries no defect. The override
points at the line `RUSI-MS-TRUST-002` reports. The rule code
(`rule_trust_002` in `rusi-rustc-wrapper/src/memory_safety.rs`) reports a
finding at the first unsafe API call after the second untrusted call that
the result feeds, or at the second call when it finds none; the first call's
position is only the first step of the finding's flow. Positions are taken at
the macro call site. In the vulnerable `str.rs` the copy-side `borrow()` calls
sit in a macro invoked at line 177, and the only unsafe API call after them is
`result.set_len(len)` at line 179, so the row expects line 179 with 177 as
the alternative (`alt_lines`).

No analyzer can run the std row today. `rusi` cannot analyze the std tree: the
std workspace needs submodules that the two-commit fetch does not bring, and
`RUSI-MS-TRUST-002` needs the compiler backend. The row has not been seen to
fire, and the two borrows are in different bodies (one in a closure), so it
may not fire when the tree can be built. The row carries `runnable: false`:
the manifest keeps its checkouts and its ground truth (a future analyzer
turns the row on by flipping one field), but it contributes no expectation,
because including one would drag every gate below 1.0 with nothing to run.

The calamine row was verified end to end before being committed: a
`rusi memory-safety` run over the vulnerable checkout fires the row's rule
exactly once at the recorded line, and the same run over the fixed checkout
stays silent. The fix lands in a crate that builds standalone, so the
checkout is scanned at the repository root and the ground-truth paths need
no crate-directory handling. The row maps to `RUSI-MS-PANIC-001`, whose
registry entry carries CWE 415 and 457. The row records 457, the class the
defect belongs to (uninitialised memory read through the tail `set_len`
left behind); the findings report the rule's primary, 415, and the scorer
accepts a finding for any CWE its rule lists. The match is on the site, the
read into the tail that `set_len` left uninitialised, and not on the
unwinding mechanism that `RUSI-MS-PANIC-001` is named for: calamine's defect
is reachable without a panic.

RUSTSEC-2022-0079 (elf_rs) was in the seed and has been removed. Its row
pinned `read_unaligned(&self.sh_flags).to_u64().unwrap()` at line 31 of
`src/section_header/section_header.rs`, where `T: PrimInt + Into<u64>`, so
the `unwrap` cannot panic and the `PANIC-001` hit there was a coincidence
that scored as a true positive. The advisory's defect is the unchecked
`as_ptr().add(sh_off)` in `src/elf/elf.rs`, which no `rusi` rule models, so
the advisory belongs with the ones left out below.

These advisories were considered and left out, because no `rusi` rule
describes the defect:

- RUSTSEC-2021-0130 (lru, use after free): the iterators carried an
  unconstrained lifetime (`iter<'a>(&self) -> Iter<'a, K, V>`). No rule reads
  lifetime signatures. The earlier mapping to `KOSI-MS-KN-002` named a Kotlin
  Native rule for a Rust crate.
- RUSTSEC-2021-0119 (nix, out-of-bounds write): `getgrouplist` passed a stale
  group count through an in/out parameter. No rule models an in/out length
  parameter at a libc call. The earlier mapping to `KOSI-MS-JNI-001` named a
  JNI rule for a Rust crate.
- RUSTSEC-2020-0146 (generic-array, use after free): the `arr!` macro erased
  lifetimes in a `transmute`. No rule reads lifetime erasure through
  `transmute`. The earlier mapping to `KOSI-MS-KN-001` named a Kotlin Native
  rule for a Rust crate.
- RUSTSEC-2020-0122 (beef, data race): the `Send` impl for `Cow<T, U>` had
  `T: Send` where the standard library's `Cow` requires `T: Sync`.
  `RUSI-MS-SEND-001` fires on a type parameter that has no `Send` or `Sync`
  bound at all, and `T` here has one. On the stable backend the rule does fire
  on the vulnerable tree, but for the other parameter, `U: Capacity`, and it
  fires identically on the fixed tree, so a hit would not show that the rule
  found the advisory's defect. The fix commit the advisory names (`d1c7658`) is
  an unmerged pull request head whose parent `8e970aa` already holds the `Sync`
  bound; the commit that isolates the defect is `8e970aa` (parent `0b46851`),
  with the `Send` line at 531 of `src/generic.rs`. A row can come back if the
  rule learns to compare the bound against the trait the type needs.
- RUSTSEC-2020-0070 (lock_api, `Send`/`Sync` for guards over data that is not
  `Send`/`Sync`): the rule DOES find the defect the advisory's pull request
  fixes. On the parent of fix `7de94f95`, `RUSI-MS-SEND-001` fires at line
  604 of `lock_api/src/mutex.rs`, where `Send for MappedMutexGuard<'a, R, T>`
  carries no bound on `T`. But the same run fires sixteen times over the
  workspace, and after the fix six of those remain: the rule also flags the
  `Sync` impls for `RwLockUpgradableReadGuard`, `MappedRwLockReadGuard` and
  `MappedRwLockWriteGuard`, whose `T` carries the `Sync` bound and whose `R`
  does not, and the fix leaves those impls as they are. Whether an `R`
  without `Sync` under a guard's `Sync` impl is unsound depends on the lock
  type's own `Sync` impls, which the rule cannot see. A run that keeps firing
  on the fixed tree is the shape the beef entry was left out for, so the row
  waits until the rule compares each bound against the trait the impl
  declares.

- RUSTSEC-2022-0079 (elf_rs, out-of-bounds read): the ELF parser built header
  views from offsets in the file without validating them, in
  `as_ptr().add(sh_off)` of `src/elf/elf.rs`. No rule models an unchecked
  pointer offset from untrusted data. The row that stood here matched an
  `unwrap` that cannot fail and is gone.

No published advisory in the surveyed set maps to `RUSI-MS-SYS-001` through
`RUSI-MS-SYS-003` (the raw syscall rules), no second `PANIC-001`-family
defect beyond calamine carries an upstream fix commit, and
`RUSI-MS-TRUST-003` (a stale length passed beside a pointer) has no advisory
whose fix isolates the defect; the nix entry above is the closest defect and
no rule reads its shape.

The self-check is the local gate for this arm, and needs the generated
manifest only, so the workflow can run it without re-cloning anything. It
scores a run where the analyzer finds every expectation on the vulnerable
checkouts and nothing on the fixed ones, then plants a false positive on the
fixed checkout and drops one expectation, and requires the gates to fail in
both cases; it also fails when the manifest carries no negative controls,
because then a finding on a fixed checkout would go unpunished. The exit
status is 1 when any stage fails, so the command runs directly as a CI gate.

The tests in `memsafe.test.js` build throwaway git repositories in a
temporary directory, one vulnerable commit and one fix commit each, and run
the generator, the negative control, the loud failure and the self-check on
them, so `node --test scripts/memsafe/memsafe.test.js` needs no network. The
nightly job runs the commands above, which fetch, so a moved repository
shows up as a loud failure and not as a stale score.

## What the analyzers must do

Each analyzer compiles `rules.json` in as its registry, emits findings in the
shape above, renders SARIF equal to the golden modulo the tool identity, and
runs its hand-written arm through this scorer in CI. The `Done when` line of
every deliverable in the plans ends at the same place: the scorer's self-test
passes, a hand-made findings file validates against the schema, and the golden
SARIF validates against the official SARIF 2.1.0 schema. `memsafe.test.js`
runs those three checks here, where the shared files live.
