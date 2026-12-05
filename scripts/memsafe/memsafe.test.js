/**
 * The self-tests of the shared memory-safety contract.
 *
 * The three checks the deliverable's "done when" names, and the ones the
 * analyzers rely on when they embed these files:
 *
 * 1. the scorer's self-test: a findings file scored against a synthetic
 *    manifest produces the exact recall, precision, per-rule, per-CWE and
 *    per-capability numbers the arm says, and the gates fail on a planted
 *    false positive, on a recall drop and on a negative-control hit;
 * 2. a hand-made findings file (the golden finding) validates against
 *    finding.schema.json, and broken variants of it do not;
 * 3. the golden SARIF validates against the official SARIF 2.1.0 schema and
 *    matches the golden comparison, which is the layout every analyzer
 *    renders.
 *
 * The advisory arm is covered here too, without a network: throwaway git
 * repositories in a temporary directory carry one vulnerable commit and one
 * fix commit, and the tests prove the ground-truth derivation from the fix
 * diff, the fixed commit as the negative control, the loud failure when a
 * commit no longer resolves, and the self-check's planted false positive and
 * planted recall drop.
 */

import test, { describe } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  existsSync,
  mkdtempSync,
  mkdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";

import {
  compareWithGolden,
  loadFindingSchema,
  loadGoldenSarif,
  loadInventorySchema,
  loadRules,
  validateAgainstSchema,
  validateFindings,
  validateInventory,
  validateSarif,
} from "./validate.js";
import { parseLine, scanRoot } from "./scan-markers.js";
import { evaluateGates, loadFindings, score } from "./score.js";
import {
  assertAdvisoryId,
  buildCorpus,
  deriveGroundTruth,
  loadTable,
  main as advisoryMain,
  selfCheck,
} from "./advisory-corpus.js";

const here = dirname(fileURLToPath(import.meta.url));

function readGoldenFinding() {
  return JSON.parse(readFileSync(join(here, "golden-finding.json"), "utf-8"));
}

test("the rule registry is complete and consistent", () => {
  const rules = loadRules();
  const ids = rules.rules.map((r) => r.id);
  assert.equal(new Set(ids).size, ids.length, "rule ids must be unique");
  for (const rule of rules.rules) {
    assert.match(rule.id, /^(RUSI|GOLEM|KOSI)-MS-[A-Z]+-\d{3}$/);
    assert.ok(rule.cwes.length >= 1, `${rule.id} needs a CWE`);
    assert.ok(
      ["critical", "high", "medium", "low"].includes(rule.severity),
      `${rule.id} severity`,
    );
    assert.ok(
      ["high", "medium", "low"].includes(rule.confidence),
      `${rule.id} confidence`,
    );
    assert.ok(rule.capabilities.length >= 1, `${rule.id} needs capabilities`);
    assert.match(
      rule.message,
      /\{api\}|\{function\}/,
      `${rule.id} message names the API or the function`,
    );
  }
  // The three plans name these rule counts, so the registry cannot grow a
  // rule that no plan describes without the plan changing first.
  const byTool = Object.groupBy(rules.rules, (r) => r.tool);
  assert.equal(byTool.rusi.length, 10, "rusi rules");
  assert.equal(byTool.golem.length, 11, "golem rules");
  assert.equal(byTool.kosi.length, 10, "kosi rules");
});

test("the golden finding validates against the finding schema", () => {
  const schema = loadFindingSchema();
  const golden = readGoldenFinding();
  assert.deepEqual(
    validateAgainstSchema(schema, golden, schema),
    [],
    "the golden finding must satisfy the schema",
  );
  const withPurl = { ...golden, purl: "pkg:cargo/example@1.0.0" };
  assert.deepEqual(validateAgainstSchema(schema, withPurl, schema), []);
});

test("broken findings fail the schema", () => {
  const good = readGoldenFinding();
  const schema = loadFindingSchema();
  const bad = (mutate) => {
    const copy = JSON.parse(JSON.stringify(good));
    mutate(copy);
    return validateAgainstSchema(schema, copy, schema);
  };
  assert.ok(bad((f) => delete f.ruleId).length, "missing ruleId must fail");
  assert.ok(bad((f) => (f.ruleId = "RUSI-TRUST-1")).length, "a wrong ruleId shape must fail");
  assert.ok(bad((f) => (f.cwe = "125")).length, "a string CWE must fail");
  assert.ok(bad((f) => (f.severity = "info")).length, "an unknown severity must fail");
  assert.ok(bad((f) => (f.confidence = "very-high")).length, "an unknown confidence must fail");
  assert.ok(bad((f) => (f.fingerprint = "ABCDEF")).length, "a non-hex fingerprint must fail");
  assert.ok(bad((f) => (f.line = 0)).length, "a zero line must fail");
  assert.ok(
    bad((f) => (f.file = String.raw`src\find.rs`)).length,
    "a backslash path must fail",
  );
  assert.ok(bad((f) => delete f.flow).length, "a missing flow must fail");
  assert.ok(
    bad((f) => (f.flow[0].role = "Untrusted Call")).length,
    "a non-kebab role must fail",
  );
  assert.ok(bad((f) => (f.extra = 1)).length, "an unknown property must fail");
});

test("validateFindings reads a hand-made findings file", () => {
  const good = readGoldenFinding();
  assert.deepEqual(validateFindings([good]), { ok: true, errors: [] });
  assert.deepEqual(validateFindings({ memorySafetyFindings: [good] }), {
    ok: true,
    errors: [],
  });
  const bad = validateFindings([{ ruleId: "GOLEM-MS-PTR-001" }]);
  assert.equal(bad.ok, false);
  assert.ok(bad.errors.length > 1);
});

test("an api-inventory file validates against its schema", () => {
  const record = {
    file: "src/lib.rs",
    line: 3,
    column: 14,
    function: "inv::first",
    api: "ptr-read",
    path: "std::ptr::read",
    confidence: "low",
  };
  const schema = loadInventorySchema();
  assert.deepEqual(validateAgainstSchema(schema, [record], schema), []);
  assert.deepEqual(
    validateAgainstSchema(schema, [], schema),
    [],
    "an empty inventory is still an inventory",
  );
  const bad = (mutate) => {
    const copy = JSON.parse(JSON.stringify([record]));
    mutate(copy);
    return validateAgainstSchema(schema, copy, schema);
  };
  assert.ok(bad((r) => delete r[0].api).length, "a missing api must fail");
  assert.ok(
    bad((r) => (r[0].confidence = "medium")).length,
    "a record above low confidence must fail",
  );
  assert.ok(bad((r) => (r[0].line = 0)).length, "a zero line must fail");
  assert.ok(
    bad((r) => (r[0].path = String.raw`src\lib.rs`)).length,
    "a backslash path must fail",
  );
  assert.ok(
    bad((r) => (r[0].extra = 1)).length,
    "an unknown property must fail",
  );
  const named = (api) => {
    const copy = JSON.parse(JSON.stringify([record]));
    copy[0].api = api;
    return validateAgainstSchema(schema, copy, schema);
  };
  for (const api of [
    "slice-from_raw_parts",
    "string-from_utf8_unchecked",
    "maybe-uninit-assume_init_read",
  ]) {
    assert.deepEqual(named(api), [], `${api} is a registry name`);
  }
  assert.ok(bad((r) => (r[0].api = "ptr read")).length, "a space must fail");
  assert.deepEqual(
    bad((r) => (r[0].function = "f".repeat(1000))),
    [],
    "a long generic function name is within the limit",
  );
  assert.ok(
    bad((r) => (r[0].function = "f".repeat(1001))).length,
    "a function name past the cut must fail",
  );
  assert.ok(
    bad((r) => (r[0].file = "/abs/src/lib.rs")).length,
    "an absolute file must fail",
  );
  assert.equal(validateInventory({ not: "an array" }).ok, false);
});

test("the golden SARIF validates against the official SARIF 2.1.0 schema", () => {
  const result = validateSarif(loadGoldenSarif());
  assert.deepEqual(
    result.errors,
    [],
    "the golden SARIF must be valid SARIF 2.1.0",
  );
});

test("the golden comparison accepts the golden and rejects a drifted layout", () => {
  const golden = loadGoldenSarif();
  assert.deepEqual(compareWithGolden(golden).errors, []);

  const drifted = JSON.parse(JSON.stringify(golden));
  delete drifted.runs[0].results[0].partialFingerprints;
  assert.ok(
    compareWithGolden(drifted).errors.some((e) => e.includes("partialFingerprints")),
    "a missing fingerprint must fail the golden comparison",
  );

  const noFlow = JSON.parse(JSON.stringify(golden));
  delete noFlow.runs[0].results[0].codeFlows;
  assert.ok(
    compareWithGolden(noFlow).errors.some((e) => e.includes("codeFlows")),
    "a missing code flow must fail the golden comparison",
  );

  const noRule = JSON.parse(JSON.stringify(golden));
  noRule.runs[0].tool.driver.rules = [];
  assert.ok(
    compareWithGolden(noRule).errors.some((e) => e.includes("tool.driver.rules")),
    "an empty rules list must fail the golden comparison",
  );

  const wrongLevel = JSON.parse(JSON.stringify(golden));
  wrongLevel.runs[0].tool.driver.rules[0].defaultConfiguration.level = "informational";
  assert.ok(
    compareWithGolden(wrongLevel).errors.some((e) => e.includes("level")),
    "a level outside the SARIF enum must fail the golden comparison",
  );
});

test("parseLine reads the marker grammar and rejects malformed markers", () => {
  const ruleIds = new Set(loadRules().rules.map((r) => r.id));
  const parsed = parseLine(
    "    let v = unsafe { *p.get_unchecked(i) }; // @expect rule=RUSI-MS-TRUST-001 cwe=125 confidence=medium cap=interprocedural",
    ruleIds,
  );
  assert.equal(parsed.expects.length, 1);
  assert.deepEqual(parsed.expects[0], {
    rule: "RUSI-MS-TRUST-001",
    cwe: "125",
    confidence: "medium",
    cap: "interprocedural",
  });

  const twoMarkers = parseLine(
    "// @expect rule=GOLEM-MS-PTR-001 cwe=119 @expect rule=GOLEM-MS-PTR-002 cwe=823",
    ruleIds,
  );
  assert.equal(twoMarkers.expects.length, 2);

  const negative = parseLine("v.get(i).copied() // @nofinding", ruleIds);
  assert.equal(negative.nofinding, true);

  assert.throws(
    () =>
      parseLine(
        "let x = 1; // @expect rule=RUSI-MS-TRUST-001 cwe=125 @nofinding",
        ruleIds,
      ),
    /both @expect and @nofinding/,
  );
  assert.throws(
    () => parseLine("let x = 1; // @expect rule=RUSI-MS-NOPE-001 cwe=125", ruleIds),
    /unknown rule/,
  );
  assert.throws(
    () => parseLine("let x = 1; // @expect cwe=125", ruleIds),
    /missing rule/,
  );
  assert.throws(
    () => parseLine("let x = 1; // @expect rule=RUSI-MS-TRUST-001", ruleIds),
    /missing cwe/,
  );
  const plain = parseLine("let x = 1; // not a marker", ruleIds);
  assert.deepEqual(plain, { expects: [], nofinding: false });
});

test("scanRoot builds a manifest from markers and validates rule/CWE pairs", () => {
  const dir = mkdtempSync(join(tmpdir(), "memsafe-scan-"));
  try {
    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(
      join(dir, "src", "lib.rs"),
      [
        "pub fn bad(v: &[u8], i: usize) -> u8 {",
        "    unsafe { *v.get_unchecked(i) } // @expect rule=RUSI-MS-TRUST-001 cwe=125",
        "}",
        "pub fn good(v: &[u8], i: usize) -> Option<u8> {",
        "    v.get(i).copied() // @nofinding",
        "}",
      ].join("\n"),
    );
    const manifest = scanRoot(dir, "rust");
    assert.equal(manifest.expected.length, 1);
    assert.deepEqual(manifest.expected[0], {
      file: "src/lib.rs",
      line: 2,
      rule: "RUSI-MS-TRUST-001",
      cwe: 125,
    });
    assert.deepEqual(manifest.negatives, [{ file: "src/lib.rs", line: 5 }]);
    assert.equal(manifest.files.length, 1);

    // A marker naming a CWE the rule does not report is a scanner error.
    writeFileSync(
      join(dir, "src", "bad.rs"),
      "fn f() {} // @expect rule=RUSI-MS-SEND-001 cwe=119\n",
    );
    assert.throws(() => scanRoot(dir, "rust"), /does not report CWE-119/);
    rmSync(join(dir, "src", "bad.rs"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** Build a synthetic arm: three expectations across two rules and one
 * negative control, with a findings file that hits everything but plants one
 * false positive on the negative control and one spurious finding. */
function syntheticArm() {
  const manifest = {
    version: 1,
    lang: "rust",
    rules: loadRules().rules,
    expected: [
      { file: "a.rs", line: 10, rule: "RUSI-MS-TRUST-001", cwe: 125 },
      { file: "a.rs", line: 20, rule: "RUSI-MS-TRUST-001", cwe: 787 },
      { file: "b.rs", line: 5, rule: "RUSI-MS-PANIC-001", cwe: 415 },
    ],
    negatives: [{ file: "a.rs", line: 30 }],
  };
  const findings = [
    {
      ruleId: "RUSI-MS-TRUST-001",
      cwe: 125,
      file: "a.rs",
      line: 11,
      confidence: "medium",
    },
    {
      ruleId: "RUSI-MS-TRUST-001",
      cwe: 787,
      file: "a.rs",
      line: 20,
      confidence: "medium",
    },
    {
      ruleId: "RUSI-MS-PANIC-001",
      cwe: 415,
      file: "b.rs",
      line: 5,
      confidence: "high",
    },
    {
      ruleId: "RUSI-MS-TRUST-001",
      cwe: 125,
      file: "a.rs",
      line: 30,
      confidence: "low",
    },
    {
      ruleId: "RUSI-MS-SEND-001",
      cwe: 362,
      file: "c.rs",
      line: 2,
      confidence: "medium",
    },
  ];
  return { manifest, findings };
}

test("the scorer self-test: totals, per rule, per CWE, per capability", () => {
  const { manifest, findings } = syntheticArm();
  const result = score(manifest, loadFindings(findings));
  assert.equal(result.truePositives, 3);
  assert.equal(result.falseNegatives, 0);
  assert.equal(result.falsePositives, 2);
  assert.equal(result.negativeControlHits, 1);
  assert.equal(result.recall, 1);
  assert.ok(result.precision < 1);

  const trust = result.perRule["RUSI-MS-TRUST-001"];
  assert.equal(trust.found, 2);
  assert.equal(trust.spurious, 1, "the negative-control finding, and no other");
  assert.equal(result.perRule["RUSI-MS-PANIC-001"].found, 1);
  assert.equal(result.perRule["RUSI-MS-PANIC-001"].spurious, 0);

  assert.equal(result.perCwe["125"].expected, 1);
  assert.equal(result.perCwe["125"].found, 1);
  assert.equal(result.perCwe["787"].found, 1);
  assert.equal(result.perCwe["415"].found, 1);

  assert.equal(result.perCapability.interprocedural.found, 3);
  assert.equal(result.perCapability["unwind-path"].found, 1);
  assert.equal(result.perCapability.generic.expected, 2);
});

test("the scorer gates fail on a planted false positive and a negative hit", () => {
  const { manifest, findings } = syntheticArm();
  const result = score(manifest, loadFindings(findings));

  const failures = evaluateGates(result, 0.9, 0.5);
  assert.ok(failures.some((f) => f.includes("@nofinding")));

  const precisionOnly = evaluateGates(result, 0, 0.99);
  assert.ok(precisionOnly.some((f) => f.includes("precision")));

  const clean = score(manifest, loadFindings(findings.slice(0, 3)));
  assert.deepEqual(evaluateGates(clean, 0.9, 0.9), []);

  const dropped = score(manifest, loadFindings(findings.slice(0, 2)));
  const recallFailures = evaluateGates(dropped, 0.9, 0);
  assert.ok(recallFailures.some((f) => f.includes("recall")));
});

test("line tolerance matches findings reported a line away", () => {
  const manifest = {
    version: 1,
    rules: loadRules().rules,
    expected: [{ file: "a.rs", line: 10, rule: "RUSI-MS-TRUST-001", cwe: 125 }],
    negatives: [],
  };
  const finding = {
    ruleId: "RUSI-MS-TRUST-001",
    cwe: 125,
    file: "a.rs",
    line: 11,
  };
  const hit = score(manifest, loadFindings([finding]), { lineTolerance: 1 });
  assert.equal(hit.truePositives, 1);
  const miss = score(manifest, loadFindings([finding]), { lineTolerance: 0 });
  assert.equal(miss.truePositives, 0);
  assert.equal(miss.falsePositives, 1);
});

test("an expectation may name any CWE the finding's rule lists", () => {
  const rules = loadRules().rules;
  const panic = rules.find((r) => r.id === "RUSI-MS-PANIC-001");
  assert.deepEqual(panic.cwes, [415, 457]);
  const manifest = (cwe) => ({
    version: 1,
    rules,
    expected: [{ file: "a.rs", line: 5, rule: "RUSI-MS-PANIC-001", cwe }],
    negatives: [],
  });
  const finding = { ruleId: "RUSI-MS-PANIC-001", cwe: 415, file: "a.rs", line: 5 };
  assert.equal(score(manifest(457), loadFindings([finding])).truePositives, 1);
  assert.equal(score(manifest(415), loadFindings([finding])).truePositives, 1);
  const other = score(manifest(125), loadFindings([finding]));
  assert.equal(other.truePositives, 0, "a CWE the rule does not list still misses");
  assert.equal(other.falsePositives, 1);
});

test("an absolute findings path matches a fixture-relative expectation", () => {
  const manifest = {
    version: 1,
    rules: loadRules().rules,
    expected: [
      { file: "src/lib.rs", line: 3, rule: "RUSI-MS-SEND-001", cwe: 362 },
    ],
    negatives: [],
  };
  const finding = {
    ruleId: "RUSI-MS-SEND-001",
    cwe: 362,
    file: "/home/dev/proj/src/lib.rs",
    line: 3,
  };
  const result = score(manifest, loadFindings([finding]));
  assert.equal(result.truePositives, 1);
});

test("the scorer reads a memorySafetyFindings report section", () => {
  const manifest = {
    version: 1,
    rules: loadRules().rules,
    expected: [{ file: "a.go", line: 4, rule: "GOLEM-MS-PTR-001", cwe: 119 }],
    negatives: [],
  };
  const report = {
    memorySafetyFindings: [
      { ruleId: "GOLEM-MS-PTR-001", cwe: 119, file: "a.go", line: 4 },
    ],
  };
  const result = score(manifest, loadFindings(report));
  assert.equal(result.truePositives, 1);
});

describe("the advisory corpus arm", () => {
  function runGit(cwd, args) {
    return execFileSync("git", args, { cwd, encoding: "utf-8" }).trim();
  }

  /** Remove a fixture directory. One attempt can fail with ENOTEMPTY on
   * macOS when the desktop environment drops a .DS_Store into the tree, or
   * when git's background maintenance is still writing, between rmSync
   * listing the children and removing the parent; retry briefly rather
   * than fail the gate on an outside writer. */
  function removeFixture(dir) {
    for (let attempt = 1; ; attempt += 1) {
      try {
        rmSync(dir, { recursive: true, force: true });
        return;
      } catch (err) {
        if (attempt > 5 || !["ENOTEMPTY", "EBUSY", "EPERM"].includes(err.code)) {
          throw err;
        }
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50 * attempt);
      }
    }
  }

  /** Create a throwaway git repository holding one vulnerable commit and
   * one fix commit of real Rust lines, so the advisory arm's tests run
   * without a network. The kind picks the fix shape: "removal" replaces the
   * defect line, "addition" inserts a guard line and removes nothing. */
  function advisoryRepo(kind) {
    const dir = mkdtempSync(join(tmpdir(), "memsafe-advisory-"));
    const repo = join(dir, "repo");
    mkdirSync(join(repo, "src"), { recursive: true });
    runGit(repo, ["init", "--quiet"]);
    // The fixture commits must not depend on the machine's git setup: no
    // signing, and no hooks from a global core.hooksPath.
    const hooks = join(dir, "no-hooks");
    mkdirSync(hooks);
    runGit(repo, ["config", "commit.gpgsign", "false"]);
    runGit(repo, ["config", "tag.gpgsign", "false"]);
    runGit(repo, ["config", "core.hooksPath", hooks]);
    runGit(repo, ["config", "user.email", "corpus@example.com"]);
    runGit(repo, ["config", "user.name", "Corpus Fixture"]);
    // Same reason as in the generator: no background maintenance writing
    // into the fixture after the commits land.
    runGit(repo, ["config", "gc.auto", "0"]);
    runGit(repo, ["config", "gc.autoDetach", "false"]);
    const vulnerable = [
      "pub fn find(v: &[u8], i: usize) -> u8 {",
      "    unsafe { *v.get_unchecked(i) }",
      "}",
      "",
      "pub fn send_all(q: &Queue) {",
      "    for item in q.items {",
      "        item.deliver();",
      "    }",
      "}",
    ];
    const fixed = [...vulnerable];
    if (kind === "removal") {
      fixed[1] = "    v[i]";
    } else if (kind === "shifted") {
      // Two lines land above the defect, so the defect sits at line 2 of
      // the vulnerable file and line 4 of the fixed one.
      fixed.splice(0, 0, "// Bounds are checked.", "#[inline]");
      fixed[3] = "    v[i]";
    } else {
      fixed.splice(5, 0, "    assert_send(q.items);");
    }
    writeFileSync(join(repo, "src", "lib.rs"), `${vulnerable.join("\n")}\n`);
    runGit(repo, ["add", "."]);
    runGit(repo, ["commit", "--quiet", "-m", "vulnerable"]);
    writeFileSync(join(repo, "src", "lib.rs"), `${fixed.join("\n")}\n`);
    runGit(repo, ["commit", "--quiet", "-am", "fix the defect"]);
    return {
      dir,
      repo,
      vulnerableCommit: runGit(repo, ["rev-parse", "HEAD^"]),
      fixCommit: runGit(repo, ["rev-parse", "HEAD"]),
    };
  }

  function fixtureTable(fixture, advisory, rule, cwe) {
    return {
      version: 1,
      source: "test",
      lang: "rust",
      entries: [
        {
          advisory,
          package: "fixture",
          repository: fixture.repo,
          fixCommit: fixture.fixCommit,
          cwe,
          rule,
        },
      ],
    };
  }

  test("deriveGroundTruth reads unified diff hunks across files", () => {
    const diff = [
      "diff --git a/src/a.rs b/src/a.rs",
      "index 0000000..1111111 100644",
      "--- a/src/a.rs",
      "+++ b/src/a.rs",
      "@@ -8,4 +8,4 @@ pub fn before() {",
      "    context_one();",
      "    context_two();",
      "-    let broken = read(ptr);",
      "+    let checked = read(ptr);",
      "@@ -40,3 +40,4 @@ pub fn tail() {",
      "    tail_one();",
      "+    let inserted = bound(ptr);",
      "    tail_two();",
    ].join("\n");
    const removed = deriveGroundTruth(diff);
    assert.deepEqual(removed, {
      kind: "removed-line",
      file: "src/a.rs",
      fixedFile: "src/a.rs",
      line: 10,
      fixedLine: 10,
      lineText: "    let broken = read(ptr);",
    });

    const pureAddition = deriveGroundTruth(
      [
        "diff --git a/src/b.rs b/src/b.rs",
        "index 0000000..1111111 100644",
        "--- a/src/b.rs",
        "+++ b/src/b.rs",
        "@@ -3,2 +3,3 @@ pub fn guard() {",
        "    open();",
        "+    check(ptr);",
      ].join("\n"),
    );
    assert.deepEqual(pureAddition, {
      kind: "insertion-point",
      file: "src/b.rs",
      fixedFile: "src/b.rs",
      line: 4,
      fixedLine: 4,
      lineText: "    check(ptr);",
    });
    assert.equal(deriveGroundTruth(""), null);
  });

  test("ground truth is the first removed line of the fix diff", () => {
    const fixture = advisoryRepo("removal");
    try {
      const manifest = buildCorpus(
        fixtureTable(fixture, "TEST-2024-0001", "RUSI-MS-TRUST-001", 125),
        { root: join(fixture.dir, "checkouts") },
      );
      const entry = manifest.entries[0];
      assert.equal(manifest.arm, "advisory");
      assert.equal(manifest.lang, "rust");
      assert.equal(entry.vulnerableCommit, fixture.vulnerableCommit);
      assert.deepEqual(
        {
          file: entry.derived.file,
          line: entry.derived.line,
          kind: entry.derived.kind,
          lineText: entry.derived.lineText,
        },
        {
          file: "src/lib.rs",
          line: 2,
          kind: "removed-line",
          lineText: "    unsafe { *v.get_unchecked(i) }",
        },
      );
      assert.deepEqual(manifest.expected, [
        {
          file: "TEST-2024-0001/vulnerable/src/lib.rs",
          line: 2,
          rule: "RUSI-MS-TRUST-001",
          cwe: 125,
          advisory: "TEST-2024-0001",
          package: "fixture",
        },
      ]);
      assert.deepEqual(manifest.negatives, [
        {
          file: "TEST-2024-0001/fixed/src/lib.rs",
          line: 2,
          advisory: "TEST-2024-0001",
        },
      ]);
    } finally {
      removeFixture(fixture.dir);
    }
  });

  test("a pure addition fix derives the statement at the insertion point", () => {
    const fixture = advisoryRepo("addition");
    try {
      const manifest = buildCorpus(
        fixtureTable(fixture, "TEST-2024-0002", "RUSI-MS-SEND-001", 362),
        { root: join(fixture.dir, "checkouts") },
      );
      const entry = manifest.entries[0];
      assert.equal(entry.derived.kind, "insertion-point");
      assert.equal(entry.derived.line, 6);
      assert.equal(entry.derived.fixedLine, 6);
      assert.equal(entry.derived.lineText, "    assert_send(q.items);");
      assert.deepEqual(manifest.expected, [
        {
          file: "TEST-2024-0002/vulnerable/src/lib.rs",
          line: 6,
          rule: "RUSI-MS-SEND-001",
          cwe: 362,
          advisory: "TEST-2024-0002",
          package: "fixture",
        },
      ]);
      assert.deepEqual(manifest.negatives, [
        {
          file: "TEST-2024-0002/fixed/src/lib.rs",
          line: 6,
          advisory: "TEST-2024-0002",
        },
      ]);
    } finally {
      removeFixture(fixture.dir);
    }
  });

  test("the fixed commit is the negative control the gates punish", () => {
    const fixture = advisoryRepo("removal");
    try {
      const manifest = buildCorpus(
        fixtureTable(fixture, "TEST-2024-0001", "RUSI-MS-TRUST-001", 125),
        { root: join(fixture.dir, "checkouts") },
      );
      // The perfect run finds the expectation on the vulnerable checkout and
      // nothing on the fixed one, so the gates stay green.
      const perfect = manifest.expected.map((e) => ({
        ruleId: e.rule,
        cwe: e.cwe,
        file: e.file,
        line: e.line,
      }));
      assert.deepEqual(
        evaluateGates(score(manifest, loadFindings(perfect), { lineTolerance: 0 }), 1, 1),
        [],
      );
      // A tool that reports the defect again on the fixed checkout lands on
      // the negative control, and the run fails outright.
      const fixedManifest = { ...manifest, expected: [], negatives: manifest.negatives };
      const planted = loadFindings([
        {
          ruleId: "RUSI-MS-TRUST-001",
          cwe: 125,
          file: "TEST-2024-0001/fixed/src/lib.rs",
          line: 2,
        },
      ]);
      const result = score(fixedManifest, planted, { lineTolerance: 0 });
      assert.equal(result.negativeControlHits, 1);
      assert.ok(evaluateGates(result, 1, 1).length > 0);
    } finally {
      removeFixture(fixture.dir);
    }
  });

  test("a fix commit that no longer resolves fails loudly", () => {
    const fixture = advisoryRepo("removal");
    try {
      const table = fixtureTable(
        fixture,
        "TEST-2024-0009",
        "RUSI-MS-TRUST-001",
        125,
      );
      table.entries[0].fixCommit = "0123456789abcdef0123456789abcdef01234567";
      assert.throws(
        () => buildCorpus(table, { root: join(fixture.dir, "checkouts") }),
        /TEST-2024-0009.*no longer resolves/,
      );
      // The CLI reports the same failure and exits 2, so the nightly
      // regeneration cannot mistake it for an empty corpus.
      const tablePath = join(fixture.dir, "table.json");
      writeFileSync(tablePath, `${JSON.stringify(table)}\n`);
      const logged = [];
      const originalError = console.error;
      console.error = (...args) => logged.push(args.join(" "));
      try {
        assert.equal(advisoryMain(["--table", tablePath, "--root", join(fixture.dir, "checkouts")]), 2);
      } finally {
        console.error = originalError;
      }
      assert.ok(
        logged.some((line) => line.includes("no longer resolves")),
        "the CLI names the advisory and the unresolvable commit",
      );
    } finally {
      removeFixture(fixture.dir);
    }
  });

  test("the self-check plants a false positive and a recall drop", () => {
    const fixture = advisoryRepo("removal");
    try {
      const manifest = buildCorpus(
        fixtureTable(fixture, "TEST-2024-0001", "RUSI-MS-TRUST-001", 125),
        { root: join(fixture.dir, "checkouts") },
      );
      const result = selfCheck(manifest);
      assert.deepEqual(result.failures, []);
      assert.deepEqual(result.stages.clean, { recall: 1, precision: 1 });
      assert.equal(result.stages.plantedFalsePositive.negativeControlHits, 1);
      assert.equal(result.stages.plantedRecallDrop.recall, 0);

      // A manifest that lost its negative controls fails the self-check:
      // the planted false positive would go unpunished.
      const doctored = { ...manifest, negatives: [] };
      const broken = selfCheck(doctored);
      assert.equal(broken.ok, false);
      assert.ok(
        broken.failures.some((f) => f.includes("no negative controls")),
      );
    } finally {
      removeFixture(fixture.dir);
    }
  });

  test("the self-check runs as the local gate command", () => {
    const fixture = advisoryRepo("removal");
    try {
      const manifest = buildCorpus(
        fixtureTable(fixture, "TEST-2024-0001", "RUSI-MS-TRUST-001", 125),
        { root: join(fixture.dir, "checkouts") },
      );
      const manifestPath = join(fixture.dir, "corpus.json");
      writeFileSync(manifestPath, `${JSON.stringify(manifest)}\n`);
      assert.equal(advisoryMain(["--self-check", manifestPath]), 0);
      // The doctored manifest above, written out, must fail the gate.
      const doctoredPath = join(fixture.dir, "doctored.json");
      writeFileSync(
        doctoredPath,
        `${JSON.stringify({ ...manifest, negatives: [] })}\n`,
      );
      assert.equal(advisoryMain(["--self-check", doctoredPath]), 1);
    } finally {
      removeFixture(fixture.dir);
    }
  });

  test("the seeded RustSec table is real and registry-consistent", () => {
    const table = loadTable(join(here, "advisories.json"));
    assert.equal(table.source, "rustsec");
    assert.equal(table.lang, "rust");
    assert.ok(table.entries.length >= 1, "the seed carries a verified entry");
    const rules = new Map(loadRules().rules.map((r) => [r.id, r]));
    const advisories = new Set();
    for (const entry of table.entries) {
      assert.match(entry.fixCommit, /^[0-9a-f]{40,64}$/, `${entry.advisory} pins a full SHA`);
      assert.match(entry.repository, /^https:\/\//, `${entry.advisory} names an https repository`);
      const rule = rules.get(entry.rule);
      assert.ok(rule, `${entry.advisory} names a registered rule`);
      assert.equal(
        rule.tool,
        "rusi",
        `${entry.advisory}: a rust row names a rusi rule, not ${rule.tool}`,
      );
      assert.ok(
        rule.cwes.includes(entry.cwe),
        `${entry.advisory}: rule ${rule.id} reports CWE-${entry.cwe}`,
      );
      assert.ok(
        entry.categories.some((c) => ["memory-corruption", "memory-exposure"].includes(c)),
        `${entry.advisory} is a memory-corruption or memory-exposure advisory`,
      );
      advisories.add(entry.advisory);
    }
    assert.ok(
      advisories.has("CVE-2020-36323"),
      "the join underflow family is in the seed",
    );
    const runnable = table.entries.filter((e) => e.runnable !== false);
    assert.ok(
      runnable.length >= 1,
      "the seed carries a row an analyzer runs: without one the arm scores nothing and the gates measure the empty set",
    );
  });

  test("the runnable rows of the seed are exactly the ones the gates are built on", () => {
    // Turning a row off (or dropping one) removes an expectation from the
    // CI score without a failing run; this list makes that a visible edit.
    const table = loadTable(join(here, "advisories.json"));
    const runnable = table.entries
      .filter((e) => e.runnable !== false)
      .map((e) => e.advisory)
      .sort();
    assert.deepEqual(runnable, ["RUSTSEC-2021-0015"]);
  });

  test("a row naming a rule of another analyzer is rejected", () => {
    const fixture = advisoryRepo("removal");
    try {
      const table = fixtureTable(fixture, "TEST-2024-0003", "KOSI-MS-KN-002", 416);
      const tablePath = join(fixture.dir, "table.json");
      writeFileSync(tablePath, `${JSON.stringify(table)}\n`);
      assert.throws(
        () => loadTable(tablePath),
        /TEST-2024-0003.*KOSI-MS-KN-002 of kosi.*scanned by rusi/,
      );
    } finally {
      removeFixture(fixture.dir);
    }
  });

  test("a row declared not runnable keeps its ground truth and carries the flag", () => {
    // The std row: its checkout cannot be analysed, but the manifest must
    // still document it, and the driver that runs the analyzer over every
    // checkout needs the distinction on the entry, not in a comment. The
    // expectation is withheld, because including one would drag every gate
    // below 1.0 with nothing to run it against.
    const fixture = advisoryRepo("removal");
    try {
      const table = fixtureTable(fixture, "TEST-2024-0005", "RUSI-MS-SYS-002", 415);
      table.entries[0].runnable = false;
      const manifest = buildCorpus(table, { root: join(fixture.dir, "checkouts") });
      assert.equal(manifest.entries[0].runnable, false);
      assert.equal(manifest.entries[0].derived.file, "src/lib.rs", "the ground truth stays on the entry");
      assert.deepEqual(manifest.expected, [], "a row nothing can run contributes no expectation");
      assert.deepEqual(manifest.negatives, [], "and no negative control");

      const defaultTable = fixtureTable(fixture, "TEST-2024-0006", "RUSI-MS-SYS-002", 415);
      const defaultManifest = buildCorpus(defaultTable, { root: join(fixture.dir, "checkouts") });
      assert.equal(defaultManifest.entries[0].runnable, true, "absent means the analyzer runs");
      assert.equal(defaultManifest.expected.length, 1, "a runnable row is scored");
    } finally {
      removeFixture(fixture.dir);
    }
  });

  test("runnableOnly lists a non-runnable row without fetching it", () => {
    const fixture = advisoryRepo("removal");
    try {
      const table = fixtureTable(fixture, "TEST-2024-0007", "RUSI-MS-SYS-002", 415);
      table.entries.push({
        ...table.entries[0],
        advisory: "TEST-2024-0008",
        repository: join(fixture.dir, "does-not-exist"),
        runnable: false,
      });
      const root = join(fixture.dir, "checkouts");
      assert.throws(
        () => buildCorpus(table, { root: join(fixture.dir, "full") }),
        /TEST-2024-0008/,
        "without the flag the unreachable row fails loudly",
      );
      const manifest = buildCorpus(table, { root, runnableOnly: true });
      const skipped = manifest.entries.find((e) => e.advisory === "TEST-2024-0008");
      assert.equal(skipped.runnable, false);
      assert.equal(skipped.fetched, false);
      assert.equal(existsSync(join(root, "TEST-2024-0008")), false, "nothing was fetched");
      assert.equal(manifest.entries.find((e) => e.advisory === "TEST-2024-0007").fetched, true);
      assert.equal(manifest.expected.length, 1, "only the runnable row is scored");
      assert.ok(selfCheck(manifest).ok, "the self-check still holds");
      // The command line takes the flag.
      const tablePath = join(fixture.dir, "table.json");
      writeFileSync(tablePath, `${JSON.stringify(table)}\n`);
      const out = join(fixture.dir, "manifest.json");
      assert.equal(
        advisoryMain(["--table", tablePath, "--root", join(fixture.dir, "cli"), "--out", out, "--runnable-only"]),
        0,
      );
      assert.equal(JSON.parse(readFileSync(out, "utf-8")).entries.length, 2);
    } finally {
      removeFixture(fixture.dir);
    }
  });

  test("a non-boolean runnable is rejected before any fetch", () => {
    const fixture = advisoryRepo("removal");
    try {
      const table = fixtureTable(fixture, "TEST-2024-0007", "RUSI-MS-SYS-002", 415);
      table.entries[0].runnable = "no";
      const tablePath = join(fixture.dir, "table.json");
      writeFileSync(tablePath, `${JSON.stringify(table)}\n`);
      assert.throws(() => loadTable(tablePath), /runnable must be true or false/);
    } finally {
      removeFixture(fixture.dir);
    }
  });

  test("an advisory id that could leave the corpus root is rejected", () => {
    for (const id of ["..", "../x", "a/b", "RUSTSEC-2020-0122/..", "", ".", "x"]) {
      assert.throws(() => assertAdvisoryId(id), /is not an advisory id/, id);
    }
    assertAdvisoryId("RUSTSEC-2020-0122");
    assertAdvisoryId("CVE-2020-36323");
    assertAdvisoryId("GHSA-m7w4-8wp8-m2xq");
    for (const id of ["GHSA-../..", "GHSA-m7w4-8wp8", "GHSA-M7W4-8WP8-M2XQ", "GHSA-m7w4-8wp8-m2xq/.."]) {
      assert.throws(() => assertAdvisoryId(id), /is not an advisory id/, id);
    }
    const fixture = advisoryRepo("removal");
    try {
      const table = fixtureTable(fixture, "..", "RUSI-MS-TRUST-001", 125);
      const root = join(fixture.dir, "checkouts");
      const sentinel = join(fixture.dir, "sentinel.txt");
      writeFileSync(sentinel, "keep");
      assert.throws(() => buildCorpus(table, { root }), /is not an advisory id/);
      assert.ok(existsSync(sentinel), "nothing outside the root was touched");
    } finally {
      removeFixture(fixture.dir);
    }
  });

  test("both the vulnerable and the fixed tree exist on disk", () => {
    const fixture = advisoryRepo("removal");
    try {
      const root = join(fixture.dir, "checkouts");
      const manifest = buildCorpus(
        fixtureTable(fixture, "TEST-2024-0001", "RUSI-MS-TRUST-001", 125),
        { root },
      );
      const entry = manifest.entries[0];
      assert.equal(entry.vulnerableDir, "TEST-2024-0001/vulnerable");
      assert.equal(entry.fixedDir, "TEST-2024-0001/fixed");
      const read = (dir) =>
        readFileSync(join(root, dir, "src", "lib.rs"), "utf-8").split(/\r?\n/);
      assert.equal(read(entry.vulnerableDir)[1], "    unsafe { *v.get_unchecked(i) }");
      assert.equal(read(entry.fixedDir)[1], "    v[i]");
      assert.equal(
        runGit(join(root, entry.vulnerableDir), ["rev-parse", "HEAD"]),
        fixture.vulnerableCommit,
      );
      assert.equal(
        runGit(join(root, entry.fixedDir), ["rev-parse", "HEAD"]),
        fixture.fixCommit,
      );
      // The manifest is portable: no absolute path in it.
      assert.equal(JSON.stringify(manifest).includes(root), false);
      // A second run reuses the checkouts.
      const again = buildCorpus(
        fixtureTable(fixture, "TEST-2024-0001", "RUSI-MS-TRUST-001", 125),
        { root },
      );
      assert.deepEqual(again.expected, manifest.expected);
    } finally {
      removeFixture(fixture.dir);
    }
  });

  test("the checkouts keep LF endings when the user sets core.autocrlf=true", () => {
    const fixture = advisoryRepo("removal");
    const saved = {
      count: process.env.GIT_CONFIG_COUNT,
      key: process.env.GIT_CONFIG_KEY_0,
      value: process.env.GIT_CONFIG_VALUE_0,
    };
    process.env.GIT_CONFIG_COUNT = "1";
    process.env.GIT_CONFIG_KEY_0 = "core.autocrlf";
    process.env.GIT_CONFIG_VALUE_0 = "true";
    try {
      const root = join(fixture.dir, "checkouts");
      const manifest = buildCorpus(
        fixtureTable(fixture, "TEST-2024-0001", "RUSI-MS-TRUST-001", 125),
        { root },
      );
      assert.equal(manifest.expected[0].line, 2);
      for (const dir of ["vulnerable", "fixed"]) {
        const text = readFileSync(
          join(root, "TEST-2024-0001", dir, "src", "lib.rs"),
          "utf-8",
        );
        assert.equal(text.includes("\r"), false, `${dir} has no CR`);
      }
    } finally {
      for (const [name, value] of [
        ["GIT_CONFIG_COUNT", saved.count],
        ["GIT_CONFIG_KEY_0", saved.key],
        ["GIT_CONFIG_VALUE_0", saved.value],
      ]) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
      removeFixture(fixture.dir);
    }
  });

  test("a dirty reused worktree is rebuilt, not trusted", () => {
    const fixture = advisoryRepo("removal");
    try {
      const root = join(fixture.dir, "checkouts");
      const table = fixtureTable(fixture, "TEST-2024-0001", "RUSI-MS-TRUST-001", 125);
      buildCorpus(table, { root });
      const file = join(root, "TEST-2024-0001", "vulnerable", "src", "lib.rs");
      writeFileSync(file, "// edited\n");
      const manifest = buildCorpus(table, { root });
      assert.equal(manifest.expected[0].line, 2);
      assert.match(readFileSync(file, "utf-8"), /get_unchecked/);
    } finally {
      removeFixture(fixture.dir);
    }
  });

  test("an alternative line is carried as alt_lines and matches a finding there", () => {
    const fixture = advisoryRepo("removal");
    try {
      const table = fixtureTable(fixture, "TEST-2024-0001", "RUSI-MS-TRUST-001", 125);
      table.entries[0].groundTruth = {
        file: "src/lib.rs",
        line: 2,
        fixedLine: 2,
        lineText: "unsafe { *v.get_unchecked(i) }",
        fixedLineText: "v[i]",
        alternativeLine: 1,
        alternativeLineText: "pub fn find(v: &[u8], i: usize) -> u8 {",
        reason: "the rule may report the function line",
      };
      const manifest = buildCorpus(table, { root: join(fixture.dir, "checkouts") });
      assert.equal(manifest.expected[0].alt_lines, 1);
      const result = score(
        manifest,
        loadFindings([
          {
            ruleId: "RUSI-MS-TRUST-001",
            cwe: 125,
            file: "TEST-2024-0001/vulnerable/src/lib.rs",
            line: 1,
          },
        ]),
        { lineTolerance: 0 },
      );
      assert.equal(result.truePositives, 1);
    } finally {
      removeFixture(fixture.dir);
    }
  });

  test("a recorded ground truth that points at other text fails", () => {
    const fixture = advisoryRepo("removal");
    try {
      const table = fixtureTable(fixture, "TEST-2024-0001", "RUSI-MS-TRUST-001", 125);
      table.entries[0].groundTruth = {
        file: "src/lib.rs",
        line: 2,
        fixedLine: 2,
        lineText: "    v[i]",
        fixedLineText: "    v[i]",
        reason: "a wrong row",
      };
      assert.throws(
        () => buildCorpus(table, { root: join(fixture.dir, "checkouts") }),
        /vulnerable checkout does not hold/,
      );
    } finally {
      removeFixture(fixture.dir);
    }
  });

  test("an explicit groundTruth override replaces the diff heuristic", () => {
    const fixture = advisoryRepo("removal");
    try {
      const table = fixtureTable(fixture, "TEST-2024-0001", "RUSI-MS-TRUST-001", 125);
      table.entries[0].groundTruth = {
        file: "src/lib.rs",
        line: 6,
        fixedLine: 6,
        lineText: "for item in q.items {",
        fixedLineText: "for item in q.items {",
        reason: "the loop is the place the advisory names",
      };
      const manifest = buildCorpus(table, { root: join(fixture.dir, "checkouts") });
      assert.equal(manifest.expected[0].line, 6);
      assert.equal(manifest.negatives[0].line, 6);
      assert.equal(manifest.entries[0].derived.kind, "override");
    } finally {
      removeFixture(fixture.dir);
    }
  });

  test("the vulnerable and the fixed line differ when the fix shifts the file", () => {
    const fixture = advisoryRepo("shifted");
    try {
      const manifest = buildCorpus(
        fixtureTable(fixture, "TEST-2024-0004", "RUSI-MS-TRUST-001", 125),
        { root: join(fixture.dir, "checkouts") },
      );
      assert.equal(manifest.expected[0].line, 2);
      assert.equal(manifest.negatives[0].line, 4);
      const tolerance = { lineTolerance: 0 };
      // A finding on the vulnerable line is a hit; the same line number on
      // the fixed tree is not the negative control, line 4 is.
      const onFixedAtVulnerableLine = score(
        { ...manifest, expected: [] },
        loadFindings([
          {
            ruleId: "RUSI-MS-TRUST-001",
            cwe: 125,
            file: "TEST-2024-0004/fixed/src/lib.rs",
            line: 2,
          },
        ]),
        tolerance,
      );
      assert.equal(onFixedAtVulnerableLine.negativeControlHits, 0);
      const onFixedAtFixedLine = score(
        { ...manifest, expected: [] },
        loadFindings([
          {
            ruleId: "RUSI-MS-TRUST-001",
            cwe: 125,
            file: "TEST-2024-0004/fixed/src/lib.rs",
            line: 4,
          },
        ]),
        tolerance,
      );
      assert.equal(onFixedAtFixedLine.negativeControlHits, 1);
      assert.equal(selfCheck(manifest).ok, true);
    } finally {
      removeFixture(fixture.dir);
    }
  });

  test("two advisories touching the same path do not share findings", () => {
    const first = advisoryRepo("removal");
    const second = advisoryRepo("removal");
    try {
      const table = fixtureTable(first, "TEST-2024-0001", "RUSI-MS-TRUST-001", 125);
      table.entries.push(
        fixtureTable(second, "TEST-2024-0005", "RUSI-MS-TRUST-001", 125).entries[0],
      );
      const manifest = buildCorpus(table, {
        root: join(first.dir, "checkouts"),
      });
      assert.equal(manifest.expected.length, 2);
      // A finding in the first advisory's tree satisfies only that
      // advisory's expectation, however the path is spelled.
      const result = score(
        manifest,
        loadFindings([
          {
            ruleId: "RUSI-MS-TRUST-001",
            cwe: 125,
            file: "/work/corpus/TEST-2024-0001/vulnerable/src/lib.rs",
            line: 2,
          },
        ]),
        { lineTolerance: 0 },
      );
      assert.equal(result.truePositives, 1);
      assert.deepEqual(
        result.missed.map((m) => m.advisory),
        ["TEST-2024-0005"],
      );
    } finally {
      removeFixture(first.dir);
      removeFixture(second.dir);
    }
  });

  test("the self-check plants a false positive that carries a rule and a CWE", () => {
    const fixture = advisoryRepo("removal");
    try {
      const manifest = buildCorpus(
        fixtureTable(fixture, "TEST-2024-0001", "RUSI-MS-TRUST-001", 125),
        { root: join(fixture.dir, "checkouts") },
      );
      assert.equal(manifest.entries[0].rule, "RUSI-MS-TRUST-001");
      assert.equal(manifest.entries[0].cwe, 125);
      const stripped = {
        ...manifest,
        entries: manifest.entries.map(({ rule, cwe, ...rest }) => rest),
      };
      const result = selfCheck(stripped);
      assert.equal(result.ok, false);
      assert.ok(result.failures.some((f) => f.includes("no entry with a rule")));
    } finally {
      removeFixture(fixture.dir);
    }
  });

  describe("deriveGroundTruth skips lines that carry no defect", () => {
    const header = [
      "diff --git a/src/a.rs b/src/a.rs",
      "index 0000000..1111111 100644",
      "--- a/src/a.rs",
      "+++ b/src/a.rs",
    ];

    test("a comment, a blank line and a rename", () => {
      const truth = deriveGroundTruth(
        [
          ...header,
          "@@ -10,9 +10,9 @@ fn x() {",
          " context();",
          "-/// the unsound signature",
          "-",
          "-macro_rules! spezialize {",
          "+/// the sound signature",
          "+",
          "+macro_rules! specialize {",
          "-    let n = read(ptr);",
          "+    let n = read_checked(ptr);",
          " tail();",
        ].join("\n"),
      );
      assert.equal(truth.lineText, "    let n = read(ptr);");
      assert.equal(truth.line, 14);
      assert.equal(truth.fixedLine, 14);
    });

    test("content lines that look like file headers", () => {
      const truth = deriveGroundTruth(
        [
          ...header,
          "@@ -1,3 +1,3 @@",
          " a();",
          "--- not a header, a removed line that starts with two dashes",
          "+++ not a header either",
          " b();",
          "diff --git a/src/b.rs b/src/b.rs",
          "--- a/src/b.rs",
          "+++ b/src/b.rs",
          "@@ -5,1 +5,1 @@",
          "-late();",
          "+later();",
        ].join("\n"),
      );
      assert.equal(truth.file, "src/a.rs");
      assert.equal(truth.line, 2);
      assert.equal(truth.lineText, "-- not a header, a removed line that starts with two dashes");
    });

    test("a pure addition skips an added comment", () => {
      const truth = deriveGroundTruth(
        [
          ...header,
          "@@ -3,2 +3,4 @@",
          " open();",
          "+// Safety: checked.",
          "+",
          "+    check(ptr);",
          " close();",
        ].join("\n"),
      );
      assert.equal(truth.kind, "insertion-point");
      assert.equal(truth.lineText, "    check(ptr);");
    });
  });

  describe("the entry guard", () => {
    test("the scripts run from a path with a space and through a symlink", () => {
      const dir = mkdtempSync(join(tmpdir(), "memsafe entry "));
      try {
        const copy = join(dir, "sp ace");
        mkdirSync(copy);
        for (const name of [
          "advisory-corpus.js",
          "entry.js",
          "score.js",
          "scan-markers.js",
          "validate.js",
          "rules.json",
          "finding.schema.json",
          "golden-sarif.json",
          "sarif-2.1.0-schema.json",
        ]) {
          writeFileSync(join(copy, name), readFileSync(join(here, name)));
        }
        const link = join(dir, "link.js");
        symlinkSync(join(copy, "advisory-corpus.js"), link);
        for (const script of [join(copy, "advisory-corpus.js"), link]) {
          const run = spawnSync(process.execPath, [script], { encoding: "utf-8" });
          assert.equal(run.status, 2, `${script} ran main()`);
          assert.match(run.stderr, /usage: advisory-corpus.js/);
        }
        for (const name of ["score.js", "scan-markers.js", "validate.js"]) {
          const run = spawnSync(process.execPath, [join(copy, name)], {
            encoding: "utf-8",
          });
          assert.notEqual(
            `${run.stdout}${run.stderr}`.trim(),
            "",
            `${name} ran main() and printed something`,
          );
        }
      } finally {
        removeFixture(dir);
      }
    });
  });
});
