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
 */

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";

import {
  compareWithGolden,
  loadFindingSchema,
  loadGoldenSarif,
  loadRules,
  validateAgainstSchema,
  validateFindings,
  validateSarif,
} from "./validate.js";
import { parseLine, scanRoot } from "./scan-markers.js";
import { evaluateGates, loadFindings, score } from "./score.js";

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
