/**
 * The scorer for the memory-safety corpus.
 *
 * Reads a findings file and a manifest (the output of scan-markers.js) and
 * reports recall, precision and F1, in total and per rule, per CWE and per
 * capability. A finding matches an expectation on the same file and rule id,
 * within --line-tolerance lines, with the expectation's CWE or, when the
 * manifest carries the rule registry, any CWE the rule's entry lists.
 * Findings that match nothing are false positives, and a false positive on
 * a @nofinding line fails the run outright: the negative control is the
 * shape a rule must stay silent on, which no amount of recall buys back.
 *
 *   node score.js findings.json --manifest manifest.json \
 *     --min-recall 0.9 --min-precision 0.95 --json-out score.json
 *
 * The exit status is 1 when a gate fails, so this runs directly as a CI
 * check. Thresholds only move up; a run that scores lower than the recorded
 * gate is a regression even when the run is otherwise sound.
 */

import { readFileSync, writeFileSync } from "node:fs";

import { isEntryPoint } from "./entry.js";

const CONFIDENCE_ORDER = { high: 3, medium: 2, low: 1 };
const SEVERITIES = ["critical", "high", "medium", "low"];

export function loadFindings(document) {
  const array = Array.isArray(document)
    ? document
    : document?.memorySafetyFindings;
  if (!Array.isArray(array)) {
    throw new Error("expected a findings array or a memorySafetyFindings array");
  }
  return array.map((finding) => ({
    ruleId: String(finding.ruleId || ""),
    cwe: Number(finding.cwe) || 0,
    file: String(finding.file || "").replaceAll("\\", "/"),
    line: Number(finding.line) || 0,
    confidence: String(finding.confidence || "").toLowerCase(),
    severity: String(finding.severity || "").toLowerCase(),
    fingerprint: String(finding.fingerprint || ""),
    raw: finding,
  }));
}

function normalizeFile(file) {
  // A findings file may carry absolute paths when the analyzer ran on an
  // absolute root; the manifest is fixture-relative. Match on the tail that
  // starts at the fixture root, so either spelling works.
  return (candidate, rel) =>
    candidate === rel || candidate.endsWith(`/${rel}`);
}

export function score(manifest, findings, options = {}) {
  const tolerance = options.lineTolerance ?? 1;
  const expected = manifest.expected;
  const negativeSites = new Set(
    manifest.negatives.map((n) => `${n.file}#${n.line}`),
  );
  const matchesRelative = normalizeFile();
  // A finding carries the one CWE its rule reports as primary, while an
  // expectation may name another CWE the rule's registry entry lists (the
  // defect class the advisory belongs to). The match is on the rule, the
  // file and the line, so any CWE the rule lists is accepted.
  const rulesById = new Map((manifest.rules || []).map((r) => [r.id, r]));
  const ruleReports = (ruleId, cwe) =>
    Boolean(rulesById.get(ruleId)?.cwes?.includes(cwe));

  const unmatched = [...findings];
  const pairs = [];
  const missed = [];
  for (const exp of expected) {
    let hitIndex = -1;
    for (let i = 0; i < unmatched.length; i += 1) {
      const cand = unmatched[i];
      if (cand.ruleId !== exp.rule) continue;
      if (!matchesRelative(cand.file, exp.file)) continue;
      const lines = [exp.line];
      if (Number.isInteger(exp.alt_lines)) lines.push(exp.alt_lines);
      if (lines.every((ln) => Math.abs(cand.line - ln) > tolerance)) continue;
      if (exp.cwe && cand.cwe && cand.cwe !== exp.cwe && !ruleReports(cand.ruleId, exp.cwe)) continue;
      hitIndex = i;
      break;
    }
    if (hitIndex === -1) {
      missed.push(exp);
    } else {
      pairs.push({ expectation: exp, finding: unmatched[hitIndex] });
      unmatched.splice(hitIndex, 1);
    }
  }

  const falsePositives = unmatched.map((finding) => {
    const onNegative = [];
    for (const negative of manifest.negatives) {
      if (
        matchesRelative(finding.file, negative.file) &&
        Math.abs(finding.line - negative.line) <= tolerance
      ) {
        onNegative.push(`${negative.file}#${negative.line}`);
      }
    }
    return { ...finding, onNegativeControls: onNegative };
  });
  const negativeHits = falsePositives.filter((f) => f.onNegativeControls.length);

  const tp = pairs.length;
  const fn = missed.length;
  const fp = falsePositives.length;
  const recall = tp / (tp + fn) || 0;
  const precision = tp / (tp + fp) || 0;
  const f1 =
    precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;

  const ruleIds = [
    ...new Set([...expected.map((e) => e.rule), ...findings.map((f) => f.ruleId)]),
  ].sort();
  const perRule = {};
  for (const ruleId of ruleIds) {
    const exps = expected.filter((e) => e.rule === ruleId);
    const found = pairs.filter((p) => p.expectation.rule === ruleId).length;
    const spurious = falsePositives.filter((f) => f.ruleId === ruleId).length;
    const expectedCount = exps.length;
    const r = found / (expectedCount || 0) || 0;
    const p = found / (found + spurious || 1) || 0;
    perRule[ruleId] = {
      expected: expectedCount,
      found,
      missed: expectedCount - found,
      spurious,
      recall: round(r),
      precision: round(p),
      f1: round(2 * p * r > 0 ? (2 * p * r) / (p + r) : 0),
    };
  }

  const cwes = [
    ...new Set([...expected.map((e) => String(e.cwe)), ...findings.map((f) => String(f.cwe))]),
  ].sort((a, b) => Number(a) - Number(b));
  const perCwe = {};
  for (const cwe of cwes) {
    const exps = expected.filter((e) => String(e.cwe) === cwe);
    const found = pairs.filter((p) => String(p.expectation.cwe) === cwe).length;
    perCwe[cwe] = { expected: exps.length, found };
  }

  // Capability slicing: the manifest's per-expectation capability when the
  // marker carried one, else the rule registry's own list, so a capability
  // row means "expectations whose detection needs this capability".
  const capabilityOf = (ruleId) => {
    const rule = manifest.rules?.find((r) => r.id === ruleId);
    return rule?.capabilities || [];
  };
  const capabilities = {};
  const capabilitySet = (exp) => {
    const list = exp.capability
      ? [...capabilityOf(exp.rule), exp.capability]
      : capabilityOf(exp.rule);
    return list.length ? list : ["none"];
  };
  for (const exp of expected) {
    for (const cap of capabilitySet(exp)) {
      capabilities[cap] ??= { expected: 0, found: 0 };
      capabilities[cap].expected += 1;
    }
  }
  for (const pair of pairs) {
    for (const cap of capabilitySet(pair.expectation)) {
      if (capabilities[cap]) capabilities[cap].found += 1;
    }
  }

  return {
    truePositives: tp,
    falseNegatives: fn,
    falsePositives: fp,
    negativeControlHits: negativeHits.length,
    recall: round(recall),
    precision: round(precision),
    f1: round(f1),
    perRule,
    perCwe,
    perCapability: capabilities,
    missed,
    spurious: falsePositives,
    _pairs: pairs,
  };
}

function round(value) {
  return Math.round(value * 10000) / 10000;
}

export function evaluateGates(result, minRecall, minPrecision) {
  const failures = [];
  if (minRecall > 0 && result.recall < minRecall) {
    failures.push(`recall ${result.recall} < ${minRecall}`);
  }
  if (minPrecision > 0 && result.precision < minPrecision) {
    failures.push(`precision ${result.precision} < ${minPrecision}`);
  }
  // A finding on a negative control is a rule firing on the shape it must
  // not fire on. It counts as a false positive too; the explicit failure is
  // what makes the gate unusable as a place to hide one.
  if (result.negativeControlHits > 0) {
    failures.push(`${result.negativeControlHits} finding(s) on @nofinding lines`);
  }
  return failures;
}

function bar(found, expected) {
  return "#".repeat(Math.min(found, 60)) + ".".repeat(Math.max(expected - found, 0));
}

export function render(result) {
  const lines = [];
  lines.push(
    `recall ${result.recall.toFixed(2)}  precision ${result.precision.toFixed(2)}  f1 ${result.f1.toFixed(2)}  (tp=${result.truePositives} fn=${result.falseNegatives} fp=${result.falsePositives}, ${result.negativeControlHits} on negative controls)`,
  );
  lines.push("\nper rule:");
  for (const [ruleId, counts] of Object.entries(result.perRule)) {
    lines.push(
      `  ${ruleId.padEnd(20)} ${counts.found}/${String(counts.expected).padEnd(4)} ${bar(counts.found, counts.expected)}  p=${counts.precision.toFixed(2)} r=${counts.recall.toFixed(2)}`,
    );
  }
  lines.push("\nper CWE:");
  for (const [cwe, counts] of Object.entries(result.perCwe)) {
    lines.push(`  CWE-${cwe.padEnd(6)} ${counts.found}/${counts.expected} ${bar(counts.found, counts.expected)}`);
  }
  lines.push("\nper capability:");
  for (const [cap, counts] of Object.entries(result.perCapability)) {
    lines.push(`  ${cap.padEnd(16)} ${counts.found}/${counts.expected} ${bar(counts.found, counts.expected)}`);
  }
  if (result.missed.length) {
    lines.push("\nmissed:");
    for (const exp of result.missed) {
      lines.push(`  ${exp.file}:${exp.line} ${exp.rule} cwe=${exp.cwe}`);
    }
  }
  if (result.spurious.length) {
    lines.push("\nunmatched findings:");
    for (const finding of result.spurious) {
      const flag = finding.onNegativeControls.length
        ? ` [NEGATIVE CONTROL ${finding.onNegativeControls.join(", ")}]`
        : "";
      lines.push(`  ${finding.file}:${finding.line} ${finding.ruleId} cwe=${finding.cwe}${flag}`);
    }
  }
  return lines.join("\n");
}

function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, "utf-8"));
  } catch (err) {
    console.error(`${path}: ${err.message}`);
    process.exit(2);
  }
}

export function main(argv = process.argv.slice(2)) {
  let findingsPath;
  let manifestPath;
  let minRecall = 0;
  let minPrecision = 0;
  let lineTolerance = 1;
  let jsonOut;
  let verbose = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--manifest") manifestPath = argv[++i];
    else if (arg === "--min-recall") minRecall = Number(argv[++i]);
    else if (arg === "--min-precision") minPrecision = Number(argv[++i]);
    else if (arg === "--line-tolerance") lineTolerance = Number(argv[++i]);
    else if (arg === "--json-out") jsonOut = argv[++i];
    else if (arg === "--verbose") verbose = true;
    else if (!arg.startsWith("--") && !findingsPath) findingsPath = arg;
  }
  if (!findingsPath || !manifestPath) {
    console.error(
      "usage: score.js <findings.json> --manifest <manifest.json> [--min-recall r] [--min-precision p] [--line-tolerance n] [--json-out score.json] [--verbose]",
    );
    return 2;
  }
  const findings = loadFindings(readJson(findingsPath));
  const manifest = readJson(manifestPath);
  const result = score(manifest, findings, { lineTolerance });
  const rendered = render(result);
  console.log(rendered);
  if (jsonOut) {
    const { _pairs, ...persisted } = result;
    writeFileSync(jsonOut, `${JSON.stringify(persisted, null, 2)}\n`);
  }
  const gateFailures = evaluateGates(result, minRecall, minPrecision);
  for (const failure of gateFailures) {
    console.error(`FAIL: ${failure}`);
  }
  if (gateFailures.length) return 1;
  if (verbose && (result.missed.length || result.spurious.length)) {
    // The render above already lists them when they exist; the flag exists so
    // callers can assert the absence of listings means a clean run.
    console.log("verbose: see the missed and unmatched listings above");
  }
  return 0;
}

// The confidence order is exported for the analyzers' tests, which compare
// their confidence promotions against the same scale the scorer reads.
export const confidenceOrder = CONFIDENCE_ORDER;
export const severityOrder = SEVERITIES;

if (isEntryPoint(import.meta.url)) {
  process.exit(main());
}
