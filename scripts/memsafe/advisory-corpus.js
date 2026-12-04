/**
 * The advisory-arm generator for the memory-safety corpus.
 *
 * Turns a table of (advisory, repository, fix commit, CWE, rule) into a
 * corpus manifest the scorer consumes. Every entry is checked out twice: the
 * fix's parent commit is the vulnerable checkout and the positive case, and
 * the fixed commit itself is the negative control. The ground truth is never
 * hand-typed; the script derives it from the fix's diff, taking the first
 * removed line, or for a pure addition the statement at the insertion point.
 * A commit that no longer resolves fails the run loudly, naming the
 * advisory, instead of quietly shrinking the corpus.
 *
 *   node advisory-corpus.js --table advisories.json \
 *     --root target/memsafe-advisory --out corpus-manifest.json
 *   node advisory-corpus.js --self-check corpus-manifest.json
 *
 * The self-check is the local gate for this arm. It scores a run where the
 * analyzer finds every expectation on the vulnerable checkouts and nothing
 * on the fixed ones, then plants a false positive on the fixed checkout and
 * drops one expectation, and requires the gates to fail in both cases. A
 * gate that stays green here is measuring nothing.
 */

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { loadRules } from "./validate.js";
import { evaluateGates, loadFindings, score } from "./score.js";

const LANG_SUFFIXES = {
  rust: [".rs"],
  go: [".go"],
  jvm: [".kt", ".java", ".kts"],
};

const COMMIT_PATTERN = /^[0-9a-f]{40,64}$/;

/**
 * Read and validate an advisory table. The validation is the same strictness
 * the marker scanner applies to markers: a row naming a rule the registry
 * does not know, a CWE the rule does not report, or an abbreviated commit
 * SHA fails here, before any network is touched.
 */
export function loadTable(path, rules = loadRules()) {
  const table = JSON.parse(readFileSync(path, "utf-8"));
  if (!Array.isArray(table.entries)) {
    throw new Error(`${path}: the table needs an entries array`);
  }
  const ruleById = new Map(rules.rules.map((r) => [r.id, r]));
  const seen = new Set();
  for (const entry of table.entries) {
    const name = entry.advisory || "(row without an advisory id)";
    if (seen.has(name)) {
      throw new Error(`${path}: duplicate advisory ${name}`);
    }
    seen.add(name);
    if (!entry.repository) {
      throw new Error(`${path}: ${name} is missing repository`);
    }
    if (!COMMIT_PATTERN.test(entry.fixCommit || "")) {
      throw new Error(`${path}: ${name} needs a full fix commit SHA`);
    }
    const rule = ruleById.get(entry.rule);
    if (!rule) {
      throw new Error(`${path}: ${name} names unknown rule ${entry.rule}`);
    }
    const cwe = Number(entry.cwe);
    if (!Number.isInteger(cwe) || !rule.cwes.includes(cwe)) {
      throw new Error(
        `${path}: ${name} reports CWE-${entry.cwe}, which rule ${rule.id} does not (it reports ${rule.cwes.join(", ")})`,
      );
    }
  }
  return table;
}

function runGit(cwd, args) {
  try {
    return execFileSync("git", args, {
      cwd,
      encoding: "utf-8",
      maxBuffer: 16 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    const stderr = String(err.stderr || "").trim();
    throw new Error(
      `git ${args.join(" ")} in ${cwd} failed: ${stderr.split("\n").slice(-3).join("; ") || err.message}`,
    );
  }
}

function gitHasCommit(cwd, rev) {
  if (!existsSync(cwd)) return false;
  try {
    runGit(cwd, ["cat-file", "-e", `${rev}^{commit}`]);
    return true;
  } catch {
    return false;
  }
}

/**
 * Fetch the fix commit and its parent into a per-advisory checkout under
 * `root`, reusing the checkout when the commit is already there. A fetch
 * that comes back with a different commit, or a fix commit without a
 * parent, is a loud failure: the table row no longer describes reality.
 */
export function resolveCheckout(entry, root) {
  const dir = join(root, entry.advisory.replace(/[^A-Za-z0-9._-]/g, "-"));
  if (!gitHasCommit(dir, entry.fixCommit)) {
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    runGit(dir, ["init", "--quiet"]);
    // Keep the checkout build deterministic: git's background maintenance
    // would otherwise keep writing into the checkout after the fetch
    // returns, behind this run's back.
    runGit(dir, ["config", "gc.auto", "0"]);
    runGit(dir, ["config", "gc.autoDetach", "false"]);
    runGit(dir, ["remote", "add", "origin", entry.repository]);
    let fetched;
    try {
      runGit(dir, ["fetch", "--quiet", "--depth", "2", "origin", entry.fixCommit]);
      fetched = runGit(dir, ["rev-parse", "FETCH_HEAD"]).trim();
    } catch (err) {
      throw new Error(
        `${entry.advisory}: fix commit ${entry.fixCommit.slice(0, 12)} no longer resolves in ${entry.repository}: ${err.message}`,
      );
    }
    if (fetched !== entry.fixCommit) {
      throw new Error(
        `${entry.advisory}: ${entry.repository} resolved ${entry.fixCommit.slice(0, 12)} to ${fetched.slice(0, 12)}; the table row is wrong`,
      );
    }
  }
  let vulnerableCommit;
  try {
    vulnerableCommit = runGit(dir, ["rev-parse", `${entry.fixCommit}^`]).trim();
  } catch (err) {
    throw new Error(
      `${entry.advisory}: fix commit ${entry.fixCommit.slice(0, 12)} has no parent commit, so the vulnerable checkout cannot be derived: ${err.message}`,
    );
  }
  return { checkout: dir, vulnerableCommit };
}

function pathspecsFor(lang) {
  const suffixes = LANG_SUFFIXES[lang];
  if (!suffixes) {
    throw new Error(`unknown --lang ${lang}; expected ${Object.keys(LANG_SUFFIXES).join(", ")}`);
  }
  return suffixes.map((s) => `*${s}`);
}

/**
 * Walk a unified diff and derive the ground truth. The first removed line
 * anywhere in the diff is the defect location on the vulnerable side; when
 * no line is removed anywhere (a pure addition), the statement at the
 * insertion point takes over. The old and new counters give the same spot
 * from both sides of the fix, so the vulnerable checkout gets an
 * expectation and the fixed checkout a negative control at exact lines.
 */
export function deriveGroundTruth(diffText) {
  let file;
  let oldLine;
  let newLine;
  let firstRemoved;
  let firstAdded;
  for (const line of diffText.split(/\r?\n/)) {
    const hunk = line.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (hunk) {
      oldLine = Number(hunk[1]);
      newLine = Number(hunk[2]);
      continue;
    }
    if (line.startsWith("+++ ")) {
      file = line.startsWith("+++ b/") ? line.slice(6) : undefined;
      continue;
    }
    if (
      file === undefined ||
      oldLine === undefined ||
      line.startsWith("diff --git ") ||
      line.startsWith("--- ") ||
      line.startsWith("index ") ||
      line.startsWith("old mode") ||
      line.startsWith("new mode") ||
      line.startsWith("similarity ") ||
      line.startsWith("rename ") ||
      line.startsWith("\\")
    ) {
      continue;
    }
    if (line.startsWith("-")) {
      firstRemoved ??= {
        kind: "removed-line",
        file,
        line: oldLine,
        fixedLine: newLine,
        lineText: line.slice(1),
      };
      oldLine += 1;
    } else if (line.startsWith("+")) {
      firstAdded ??= {
        kind: "insertion-point",
        file,
        line: oldLine,
        fixedLine: newLine,
        lineText: line.slice(1),
      };
      newLine += 1;
    } else {
      // A context line (a trailing space, or an empty line that lost it).
      oldLine += 1;
      newLine += 1;
    }
  }
  return firstRemoved || firstAdded || null;
}

/**
 * Build the corpus manifest for the whole table. Fails loudly on the first
 * row that cannot be turned into a vulnerable and a fixed checkout with
 * derived ground truth; the manifest is only written when every row did.
 */
export function buildCorpus(table, options = {}) {
  const rules = options.rules || loadRules();
  const ruleById = new Map(rules.rules.map((r) => [r.id, r]));
  const root = resolve(options.root);
  mkdirSync(root, { recursive: true });
  const expected = [];
  const negatives = [];
  const entries = [];
  for (const entry of table.entries) {
    const rule = ruleById.get(entry.rule);
    if (!rule) {
      throw new Error(`${entry.advisory}: names unknown rule ${entry.rule}`);
    }
    const cwe = Number(entry.cwe);
    if (!rule.cwes.includes(cwe)) {
      throw new Error(`${entry.advisory}: rule ${rule.id} does not report CWE-${cwe}`);
    }
    const { checkout, vulnerableCommit } = resolveCheckout(entry, root);
    const diff = runGit(checkout, [
      "diff",
      "--unified=3",
      vulnerableCommit,
      entry.fixCommit,
      "--",
      ...pathspecsFor(table.lang),
    ]);
    const derived = deriveGroundTruth(diff);
    if (!derived) {
      throw new Error(
        `${entry.advisory}: the fix diff carries no ${table.lang} change, so no ground truth can be derived`,
      );
    }
    expected.push({
      file: derived.file,
      line: derived.line,
      rule: rule.id,
      cwe,
      advisory: entry.advisory,
      package: entry.package || "",
    });
    negatives.push({ file: derived.file, line: derived.fixedLine, advisory: entry.advisory });
    entries.push({
      advisory: entry.advisory,
      package: entry.package || "",
      categories: entry.categories || [],
      repository: entry.repository,
      fixCommit: entry.fixCommit,
      vulnerableCommit,
      checkout,
      derived,
    });
  }
  return {
    version: 1,
    arm: "advisory",
    source: table.source || "",
    lang: table.lang,
    root,
    rules: rules.rules,
    expected,
    negatives,
    entries,
  };
}

/**
 * The local gate for this arm. Runs three stages over the manifest and
 * reports every stage that failed: a perfect run must pass the gates, a
 * planted false positive on the fixed checkouts must fail them (counted on
 * the negative controls), and a planted recall drop must fail the recall
 * gate. Ground truth lines are exact, so the tolerance is zero.
 */
export function selfCheck(manifest, options = {}) {
  const minRecall = options.minRecall ?? 1;
  const minPrecision = options.minPrecision ?? 1;
  const tolerance = { lineTolerance: 0 };
  const failures = [];
  const stages = {};
  const entryByAdvisory = new Map(
    (manifest.entries || []).map((e) => [e.advisory, e]),
  );
  const ruleOf = (negative) => entryByAdvisory.get(negative.advisory)?.rule;

  const perfect = manifest.expected.map((e) => ({
    ruleId: e.rule,
    cwe: e.cwe,
    file: e.file,
    line: e.line,
    confidence: "medium",
  }));
  const clean = score(manifest, loadFindings(perfect), tolerance);
  const cleanFailures = evaluateGates(clean, minRecall, minPrecision);
  stages.clean = { recall: clean.recall, precision: clean.precision };
  if (cleanFailures.length) {
    failures.push(`the clean run failed the gates: ${cleanFailures.join("; ")}`);
  }

  if (!manifest.negatives.length) {
    failures.push(
      "the manifest carries no negative controls, so a finding on a fixed checkout would go unpunished",
    );
  } else {
    const planted = manifest.negatives.map((n) => ({
      ruleId: ruleOf(n),
      cwe: entryByAdvisory.get(n.advisory)?.cwe,
      file: n.file,
      line: n.line,
      confidence: "high",
    }));
    // The fixed checkouts hold no defect: their run scores against empty
    // expectations and the same negative controls.
    const fixedManifest = { ...manifest, expected: [], negatives: manifest.negatives };
    const plantedResult = score(fixedManifest, loadFindings(planted), tolerance);
    const plantedFailures = evaluateGates(plantedResult, minRecall, minPrecision);
    stages.plantedFalsePositive = {
      falsePositives: plantedResult.falsePositives,
      negativeControlHits: plantedResult.negativeControlHits,
    };
    if (!plantedFailures.length) {
      failures.push("the planted false positive on the fixed checkout passed the gates");
    }
    if (plantedResult.negativeControlHits < manifest.negatives.length) {
      failures.push(
        `the planted false positive was counted on ${plantedResult.negativeControlHits} of ${manifest.negatives.length} negative controls`,
      );
    }
  }

  const dropped = perfect.slice(0, Math.max(perfect.length - 1, 0));
  const dropResult = score(manifest, loadFindings(dropped), tolerance);
  const dropFailures = evaluateGates(dropResult, minRecall, minPrecision);
  stages.plantedRecallDrop = { recall: dropResult.recall };
  if (!dropFailures.some((f) => f.includes("recall"))) {
    failures.push("the planted recall drop passed the recall gate");
  }

  return { ok: failures.length === 0, failures, stages };
}

export function main(argv = process.argv.slice(2)) {
  let tablePath;
  let root;
  let out;
  let selfCheckPath;
  let minRecall = 1;
  let minPrecision = 1;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--table") tablePath = argv[++i];
    else if (arg === "--root") root = argv[++i];
    else if (arg === "--out") out = argv[++i];
    else if (arg === "--self-check") selfCheckPath = argv[++i];
    else if (arg === "--min-recall") minRecall = Number(argv[++i]);
    else if (arg === "--min-precision") minPrecision = Number(argv[++i]);
    else if (!arg.startsWith("--") && !tablePath) tablePath = arg;
  }
  if (selfCheckPath) {
    let manifest;
    try {
      manifest = JSON.parse(readFileSync(selfCheckPath, "utf-8"));
    } catch (err) {
      console.error(`${selfCheckPath}: ${err.message}`);
      return 2;
    }
    const result = selfCheck(manifest, { minRecall, minPrecision });
    if (!result.ok) {
      for (const failure of result.failures) {
        console.error(`FAIL: ${failure}`);
      }
      console.error(`${selfCheckPath}: self-check FAILED`);
      return 1;
    }
    console.log(
      `${selfCheckPath}: self-check OK (${manifest.expected.length} expectations, ${manifest.negatives.length} negative controls)`,
    );
    return 0;
  }
  if (!tablePath || !root) {
    console.error(
      "usage: advisory-corpus.js --table <advisories.json> --root <checkouts dir> [--out corpus.json]",
    );
    console.error(
      "       advisory-corpus.js --self-check <corpus.json> [--min-recall r] [--min-precision p]",
    );
    return 2;
  }
  let manifest;
  try {
    const table = loadTable(tablePath);
    manifest = buildCorpus(table, { root });
  } catch (err) {
    console.error(err.message);
    return 2;
  }
  const text = `${JSON.stringify(manifest, null, 2)}\n`;
  if (out) {
    writeFileSync(out, text);
    console.log(
      `${manifest.expected.length} expectations, ${manifest.negatives.length} negative controls over ${manifest.entries.length} advisories -> ${out}`,
    );
  } else {
    process.stdout.write(text);
  }
  return 0;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.exit(main());
}
