/**
 * The advisory-arm generator for the memory-safety corpus.
 *
 * Turns a table of (advisory, repository, fix commit, CWE, rule) into a
 * corpus manifest the scorer consumes. Every entry is checked out twice, as
 * two directories on disk: `<id>/vulnerable` holds the fix's parent commit
 * and is the positive case, and `<id>/fixed` holds the fixed commit and is
 * the negative control. The ground truth is never hand-typed by default; the
 * script derives it from the fix's diff, taking the first removed line that
 * is code (not a comment, a blank line or a rename), or for a pure addition
 * the statement at the insertion point. A row whose defect that heuristic
 * cannot find carries an explicit `groundTruth` override, which the
 * generator checks against both checkouts. A row marked `runnable: false`
 * keeps its checkouts and its ground truth but contributes no expectation,
 * because no analyzer can be held to it today. A commit that no longer
 * resolves fails the run loudly, naming the advisory, instead of quietly
 * shrinking the corpus.
 *
 * The manifest is portable: every path in it is relative to the corpus
 * root, and expectations and negative controls carry their advisory's
 * directory (`<id>/vulnerable/src/lib.rs`), so two advisories that both
 * touch `src/lib.rs` never match each other's findings.
 *
 *   node advisory-corpus.js --table advisories.json \
 *     --root target/memsafe-advisory --out corpus-manifest.json
 *   node advisory-corpus.js --self-check corpus-manifest.json
 *
 * `--runnable-only` leaves the commits of `runnable: false` rows unfetched
 * and lists them in the manifest with `fetched: false`; CI uses it so the
 * std checkout is never downloaded for a row nothing scans.
 *
 * The self-check is the local gate for this arm. It scores a run where the
 * analyzer finds every expectation on the vulnerable checkouts and nothing
 * on the fixed ones, then plants a false positive on the fixed checkout and
 * drops one expectation, and requires the gates to fail in both cases. A
 * gate that stays green here is measuring nothing.
 */

import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve } from "node:path";

import { isEntryPoint } from "./entry.js";
import { evaluateGates, loadFindings, score } from "./score.js";
import { loadRules } from "./validate.js";

const LANG_SUFFIXES = {
  rust: [".rs"],
  go: [".go"],
  jvm: [".kt", ".java", ".kts"],
};

// The tool a rule belongs to, by the language the table is in. A row can
// only name a rule of the analyzer that scans that language.
const LANG_TOOLS = {
  rust: "rusi",
  go: "golem",
  jvm: "kosi",
};

const COMMIT_PATTERN = /^[0-9a-f]{40,64}$/;
const ADVISORY_PATTERN = /^[A-Z]+-\d{4}-\d+$/;
// GHSA ids: three groups of four characters from the lowercase alphabet
// GitHub uses (digits and letters without a, e, i, l, o, s, t, u, y, z).
const GHSA_PATTERN = /^GHSA(-[2-9cfghjmpqrvwx]{4}){3}$/;

/**
 * Check an advisory id. The id becomes a directory name under the corpus
 * root, so only the shape of a published id is accepted: letters, a year and
 * a number, joined by hyphens.
 */
export function assertAdvisoryId(id, where = "advisory table") {
  if (
    typeof id !== "string" ||
    !(ADVISORY_PATTERN.test(id) || GHSA_PATTERN.test(id))
  ) {
    throw new Error(
      `${where}: ${JSON.stringify(id)} is not an advisory id (expected a form like RUSTSEC-2020-0122, CVE-2020-36323 or GHSA-xxxx-xxxx-xxxx)`,
    );
  }
  return id;
}

function assertInside(root, dir) {
  const rel = relative(root, dir);
  if (!rel || rel.startsWith("..") || isAbsolute(rel)) {
    throw new Error(`${dir} is not inside the corpus root ${root}`);
  }
}

/**
 * Read and validate an advisory table. The validation is the same strictness
 * the marker scanner applies to markers: a row naming a rule the registry
 * does not know, a rule of another analyzer than the table's language, a CWE
 * the rule does not report, a malformed advisory id or an abbreviated commit
 * SHA fails here, before any network is touched.
 */
export function loadTable(path, rules = loadRules()) {
  const table = JSON.parse(readFileSync(path, "utf-8"));
  if (!Array.isArray(table.entries)) {
    throw new Error(`${path}: the table needs an entries array`);
  }
  const tool = LANG_TOOLS[table.lang];
  if (!tool) {
    throw new Error(
      `${path}: unknown lang ${table.lang}; expected ${Object.keys(LANG_TOOLS).join(", ")}`,
    );
  }
  const ruleById = new Map(rules.rules.map((r) => [r.id, r]));
  const seen = new Set();
  for (const entry of table.entries) {
    const name = entry.advisory || "(row without an advisory id)";
    assertAdvisoryId(entry.advisory, path);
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
    if (rule.tool !== tool) {
      throw new Error(
        `${path}: ${name} names rule ${rule.id} of ${rule.tool}, but a ${table.lang} table is scanned by ${tool}`,
      );
    }
    const cwe = Number(entry.cwe);
    if (!Number.isInteger(cwe) || !rule.cwes.includes(cwe)) {
      throw new Error(
        `${path}: ${name} reports CWE-${entry.cwe}, which rule ${rule.id} does not (it reports ${rule.cwes.join(", ")})`,
      );
    }
    if (entry.groundTruth !== undefined) {
      assertGroundTruthOverride(entry.groundTruth, `${path}: ${name}`);
    }
    if (entry.runnable !== undefined && typeof entry.runnable !== "boolean") {
      throw new Error(`${path}: ${name}: runnable must be true or false when present`);
    }
  }
  return table;
}

function assertGroundTruthOverride(override, where) {
  const ok =
    override &&
    typeof override.file === "string" &&
    override.file &&
    Number.isInteger(override.line) &&
    override.line > 0 &&
    Number.isInteger(override.fixedLine) &&
    override.fixedLine > 0 &&
    typeof override.lineText === "string" &&
    override.lineText.trim() &&
    typeof override.fixedLineText === "string" &&
    override.fixedLineText.trim() &&
    typeof override.reason === "string" &&
    override.reason.trim();
  if (!ok) {
    throw new Error(
      `${where}: groundTruth needs file, line, fixedLine, lineText, fixedLineText and reason`,
    );
  }
  if (
    override.alternativeLine !== undefined &&
    !(
      Number.isInteger(override.alternativeLine) &&
      override.alternativeLine > 0 &&
      typeof override.alternativeLineText === "string" &&
      override.alternativeLineText.trim()
    )
  ) {
    throw new Error(
      `${where}: groundTruth.alternativeLine needs a positive integer and alternativeLineText`,
    );
  }
  if (
    override.file.startsWith("/") ||
    override.file.split(/[\\/]/).includes("..")
  ) {
    throw new Error(`${where}: groundTruth.file must be a path inside the repository`);
  }
}

// Git runs with the options that make its output independent of the
// reader's configuration: no external diff driver, no colour, no pager.
// The checkouts are written with LF line endings whatever core.autocrlf or
// core.eol say, so the recorded line texts match the files on disk.
const NO_HOOKS_DIR = join(tmpdir(), "memsafe-no-hooks");
mkdirSync(NO_HOOKS_DIR, { recursive: true });

// A global core.hooksPath would run its post-checkout hook on every
// worktree this script adds, so hooks point at an empty directory.
const GIT_BASE = [
  "-c",
  "core.pager=cat",
  "-c",
  "color.ui=never",
  "-c",
  "core.autocrlf=false",
  "-c",
  "core.eol=lf",
  "-c",
  `core.hooksPath=${NO_HOOKS_DIR}`,
];

function runGit(cwd, args) {
  try {
    return execFileSync("git", [...GIT_BASE, ...args], {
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

function gitRemoteUrl(cwd) {
  try {
    return runGit(cwd, ["remote", "get-url", "origin"]).trim();
  } catch {
    return undefined;
  }
}

/**
 * Put `commit` on disk at `dir` as a detached worktree of the object
 * repository, reusing the directory when it already holds that commit.
 */
function materialise(gitDir, dir, commit) {
  if (existsSync(dir)) {
    try {
      if (
        runGit(dir, ["rev-parse", "HEAD"]).trim() === commit &&
        runGit(dir, ["status", "--porcelain"]).trim() === ""
      ) {
        return;
      }
    } catch {
      // Not a usable worktree: rebuild it below.
    }
    rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  }
  runGit(gitDir, ["worktree", "prune"]);
  runGit(gitDir, ["worktree", "add", "--quiet", "--detach", dir, commit]);
}

/**
 * Fetch the fix commit and its parent into a per-advisory object repository
 * under `root`, then check out both sides: `<id>/vulnerable` at the parent
 * and `<id>/fixed` at the fix. An existing repository is reused only when it
 * has the commit and its origin is the table's repository. A fetch that
 * comes back with a different commit, or a fix commit without a parent, is a
 * loud failure: the table row no longer describes reality.
 */
export function resolveCheckout(entry, root) {
  assertAdvisoryId(entry.advisory);
  const absoluteRoot = resolve(root);
  const base = join(absoluteRoot, entry.advisory);
  assertInside(absoluteRoot, base);
  const gitDir = join(base, "repo.git");
  const vulnerableDir = join(base, "vulnerable");
  const fixedDir = join(base, "fixed");
  const reusable =
    gitHasCommit(gitDir, entry.fixCommit) &&
    gitRemoteUrl(gitDir) === entry.repository;
  if (!reusable) {
    rmSync(base, { recursive: true, force: true, maxRetries: 5 });
    mkdirSync(base, { recursive: true });
    runGit(base, ["init", "--quiet", "--bare", gitDir]);
    // Keep the checkout build deterministic: git's background maintenance
    // would otherwise keep writing into the repository after the fetch
    // returns, behind this run's back.
    runGit(gitDir, ["config", "gc.auto", "0"]);
    runGit(gitDir, ["config", "gc.autoDetach", "false"]);
    runGit(gitDir, ["remote", "add", "--", "origin", entry.repository]);
    let fetched;
    try {
      runGit(gitDir, [
        "fetch",
        "--quiet",
        "--depth",
        "2",
        "origin",
        entry.fixCommit,
      ]);
      fetched = runGit(gitDir, ["rev-parse", "FETCH_HEAD"]).trim();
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
    vulnerableCommit = runGit(gitDir, [
      "rev-parse",
      `${entry.fixCommit}^`,
    ]).trim();
  } catch (err) {
    throw new Error(
      `${entry.advisory}: fix commit ${entry.fixCommit.slice(0, 12)} has no parent commit, so the vulnerable checkout cannot be derived: ${err.message}`,
    );
  }
  materialise(gitDir, vulnerableDir, vulnerableCommit);
  materialise(gitDir, fixedDir, entry.fixCommit);
  return {
    base,
    gitDir,
    vulnerableDir,
    fixedDir,
    vulnerableCommit,
  };
}

function pathspecsFor(lang) {
  const suffixes = LANG_SUFFIXES[lang];
  if (!suffixes) {
    throw new Error(`unknown --lang ${lang}; expected ${Object.keys(LANG_SUFFIXES).join(", ")}`);
  }
  return suffixes.map((s) => `*${s}`);
}

function isCommentOrBlank(text) {
  const t = text.trim();
  return (
    t === "" ||
    t.startsWith("//") ||
    t.startsWith("/*") ||
    t.startsWith("*") ||
    t.startsWith("#!")
  );
}

function tokens(text) {
  return text.match(/\w+|\s+|[^\w\s]/g) || [];
}

const DECLARATION =
  /^(pub(\([^)]*\))?\s+)?(unsafe\s+)?(macro_rules!|(fn|struct|enum|trait|type|const|static|mod|union)\b)/;

/**
 * True when two declaration lines differ only by one identifier replaced by
 * another, everywhere it occurs: a rename carries no defect. A body line
 * that swaps one variable for another is not a rename, it is the kind of
 * change a fix makes.
 */
function isRenameOnly(removed, added) {
  if (!DECLARATION.test(removed.trim())) return false;
  const a = tokens(removed);
  const b = tokens(added);
  if (a.length !== b.length) return false;
  let from;
  let to;
  let differs = false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] === b[i]) continue;
    if (!/^\w+$/.test(a[i]) || !/^\w+$/.test(b[i])) return false;
    if (from === undefined) {
      from = a[i];
      to = b[i];
    } else if (from !== a[i] || to !== b[i]) {
      return false;
    }
    differs = true;
  }
  return differs;
}

/**
 * Walk a unified diff and derive the ground truth. The first removed line
 * that is code anywhere in the diff is the defect location on the
 * vulnerable side; comment lines, blank lines and lines a rename alone
 * changed are skipped. When no code line is removed anywhere (a pure
 * addition), the first added code line takes over as the statement at the
 * insertion point. The old and new counters give the same spot from both
 * sides of the fix, so the vulnerable checkout gets an expectation and the
 * fixed checkout a negative control at exact lines.
 *
 * The walk follows the hunk header counts, so a content line that happens to
 * start with `-- ` or `++ ` is never mistaken for a file header. A removed
 * line is reported under the path it has in the vulnerable tree (`file`), and
 * the matching position in the fixed tree under `fixedFile`.
 */
export function deriveGroundTruth(diffText) {
  let oldFile;
  let newFile;
  let oldLine = 0;
  let newLine = 0;
  let oldLeft = 0;
  let newLeft = 0;
  let firstRemoved;
  let firstAdded;
  let run = { removed: [], added: [] };
  const flush = () => {
    const paired = run.removed.length === run.added.length;
    run.removed.forEach((rem, index) => {
      if (firstRemoved || isCommentOrBlank(rem.text)) return;
      if (paired && isRenameOnly(rem.text, run.added[index].text)) return;
      firstRemoved = {
        kind: "removed-line",
        file: rem.file,
        fixedFile: rem.fixedFile,
        line: rem.line,
        fixedLine: rem.fixedLine,
        lineText: rem.text,
      };
    });
    run = { removed: [], added: [] };
  };
  for (const line of diffText.split(/\r?\n/)) {
    if (oldLeft <= 0 && newLeft <= 0) {
      flush();
      const hunk = line.match(/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/);
      if (hunk) {
        oldLine = Number(hunk[1]);
        oldLeft = hunk[2] === undefined ? 1 : Number(hunk[2]);
        newLine = Number(hunk[3]);
        newLeft = hunk[4] === undefined ? 1 : Number(hunk[4]);
      } else if (line.startsWith("--- ")) {
        oldFile = line.startsWith("--- a/") ? line.slice(6) : undefined;
      } else if (line.startsWith("+++ ")) {
        newFile = line.startsWith("+++ b/") ? line.slice(6) : undefined;
      }
      continue;
    }
    if (line.startsWith("\\")) {
      continue;
    }
    if (line.startsWith("-")) {
      if (run.added.length) flush();
      run.removed.push({
        file: oldFile ?? newFile,
        fixedFile: newFile,
        line: oldLine,
        fixedLine: newLine,
        text: line.slice(1),
      });
      oldLine += 1;
      oldLeft -= 1;
    } else if (line.startsWith("+")) {
      run.added.push({ text: line.slice(1) });
      if (!firstAdded && !isCommentOrBlank(line.slice(1))) {
        firstAdded = {
          kind: "insertion-point",
          file: newFile,
          fixedFile: newFile,
          line: oldLine,
          fixedLine: newLine,
          lineText: line.slice(1),
        };
      }
      newLine += 1;
      newLeft -= 1;
    } else {
      flush();
      // A context line (a trailing space, or an empty line that lost it).
      oldLine += 1;
      newLine += 1;
      oldLeft -= 1;
      newLeft -= 1;
    }
  }
  flush();
  return firstRemoved || firstAdded || null;
}

function fileLine(dir, file, line) {
  const path = join(dir, file);
  if (!existsSync(path)) return undefined;
  return readFileSync(path, "utf-8").split(/\r?\n/)[line - 1];
}

/**
 * Check that the recorded ground truth points at the expected text in the
 * checkouts on disk: the vulnerable file at `line` and the fixed file at
 * `fixedLine`. The corpus is useless when the lines point elsewhere, so a
 * mismatch fails the run.
 */
function verifyOnDisk(advisory, derived, checkout) {
  const vulnerableText = fileLine(checkout.vulnerableDir, derived.file, derived.line);
  const insertion = derived.kind === "insertion-point";
  // For an insertion the vulnerable line holds whatever follows the
  // insertion point, so only its existence is checked; the added text is on
  // the fixed side.
  const vulnerableOk = insertion
    ? vulnerableText !== undefined
    : vulnerableText !== undefined &&
      vulnerableText.trim() === derived.lineText.trim();
  if (!vulnerableOk) {
    throw new Error(
      `${advisory}: ${derived.file}:${derived.line} of the vulnerable checkout does not hold ${JSON.stringify(derived.lineText.trim())}`,
    );
  }
  if (derived.alternativeLine !== undefined) {
    const alt = fileLine(checkout.vulnerableDir, derived.file, derived.alternativeLine);
    if (alt === undefined || alt.trim() !== derived.alternativeLineText.trim()) {
      throw new Error(
        `${advisory}: ${derived.file}:${derived.alternativeLine} of the vulnerable checkout does not hold ${JSON.stringify(derived.alternativeLineText.trim())}`,
      );
    }
  }
  const fixedExpected = insertion ? derived.lineText : derived.fixedLineText;
  if (derived.fixedFile && fixedExpected !== undefined) {
    const fixedText = fileLine(checkout.fixedDir, derived.fixedFile, derived.fixedLine);
    if (fixedText === undefined || fixedText.trim() !== fixedExpected.trim()) {
      throw new Error(
        `${advisory}: ${derived.fixedFile}:${derived.fixedLine} of the fixed checkout does not hold ${JSON.stringify(fixedExpected.trim())}`,
      );
    }
  }
}

/**
 * Build the corpus manifest for the whole table. With `runnableOnly`, a row
 * marked `runnable: false` is listed in the manifest (`fetched: false`) but
 * its commits are not fetched. Fails loudly on the first
 * row that cannot be turned into a vulnerable and a fixed checkout with
 * ground truth that points at real lines; the manifest is only written when
 * every row did.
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
    assertAdvisoryId(entry.advisory);
    const rule = ruleById.get(entry.rule);
    if (!rule) {
      throw new Error(`${entry.advisory}: names unknown rule ${entry.rule}`);
    }
    const cwe = Number(entry.cwe);
    if (!rule.cwes.includes(cwe)) {
      throw new Error(`${entry.advisory}: rule ${rule.id} does not report CWE-${cwe}`);
    }
    if (entry.runnable === false && options.runnableOnly) {
      // The row stays in the manifest as documentation, but its checkouts
      // are neither fetched nor verified: nothing runs on them, and the
      // std row alone is hundreds of megabytes. Its ground truth is the
      // override as the table wrote it, unchecked against any tree.
      entries.push({
        advisory: entry.advisory,
        package: entry.package || "",
        categories: entry.categories || [],
        repository: entry.repository,
        fixCommit: entry.fixCommit,
        rule: rule.id,
        cwe,
        runnable: false,
        fetched: false,
        vulnerableDir: `${entry.advisory}/vulnerable`,
        fixedDir: `${entry.advisory}/fixed`,
        derived: entry.groundTruth ? { kind: "override", ...entry.groundTruth } : null,
      });
      continue;
    }
    const checkout = resolveCheckout(entry, root);
    let derived;
    if (entry.groundTruth) {
      const g = entry.groundTruth;
      derived = {
        kind: "override",
        file: g.file,
        fixedFile: g.file,
        line: g.line,
        fixedLine: g.fixedLine,
        lineText: g.lineText,
        fixedLineText: g.fixedLineText,
        alternativeLine: g.alternativeLine,
        alternativeLineText: g.alternativeLineText,
        reason: g.reason,
      };
    } else {
      const diff = runGit(checkout.gitDir, [
        "diff",
        "--no-ext-diff",
        "--no-color",
        "--no-renames",
        "--no-textconv",
        "--diff-algorithm=myers",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--unified=3",
        checkout.vulnerableCommit,
        entry.fixCommit,
        "--",
        ...pathspecsFor(table.lang),
      ]);
      derived = deriveGroundTruth(diff);
    }
    if (!derived) {
      throw new Error(
        `${entry.advisory}: the fix diff carries no ${table.lang} change, so no ground truth can be derived`,
      );
    }
    verifyOnDisk(entry.advisory, derived, checkout);
    // The expectation and the negative control are the SCORABLE sets: they
    // exist only where an analyzer can be held to them. A row marked
    // `runnable: false` keeps its entry, its checkouts and its ground truth
    // (the record is the documentation, and a future analyzer turns the row
    // on by flipping one field), but contributes no expectation, because
    // including one would drag every gate below 1.0 with nothing to run.
    if (entry.runnable !== false) {
      const vulnerableFile = `${entry.advisory}/vulnerable/${derived.file}`;
      expected.push({
        file: vulnerableFile,
        line: derived.line,
        rule: rule.id,
        cwe,
        advisory: entry.advisory,
        package: entry.package || "",
        ...(derived.alternativeLine === undefined
          ? {}
          : { alt_lines: derived.alternativeLine }),
      });
      if (derived.fixedFile) {
        negatives.push({
          file: `${entry.advisory}/fixed/${derived.fixedFile}`,
          line: derived.fixedLine,
          advisory: entry.advisory,
        });
      }
    }
    entries.push({
      advisory: entry.advisory,
      package: entry.package || "",
      categories: entry.categories || [],
      repository: entry.repository,
      fixCommit: entry.fixCommit,
      vulnerableCommit: checkout.vulnerableCommit,
      rule: rule.id,
      cwe,
      runnable: entry.runnable !== false,
      fetched: true,
      vulnerableDir: `${entry.advisory}/vulnerable`,
      fixedDir: `${entry.advisory}/fixed`,
      derived,
    });
  }
  return {
    version: 1,
    arm: "advisory",
    source: table.source || "",
    lang: table.lang,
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
    for (const n of manifest.negatives) {
      const owner = entryByAdvisory.get(n.advisory);
      if (!owner?.rule || !owner?.cwe) {
        failures.push(
          `the negative control for ${n.advisory} has no entry with a rule and a CWE, so the planted false positive would carry none`,
        );
      }
    }
    const planted = manifest.negatives.map((n) => ({
      ruleId: entryByAdvisory.get(n.advisory)?.rule,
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
  let runnableOnly = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--table") tablePath = argv[++i];
    else if (arg === "--root") root = argv[++i];
    else if (arg === "--out") out = argv[++i];
    else if (arg === "--self-check") selfCheckPath = argv[++i];
    else if (arg === "--min-recall") minRecall = Number(argv[++i]);
    else if (arg === "--min-precision") minPrecision = Number(argv[++i]);
    else if (arg === "--runnable-only") runnableOnly = true;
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
      "usage: advisory-corpus.js --table <advisories.json> --root <checkouts dir> [--out corpus.json] [--runnable-only]",
    );
    console.error(
      "       advisory-corpus.js --self-check <corpus.json> [--min-recall r] [--min-precision p]",
    );
    return 2;
  }
  let manifest;
  try {
    const table = loadTable(tablePath);
    manifest = buildCorpus(table, { root, runnableOnly });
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

if (isEntryPoint(import.meta.url)) {
  process.exit(main());
}
