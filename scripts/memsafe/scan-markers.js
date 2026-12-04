/**
 * The marker scanner for the memory-safety corpus.
 *
 * Hand-written fixtures carry their ground truth inline with `@expect` and
 * `@nofinding` markers (the grammar is in README.md), and this script turns
 * them into the manifest the scorer consumes. Because the manifest is
 * generated from the markers on every run, a fixture and its expectations
 * cannot drift apart, and neither can the arm's numbers between rounds.
 *
 *   node scan-markers.js --root thirdparty/rusi/fixtures/memsafe-send \
 *     --lang rust --out manifest.json
 *
 * `--lang` is one of rust, go, jvm and picks the file suffixes scanned. The
 * rules registry is read from the directory this script lives in, so every
 * marker's rule id is checked against the same registry the analyzers
 * compile in.
 */

import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { isEntryPoint } from "./entry.js";
import { loadRules } from "./validate.js";

const here = dirname(fileURLToPath(import.meta.url));

const LANG_SUFFIXES = {
  rust: [".rs"],
  go: [".go"],
  jvm: [".kt", ".java", ".kts"],
};

const MARKER_PATTERN = /@(expect|nofinding)\b/;

/**
 * Parse the markers of one line. Returns the expectations and whether the
 * line is a negative control. Unknown or malformed markers are errors: a
 * typo in a marker would otherwise silently lower the arm's ground truth.
 */
export function parseLine(lineText, ruleIds) {
  const commentStart = lineText.indexOf("//");
  if (commentStart === -1) {
    return { expects: [], nofinding: false };
  }
  const comment = lineText.slice(commentStart + 2);
  const markerAt = comment.search(/@(?:expect|nofinding)\b/);
  if (markerAt === -1) {
    return { expects: [], nofinding: false };
  }
  const expects = [];
  let nofinding = false;
  let rest = comment.slice(markerAt);
  while (rest.length) {
    const match = rest.match(MARKER_PATTERN);
    if (!match) break;
    const kind = match[1];
    const after = rest.slice(match.index + match[0].length);
    if (kind === "nofinding") {
      nofinding = true;
      rest = after;
      continue;
    }
    // The attributes run to the next marker or the end of the comment.
    const nextMarker = after.search(/@(?:expect|nofinding)\b/);
    const attributeText = (
      nextMarker === -1 ? after : after.slice(0, nextMarker)
    ).trim();
    const attributes = {};
    for (const pair of attributeText.split(/\s+/).filter(Boolean)) {
      const eq = pair.indexOf("=");
      if (eq === -1) {
        throw new Error(`malformed marker attribute ${JSON.stringify(pair)}; expected key=value`);
      }
      attributes[pair.slice(0, eq)] = pair.slice(eq + 1);
    }
    if (!attributes.rule) {
      throw new Error("@expect is missing rule=<ruleId>");
    }
    if (!ruleIds.has(attributes.rule)) {
      throw new Error(`@expect names unknown rule ${attributes.rule}`);
    }
    if (!attributes.cwe) {
      throw new Error(`@expect ${attributes.rule} is missing cwe=<n>`);
    }
    expects.push(attributes);
    rest = nextMarker === -1 ? "" : after.slice(nextMarker);
  }
  if (nofinding && expects.length) {
    throw new Error("a line cannot carry both @expect and @nofinding");
  }
  return { expects, nofinding };
}

function walkSources(root, suffixes) {
  const out = [];
  const visit = (dir) => {
    let skipDir = false;
    for (const name of ["target", "vendor", "node_modules", ".git", "build"]) {
      if (statSync(join(dir, name), { throwIfNoEntry: false })?.isDirectory()) {
        skipDir = true;
      }
    }
    if (skipDir) return;
    for (const entry of readdirSync(dir, { withFileTypes: true }).sort(
      (a, b) => a.name.localeCompare(b.name),
    )) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        visit(full);
      } else if (suffixes.some((s) => entry.name.endsWith(s))) {
        out.push(full);
      }
    }
  };
  visit(root);
  return out;
}

export function scanRoot(root, lang, rules = loadRules()) {
  const suffixes = LANG_SUFFIXES[lang];
  if (!suffixes) {
    throw new Error(`unknown --lang ${lang}; expected ${Object.keys(LANG_SUFFIXES).join(", ")}`);
  }
  const ruleIds = new Set(rules.rules.map((r) => r.id));
  const ruleById = new Map(rules.rules.map((r) => [r.id, r]));
  const expected = [];
  const negatives = [];
  const files = [];
  for (const file of walkSources(root, suffixes)) {
    const rel = relative(root, file).replaceAll("\\", "/");
    files.push(rel);
    const lines = readFileSync(file, "utf-8").split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      let parsed;
      try {
        parsed = parseLine(lines[i], ruleIds);
      } catch (err) {
        throw new Error(`${rel}:${i + 1}: ${err.message}`);
      }
      for (const attributes of parsed.expects) {
        const rule = ruleById.get(attributes.rule);
        const cwe = Number(attributes.cwe);
        if (!Number.isInteger(cwe)) {
          throw new Error(`${rel}:${i + 1}: cwe must be an integer`);
        }
        if (!rule.cwes.includes(cwe)) {
          throw new Error(
            `${rel}:${i + 1}: rule ${rule.id} does not report CWE-${cwe} (it reports ${rule.cwes.join(", ")})`,
          );
        }
        const expectation = {
          file: rel,
          line: i + 1,
          rule: rule.id,
          cwe,
        };
        if (attributes.confidence) {
          expectation.confidence = attributes.confidence;
        }
        // `cap` adds a capability to the rule's own list, so an arm can say
        // this case needs the pass that makes the rule work here.
        if (attributes.cap) {
          expectation.capability = attributes.cap;
        }
        expected.push(expectation);
      }
      if (parsed.nofinding) {
        negatives.push({ file: rel, line: i + 1 });
      }
    }
  }
  return {
    version: 1,
    lang,
    root: root.replaceAll("\\", "/"),
    rules: rules.rules,
    expected,
    negatives,
    files,
  };
}

export function main(argv = process.argv.slice(2)) {
  let root;
  let lang;
  let out;
  for (let i = 0; i < argv.length; i += 2) {
    if (argv[i] === "--root") root = argv[i + 1];
    else if (argv[i] === "--lang") lang = argv[i + 1];
    else if (argv[i] === "--out") out = argv[i + 1];
  }
  if (!root || !lang) {
    console.error("usage: scan-markers.js --root <dir> --lang rust|go|jvm [--out manifest.json]");
    return 2;
  }
  let manifest;
  try {
    manifest = scanRoot(resolve(root), lang);
  } catch (err) {
    console.error(err.message);
    return 2;
  }
  const text = `${JSON.stringify(manifest, null, 2)}\n`;
  if (out) {
    writeFileSync(out, text);
    console.log(
      `${manifest.expected.length} expectations, ${manifest.negatives.length} negative controls over ${manifest.files.length} files -> ${out}`,
    );
  } else {
    process.stdout.write(text);
  }
  return 0;
}

if (isEntryPoint(import.meta.url)) {
  process.exit(main());
}
