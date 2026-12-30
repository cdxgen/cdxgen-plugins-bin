// Fails when a shipped Go program has no readable build info.
//
// Vulnerability scanners read a Go program's module list and function table
// from the binary. A packer such as UPX hides both, and nobody can then tell
// whether a Go advisory applies. The Go helpers are the directories of
// thirdparty/ with a go.mod, so a new one is checked without being listed here.
//
// Usage: node check-go-build-info.js <plugins-dir>...
// Needs the go command, and no network.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { readBuildInfo } from "./prune-go-sbom.js";

const thirdpartyDir = fileURLToPath(new URL("../thirdparty", import.meta.url));

export function goHelpers() {
  return fs
    .readdirSync(thirdpartyDir)
    .filter((name) => fs.existsSync(path.join(thirdpartyDir, name, "go.mod")));
}

// Returns the number of Go programs under a plugins directory and a message for
// each one that cannot be read.
export function checkPluginsDir(pluginsDir) {
  const errors = [];
  let checked = 0;
  for (const helper of goHelpers()) {
    const helperDir = path.join(pluginsDir, helper);
    if (!fs.existsSync(helperDir)) {
      continue;
    }
    for (const entry of fs.readdirSync(helperDir, { withFileTypes: true })) {
      if (!entry.isFile() || /^\.|\.(sha256|json)$/.test(entry.name)) {
        continue;
      }
      checked += 1;
      const binary = path.join(helperDir, entry.name);
      try {
        const { goVersion, modules } = readBuildInfo(binary);
        if (!goVersion || !modules.length) {
          errors.push(`${binary} lists no Go release or no modules`);
        }
      } catch (err) {
        const reason = err.stderr?.trim() || err.message;
        errors.push(`${binary} has no readable Go build info: ${reason}`);
      }
    }
  }
  if (!checked) {
    // check-plugin-coverage.sh names the missing helpers; this only keeps a
    // wrong path from passing.
    errors.push(`${pluginsDir} holds no Go programs`);
  }
  return { checked, errors };
}

const isDirectExecution =
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  const pluginsDirs = process.argv.slice(2);
  if (!pluginsDirs.length) {
    console.error("Usage: node check-go-build-info.js <plugins-dir>...");
    process.exit(1);
  }
  // Reading build info works with any toolchain, so never download another.
  process.env.GOTOOLCHAIN = "local";
  const results = pluginsDirs.map(checkPluginsDir);
  const errors = results.flatMap((result) => result.errors);
  if (errors.length) {
    for (const error of errors) {
      console.error(`Error: ${error}`);
    }
    console.error(
      "Go programs must ship unpacked, so that scanners can read them.",
    );
    process.exit(1);
  }
  const total = results.reduce((sum, result) => sum + result.checked, 0);
  console.log(`Go build info OK: ${total} programs are readable.`);
}
