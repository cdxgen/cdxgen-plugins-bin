import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { goHelpers } from "./check-go-build-info.js";

const checkScript = fileURLToPath(
  new URL("./check-go-build-info.js", import.meta.url),
);
const packScript = fileURLToPath(
  new URL("./pack-plugin-binary.sh", import.meta.url),
);

// Builds a Go program that links one local module, so nothing is downloaded.
function buildGoProgram(dir, output) {
  const files = {
    "go.mod":
      "module example.com/tool\n\ngo 1.21\n\nrequire example.com/dep v1.0.0\n\nreplace example.com/dep => ./dep\n",
    "main.go":
      'package main\n\nimport "example.com/dep"\n\nfunc main() { println(dep.Name()) }\n',
    "dep/go.mod": "module example.com/dep\n\ngo 1.21\n",
    "dep/dep.go": 'package dep\n\nfunc Name() string { return "dep" }\n',
  };
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), content);
  }
  execFileSync("go", ["build", "-trimpath", "-ldflags", "-s -w", "-o", output], {
    cwd: dir,
    env: {
      ...process.env,
      CGO_ENABLED: "0",
      GOARCH: "amd64",
      GOFLAGS: "",
      GOOS: "linux",
      GOPROXY: "off",
      GOTOOLCHAIN: "local",
      GOWORK: "off",
    },
  });
}

function runCheck(...pluginsDirs) {
  return spawnSync(process.execPath, [checkScript, ...pluginsDirs], {
    encoding: "utf-8",
  });
}

// Removes the marker that build info is found by, as packing does.
function hideBuildInfo(file) {
  const content = fs.readFileSync(file);
  const marker = Buffer.from("\xff Go buildinf:", "latin1");
  let at = content.indexOf(marker);
  assert.notEqual(at, -1);
  for (; at !== -1; at = content.indexOf(marker, at)) {
    content.fill(0, at, at + marker.length);
  }
  fs.writeFileSync(file, content);
}

test("the Go helpers are the ones with a go.mod", () => {
  assert.deepEqual(goHelpers().sort(), ["golem", "trivy", "trustinspector"]);
});

test("Go programs stay unpacked and an unreadable one fails the check", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "go-build-info-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const pluginsDir = path.join(dir, "plugins");
  const program = path.join(pluginsDir, "golem", "golem-linux-amd64");
  const other = path.join(pluginsDir, "rusi", "rusi-linux-amd64");
  fs.mkdirSync(path.dirname(program), { recursive: true });
  fs.mkdirSync(path.dirname(other));
  buildGoProgram(path.join(dir, "src"), program);
  fs.writeFileSync(`${program}.sha256`, "abc\n");
  fs.writeFileSync(path.join(pluginsDir, "golem", "sbom-golem.cdx.json"), "{}");
  fs.writeFileSync(other, "not a Go program");

  // A stand-in upx records the files it is given, then fails the way upx does
  // on a binary it cannot shrink.
  const binDir = path.join(dir, "bin");
  const upxLog = path.join(dir, "upx.log");
  fs.mkdirSync(binDir);
  fs.writeFileSync(
    path.join(binDir, "upx"),
    '#!/usr/bin/env bash\necho "$*" >> "$UPX_LOG"\nexit 2\n',
    { mode: 0o755 },
  );
  execFileSync("bash", [packScript, program, other], {
    env: {
      ...process.env,
      PATH: `${binDir}${path.delimiter}${process.env.PATH}`,
      UPX_LOG: upxLog,
    },
    stdio: "ignore",
  });
  assert.equal(fs.readFileSync(upxLog, "utf-8"), `-9 --lzma ${other}\n`);

  const readable = runCheck(pluginsDir);
  assert.equal(readable.status, 0, readable.stderr);
  assert.match(readable.stdout, /1 programs are readable/);

  hideBuildInfo(program);
  const hidden = runCheck(pluginsDir);
  assert.equal(hidden.status, 1);
  assert.match(hidden.stderr, /golem-linux-amd64 has no readable Go build info/);
  assert.doesNotMatch(hidden.stderr, /sha256|cdx\.json|rusi/);
});

test("a directory without Go programs fails the check", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "go-build-info-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const result = runCheck(dir);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /holds no Go programs/);
});
