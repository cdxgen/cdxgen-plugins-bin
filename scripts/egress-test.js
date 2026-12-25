#!/usr/bin/env node
// Runs each helper on local fixtures under safer-exec with the network
// disabled and fails if one of them tries to use it.
//
// A blocked request is easy to miss: the helper may ignore the failure and
// carry on. So every attempt is recorded, not only refused. On macOS the
// record is safer-exec's audit of the Seatbelt log. On Linux safer-exec only
// removes the network (a new network namespace), so the whole process tree
// runs under strace and the connect and send calls are read from its log.
//
// The two records are not equally good. strace sees every call. The macOS
// kernel drops some violation reports (about one in ten when this was
// written), so each command runs three times there and the reports are
// combined. That makes a miss unlikely, not impossible. safer-exec also
// attributes reports by process ID only, so on a shared Mac a sandboxed
// process that is not ours can be blamed on the helper running at the time.
// Before any helper runs, a deliberate connection and DNS lookup must be
// recorded, otherwise the run proves nothing and fails.
//
// Usage: node scripts/egress-test.js --safer-exec <path to safer-exec cli.js>
//            [--helpers golem,rusi,cdxrs,romi,kosi,trivy,trustinspector,cdxui]
//
// Each helper's binary is taken from <NAME>_BIN, for example GOLEM_BIN, or
// from where its Makefile or cargo puts it. Nothing here needs the network.

import { spawn, spawnSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const repo = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const thirdparty = join(repo, "thirdparty");
const TIMEOUT_MS = 10 * 60 * 1000;
const RUNS = process.platform === "darwin" ? 3 : 1;
const CANARY_HOST = "cdxcanary.corp.invalid";

/**
 * The network attempts in the audit lines safer-exec writes on macOS.
 * Filesystem sockets are how programs talk to local services; of those only
 * mDNSResponder, which resolves names, leads to the network.
 */
export function seatbeltAttempts(auditLines) {
  const attempts = new Set();
  for (const line of auditLines.split("\n")) {
    let entry;
    try {
      entry = JSON.parse(line);
    } catch {
      continue;
    }
    if (entry?.type !== "network-outbound") continue;
    const target = String(entry.target);
    if (!target.startsWith("/") || target.endsWith("/mDNSResponder")) {
      attempts.add(target);
    }
  }
  return [...attempts];
}

/**
 * The network attempts in an `strace -f` log: every connect or send to an
 * IPv4 or IPv6 address, loopback included, and every connection to a local
 * resolver's socket, which a network namespace does not cut off.
 */
export function straceAttempts(log) {
  const attempts = new Set();
  for (const line of log.split("\n")) {
    if (!/\b(connect|sendto|sendmsg|sendmmsg)\(/.test(line)) continue;
    const resolver = line.match(
      /sun_path="([^"]*(?:systemd\/resolve|resolved|mdns|avahi)[^"]*)"/,
    );
    if (resolver) {
      attempts.add(resolver[1]);
      continue;
    }
    if (!/sa_family=AF_INET6?\b/.test(line)) continue;
    const port = line.match(/sin6?_port=htons\((\d+)\)/)?.[1];
    const address =
      line.match(/inet_addr\("([^"]+)"\)/)?.[1] ??
      line.match(/inet_pton\(AF_INET6, "([^"]+)"/)?.[1];
    attempts.add(`${address ?? "?"}:${port ?? "?"}`);
  }
  return [...attempts];
}

function which(program) {
  for (const dir of (process.env.PATH ?? "").split(delimiter)) {
    const candidate = join(dir, program);
    if (existsSync(candidate)) return candidate;
  }
  return undefined;
}

function output(program, args, env = process.env) {
  const run = spawnSync(program, args, { encoding: "utf8", env });
  return run.status === 0 ? run.stdout.trim() : "";
}

function execute(program, args, options) {
  return new Promise((done) => {
    const child = spawn(program, args, {
      ...options,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    const timer = setTimeout(() => child.kill("SIGKILL"), TIMEOUT_MS);
    child.on("error", (error) => {
      clearTimeout(timer);
      done({ code: -1, stdout, stderr: `${stderr}${error.message}` });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      done({ code, stdout, stderr });
    });
  });
}

let saferExec;
let runNumber = 0;

/**
 * Runs a command with the network disabled and returns its exit code, output
 * and the network attempts of its whole process tree. `env` is the command's
 * entire environment.
 */
async function sandboxed(work, command, args, { env, read = [] }) {
  const record = join(work, `strace-${runNumber++}.log`);
  const readable = [repo, work, dirname(realpathSync(command)), ...read]
    .filter((path) => path && existsSync(path))
    .flatMap((path) => ["-r", realpathSync(path)]);
  const sandbox = [
    saferExec,
    "--disable-network",
    "--allow-hidden",
    ...readable,
    "-w",
    realpathSync(work),
    `--allow-envs=${Object.keys(env).join(",")}`,
  ];
  if (process.platform === "darwin") {
    // The audit lines go to stderr; --audit-output-file records nothing for
    // a command run this way.
    sandbox.push("--audit");
  }
  sandbox.push("--", realpathSync(command), ...args);
  let program = process.execPath;
  let programArgs = sandbox;
  if (process.platform === "linux") {
    programArgs = [
      "-f",
      "-qq",
      "-e",
      "trace=connect,sendto,sendmsg,sendmmsg",
      "-o",
      record,
      program,
      ...sandbox,
    ];
    program = "strace";
  }
  const attempts = new Set();
  let first;
  for (let run = 0; run < RUNS; run++) {
    const result = await execute(program, programArgs, { cwd: work, env });
    first ??= result;
    const found =
      process.platform === "darwin"
        ? seatbeltAttempts(result.stderr)
        : straceAttempts(readFileSync(record, "utf8"));
    for (const target of found) attempts.add(target);
  }
  return { ...first, attempts: [...attempts] };
}

function baseEnv(work, extra = {}) {
  const home = join(work, "home");
  mkdirSync(home, { recursive: true });
  return { PATH: process.env.PATH, HOME: home, TMPDIR: work, ...extra };
}

function write(path, content) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content);
}

function check(condition, message, result) {
  if (condition) return;
  const tail = result
    ? `\nexit ${result.code}\n${result.stderr.slice(-4000)}`
    : "";
  throw new Error(`${message}${tail}`);
}

function silent(result, what) {
  check(
    result.attempts.length === 0,
    `${what} tried to use the network: ${result.attempts.join(", ")}`,
    result,
  );
}

/** A local server that answers every request and remembers it. */
async function recorder() {
  const requests = [];
  const server = createServer((request, response) => {
    requests.push(request.url);
    response.end("{}");
  });
  await new Promise((ready) => server.listen(0, "127.0.0.1", ready));
  return {
    port: server.address().port,
    requests,
    close: () => server.close(),
  };
}

/**
 * The negative control. Without it an empty record could mean that nothing
 * was recorded at all.
 */
async function control(work) {
  const server = await recorder();
  try {
    await new Promise((done, fail) => {
      const socket = connect(server.port, "127.0.0.1", () => {
        socket.end("GET /reachable HTTP/1.0\r\n\r\n");
      });
      socket.on("error", fail).on("data", () => {}).on("close", done);
    });
    check(server.requests.length === 1, "the control server does not answer");

    const env = baseEnv(work);
    const read = [dirname(dirname(realpathSync(process.execPath)))];
    const tcp = await sandboxed(
      work,
      process.execPath,
      [
        "-e",
        `require("net").connect(${server.port}, "127.0.0.1")` +
          `.on("connect", function () { this.end("GET /blocked HTTP/1.0\\r\\n\\r\\n") })` +
          `.on("error", () => console.log("refused"))`,
      ],
      { env, read },
    );
    check(
      server.requests.length === 1,
      "the sandbox let a connection through",
      tcp,
    );
    check(
      tcp.stdout.includes("refused"),
      "the control connection did not run in the sandbox",
      tcp,
    );
    check(
      tcp.attempts.some((target) => target.endsWith(`:${server.port}`)),
      "a deliberate connection attempt was not detected",
      tcp,
    );

    const dns = await sandboxed(
      work,
      process.execPath,
      [
        "-e",
        `require("dns").lookup("${CANARY_HOST}", (error) => console.log(error ? "refused" : "resolved"))`,
      ],
      { env, read },
    );
    check(dns.stdout.includes("refused"), "the sandbox resolved a name", dns);
    check(
      dns.attempts.length > 0,
      "a deliberate name lookup was not detected",
      dns,
    );
  } finally {
    server.close();
  }
}

const helpers = {
  async golem(work, binary) {
    const go = which("go");
    check(go, "golem needs a Go toolchain on PATH");
    // The sandbox may have no /proc, where go looks for its own path to find
    // GOROOT.
    const goroot = output(go, ["env", "GOROOT"]);
    const env = baseEnv(work, {
      GOROOT: goroot,
      GOCACHE: join(work, "gocache"),
      GOPATH: join(work, "gopath"),
      GOMODCACHE: join(work, "gomodcache"),
      // No GOPROXY: a golem that did not set offline mode would be seen
      // asking the public proxy.
      GOENV: "off",
    });
    const read = [goroot, dirname(realpathSync(go))];
    const analyze = async (dir) => {
      const result = await sandboxed(
        work,
        binary,
        ["analyze", "--offline", "--dir", dir],
        { env, read },
      );
      check(result.code === 0, `golem failed on ${dir}`, result);
      silent(result, `golem on ${dir}`);
      const report = JSON.parse(result.stdout);
      check(
        report.runtime.networkMode === "offline",
        "golem did not report offline mode",
      );
      check(report.stats.fileCount > 0, `golem read no files in ${dir}`);
      return report;
    };

    const fixture = join(work, "simple");
    cpSync(join(thirdparty, "golem/testdata/simple"), fixture, {
      recursive: true,
    });
    await analyze(fixture);

    const dep = `${CANARY_HOST}/dep`;
    const module = (dir) => {
      write(
        join(dir, "go.mod"),
        `module example.com/app\n\ngo 1.22\n\nrequire ${dep} v1.0.0\n`,
      );
      write(
        join(dir, "main.go"),
        `package main\n\nimport "${dep}"\n\nfunc main() { dep.Run() }\n`,
      );
    };

    const vendored = join(work, "vendored");
    module(vendored);
    write(
      join(vendored, "vendor/modules.txt"),
      `# ${dep} v1.0.0\n## explicit; go 1.22\n${dep}\n`,
    );
    write(
      join(vendored, "vendor", dep, "dep.go"),
      "package dep\n\nfunc Run() {}\n",
    );
    const vendoredReport = await analyze(vendored);
    check(
      !(vendoredReport.diagnostics ?? []).some(
        (d) => d.kind === "missing-module",
      ),
      "golem reported a vendored module as missing",
    );

    const missing = join(work, "missing");
    module(missing);
    // Without these lines the go command stops before it would download.
    const sum = `h1:${"A".repeat(43)}=`;
    write(
      join(missing, "go.sum"),
      `${dep} v1.0.0 ${sum}\n${dep} v1.0.0/go.mod ${sum}\n`,
    );
    const missingReport = await analyze(missing);
    check(
      (missingReport.diagnostics ?? []).some(
        (d) => d.kind === "missing-module" && d.message.includes(dep),
      ),
      "golem did not report the missing module",
    );
  },

  async rusi(work, binary) {
    const cargo = which("cargo");
    check(cargo, "rusi needs cargo on PATH");
    const rustc = output("rustup", ["which", "rustc"]) || which("rustc");
    const toolchain = rustc && dirname(dirname(realpathSync(rustc)));
    const env = baseEnv(work, {
      // The sandbox may have no /proc. rustup's stand-in for cargo needs it, so
      // the toolchain's own cargo comes first, and rustc needs it to find its
      // libraries.
      ...(toolchain && {
        PATH: [join(toolchain, "bin"), process.env.PATH].join(delimiter),
        LD_LIBRARY_PATH: join(toolchain, "lib"),
      }),
      CARGO_HOME: join(work, "cargo-home"),
      RUSI_CACHE_DIR: join(work, "rusi-cache"),
      ...(process.env.RUSTUP_HOME || which("rustup")
        ? {
            RUSTUP_HOME: output("rustup", ["show", "home"]),
            RUSTUP_TOOLCHAIN:
              process.env.RUSTUP_TOOLCHAIN ??
              output("rustup", ["default"]).split(" ")[0],
          }
        : {}),
    });
    const read = [
      env.RUSTUP_HOME,
      dirname(realpathSync(cargo)),
      toolchain,
    ];
    const analyze = (dir) =>
      sandboxed(work, binary, ["analyze", "--offline", "--dir", dir], {
        env,
        read,
      });
    const succeeds = async (dir) => {
      const result = await analyze(dir);
      check(result.code === 0, `rusi failed on ${dir}`, result);
      silent(result, `rusi on ${dir}`);
      const report = JSON.parse(result.stdout);
      check(
        report.runtime.network_mode === "offline",
        "rusi did not report offline mode",
      );
    };

    const fixture = join(work, "basic-app");
    cpSync(join(thirdparty, "rusi/fixtures/basic-app"), fixture, {
      recursive: true,
    });
    await succeeds(fixture);

    const dep = "cdxcanary-dep";
    const crate = (dir) => {
      write(
        join(dir, "Cargo.toml"),
        `[package]\nname = "app"\nversion = "1.0.0"\nedition = "2021"\n\n[dependencies]\n${dep} = "1"\n\n[workspace]\n`,
      );
      write(
        join(dir, "src/main.rs"),
        "fn main() { cdxcanary_dep::run(); }\n",
      );
    };

    const vendored = join(work, "vendored");
    crate(vendored);
    write(
      join(vendored, "vendor", dep, "Cargo.toml"),
      `[package]\nname = "${dep}"\nversion = "1.0.0"\nedition = "2021"\n`,
    );
    write(join(vendored, "vendor", dep, "src/lib.rs"), "pub fn run() {}\n");
    write(
      join(vendored, "vendor", dep, ".cargo-checksum.json"),
      `{"files":{},"package":"${"0".repeat(64)}"}`,
    );
    write(
      join(vendored, ".cargo/config.toml"),
      '[source.crates-io]\nreplace-with = "vendored"\n\n[source.vendored]\ndirectory = "vendor"\n',
    );
    await succeeds(vendored);

    const missing = join(work, "missing");
    crate(missing);
    const result = await analyze(missing);
    silent(result, "rusi on a missing crate");
    check(
      result.code === 3 && result.stderr.includes(`the crate '${dep}'`),
      "rusi did not name the missing crate",
      result,
    );
  },

  async cdxrs(work, binary) {
    // cdxrs does not cache loopback answers, so the cache is filled through
    // a proxy on loopback, under a name that only the proxy answers.
    const server = await recorder();
    const cache = join(work, "cache");
    const request = (name) => {
      const file = join(work, `${name}.json`);
      write(
        file,
        JSON.stringify({
          requests: [{ id: name, url: `http://${CANARY_HOST}/${name}` }],
        }),
      );
      return file;
    };
    const args = (name) => ["fetch", "--cache-dir", cache, "-i", request(name)];
    try {
      const filled = await execute(binary, args("cached"), {
        env: baseEnv(work, {
          HTTP_PROXY: `http://127.0.0.1:${server.port}`,
        }),
      });
      check(
        filled.code === 0 && server.requests.length === 1,
        "cdxrs did not fill its cache",
        filled,
      );
    } finally {
      server.close();
    }
    for (const [name, expected] of [
      ["cached", (r) => r.ok && r.fromCache],
      ["absent", (r) => r.error === "offline-miss"],
    ]) {
      const result = await sandboxed(
        work,
        binary,
        [...args(name), "--offline"],
        { env: baseEnv(work) },
      );
      check(result.code === 0, `cdxrs fetch --offline failed`, result);
      silent(result, "cdxrs fetch --offline");
      check(
        expected(JSON.parse(result.stdout).results[0]),
        `cdxrs gave an unexpected result for the ${name} URL: ${result.stdout}`,
      );
    }
  },

  async kosi(work, binary) {
    const fixture = join(work, "weak-crypto");
    cpSync(join(thirdparty, "kosi/fixtures/weak-crypto"), fixture, {
      recursive: true,
    });
    // KOSI_BIN is the native image or the fat jar. The first two native
    // options are for the image's runtime, not for kosi: the macOS sandbox
    // denies the semaphore its signal handling needs, and its temporary
    // directory does not follow TMPDIR.
    let command = binary;
    let args = ["-XX:-EnableSignalHandling", `-Djava.io.tmpdir=${work}`];
    const read = [];
    if (binary.endsWith(".jar")) {
      const java = process.env.JAVA_HOME
        ? join(process.env.JAVA_HOME, "bin/java")
        : which("java");
      check(java, "the kosi jar needs java on PATH or JAVA_HOME");
      command = realpathSync(java);
      args = [
        `-Djava.io.tmpdir=${work}`,
        "-jar",
        binary,
      ];
      read.push(dirname(binary), dirname(dirname(command)));
    }
    const result = await sandboxed(
      work,
      command,
      [...args, "analyze", "--dir", fixture],
      { env: baseEnv(work), read },
    );
    check(result.code === 0, "kosi failed", result);
    silent(result, "kosi");
    check(
      JSON.parse(result.stdout).declarations.length > 0,
      "kosi read nothing from its weak-crypto fixture",
    );
  },

  async romi(work, binary) {
    // A CPIO archive with one file whose name and content hold addresses.
    const name = "http:cdxcanary.invalid\0";
    const content = "http://cdxcanary.invalid/update";
    const member = (name, size, mode) =>
      `070701${[1, mode, 0, 0, 1, 0, size, 0, 0, 0, 0, name.length, 0]
        .map((value) => value.toString(16).padStart(8, "0"))
        .join("")}${name}`;
    const pad = (text) => text.padEnd(Math.ceil(text.length / 4) * 4, "\0");
    const image = join(work, "image.cpio");
    write(
      image,
      pad(member(name, content.length, 0o100644)) +
        pad(content) +
        pad(member("TRAILER!!!\0", 0, 0)),
    );
    for (const args of [
      ["scan", image],
      ["extract", image, "--dest", join(work, "extracted")],
    ]) {
      const result = await sandboxed(work, binary, args, {
        env: baseEnv(work),
      });
      check(result.code === 0, `romi ${args[0]} failed`, result);
      silent(result, `romi ${args[0]}`);
      check(
        result.stdout.includes("cdxcanary.invalid"),
        `romi ${args[0]} did not list the file`,
        result,
      );
    }
  },

  async trivy(work, binary) {
    const rootfs = join(work, "rootfs");
    write(
      join(rootfs, "etc/os-release"),
      'ID=debian\nVERSION_ID="12"\nNAME="Debian GNU/Linux"\n',
    );
    write(
      join(rootfs, "var/lib/dpkg/status"),
      "Package: cdxcanary-pkg\nStatus: install ok installed\nVersion: 1.0-1\nArchitecture: amd64\nMaintainer: t <t@corp.invalid>\n\n",
    );
    const bom = join(work, "bom.json");
    const result = await sandboxed(
      work,
      binary,
      ["rootfs", "--output", bom, rootfs],
      {
        env: baseEnv(work, { TRIVY_CACHE_DIR: join(work, "trivy-cache") }),
      },
    );
    check(result.code === 0, "trivy-cdxgen failed", result);
    silent(result, "trivy-cdxgen");
    check(
      readFileSync(bom, "utf8").includes("cdxcanary-pkg"),
      "trivy-cdxgen did not list the installed package",
    );
  },

  async trustinspector(work, binary) {
    const testdata = join(thirdparty, "trustinspector/testdata");
    for (const args of [
      ["rootfs", testdata],
      ["certs", join(testdata, "macos-system-keychain.pem")],
    ]) {
      const result = await sandboxed(work, binary, args, {
        env: baseEnv(work),
      });
      check(result.code === 0, `trustinspector ${args[0]} failed`, result);
      silent(result, `trustinspector ${args[0]}`);
      check(result.stdout.length > 0, "trustinspector printed nothing");
    }
  },

  async cdxui(work, binary) {
    const bom = join(work, "bom.json");
    cpSync(join(thirdparty, "cdxui/test/data/juice-shop.vdr.json"), bom);
    // The sandbox has no pseudo terminal, so cdxui loads the BOM and stops
    // when it finds no terminal.
    const env = baseEnv(work, { TERM: "xterm-256color" });
    const result = await sandboxed(work, binary, [bom], { env });
    silent(result, "cdxui");
    check(
      `${result.stdout}${result.stderr}`.includes("Loaded 1 BOM file(s)"),
      "cdxui did not load the BOM",
      result,
    );
  },
};

const DEFAULT_BINARIES = {
  golem: "golem/build/golem",
  rusi: "rusi/target/debug/rusi",
  cdxrs: "cdxrs/target/debug/cdxrs",
  romi: "romi/target/debug/romi",
  kosi: "kosi/modules/kosi-cli/build/dist/kosi-all.jar",
  trivy: "trivy/build/trivy-cdxgen-local",
  trustinspector: "trustinspector/build/trustinspector",
  cdxui: "cdxui/target/debug/cdxui",
};

async function main() {
  const { values } = parseArgs({
    options: {
      "safer-exec": { type: "string" },
      helpers: { type: "string" },
    },
  });
  if (!values["safer-exec"]) {
    throw new Error("--safer-exec <path to safer-exec's cli.js> is required");
  }
  saferExec = realpathSync(values["safer-exec"]);
  const names = values.helpers?.split(",") ?? Object.keys(helpers);
  const unknown = names.filter((name) => !helpers[name]);
  if (unknown.length) throw new Error(`unknown helper: ${unknown.join(", ")}`);

  const root = realpathSync(mkdtempSync(join(tmpdir(), "cdx-egress-")));
  const directory = (name) => {
    const path = join(root, name);
    mkdirSync(path);
    return path;
  };
  const failed = [];
  try {
    await control(directory("control"));
    console.log("ok    control: a connection and a name lookup were detected");
    for (const name of names) {
      const binary = resolve(
        process.env[`${name.toUpperCase()}_BIN`] ??
          join(thirdparty, DEFAULT_BINARIES[name]),
      );
      try {
        check(existsSync(binary), `no binary at ${binary}`);
        await helpers[name](directory(name), realpathSync(binary));
        console.log(`ok    ${name}`);
      } catch (error) {
        failed.push(name);
        console.log(`FAIL  ${name}: ${error.message}`);
      }
    }
  } finally {
    // The Go module cache is written read-only.
    spawnSync("chmod", ["-R", "u+w", root]);
    rmSync(root, { recursive: true, force: true });
  }
  if (failed.length) process.exitCode = 1;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    console.error(`FAIL  ${error.message}`);
    process.exit(1);
  });
}
