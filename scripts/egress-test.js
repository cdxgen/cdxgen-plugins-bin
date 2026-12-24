#!/usr/bin/env node
// Runs each helper on local fixtures under safer-exec with the network
// disabled and fails if one of them tries to use it.
//
// A blocked request is easy to miss: the helper may ignore the failure and
// carry on. So every attempt is recorded, not only refused. safer-exec removes
// the network (a network namespace on Linux, a Seatbelt rule on macOS), and a
// tracer records the connect and send calls of the whole process tree:
//
//   strace        the default on Linux.
//   dtrace        the default on macOS. It needs passwordless sudo and a
//                 system whose integrity protection allows the syscall
//                 provider. A run in which DTrace drops events or fails to
//                 read an address fails.
//   seatbelt-log  macOS without root: safer-exec's audit of the unified log.
//                 Some Macs record no reports at all, and the kernel drops
//                 some (about one in ten when this was written), so each
//                 command runs three times and the reports are combined. A
//                 miss is unlikely, not impossible, and on a shared Mac a
//                 sandboxed process that is not ours can be blamed on the
//                 helper running at the time.
//
// The tracers see programs that ignore proxy variables, name lookups (a UDP
// packet to a DNS server, or a connection to the resolver's socket) and child
// processes. They do not see work that a helper hands to a process it did not
// start, such as a system service reached over XPC or D-Bus. On macOS they
// also miss Network.framework connections that bypass the socket calls, and
// all but the first destination of one sendmsg_x call.
//
// Before any helper runs, small programs make deliberate attempts: one through
// the proxy variables, one direct, one name lookup, and Go, Rust and Java
// programs started as child processes. Each attempt must be recorded,
// otherwise the run proves nothing and fails.
//
// Usage: node scripts/egress-test.js --safer-exec <path to safer-exec cli.js>
//            [--record strace|dtrace|seatbelt-log]
//            [--helpers golem,rusi,cdxrs,kosi,trivy,trustinspector,cdxui]
//
// The controls need go, rustc and a JDK. Each helper's binary is taken from
// <NAME>_BIN, for example GOLEM_BIN, or from where its Makefile or cargo puts
// it. Nothing here needs the network.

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

/**
 * The network attempts in the output of the DTrace program below: one line per
 * call, `inet <address> <port>`, `inet6 <32 hex digits> <port>` or
 * `unix <path>`.
 */
export function dtraceAttempts(log) {
  const attempts = new Set();
  for (const line of log.split("\n")) {
    const [family, address, port] = line.split(" ");
    if (family === "unix") {
      if (address.endsWith("/mDNSResponder")) attempts.add(address);
    } else if (family === "inet") {
      attempts.add(`${address}:${port}`);
    } else if (family === "inet6") {
      const mapped = address.match(/^0{20}ffff(..)(..)(..)(..)$/);
      const text = mapped
        ? `::ffff:${mapped
            .slice(1)
            .map((byte) => Number.parseInt(byte, 16))
            .join(".")}`
        : address.match(/.{4}/g).join(":");
      attempts.add(`${text}:${port}`);
    }
  }
  return [...attempts];
}

/**
 * A DTrace program that prints the destinations of the process `root` and of
 * everything it starts, and ends when `root` does. The offsets are those of
 * the macOS sockaddr, msghdr and sa_endpoints_t structures.
 */
function dtraceProgram(root) {
  const bytes = (from, count) =>
    Array.from({ length: count }, (_, i) => `this->a[${from + i}]`).join(", ");
  // Each clause copies the address again: memory from copyin lasts for one
  // clause only.
  const print = (probes, family, shortest, format) => `
${probes}
/tracked[pid] && this->family == ${family} && this->n >= ${shortest}/
{
  this->a = (uint8_t *)copyin(this->p, this->n);
  ${format};
}`;
  const port = "this->a[2] * 256 + this->a[3]";
  // Prints the destination that `pointer` and `length` give. A call without
  // one, such as send on a connected socket, has a null pointer.
  const call = (probes, pointer, length) => `
${probes}
{
  this->p = (user_addr_t)0;
  this->n = (size_t)0;
  this->family = 0;
}
${probes}
/tracked[pid]/
{
  this->p = ${pointer};
  this->n = ${length};
}
${probes}
/tracked[pid] && this->p && this->n >= 2 && this->n <= 128/
{
  this->family = *(uint8_t *)copyin(this->p + 1, 1);
}
${print(probes, 2, 16, `printf("inet %d.%d.%d.%d %d\\n", ${bytes(4, 4)}, ${port})`)}
${print(probes, 30, 28, `printf("inet6 ${"%02x".repeat(16)} %d\\n", ${bytes(8, 16)}, ${port})`)}
${print(probes, 1, 3, `printf("unix %s\\n", stringof((char *)this->a + 2))`)}`;
  const probes = (...names) =>
    names.map((name) => `syscall::${name}:entry`).join(",\n");
  return [
    `dtrace:::BEGIN { tracked[${root}] = 1; printf("ready\\n"); }`,
    "proc:::create /tracked[pid]/ { tracked[args[0]->pr_pid] = 1; }",
    call(probes("connect", "connect_nocancel"), "arg1", "arg2"),
    call(probes("sendto", "sendto_nocancel"), "arg4", "arg5"),
    call(
      probes("sendmsg", "sendmsg_nocancel", "sendmsg_x"),
      "arg1 ? *(user_addr_t *)copyin(arg1, 8) : 0",
      "arg1 ? *(uint32_t *)copyin(arg1 + 8, 4) : 0",
    ),
    call(
      probes("connectx"),
      "arg1 ? *(user_addr_t *)copyin(arg1 + 24, 8) : 0",
      "arg1 ? *(uint32_t *)copyin(arg1 + 32, 4) : 0",
    ),
    `proc:::exit /pid == ${root}/ { exit(0); }`,
  ].join("\n");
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

/** The exit code and output of a started process, killed after a while. */
function finished(child) {
  return new Promise((done) => {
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

function execute(program, args, options) {
  return finished(
    spawn(program, args, { ...options, stdio: ["ignore", "pipe", "pipe"] }),
  );
}

/**
 * Runs a command under DTrace. A shell waits until the tracer is ready and
 * then becomes the command, so no early call is missed. The tracer ends with
 * the command, so it never needs a signal.
 */
async function underDtrace(program, args, options) {
  const gate = spawn(
    "/bin/sh",
    ["-c", 'read _ && exec "$0" "$@" </dev/null', program, ...args],
    { ...options, stdio: ["pipe", "pipe", "pipe"] },
  );
  const command = finished(gate);
  const tracer = spawn(
    "sudo",
    [
      "-n",
      "/usr/sbin/dtrace",
      "-q",
      "-Z",
      "-x",
      "switchrate=10hz",
      "-x",
      "bufsize=16m",
      "-x",
      "dynvarsize=16m",
      "-n",
      dtraceProgram(gate.pid),
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  const trace = finished(tracer);
  let head = "";
  const ready = await new Promise((done) => {
    tracer.stdout.on("data", (chunk) => {
      head += chunk;
      if (head.includes("ready")) done(true);
    });
    trace.then(() => done(false));
  });
  // Without "go" the shell reads end of file and exits.
  gate.stdin.end(ready ? "go\n" : "");
  const result = await command;
  const { code, stdout, stderr } = await trace;
  check(
    ready && code === 0 && !/\bdrops\b|error on enabled probe/.test(stderr),
    "DTrace did not give a complete record (it needs passwordless sudo and " +
      "the syscall provider)",
    { code, stderr },
  );
  return { ...result, record: stdout };
}

let saferExec;
let recordWith;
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
  if (recordWith === "seatbelt-log") {
    // The audit lines go to stderr; --audit-output-file records nothing for
    // a command run this way.
    sandbox.push("--audit");
  }
  sandbox.push("--", realpathSync(command), ...args);
  const options = { cwd: work, env };
  const runners = {
    strace: async () => {
      const result = await execute(
        "strace",
        [
          "-f",
          "-qq",
          "-e",
          "trace=connect,sendto,sendmsg,sendmmsg",
          "-o",
          record,
          process.execPath,
          ...sandbox,
        ],
        options,
      );
      const found = straceAttempts(readFileSync(record, "utf8"));
      return { result, found };
    },
    dtrace: async () => {
      const result = await underDtrace(process.execPath, sandbox, options);
      return { result, found: dtraceAttempts(result.record) };
    },
    "seatbelt-log": async () => {
      const result = await execute(process.execPath, sandbox, options);
      return { result, found: seatbeltAttempts(result.stderr) };
    },
  };
  const attempts = new Set();
  let first;
  const runs = recordWith === "seatbelt-log" ? 3 : 1;
  for (let run = 0; run < runs; run++) {
    const { result, found } = await runners[recordWith]();
    first ??= result;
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

const GO_PROBE = `package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
)

func main() {
	mode, target := os.Args[1], os.Args[2]
	var err error
	switch mode {
	case "proxy":
		var response *http.Response
		if response, err = http.Get(target); err == nil && response.StatusCode != 200 {
			err = fmt.Errorf("status %d", response.StatusCode)
		}
	case "direct":
		_, err = (&net.Dialer{}).Dial("tcp", target)
	case "dns":
		_, err = net.LookupHost(target)
	}
	if err != nil {
		fmt.Println("refused")
		return
	}
	fmt.Println("reached")
}
`;

const RUST_PROBE = `fn main() {
    let target = std::env::args().nth(1).unwrap();
    match std::net::TcpStream::connect(target) {
        Ok(_) => println!("reached"),
        Err(_) => println!("refused"),
    }
}
`;

const JAVA_PROBE = `public class Probe {
    public static void main(String[] args) {
        try {
            if (args[0].equals("dns")) {
                java.net.InetAddress.getByName(args[1]);
            } else {
                new java.net.Socket(args[1], Integer.parseInt(args[2])).close();
            }
            System.out.println("reached");
        } catch (Exception error) {
            System.out.println("refused");
        }
    }
}
`;

/** The control programs, built outside the sandbox from the sources above. */
function probes(work) {
  const go = which("go");
  const rustc = output("rustup", ["which", "rustc"]) || which("rustc");
  const javaHome =
    process.env.JAVA_HOME ||
    (which("javac") && dirname(dirname(realpathSync(which("javac")))));
  check(go && rustc && javaHome, "the controls need go, rustc and a JDK");
  const build = (program, args) => {
    const run = spawnSync(program, args, {
      cwd: work,
      encoding: "utf8",
      env: { ...process.env, GOTOOLCHAIN: "local" },
    });
    check(run.status === 0, `building a control failed: ${run.stderr}`);
  };
  write(join(work, "probe.go"), GO_PROBE);
  build(go, ["build", "-o", "goprobe", "probe.go"]);
  write(join(work, "probe.rs"), RUST_PROBE);
  build(rustc, ["--edition", "2021", "-o", "rustprobe", "probe.rs"]);
  write(join(work, "Probe.java"), JAVA_PROBE);
  build(join(javaHome, "bin/javac"), ["Probe.java"]);
  return {
    go: join(work, "goprobe"),
    rust: join(work, "rustprobe"),
    java: realpathSync(join(javaHome, "bin/java")),
  };
}

/** The records of a name lookup: DNS itself or a local resolver's socket. */
const isLookup = (target) =>
  target.endsWith(":53") || /resolve|mdns|avahi/i.test(target);

/**
 * The positive controls. Without them an empty record could mean that nothing
 * was recorded at all.
 */
async function control(work) {
  const program = probes(work);
  const server = await recorder();
  const local = `127.0.0.1:${server.port}`;
  const env = baseEnv(work);
  const javaRead = [dirname(dirname(program.java))];
  const javaArgs = (...args) => [
    `-Djava.io.tmpdir=${work}`,
    "-cp",
    work,
    "Probe",
    ...args,
  ];
  // Runs a probe from a parent that ignores how it ends.
  const child = (command, args) => [
    "-e",
    `const run = require("child_process").spawnSync(` +
      `${JSON.stringify(command)}, ${JSON.stringify(args)}, { encoding: "utf8" });` +
      `process.stdout.write(run.stdout || "")`,
  ];
  const node = [dirname(dirname(realpathSync(process.execPath))), ...javaRead];
  // The Seatbelt log gives a port and no address, so ports tell the targets
  // apart.
  const to = (target) => (found) =>
    found.endsWith(target.slice(target.lastIndexOf(":")));
  const controls = [
    {
      name: "a request through the proxy variables",
      command: program.go,
      args: ["proxy", `http://${CANARY_HOST}/proxied`],
      env: { ...env, HTTP_PROXY: `http://${local}` },
      expected: [to(local)],
    },
    {
      name: "a direct connection that ignores them",
      command: program.go,
      args: ["direct", local],
      env: { ...env, HTTP_PROXY: "http://192.0.2.9:9" },
      expected: [to(local)],
    },
    {
      name: "a name lookup",
      command: program.go,
      args: ["dns", CANARY_HOST],
      expected: [isLookup],
    },
    {
      name: "a Go child process",
      command: process.execPath,
      args: child(program.go, ["direct", "192.0.2.1:9001"]),
      expected: [to("192.0.2.1:9001")],
    },
    {
      name: "a Rust child process",
      command: process.execPath,
      args: child(program.rust, ["192.0.2.2:9002"]),
      expected: [to("192.0.2.2:9002")],
    },
    {
      name: "a Java child process",
      command: process.execPath,
      args: child(program.java, javaArgs("direct", "192.0.2.3", "9003")),
      expected: [to("192.0.2.3:9003")],
    },
    {
      name: "a name lookup by a Java child process",
      command: process.execPath,
      args: child(program.java, javaArgs("dns", CANARY_HOST)),
      expected: [isLookup],
    },
  ];
  const blind = [];
  try {
    // The server must answer outside the sandbox, or its silence means nothing.
    const reached = await execute(program.go, ["direct", local], { env });
    check(
      reached.stdout.includes("reached"),
      "the control server does not answer",
      reached,
    );
    for (const { name, command, args, expected, ...options } of controls) {
      const result = await sandboxed(work, command, args, {
        env: options.env ?? env,
        read: node,
      });
      check(
        result.stdout.includes("refused"),
        `the control for ${name} was not refused in the sandbox`,
        result,
      );
      const seen = expected.every((match) => result.attempts.some(match));
      console.log(
        `${seen ? "ok   " : "BLIND"} control: ${name}: ` +
          (result.attempts.join(", ") || "nothing recorded"),
      );
      if (!seen) blind.push(name);
    }
    check(server.requests.length === 0, "the sandbox let a request through");
    check(
      blind.length === 0,
      `${recordWith} is blind to ${blind.join(", ")}, so the helpers were not tested`,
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
  kosi: "kosi/modules/kosi-cli/build/dist/kosi-all.jar",
  trivy: "trivy/build/trivy-cdxgen-local",
  trustinspector: "trustinspector/build/trustinspector",
  cdxui: "cdxui/target/debug/cdxui",
};

async function main() {
  const { values } = parseArgs({
    options: {
      "safer-exec": { type: "string" },
      record: { type: "string" },
      helpers: { type: "string" },
    },
  });
  if (!values["safer-exec"]) {
    throw new Error("--safer-exec <path to safer-exec's cli.js> is required");
  }
  saferExec = realpathSync(values["safer-exec"]);
  const methods =
    process.platform === "darwin" ? ["dtrace", "seatbelt-log"] : ["strace"];
  recordWith = values.record ?? methods[0];
  if (!methods.includes(recordWith)) {
    throw new Error(`--record must be one of: ${methods.join(", ")}`);
  }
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
