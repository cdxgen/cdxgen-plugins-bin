//! `--offline`, end to end. Every test gets its own cargo home, and a local
//! server stands in for the registry, the rustup download server and the
//! HTTP proxy of everything else, so nothing here reaches the network.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rusi_schema::Report;
use sha2::Digest;

const DEP: &str = "cdxcanary-dep";

/// Records the request line of everything it is asked, and refuses what it has
/// no file for.
struct Recorder {
    url: String,
    files: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Recorder {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind the recorder");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let files: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::default();
        let known = Arc::clone(&files);
        let own_url = url.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut request = String::new();
                if reader.read_line(&mut request).is_ok() && !request.is_empty() {
                    log.lock().unwrap().push(request.trim_end().to_string());
                }
                let mut header = String::new();
                while reader.read_line(&mut header).is_ok_and(|read| read > 2) {
                    header.clear();
                }
                // As the proxy it is asked for a whole URL.
                let path = request.split(' ').nth(1).unwrap_or_default();
                let path = path.strip_prefix(&own_url).unwrap_or(path);
                let file = known.lock().unwrap().get(path).cloned();
                let status = if file.is_some() {
                    "200 OK"
                } else {
                    "404 Not Found"
                };
                let body = file.unwrap_or_default();
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(&[head.as_bytes(), &body].concat());
            }
        });
        Self { url, files, seen }
    }

    fn serve(&self, path: String, content: Vec<u8>) {
        self.files.lock().unwrap().insert(path, content);
    }

    fn requests(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

struct Sandbox {
    root: PathBuf,
    recorder: Recorder,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write(path: &Path, content: &str) {
    fs::create_dir_all(path.parent().expect("parent")).expect("create directory");
    fs::write(path, content).expect("write file");
}

fn write_crate(dir: &Path, name: &str, dependencies: &str, source: &str) {
    let lib = if name == "app" { "main.rs" } else { "lib.rs" };
    write(
        &dir.join("Cargo.toml"),
        &format!(
            "[package]\nname = \"{name}\"\nversion = \"1.0.0\"\nedition = \"2021\"\n\n\
             [dependencies]\n{dependencies}\n[workspace]\n"
        ),
    );
    write(&dir.join("src").join(lib), source);
}

impl Sandbox {
    /// A cargo home whose crates.io is the recorder, so a download shows.
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "rusi-offline-{stamp}-{}",
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let recorder = Recorder::start();
        // Without the user's own configuration, whose hooks and tracing may
        // start programs that write to the repository, and without the
        // maintenance that git itself starts in the background after a commit.
        write(
            &root.join("gitconfig"),
            "[user]\n\tname = t\n\temail = t@corp.invalid\n\
             [gc]\n\tauto = 0\n[maintenance]\n\tauto = false\n",
        );
        write(
            &root.join("cargo-home/config.toml"),
            &format!(
                "[source.crates-io]\nreplace-with = \"recorder\"\n\n\
                 [source.recorder]\nregistry = \"sparse+{}/index/\"\n",
                recorder.url
            ),
        );
        Self { root, recorder }
    }

    /// Puts version 1.0.0 of a crate into the registry.
    fn publish(&self, name: &str, source: &str) {
        let package = self.root.join("published").join(name);
        write_crate(&package, name, "", source);
        let output = self
            .command("cargo")
            .current_dir(&package)
            .args(["package", "--no-verify", "--allow-dirty", "--offline"])
            .arg("--target-dir")
            .arg(package.join("target"))
            .output()
            .expect("cargo package");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let archive = package.join(format!("target/package/{name}-1.0.0.crate"));
        let archive = fs::read(archive).expect("the archive");
        let digest = sha2::Sha256::digest(&archive);
        let checksum: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        let entry = format!(
            "{{\"name\":\"{name}\",\"vers\":\"1.0.0\",\"deps\":[],\"features\":{{}},\
             \"cksum\":\"{checksum}\",\"yanked\":false}}\n"
        );
        let recorder = &self.recorder;
        let config = format!("{{\"dl\":\"{}/dl\"}}", recorder.url);
        recorder.serve("/index/config.json".to_string(), config.into_bytes());
        let index = format!("/index/{}/{}/{name}", &name[..2], &name[2..4]);
        recorder.serve(index, entry.into_bytes());
        recorder.serve(format!("/dl/{name}/1.0.0/download"), archive);
    }

    /// Removes the unpacked sources of a crate, and its archive, from the cargo
    /// home.
    fn forget(&self, name: &str) {
        for (kind, suffix) in [("src", ""), ("cache", ".crate")] {
            let registries = self.root.join("cargo-home/registry").join(kind);
            for registry in fs::read_dir(registries).expect("registries") {
                let path = registry.expect("a registry").path();
                let path = path.join(format!("{name}-1.0.0{suffix}"));
                let removed = if path.is_dir() {
                    fs::remove_dir_all(&path)
                } else {
                    fs::remove_file(&path)
                };
                removed.expect("remove the crate");
            }
        }
    }

    fn app(&self, dependencies: &str) -> PathBuf {
        let app = self.root.join("app");
        write_crate(
            &app,
            "app",
            dependencies,
            "fn main() { println!(\"{}\", cdxcanary_dep::name()); }\n",
        );
        app
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .env("CARGO_HOME", self.root.join("cargo-home"))
            .env("GIT_CONFIG_GLOBAL", self.root.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            // cargo test points these at its own toolchain's binaries.
            .env_remove("CARGO")
            .env_remove("RUSTC")
            .env_remove("CARGO_NET_OFFLINE")
            .env_remove("RUSTUP_AUTO_INSTALL")
            .env("NO_PROXY", "")
            .env("no_proxy", "")
            .env("RUSTUP_DIST_SERVER", &self.recorder.url);
        for key in ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"] {
            command.env(key, &self.recorder.url);
        }
        command
    }

    fn rusi(&self, dir: &Path, args: &[&str]) -> Command {
        let mut command = self.command(env!("CARGO_BIN_EXE_rusi"));
        command.args(["analyze", "--no-cache", "--dir"]);
        command.arg(dir).args(args);
        command
    }
}

fn report(output: Output) -> Report {
    assert!(
        output.status.success(),
        "rusi failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("a report")
}

fn imports_dependency(report: &Report) -> bool {
    report
        .imports
        .iter()
        .any(|import| import.path.contains("cdxcanary_dep"))
        || report
            .usages
            .iter()
            .any(|usage| usage.name.contains("cdxcanary_dep"))
}

const DEP_SOURCE: &str = "pub fn name() -> &'static str { \"cdxcanary\" }\n";

#[test]
fn a_vendored_dependency_is_analysed_offline() {
    let sandbox = Sandbox::new();
    let app = sandbox.app(&format!("{DEP} = \"1\"\n"));
    write_crate(&app.join("vendor").join(DEP), DEP, "", DEP_SOURCE);
    write(
        &app.join("vendor").join(DEP).join(".cargo-checksum.json"),
        "{\"files\":{},\"package\":\"0000000000000000000000000000000000000000000000000000000000000000\"}",
    );
    write(
        &app.join(".cargo/config.toml"),
        "[source.crates-io]\nreplace-with = \"vendored\"\n\n\
         [source.vendored]\ndirectory = \"vendor\"\n",
    );

    let report = report(
        sandbox
            .rusi(&app, &["--offline", "--deps"])
            .output()
            .expect("run rusi"),
    );

    assert_eq!(report.runtime.network_mode, "offline");
    assert!(report.modules.iter().any(|module| module.name == DEP));
    assert!(imports_dependency(&report));
    assert_eq!(sandbox.recorder.requests(), Vec::<String>::new());
}

#[test]
fn a_dependency_in_the_cargo_home_is_analysed_offline() {
    let sandbox = Sandbox::new();
    let repository = sandbox.root.join("dep-repository");
    write_crate(&repository, DEP, "", DEP_SOURCE);
    for args in [
        &["init", "--quiet"][..],
        &["add", "."],
        &["commit", "--quiet", "-m", "one"],
    ] {
        let status = sandbox
            .command("git")
            .current_dir(&repository)
            .args(args)
            .status()
            .expect("git");
        assert!(status.success(), "git {args:?}");
    }
    let url = format!(
        "file:///{}",
        repository
            .display()
            .to_string()
            .replace('\\', "/")
            .trim_start_matches('/')
    );
    let app = sandbox.app(&format!("{DEP} = {{ git = \"{url}\" }}\n"));
    let fetch = sandbox
        .command("cargo")
        .current_dir(&app)
        .arg("fetch")
        .output()
        .expect("cargo fetch");
    assert!(
        fetch.status.success(),
        "{}",
        String::from_utf8_lossy(&fetch.stderr)
    );
    // Only the cargo home has the crate now.
    fs::remove_dir_all(&repository).expect("remove the repository");

    let report = report(
        sandbox
            .rusi(&app, &["--offline"])
            .output()
            .expect("run rusi"),
    );

    assert_eq!(report.runtime.network_mode, "offline");
    assert!(imports_dependency(&report));
    assert_eq!(sandbox.recorder.requests(), Vec::<String>::new());
}

/// The names and the purls of what a function calls.
fn called(report: &Report, caller: &str) -> Vec<(String, String)> {
    let graph = report.call_graph.as_ref().expect("a call graph");
    let node = |id: &str| {
        graph
            .nodes
            .iter()
            .find(|node| node.id == id)
            .expect("a node")
    };
    let mut called: Vec<_> = graph
        .edges
        .iter()
        .filter(|edge| node(&edge.source_id).qualified_name == caller)
        .map(|edge| node(&edge.target_id))
        .map(|target| (target.qualified_name.clone(), target.purl.clone()))
        .collect();
    called.sort();
    called
}

#[test]
fn a_dependency_without_sources_is_named_once() {
    const OFF: &str = "cdxcanary-off";
    let sandbox = Sandbox::new();
    sandbox.publish(
        DEP,
        "pub struct Client;\nimpl Client { pub fn get(&self) {} }\n",
    );
    sandbox.publish(OFF, "pub fn off() {}\n");
    let app = sandbox.root.join("app");
    write_crate(
        &app,
        "app",
        // No target has the second one.
        &format!("{DEP} = \"1\"\n[target.'cfg(any())'.dependencies]\n{OFF} = \"1\"\n"),
        "struct Map;\nimpl Map { fn get(&self) {} }\n\
         fn run(client: &cdxcanary_dep::Client) { client.get(); }\n\
         fn main() { Map.get(); }\n",
    );
    let fetch = sandbox
        .command("cargo")
        .current_dir(&app)
        .arg("fetch")
        .output()
        .expect("fetch");
    assert!(
        fetch.status.success(),
        "{}",
        String::from_utf8_lossy(&fetch.stderr)
    );
    let asked = sandbox.recorder.requests().len();
    let scan = |arguments: &[&str]| {
        let mut command = sandbox.command(env!("CARGO_BIN_EXE_rusi"));
        command.env("RUSI_CACHE_DIR", sandbox.root.join("rusi-cache"));
        command
            .args(["analyze", "--offline", "--callgraph", "static"])
            .args(arguments);
        report(command.arg("--dir").arg(&app).output().expect("run rusi"))
    };
    let missing = |report: &Report| -> Vec<String> {
        let of_sources = report
            .diagnostics
            .iter()
            .filter(|found| found.kind == "missing-source");
        of_sources.map(|found| found.message.clone()).collect()
    };
    let get = format!("pkg:cargo/{DEP}@1.0.0");
    let get = [("cdxcanary_dep::Client::get".to_string(), get)];

    let complete = scan(&[]);
    assert_eq!(called(&complete, "app::run"), get);
    assert_eq!(missing(&complete), Vec::<String>::new());
    assert_eq!(complete.stats.missing_source_count, 0);

    // Cargo refuses to list the packages now, although no target needs it.
    sandbox.forget(OFF);
    let reduced = scan(&["--no-cache"]);
    assert_eq!(called(&reduced, "app::run"), get);
    let [message] = missing(&reduced).try_into().expect("one diagnostic");
    assert!(message.contains(&format!("(1): {OFF}@1.0.0.")), "{message}");
    assert!(message.contains("only those of "), "{message}");
    assert_eq!(reduced.stats.missing_source_count, 1);
    assert_eq!(reduced.options.platforms, "host");

    // The cached list of the packages still has both.
    sandbox.forget(DEP);
    let cached = scan(&[]);
    let [message] = missing(&cached).try_into().expect("one diagnostic");
    assert!(
        message.contains(&format!("(2): {DEP}@1.0.0, {OFF}@1.0.0.")),
        "{message}"
    );
    assert_eq!(cached.stats.missing_source_count, 2);
    // The type may come from yet another crate, and is none of the workspace.
    assert_eq!(
        called(&cached, "app::run"),
        [("get".to_string(), String::new())]
    );
    assert_eq!(sandbox.recorder.requests().len(), asked);
}

#[test]
fn a_missing_crate_is_named_and_not_requested() {
    let sandbox = Sandbox::new();
    let app = sandbox.app(&format!("{DEP} = \"1\"\n"));

    for (args, env) in [
        (&["--offline"][..], None),
        (&[], Some(("CARGO_NET_OFFLINE", "true"))),
    ] {
        let mut command = sandbox.rusi(&app, args);
        if let Some((key, value)) = env {
            command.env(key, value);
        }
        let output = command.output().expect("run rusi");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(3), "{stderr}");
        assert!(
            stderr.contains(&format!("the crate '{DEP}' is needed")),
            "{stderr}"
        );
        assert!(!stderr.contains("HTTP"), "{stderr}");
    }
    write(&app.join(".cargo/config.toml"), "[net]\noffline = true\n");
    let output = sandbox.rusi(&app, &[]).output().expect("run rusi");
    assert!(String::from_utf8_lossy(&output.stderr).contains("offline mode:"));
    assert_eq!(sandbox.recorder.requests(), Vec::<String>::new());

    // The control: without offline mode the same run asks the registry, so
    // the empty recordings above mean something.
    fs::remove_file(app.join(".cargo/config.toml")).expect("remove the config");
    let output = sandbox.rusi(&app, &[]).output().expect("run rusi");
    assert!(!output.status.success());
    let requests = sandbox.recorder.requests();
    assert!(
        requests.iter().any(|r| r.contains("/index/config.json")),
        "{requests:?}"
    );
}

#[test]
fn a_run_without_offline_reports_the_default_mode() {
    let sandbox = Sandbox::new();
    let app = sandbox.root.join("app");
    write_crate(&app, "app", "", "fn main() {}\n");

    let report = report(sandbox.rusi(&app, &[]).output().expect("run rusi"));

    assert_eq!(report.runtime.network_mode, "default");
}

fn rustup_available() -> bool {
    Command::new("rustup")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

#[test]
fn a_missing_toolchain_is_named_and_not_installed() {
    if !rustup_available() {
        eprintln!("skipped: rustup is not installed");
        return;
    }
    let sandbox = Sandbox::new();
    let app = sandbox.root.join("app");
    write_crate(&app, "app", "", "fn main() {}\n");
    write(
        &app.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.50.0\"\n",
    );
    // An empty rustup home: nothing is installed, and nothing this test does
    // can change the real one.
    let rustup_home = sandbox.root.join("rustup-home");
    fs::create_dir_all(&rustup_home).expect("create the rustup home");
    let run = |args: &[&str]| {
        sandbox
            .rusi(&app, args)
            .env("RUSTUP_HOME", &rustup_home)
            .env_remove("RUSTUP_TOOLCHAIN")
            .output()
            .expect("run rusi")
    };

    let output = run(&["--offline"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(3), "{stderr}");
    assert!(stderr.contains("toolchain '1.50.0-"), "{stderr}");
    assert!(stderr.contains("does not install it offline"), "{stderr}");
    assert_eq!(sandbox.recorder.requests(), Vec::<String>::new());

    // The control: rustup installs the toolchain on its own otherwise.
    run(&[]);
    let requests = sandbox.recorder.requests();
    assert!(
        requests.iter().any(|r| r.contains("channel-rust-1.50.0")),
        "{requests:?}"
    );
}

#[test]
fn a_missing_requested_toolchain_is_named() {
    if !rustup_available() {
        eprintln!("skipped: rustup is not installed");
        return;
    }
    let sandbox = Sandbox::new();
    let app = sandbox.root.join("app");
    write_crate(&app, "app", "", "fn main() {}\n");

    let output = sandbox
        .rusi(
            &app,
            &[
                "--offline",
                "--backend",
                "compiler",
                "--toolchain",
                "nightly-2000-01-01",
            ],
        )
        .output()
        .expect("run rusi");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(3), "{stderr}");
    assert!(stderr.contains("toolchain 'nightly-2000-01-01"), "{stderr}");
    assert_eq!(sandbox.recorder.requests(), Vec::<String>::new());
}

/// The compiler backend builds its wrapper with cargo, whose crates must be
/// in the cargo home already.
#[test]
#[ignore = "needs a toolchain with rustc-dev"]
fn the_wrapper_build_names_a_missing_crate_offline() {
    let sandbox = Sandbox::new();
    let app = sandbox.root.join("app");
    write_crate(&app, "app", "", "fn main() {}\n");

    // CI installs the components for this toolchain only.
    let toolchain = std::env::var("RUSI_TEST_TOOLCHAIN").unwrap_or_default();
    let mut args = vec!["--offline", "--backend", "compiler"];
    if !toolchain.is_empty() {
        args.extend(["--toolchain", &toolchain]);
    }
    let report = report(sandbox.rusi(&app, &args).output().expect("run rusi"));

    assert_eq!(report.runtime.network_mode, "offline");
    assert!(
        report.diagnostics.iter().any(|diagnostic| {
            diagnostic.kind == "backend-error"
                && diagnostic.message.contains("offline mode: the crate")
        }),
        "{:?}",
        report.diagnostics
    );
    assert_eq!(sandbox.recorder.requests(), Vec::<String>::new());
}
