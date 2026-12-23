//! The fetch batch's `policy` object and the extra certificate authority.
//!
//! Servers here are local. Requests for `*.corp.invalid` and for made-up
//! public hosts reach them because they are the HTTP proxy of the run, so no
//! name is ever resolved. Every "not sent" assertion has a control: the same
//! batch without a policy does reach the server.

// The shared helpers serve both suites; this one uses a few of them.
#[allow(dead_code)]
mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use common::{FetchRun, request, run_fetch_env, walk};
use serde_json::{Value, json};
use tempfile::TempDir;

const CANARY: &str = "cdxcanary";

// ------------------------------------------------------------------ servers

/// One request as the server saw it: its target and its headers, lowercased.
#[derive(Debug, Clone)]
struct Seen {
    target: String,
    headers: String,
}

/// Status line and extra headers, and a body.
type Reply = (String, String);

fn ok() -> Reply {
    (
        "200 OK\r\nContent-Type: application/json".to_string(),
        r#"{"v":1}"#.to_string(),
    )
}

fn redirect(to: &str) -> Reply {
    (format!("302 Found\r\nLocation: {to}"), String::new())
}

struct Server {
    address: std::net::SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Server {
    fn start(reply: impl Fn(&str) -> Reply + Send + Sync + 'static) -> Self {
        Self::serve(reply, None)
    }

    fn serve(
        reply: impl Fn(&str) -> Reply + Send + Sync + 'static,
        tls: Option<Arc<rustls::ServerConfig>>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = Arc::clone(&seen);
        let reply = Arc::new(reply);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let record = Arc::clone(&record);
                let reply = Arc::clone(&reply);
                let tls = tls.clone();
                std::thread::spawn(move || match tls {
                    Some(config) => {
                        let session = rustls::ServerConnection::new(config).expect("session");
                        answer(rustls::StreamOwned::new(session, stream), &record, &*reply);
                    }
                    None => answer::<TcpStream>(stream, &record, &*reply),
                });
            }
        });
        Self { address, seen }
    }

    fn url(&self) -> String {
        format!("http://{}", self.address)
    }

    fn targets(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|s| s.target.clone())
            .collect()
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn clear(&self) {
        self.seen.lock().unwrap().clear();
    }
}

fn answer<S: Read + Write>(stream: S, seen: &Mutex<Vec<Seen>>, reply: &dyn Fn(&str) -> Reply) {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let mut headers = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        headers.push_str(&line.to_ascii_lowercase());
    }
    let target = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or_default()
        .to_string();
    seen.lock().unwrap().push(Seen {
        target: target.clone(),
        headers,
    });
    let (head, body) = reply(&target);
    let stream = reader.get_mut();
    let _ = write!(
        stream,
        "HTTP/1.1 {head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.flush();
}

// ------------------------------------------------------------------ helpers

fn token(text: &str, anchored: bool) -> Value {
    json!({ "text": text, "anchored": anchored })
}

fn policy() -> Value {
    json!({
        "trustedHosts": ["npm.corp.invalid"],
        "internalTokens": [token("@cdxcanary/", true)],
    })
}

fn envelope(urls: &[&str], policy: Option<&Value>) -> String {
    let requests: Vec<Value> = urls.iter().map(|url| request(url, url)).collect();
    let mut batch = json!({ "requests": requests });
    if let Some(policy) = policy {
        batch["policy"] = policy.clone();
    }
    batch.to_string()
}

/// Fetch through `proxy`, with a cache when `cache` names a directory.
fn fetch(proxy: &Server, batch: &str, cache: Option<&Path>, args: &[&str]) -> FetchRun {
    let proxy = proxy.url();
    let dir = cache.map(|c| c.to_string_lossy().into_owned());
    let mut env = vec![("HTTP_PROXY", proxy.as_str())];
    let mut all = args.to_vec();
    match &dir {
        Some(dir) => env.push(("CDXGEN_CACHE_DIR", dir.as_str())),
        None => all.push("--no-cache"),
    }
    run_fetch_env(batch, &all, &env)
}

fn assert_refused(run: &FetchRun, url: &str) {
    let result = run.result(url);
    assert_eq!(result["ok"], false, "{result}");
    assert_eq!(result["status"], "refused-internal", "{result}");
    assert_eq!(result["error"], "refused-internal", "{result}");
    assert!(result.get("body").is_none(), "{result}");
    assert!(result.get("refused").is_none(), "{result}");
}

fn assert_fetched(run: &FetchRun, url: &str) {
    let result = run.result(url);
    assert_eq!(result["ok"], true, "{result} {}", run.stderr);
    assert_eq!(result["status"], 200);
}

/// stderr never holds a name, a path or a full URL.
fn assert_quiet(run: &FetchRun) {
    let stderr = run.stderr.to_ascii_lowercase();
    assert!(!stderr.contains(CANARY), "{stderr}");
    assert!(!stderr.contains("://"), "{stderr}");
}

// ------------------------------------------------------------------ refusal

#[test]
fn an_internal_name_is_not_sent_to_an_untrusted_host() {
    let proxy = Server::start(|_| ok());
    let public = "http://registry.public.invalid/@cdxcanary%2Fbilling";
    let trusted = "http://npm.corp.invalid/@cdxcanary%2Fbilling";
    let other = "http://registry.public.invalid/left-pad";
    let urls = [public, trusted, other];

    let control = fetch(&proxy, &envelope(&urls, None), None, &[]).expect_success();
    assert_fetched(&control, public);
    assert!(proxy.targets().contains(&public.to_string()));
    proxy.clear();

    let run = fetch(&proxy, &envelope(&urls, Some(&policy())), None, &[]).expect_success();
    assert_refused(&run, public);
    assert_fetched(&run, trusted);
    assert_fetched(&run, other);
    let mut targets = proxy.targets();
    targets.sort();
    assert_eq!(targets, [trusted, other]);

    let stats = run.stats();
    assert_eq!(stats["refusedInternal"], 1);
    assert_eq!(stats["ok"], 2);
    assert_eq!(stats["failures"], 1);
    assert_eq!(
        stats["hosts"]["registry.public.invalid"]["refusedInternal"],
        1
    );
    assert!(
        stats["hosts"]["npm.corp.invalid"]
            .get("refusedInternal")
            .is_none()
    );
    assert!(
        run.stderr.contains("\"refusedInternal\":1"),
        "{}",
        run.stderr
    );
    assert_quiet(&run);
}

#[test]
fn coalesced_requests_are_each_answered_and_counted() {
    let proxy = Server::start(|_| ok());
    let url = "http://registry.public.invalid/@cdxcanary/a";
    let batch = json!({
        "requests": [request("one", url), request("two", url)],
        "policy": policy(),
    });
    let run = fetch(&proxy, &batch.to_string(), None, &[]).expect_success();
    assert_refused(&run, "one");
    assert_refused(&run, "two");
    assert_eq!(run.stats()["refusedInternal"], 2);
    assert!(proxy.targets().is_empty());
}

#[test]
fn anchoring_and_host_limits_apply() {
    let proxy = Server::start(|_| ok());
    // A public package that only contains the text.
    let contains = "http://pypi.public.invalid/pypi/not-cdxcanary-lib/json";
    let starts = "http://pypi.public.invalid/pypi/cdxcanary-lib/json";
    let anywhere = "http://pypi.public.invalid/pypi/my-cdxmid-lib/json";
    let limited = "http://npm.public.invalid/cdxhost";
    let elsewhere = "http://pypi.public.invalid/cdxhost";
    let policy = json!({ "internalTokens": [
        token("cdxcanary-", true),
        token("cdxmid", false),
        { "text": "cdxhost", "anchored": true, "hosts": ["NPM.public.invalid."] },
    ]});
    let urls = [contains, starts, anywhere, limited, elsewhere];

    fetch(&proxy, &envelope(&urls, None), None, &[]).expect_success();
    assert_eq!(proxy.targets().len(), urls.len());
    proxy.clear();

    let run = fetch(&proxy, &envelope(&urls, Some(&policy)), None, &[]).expect_success();
    assert_fetched(&run, contains);
    assert_fetched(&run, elsewhere);
    for url in [starts, anywhere, limited] {
        assert_refused(&run, url);
    }
    let mut targets = proxy.targets();
    targets.sort();
    assert_eq!(targets, [elsewhere, contains]);
}

#[test]
fn every_encoding_of_a_name_is_refused() {
    let proxy = Server::start(|_| ok());
    let urls = [
        "http://p.invalid/%40cdxcanary%2fa",
        "http://p.invalid/%40CDXCanary/a",
        "http://p.invalid//@cdxcanary//a",
        "http://p.invalid/x/%2e%2e/@cdxcanary/a",
        "http://p.invalid/!cdxcanary@!cdx/%21cdxcanary",
        "http://p.invalid/%zz/%ff/%40cdxcanary/a",
        "http://p.invalid/s?q=%40cdxcanary%2Fa",
        "http://p.invalid/s?x=1&q=@cdxcanary/a+b",
    ];
    let policy = json!({ "internalTokens": [
        token("@cdxcanary/", true),
        token("cdxcanary@", true),
    ]});

    let control = fetch(&proxy, &envelope(&urls, None), None, &[]).expect_success();
    assert_eq!(control.stats()["ok"], urls.len(), "{}", control.stdout);
    proxy.clear();

    let run = fetch(&proxy, &envelope(&urls, Some(&policy)), None, &[]).expect_success();
    for url in urls {
        assert_refused(&run, url);
    }
    assert!(proxy.targets().is_empty(), "{:?}", proxy.targets());
    assert_quiet(&run);
}

#[test]
fn user_info_does_not_pass_for_the_host() {
    let proxy = Server::start(|_| ok());
    let url = "http://npm.corp.invalid@registry.public.invalid/@cdxcanary/a";

    let control = fetch(&proxy, &envelope(&[url], None), None, &[]).expect_success();
    assert_fetched(&control, url);
    assert_eq!(
        proxy.targets(),
        ["http://registry.public.invalid/@cdxcanary/a"]
    );
    proxy.clear();

    let run = fetch(&proxy, &envelope(&[url], Some(&policy())), None, &[]).expect_success();
    assert_refused(&run, url);
    assert!(proxy.targets().is_empty());
}

#[test]
fn a_url_that_cannot_be_parsed_is_refused_under_a_policy() {
    let proxy = Server::start(|_| ok());
    let url = "http://[cdxcanary/@cdxcanary/a";

    let control = fetch(&proxy, &envelope(&[url], None), None, &[]).expect_success();
    assert_eq!(control.result(url)["error"], "unparseable url");

    let run = fetch(&proxy, &envelope(&[url], Some(&policy())), None, &[]).expect_success();
    assert_refused(&run, url);
    assert_eq!(run.stats()["hosts"]["?"]["refusedInternal"], 1);
    assert_quiet(&run);
}

#[test]
fn a_trusted_url_is_not_printed_by_a_warning_under_a_policy() {
    let proxy = Server::start(|_| ok());
    let url = "http://npm.corp.invalid/@cdxcanary/a";
    let small = ["--max-body-bytes", "1"];

    let control = fetch(&proxy, &envelope(&[url], None), None, &small).expect_success();
    assert!(control.stderr.contains(CANARY), "{}", control.stderr);

    let run = fetch(&proxy, &envelope(&[url], Some(&policy())), None, &small).expect_success();
    assert_eq!(run.result(url)["refused"], true);
    assert!(
        run.stderr.contains("http://npm.corp.invalid"),
        "{}",
        run.stderr
    );
    assert!(!run.stderr.contains(CANARY), "{}", run.stderr);
}

#[test]
fn a_broken_policy_stops_the_run_without_echoing_it() {
    let proxy = Server::start(|_| ok());
    let url = "http://p.invalid/a";
    let requests = json!([request("a", url)]);
    for batch in [
        json!({ "requests": requests, "policy": "cdxcanary" }),
        json!({ "requests": requests, "policy": { "internalTokens": ["cdxcanary"] } }),
        json!({ "requests": requests, "policy": { "internalTokens": [token("", true)] } }),
        json!({ "requests": [], "policy": { "cdxcanary": 1 } }),
        json!({ "requests": ["http://p.invalid/cdxcanary"] }),
    ] {
        let run = fetch(&proxy, &batch.to_string(), None, &[]);
        assert_eq!(run.status, 1, "{}", run.stderr);
        assert!(run.stdout.is_empty(), "{}", run.stdout);
        assert_quiet(&run);
    }
    assert!(proxy.targets().is_empty());
}

// ---------------------------------------------------------------- no policy

#[test]
fn without_a_policy_the_envelope_is_unchanged() {
    let proxy = Server::start(|_| ok());
    let url = "http://registry.public.invalid/@cdxcanary/a";
    for batch in [envelope(&[url], None), envelope(&[url], Some(&Value::Null))] {
        let run = fetch(&proxy, &batch, None, &[]).expect_success();
        let mut out = run.json();
        out["stats"]["elapsedMs"] = json!(0);
        assert_eq!(
            out,
            json!({
                "schemaVersion": 1,
                "results": [{
                    "id": url,
                    "ok": true,
                    "status": 200,
                    "body": { "v": 1 },
                    "fromCache": false,
                    "revalidated": false,
                }],
                "stats": {
                    "requests": 1, "unique": 1, "ok": 1, "failures": 0,
                    "cacheHits": 0, "revalidated": 0, "offlineMisses": 0,
                    "elapsedMs": 0, "peakConcurrency": 1,
                    "hosts": { "registry.public.invalid": {
                        "requests": 1, "failures": 0, "cacheHits": 0, "rateLimited": 0,
                    }},
                },
            })
        );
        assert!(!run.stderr.contains("refusedInternal"), "{}", run.stderr);
    }
}

// -------------------------------------------------------------------- cache

/// Set every cache file's modification time to the epoch. A read of a fresh
/// entry moves it, so an unmoved time shows the entry was not read.
fn age(files: &[std::path::PathBuf]) {
    for file in files {
        std::fs::File::options()
            .write(true)
            .open(file)
            .and_then(|f| f.set_modified(std::time::UNIX_EPOCH))
            .expect("set mtime");
    }
}

fn modified(file: &Path) -> std::time::SystemTime {
    std::fs::metadata(file)
        .and_then(|m| m.modified())
        .expect("mtime")
}

#[test]
fn a_refused_request_neither_reads_nor_writes_the_cache() {
    let proxy = Server::start(|_| ok());
    let url = "http://registry.public.invalid/@cdxcanary/a";
    let dir = TempDir::new().unwrap();
    let cache = Some(dir.path());
    let ttl = ["--cache-ttl", "0"];

    // Nothing is written by a refused request.
    let run = fetch(&proxy, &envelope(&[url], Some(&policy())), cache, &ttl).expect_success();
    assert_refused(&run, url);
    assert!(walk(dir.path()).is_empty());

    // Fill the cache without a policy.
    fetch(&proxy, &envelope(&[url], None), cache, &ttl).expect_success();
    let files = walk(dir.path());
    assert_eq!(files.len(), 1);
    proxy.clear();

    for offline in [false, true] {
        let mut args = ttl.to_vec();
        if offline {
            args.push("--offline");
        }
        age(&files);
        let run = fetch(&proxy, &envelope(&[url], Some(&policy())), cache, &args).expect_success();
        assert_refused(&run, url);
        assert_eq!(run.result(url)["fromCache"], false);
        assert_eq!(run.stats()["cacheHits"], 0);
        assert_eq!(modified(&files[0]), std::time::UNIX_EPOCH);

        // The control: the same run without a policy reads the entry.
        let control = fetch(&proxy, &envelope(&[url], None), cache, &args).expect_success();
        assert_eq!(control.result(url)["fromCache"], true);
        assert_ne!(modified(&files[0]), std::time::UNIX_EPOCH);
    }
    assert!(proxy.targets().is_empty());
}

/// Mark the single cache entry as fetched at the epoch, so the next run
/// revalidates it.
fn expire(dir: &Path) -> String {
    let file = walk(dir).pop().expect("one entry");
    let mut entry: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    entry["fetched_at"] = json!(0);
    let text = entry.to_string();
    std::fs::write(&file, &text).unwrap();
    text
}

#[test]
fn a_refused_request_is_not_revalidated() {
    let proxy = Server::start(|_| {
        let (head, body) = ok();
        (format!("{head}\r\nETag: \"e1\""), body)
    });
    let url = "http://registry.public.invalid/@cdxcanary/a";
    let dir = TempDir::new().unwrap();
    let cache = Some(dir.path());
    fetch(&proxy, &envelope(&[url], None), cache, &[]).expect_success();

    expire(dir.path());
    proxy.clear();
    fetch(&proxy, &envelope(&[url], None), cache, &[]).expect_success();
    assert!(proxy.seen()[0].headers.contains("if-none-match"));

    let before = expire(dir.path());
    proxy.clear();
    let run = fetch(&proxy, &envelope(&[url], Some(&policy())), cache, &[]).expect_success();
    assert_refused(&run, url);
    assert!(proxy.targets().is_empty());
    let file = walk(dir.path()).pop().unwrap();
    assert_eq!(std::fs::read_to_string(file).unwrap(), before);
}

// ---------------------------------------------------------------- redirects

const START: &str = "http://npm.corp.invalid/start";
const LEAK: &str = "http://registry.public.invalid/@cdxcanary/a";

#[test]
fn a_redirect_to_a_refused_url_is_not_followed() {
    let proxy = Server::start(|target| match target {
        START => redirect("http://mirror.public.invalid/hop"),
        "http://mirror.public.invalid/hop" => redirect(LEAK),
        _ => ok(),
    });
    let dir = TempDir::new().unwrap();
    let cache = Some(dir.path());

    let run = fetch(&proxy, &envelope(&[START], Some(&policy())), cache, &[]).expect_success();
    assert_refused(&run, START);
    assert_eq!(proxy.targets(), [START, "http://mirror.public.invalid/hop"]);
    assert!(walk(dir.path()).is_empty());
    let stats = run.stats();
    assert_eq!(stats["refusedInternal"], 1);
    assert_eq!(
        stats["hosts"]["registry.public.invalid"]["refusedInternal"],
        1
    );
    assert_eq!(stats["hosts"]["npm.corp.invalid"]["failures"], 1);
    assert_quiet(&run);

    proxy.clear();
    let control = fetch(&proxy, &envelope(&[START], None), None, &[]).expect_success();
    assert_fetched(&control, START);
    assert_eq!(proxy.targets().last().map(String::as_str), Some(LEAK));
}

#[test]
fn a_refused_redirect_does_not_fall_back_to_a_stale_entry() {
    let moved = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = Arc::clone(&moved);
    let proxy = Server::start(move |target| {
        if target == START && flag.load(std::sync::atomic::Ordering::SeqCst) {
            redirect(LEAK)
        } else {
            let (head, body) = ok();
            (format!("{head}\r\nETag: \"e1\""), body)
        }
    });
    let dir = TempDir::new().unwrap();
    let cache = Some(dir.path());
    fetch(&proxy, &envelope(&[START], Some(&policy())), cache, &[]).expect_success();
    let before = expire(dir.path());
    moved.store(true, std::sync::atomic::Ordering::SeqCst);
    proxy.clear();

    let run = fetch(&proxy, &envelope(&[START], Some(&policy())), cache, &[]).expect_success();
    assert_refused(&run, START);
    assert_eq!(proxy.targets(), [START]);
    let file = walk(dir.path()).pop().unwrap();
    assert_eq!(std::fs::read_to_string(file).unwrap(), before);
}

#[test]
fn a_redirect_to_a_trusted_host_is_followed() {
    let to = "http://npm.corp.invalid/@cdxcanary/a";
    let proxy = Server::start(move |target| match target {
        "http://registry.public.invalid/start" => redirect(to),
        _ => ok(),
    });
    let url = "http://registry.public.invalid/start";
    let run = fetch(&proxy, &envelope(&[url], Some(&policy())), None, &[]).expect_success();
    assert_fetched(&run, url);
    assert_eq!(proxy.targets(), [url, to]);
}

#[test]
fn a_redirect_does_not_carry_the_previous_url_in_referer() {
    let from = "http://npm.corp.invalid/@cdxcanary/a";
    let proxy = Server::start(move |target| {
        if target == from {
            redirect("http://cdn.public.invalid/blob")
        } else {
            ok()
        }
    });

    fetch(&proxy, &envelope(&[from], None), None, &[]).expect_success();
    assert!(proxy.seen()[1].headers.contains(CANARY), "control");
    proxy.clear();

    let run = fetch(&proxy, &envelope(&[from], Some(&policy())), None, &[]).expect_success();
    assert_fetched(&run, from);
    let cdn = &proxy.seen()[1];
    assert_eq!(cdn.target, "http://cdn.public.invalid/blob");
    assert!(!cdn.headers.contains(CANARY), "{}", cdn.headers);
    assert!(!cdn.headers.contains("referer"), "{}", cdn.headers);
}

#[test]
fn the_redirect_limit_is_the_same_under_a_policy() {
    let proxy = Server::start(|_| redirect("http://p.invalid/loop"));
    let url = "http://p.invalid/loop";
    for policy in [None, Some(policy())] {
        proxy.clear();
        let run = fetch(&proxy, &envelope(&[url], policy.as_ref()), None, &[]).expect_success();
        assert_eq!(run.result(url)["error"], "transport error: redirect error");
        assert_eq!(proxy.targets().len(), 6);
    }
}

// ------------------------------------------------------------ protocol

#[test]
fn schema_version_lists_the_policy_capability() {
    let output = Command::new(env!("CARGO_BIN_EXE_cdxrs"))
        .arg("schema-version")
        .output()
        .expect("cdxrs runs");
    let json: Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert!(
        json["capabilities"]
            .as_array()
            .is_some_and(|c| c.iter().any(|c| c == "fetch-internal-policy")),
        "{json}"
    );
}

#[test]
fn the_envelopes_match_the_published_schema() {
    let schema: Value =
        serde_json::from_str(include_str!("../schemas/fetch/batch.schema.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).expect("schema compiles");
    let proxy = Server::start(|_| ok());
    let urls = [LEAK, "http://p.invalid/ok"];
    let full = json!({
        "trustedHosts": ["npm.corp.invalid:8443"],
        "internalTokens": [
            { "text": "@cdxcanary/", "anchored": true, "hosts": ["registry.public.invalid"] },
        ],
    });
    let batch = envelope(&urls, Some(&full));
    assert!(validator.is_valid(&serde_json::from_str(&batch).unwrap()));
    let run = fetch(&proxy, &batch, None, &[]).expect_success();
    assert_refused(&run, LEAK);
    assert!(validator.is_valid(&run.json()), "{}", run.stdout);

    let empty_text = envelope(&urls, Some(&json!({ "internalTokens": [token("", true)] })));
    assert!(!validator.is_valid(&serde_json::from_str(&empty_text).unwrap()));
}

// ------------------------------------------------------------ extra CA

/// A certificate authority and a server certificate for 127.0.0.1 that it
/// signed, made with the `openssl` command so that no expiring key pair is
/// checked in.
struct Pki {
    dir: TempDir,
}

impl Pki {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
        write(
            "ca.cnf",
            "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=cdxrs test CA\n\
             [ext]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n\
             subjectKeyIdentifier=hash\n",
        );
        write(
            "leaf.cnf",
            "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=127.0.0.1\n",
        );
        write(
            "leaf.ext",
            "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n\
             extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n\
             authorityKeyIdentifier=keyid\n",
        );
        let openssl = |args: &str| {
            let output = Command::new("openssl")
                .args(args.split(' '))
                .current_dir(dir.path())
                .output()
                .expect("the openssl command is needed for the TLS tests");
            assert!(
                output.status.success(),
                "openssl {args}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        openssl(
            "req -x509 -newkey rsa:2048 -nodes -sha256 -days 30 -config ca.cnf \
             -keyout ca.key -out ca.pem",
        );
        openssl(
            "req -new -newkey rsa:2048 -nodes -sha256 -config leaf.cnf \
             -keyout leaf.key -out leaf.csr",
        );
        openssl(
            "x509 -req -sha256 -days 30 -in leaf.csr -CA ca.pem -CAkey ca.key -set_serial 2 \
             -extfile leaf.ext -out leaf.pem",
        );
        Self { dir }
    }

    fn ca(&self) -> String {
        self.dir
            .path()
            .join("ca.pem")
            .to_string_lossy()
            .into_owned()
    }

    fn server(&self) -> Server {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};

        let cert = CertificateDer::from_pem_file(self.dir.path().join("leaf.pem")).unwrap();
        let key = PrivateKeyDer::from_pem_file(self.dir.path().join("leaf.key")).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        Server::serve(|_| ok(), Some(Arc::new(config)))
    }
}

fn https_fetch(url: &str, policy: Option<&Value>, env: &[(&str, &str)]) -> FetchRun {
    run_fetch_env(
        &envelope(&[url], policy),
        &["--no-cache", "--request-deadline", "1"],
        env,
    )
}

#[test]
fn an_extra_certificate_authority_is_trusted() {
    let pki = Pki::new();
    let server = pki.server();
    let url = format!("https://{}/pkg", server.address);

    let without = https_fetch(&url, None, &[]).expect_success();
    assert_eq!(without.result(&url)["ok"], false, "{}", without.stdout);
    assert!(server.targets().is_empty());

    let ca = pki.ca();
    let with = https_fetch(&url, None, &[("CDXRS_EXTRA_CA_FILE", &ca)]).expect_success();
    assert_fetched(&with, &url);
    assert_eq!(server.targets(), ["/pkg"]);

    // An unrelated authority does not vouch for the server.
    let other = Pki::new();
    let env = [("CDXRS_EXTRA_CA_FILE", &*other.ca())];
    let wrong = https_fetch(&url, None, &env).expect_success();
    assert_eq!(wrong.result(&url)["ok"], false);
}

#[test]
fn the_policy_applies_over_tls() {
    let pki = Pki::new();
    let server = pki.server();
    let ca = pki.ca();
    let env = [("CDXRS_EXTRA_CA_FILE", ca.as_str())];
    let url = format!("https://{}/@cdxcanary/a", server.address);

    assert_fetched(&https_fetch(&url, None, &env).expect_success(), &url);
    server.clear();
    let run = https_fetch(&url, Some(&policy()), &env).expect_success();
    assert_refused(&run, &url);
    assert!(server.targets().is_empty());
}

/// The platform's own roots on Linux come from `SSL_CERT_FILE` when it is
/// set, which lets a test show that the extra file adds to them.
#[cfg(target_os = "linux")]
#[test]
fn the_extra_authority_is_added_to_the_platform_roots() {
    let (base, extra) = (Pki::new(), Pki::new());
    let (base_server, extra_server) = (base.server(), extra.server());
    let (base_ca, extra_ca) = (base.ca(), extra.ca());
    let env = [
        ("SSL_CERT_FILE", base_ca.as_str()),
        ("CDXRS_EXTRA_CA_FILE", extra_ca.as_str()),
    ];
    for server in [&base_server, &extra_server] {
        let url = format!("https://{}/pkg", server.address);
        assert_fetched(&https_fetch(&url, None, &env).expect_success(), &url);
    }
}

#[test]
fn an_unusable_certificate_file_is_a_clear_error() {
    let dir = TempDir::new().unwrap();
    let empty = dir.path().join("empty.pem");
    std::fs::write(&empty, "").unwrap();
    let text = dir.path().join("text.pem");
    std::fs::write(&text, "not a certificate\n").unwrap();
    let broken = dir.path().join("broken.pem");
    std::fs::write(
        &broken,
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    for (path, expected) in [
        (dir.path().join("missing.pem"), "cannot be read"),
        (empty, "holds no PEM certificate"),
        (text, "holds no PEM certificate"),
        (broken, "check the certificates in CDXRS_EXTRA_CA_FILE"),
    ] {
        let run = https_fetch(
            "https://127.0.0.1:1/x",
            None,
            &[("CDXRS_EXTRA_CA_FILE", &path.to_string_lossy())],
        );
        assert_eq!(run.status, 1, "{}", run.stderr);
        assert!(run.stderr.contains("CDXRS_EXTRA_CA_FILE"), "{}", run.stderr);
        assert!(run.stderr.contains(expected), "{expected}: {}", run.stderr);
    }
}
