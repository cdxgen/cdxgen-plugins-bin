//! The crypto rules over the fixtures of issue 261: every expected line was
//! read off the fixture sources.

use std::collections::BTreeSet;
use std::path::PathBuf;

use rusi_schema::{CryptoComponent, CryptoEvidence};

use super::{AnalyzeOptionsInput, analyze};

fn crypto(fixture: &str, include_tests: bool) -> CryptoEvidence {
    analyze(AnalyzeOptionsInput {
        dir: PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures")
            .join(fixture),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        include_tests,
        ..AnalyzeOptionsInput::default()
    })
    .expect("analysis succeeds")
    .crypto
    .expect("crypto evidence emitted")
}

fn summary(component: &CryptoComponent) -> String {
    let mut line = format!(
        "{}:{} {}",
        component.file_path, component.position.line, component.algorithm
    );
    for name in ["keyBits", "tlsVersion", "tlsRole", "tlsConfig", "curve"] {
        if let Some(value) = component.properties.get(name) {
            line.push_str(&format!(" {name}={value}"));
        }
    }
    line
}

fn lines(crypto: &CryptoEvidence, file: &str) -> BTreeSet<String> {
    crypto
        .components
        .iter()
        .filter(|component| component.file_path == file)
        .map(summary)
        .collect()
}

fn expected(lines: &[&str]) -> BTreeSet<String> {
    lines.iter().map(|line| line.to_string()).collect()
}

#[test]
fn the_issue_program_reports_every_api_it_uses() {
    let crypto = crypto("rustls-pq-app", false);
    assert_eq!(
        lines(&crypto, "src/main.rs"),
        expected(&[
            "src/main.rs:16 X25519MLKEM768 tlsRole=client tlsConfig=19:13",
            "src/main.rs:16 X25519 tlsRole=client tlsConfig=19:13 curve=Curve25519",
            "src/main.rs:19 TLS tlsRole=client tlsConfig=19:13",
            "src/main.rs:20 TLS tlsVersion=1.2 tlsRole=client tlsConfig=19:13",
            "src/main.rs:23 X25519 curve=Curve25519",
            "src/main.rs:25 RSA keyBits=1024",
            "src/main.rs:26 AES-128-GCM",
        ])
    );
    for library in ["aws_lc_rs", "rustls", "aes_gcm", "rsa", "ml_kem", "ml_dsa"] {
        assert!(
            crypto.libraries.iter().any(|entry| entry.path == library),
            "{library} is listed"
        );
    }
    assert!(crypto.libraries.iter().any(|entry| entry.path == "slh_dsa"));
}

#[test]
fn renames_groups_globs_and_generics_resolve() {
    let crypto = crypto("rustls-pq-app", false);
    assert_eq!(
        lines(&crypto, "src/apis.rs"),
        expected(&[
            "src/apis.rs:14 HMAC-SHA384",
            "src/apis.rs:17 ECDH-P521 curve=P-521",
            "src/apis.rs:18 ECDH-P256 curve=P-256",
            "src/apis.rs:19 ML-KEM-1024",
            "src/apis.rs:20 ML-DSA-65",
            "src/apis.rs:24 AES-256-GCM",
            "src/apis.rs:25 AES-192-GCM",
            "src/apis.rs:26 AES-128-GCM-SIV",
            "src/apis.rs:27 XChaCha20-Poly1305",
            "src/apis.rs:29 SHA-512",
            "src/apis.rs:33 Ed25519",
            "src/apis.rs:34 RSASSA-PSS",
            "src/apis.rs:35 ECDSA-SHA384 curve=P-384",
            "src/apis.rs:36 ML-KEM-768",
            "src/apis.rs:37 ML-DSA-87",
            "src/apis.rs:38 SLH-DSA-SHAKE-256f",
            "src/apis.rs:39 RSA keyBits=3072",
            "src/apis.rs:43 RSA keyBits=1536",
            "src/apis.rs:47 TLS tlsVersion=1.3 tlsRole=server tlsConfig=48:13",
            "src/apis.rs:48 TLS tlsRole=server tlsConfig=48:13",
        ])
    );
}

#[test]
fn groups_and_versions_belong_only_to_the_configuration_that_takes_them() {
    let crypto = crypto("rustls-pq-app", false);
    assert_eq!(
        lines(&crypto, "src/tls.rs"),
        expected(&[
            "src/tls.rs:5 TLS tlsVersion=1.3",
            "src/tls.rs:5 TLS tlsVersion=1.2",
            "src/tls.rs:8 TLS tlsRole=server tlsConfig=8:13",
            "src/tls.rs:9 TLS tlsVersion=1.3 tlsRole=server tlsConfig=8:13",
            "src/tls.rs:14 secp256r1 curve=P-256",
            "src/tls.rs:14 secp384r1 curve=P-384",
            "src/tls.rs:19 TLS tlsVersion=1.3",
            "src/tls.rs:20 TLS tlsRole=client tlsConfig=20:13",
            "src/tls.rs:21 TLS tlsRole=server tlsConfig=21:13",
        ])
    );
}

#[test]
fn a_key_size_is_a_literal_or_a_constant_of_the_crate() {
    let crypto = crypto("rustls-pq-app", false);
    assert_eq!(
        lines(&crypto, "src/sizes.rs"),
        expected(&[
            "src/sizes.rs:10 RSA keyBits=1024",
            "src/sizes.rs:11 RSA keyBits=4096",
            "src/sizes.rs:12 RSA keyBits=512",
            "src/sizes.rs:13 RSA keyBits=4096",
            // A parameter and an expression state no size.
            "src/sizes.rs:14 RSA",
            "src/sizes.rs:15 RSA",
        ])
    );
    let weak: BTreeSet<String> = crypto
        .findings
        .iter()
        .map(|finding| format!("{}:{}", finding.file_path, finding.position.line))
        .collect();
    assert_eq!(
        weak,
        expected(&[
            "src/apis.rs:43",
            "src/main.rs:25",
            "src/sizes.rs:10",
            "src/sizes.rs:12",
        ])
    );
}

#[test]
fn lookalikes_comments_strings_and_test_code_report_nothing() {
    let crypto = crypto("crypto-negatives-app", false);
    assert_eq!(crypto.components, Vec::new());
    assert_eq!(crypto.findings, Vec::new());
}

#[test]
fn test_code_is_reported_when_tests_are_included() {
    let crypto = crypto("crypto-negatives-app", true);
    assert_eq!(
        crypto
            .components
            .iter()
            .map(|component| component.algorithm.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["AES-256-GCM", "RSA"])
    );
}

#[test]
fn thousands_of_glob_imports_are_followed_to_the_rules_only() {
    let mut source = String::from(
        "use tokio_rustls::*;\nuse rustls::client::*;\nuse aws_lc_rs::*;\nuse unstable::*;\n\
         use kem::*;\n",
    );
    for at in 0..3000 {
        source += &format!("use grid{at}::*;\n");
    }
    source += "fn run() {\n    let _ = ClientConfig::builder();\n    let _ = ML_KEM_768;\n";
    for at in 0..300 {
        source += &format!("    let _ = Name{at};\n");
    }
    source += "}\n";
    let root = std::env::temp_dir().join(format!("rusi-crypto-globs-{}", std::process::id()));
    std::fs::create_dir_all(root.join("src")).expect("create the package");
    let manifest = "[package]\nname = \"globs\"\nversion = \"1.0.0\"\n[workspace]\n";
    std::fs::write(root.join("Cargo.toml"), manifest).expect("write the manifest");
    std::fs::write(root.join("src/lib.rs"), source).expect("write the source");
    let report = analyze(AnalyzeOptionsInput {
        dir: root.clone(),
        call_graph_mode: "none".to_string(),
        data_flow_mode: "none".to_string(),
        no_cache: true,
        ..AnalyzeOptionsInput::default()
    });
    let _ = std::fs::remove_dir_all(&root);
    let crypto = report.expect("analysis succeeds").crypto;
    // The first name goes through two of the imports, the second through three.
    assert_eq!(
        lines(&crypto.expect("crypto evidence"), "src/lib.rs"),
        expected(&[
            "src/lib.rs:3007 TLS tlsRole=client tlsConfig=3007:13",
            "src/lib.rs:3008 ML-KEM-768",
        ])
    );
}
