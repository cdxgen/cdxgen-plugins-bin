use super::{RSA, TEST_PK, damaged, wrapped};
use crate::trust::{certificate, signed_data};
use romi_core::testing::scan;
use serde_json::{Value, json};

const SIGNED: &[u8] = include_bytes!("data/signed.p7");

#[test]
fn a_certificate_has_the_facts_that_openssl_prints() {
    let found = certificate(TEST_PK).unwrap();
    assert_eq!(
        found,
        json!({
            "subject": "C=US, O=Test\\, Inc., CN=DO NOT TRUST - AMI Test PK",
            "issuer": "C=US, O=Test\\, Inc., CN=DO NOT TRUST - AMI Test PK",
            "serialNumber": "0123456789abcdef",
            "notBefore": "2026-12-25T18:11:02Z",
            "notAfter": "2036-12-22T18:11:02Z",
            "publicKeyAlgorithm": "EC",
            "publicKeyCurve": "P-256",
            "signatureAlgorithm": "ecdsa-with-SHA256",
            "sha256Fingerprint":
                "edb3bab988875239d6555df6793b60dc469b8b40cab4aba6f2cd6f728f3c3547",
            "isCa": true,
            "pathLength": 1,
        })
    );
}

#[test]
fn an_rsa_key_has_a_size_and_an_exponent() {
    let found = certificate(RSA).unwrap();
    assert_eq!(found["publicKeyAlgorithm"], "RSA");
    assert_eq!(found["publicKeySize"], 1024);
    assert_eq!(found["publicExponent"], "65537");
    assert_eq!(found["serialNumber"], "05");
    assert_eq!(found["signatureAlgorithm"], "sha256WithRSAEncryption");
    assert_eq!(
        found["sha256Fingerprint"],
        "695056b02eee86319abe998ae910e882b5d30653d274a81b2e07ae5968f0e06c"
    );
}

#[test]
fn signed_data_names_its_signer_and_certificates() {
    let found = signed_data(SIGNED).unwrap();
    assert_eq!(found["contentType"], "data");
    assert_eq!(found["contentSize"], 26);
    assert_eq!(found["digestAlgorithms"], json!(["sha256"]));
    let signer = &found["signers"][0];
    assert_eq!(signer["serialNumber"], "0123456789abcdef");
    assert_eq!(signer["digestAlgorithm"], "sha256");
    assert_eq!(signer["signingTime"], "2026-12-25T18:11:02Z");
    assert_eq!(
        signer["messageDigest"],
        "028abe7c7bcc655e15b922f427ecc3f8917f5aa6d7647820df8fb2a1d571c44f"
    );
    assert_eq!(found["certificates"].as_array().map(Vec::len), Some(1));

    let mut padded = SIGNED.to_vec();
    padded.extend([0; 7]);
    assert_eq!(signed_data(&padded).unwrap(), found);
}

#[test]
fn damaged_input_is_an_error() {
    for bad in [&[][..], b"not DER", &TEST_PK[..100]] {
        assert!(certificate(bad).is_err());
        assert!(signed_data(bad).is_err());
    }
    let mut longer = TEST_PK.to_vec();
    longer.push(0);
    assert!(certificate(&longer).is_err());
    for copy in damaged(TEST_PK) {
        let _ = certificate(&copy);
    }
    for copy in damaged(SIGNED) {
        let _ = signed_data(&copy);
    }
}

#[test]
fn the_x509_format_describes_a_certificate() {
    let mut image = RSA.to_vec();
    image.extend([0xff; 5]);
    let report = scan(wrapped("x509"), image);
    let node = report.named("rsa test");
    assert_eq!(node["format"], "x509");
    assert_eq!(node["attributes"]["publicKeySize"], 1024);
    assert_eq!(report.format("padding").len(), 1);
    assert!(report.codes().is_empty());

    let report = scan(wrapped("x509"), vec![0x30, 0x10, 1, 2]);
    assert_eq!(report.codes(), ["signature-malformed"]);
    let report = scan(wrapped("x509"), vec![0x30, 3, 2, 1, 0]);
    assert_eq!(report.codes(), ["signature-malformed"]);
    let _: Value = report.0;
}
