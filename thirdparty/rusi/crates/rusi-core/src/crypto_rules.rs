//! The tables of cryptographic APIs the stable backend recognises, and the
//! path resolution that applies them.
//!
//! Every rule names an item by the path its published crate exports it under,
//! such as `aws_lc_rs::agreement::X25519`. A path written in the analyzed
//! source matches a rule only after its first segment has been resolved
//! through the `use` declarations in scope, so a user's own `Aes128Gcm` or a
//! local module called `kx_group` matches nothing. Object identifiers come
//! from the NIST CSOR arcs and the RFCs that define them, and `kind` uses the
//! CycloneDX algorithm primitives (`protocol` and `other` aside).

use std::sync::OnceLock;

use super::*;

/// How a rule's algorithm name depends on a generic type argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Generic {
    None,
    /// `Hmac<Sha256>`: the hash names the algorithm.
    Hash,
    /// `AesGcm<Aes192, _>`: the block cipher names the key size.
    AesMode,
}

#[derive(Debug, Clone)]
pub(crate) struct Rule {
    pub(crate) algorithm: String,
    pub(crate) kind: &'static str,
    pub(crate) provider: &'static str,
    pub(crate) operation: &'static str,
    pub(crate) oid: Option<&'static str>,
    pub(crate) finding: Option<(&'static str, &'static str)>,
    /// Extra component properties.
    pub(crate) properties: Vec<(&'static str, String)>,
    pub(crate) generic: Generic,
    /// The associated functions that make a path a use. Empty when naming the
    /// item is itself a use.
    pub(crate) methods: &'static [&'static str],
    /// Whether `methods` of an item may follow its path (types and functions).
    /// A constant matches only when nothing follows it.
    pub(crate) allows_members: bool,
    /// A free function. A bare lowercase name is only one when it is called:
    /// elsewhere it is usually a local variable of the same name.
    pub(crate) function: bool,
}

impl Rule {
    fn new(
        provider: &'static str,
        kind: &'static str,
        operation: &'static str,
        algorithm: impl Into<String>,
        oid: Option<&'static str>,
    ) -> Self {
        Self {
            algorithm: algorithm.into(),
            kind,
            provider,
            operation,
            oid,
            finding: None,
            properties: Vec::new(),
            generic: Generic::None,
            methods: &[],
            allows_members: true,
            function: false,
        }
    }

    fn weak(mut self, summary: &'static str) -> Self {
        self.finding = Some(("weak-crypto", summary));
        self
    }

    fn with(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.properties.push((name, value.into()));
        self
    }

    fn constant(mut self) -> Self {
        self.allows_members = false;
        self
    }

    fn generic(mut self, generic: Generic) -> Self {
        self.generic = generic;
        self
    }

    fn function(mut self) -> Self {
        self.function = true;
        self
    }

    fn only(mut self, methods: &'static [&'static str]) -> Self {
        self.methods = methods;
        self
    }
}

const SHA1_WEAK: &str = "SHA-1 usage detected";

/// The digests by the name ring and aws-lc-rs use for them, with the RustCrypto
/// type name.
const HASHES: &[(&str, &str, &str, &str)] = &[
    ("SHA1_FOR_LEGACY_USE_ONLY", "Sha1", "SHA-1", "1.3.14.3.2.26"),
    ("SHA224", "Sha224", "SHA-224", "2.16.840.1.101.3.4.2.4"),
    ("SHA256", "Sha256", "SHA-256", "2.16.840.1.101.3.4.2.1"),
    ("SHA384", "Sha384", "SHA-384", "2.16.840.1.101.3.4.2.2"),
    ("SHA512", "Sha512", "SHA-512", "2.16.840.1.101.3.4.2.3"),
    (
        "SHA512_224",
        "Sha512_224",
        "SHA-512/224",
        "2.16.840.1.101.3.4.2.5",
    ),
    (
        "SHA512_256",
        "Sha512_256",
        "SHA-512/256",
        "2.16.840.1.101.3.4.2.6",
    ),
    ("SHA3_224", "Sha3_224", "SHA3-224", "2.16.840.1.101.3.4.2.7"),
    ("SHA3_256", "Sha3_256", "SHA3-256", "2.16.840.1.101.3.4.2.8"),
    ("SHA3_384", "Sha3_384", "SHA3-384", "2.16.840.1.101.3.4.2.9"),
    (
        "SHA3_512",
        "Sha3_512",
        "SHA3-512",
        "2.16.840.1.101.3.4.2.10",
    ),
];

fn hash_oid(name: &str) -> Option<&'static str> {
    HASHES
        .iter()
        .find(|(_, _, algorithm, _)| *algorithm == name)
        .map(|(_, _, _, oid)| *oid)
}

/// The OID of HMAC with the named hash (RFC 8018 and NIST CSOR).
fn hmac_oid(hash: &str) -> Option<&'static str> {
    Some(match hash {
        "SHA-1" => "1.2.840.113549.2.7",
        "SHA-224" => "1.2.840.113549.2.8",
        "SHA-256" => "1.2.840.113549.2.9",
        "SHA-384" => "1.2.840.113549.2.10",
        "SHA-512" => "1.2.840.113549.2.11",
        "SHA3-224" => "2.16.840.1.101.3.4.2.13",
        "SHA3-256" => "2.16.840.1.101.3.4.2.14",
        "SHA3-384" => "2.16.840.1.101.3.4.2.15",
        "SHA3-512" => "2.16.840.1.101.3.4.2.16",
        _ => return None,
    })
}

/// The OID of HKDF with the named hash (RFC 8619).
fn hkdf_oid(hash: &str) -> Option<&'static str> {
    Some(match hash {
        "SHA-256" => "1.2.840.113549.1.9.16.3.28",
        "SHA-384" => "1.2.840.113549.1.9.16.3.29",
        "SHA-512" => "1.2.840.113549.1.9.16.3.30",
        _ => return None,
    })
}

const PBKDF2_OID: &str = "1.2.840.113549.1.5.12";

/// AES-`bits` in `mode`, with the CSOR OID where NIST registered one.
fn aes_mode(bits: &str, mode: &str) -> (String, Option<&'static str>) {
    let oid = match (bits, mode) {
        ("128", "CBC") => Some("2.16.840.1.101.3.4.1.2"),
        ("192", "CBC") => Some("2.16.840.1.101.3.4.1.22"),
        ("256", "CBC") => Some("2.16.840.1.101.3.4.1.42"),
        ("128", "GCM") => Some("2.16.840.1.101.3.4.1.6"),
        ("192", "GCM") => Some("2.16.840.1.101.3.4.1.26"),
        ("256", "GCM") => Some("2.16.840.1.101.3.4.1.46"),
        ("128", "CCM") => Some("2.16.840.1.101.3.4.1.7"),
        ("192", "CCM") => Some("2.16.840.1.101.3.4.1.27"),
        ("256", "CCM") => Some("2.16.840.1.101.3.4.1.47"),
        _ => None,
    };
    if mode.is_empty() {
        (format!("AES-{bits}"), None)
    } else {
        (format!("AES-{bits}-{mode}"), oid)
    }
}

const CHACHA20_POLY1305_OID: &str = "1.2.840.113549.1.9.16.3.18";
const RSA_OID: &str = "1.2.840.113549.1.1.1";
const RSA_PSS_OID: &str = "1.2.840.113549.1.1.10";
const RSA_OAEP_OID: &str = "1.2.840.113549.1.1.7";
const ED25519_OID: &str = "1.3.101.112";
const X25519_OID: &str = "1.3.101.110";
const ECDH_OID: &str = "1.3.132.1.12";

fn rsa_pkcs1_oid(hash: &str) -> Option<&'static str> {
    Some(match hash {
        "SHA-1" => "1.2.840.113549.1.1.5",
        "SHA-256" => "1.2.840.113549.1.1.11",
        "SHA-384" => "1.2.840.113549.1.1.12",
        "SHA-512" => "1.2.840.113549.1.1.13",
        _ => return None,
    })
}

fn ecdsa_oid(hash: &str) -> Option<&'static str> {
    Some(match hash {
        "SHA-1" => "1.2.840.10045.4.1",
        "SHA-224" => "1.2.840.10045.4.3.1",
        "SHA-256" => "1.2.840.10045.4.3.2",
        "SHA-384" => "1.2.840.10045.4.3.3",
        "SHA-512" => "1.2.840.10045.4.3.4",
        "SHA3-256" => "2.16.840.1.101.3.4.3.10",
        "SHA3-384" => "2.16.840.1.101.3.4.3.11",
        "SHA3-512" => "2.16.840.1.101.3.4.3.12",
        _ => return None,
    })
}

const ML_KEM: &[(&str, &str)] = &[
    ("512", "2.16.840.1.101.3.4.4.1"),
    ("768", "2.16.840.1.101.3.4.4.2"),
    ("1024", "2.16.840.1.101.3.4.4.3"),
];

const ML_DSA: &[(&str, &str)] = &[
    ("44", "2.16.840.1.101.3.4.3.17"),
    ("65", "2.16.840.1.101.3.4.3.18"),
    ("87", "2.16.840.1.101.3.4.3.19"),
];

/// The SLH-DSA parameter sets as `slh_dsa` names them, in CSOR order from
/// `2.16.840.1.101.3.4.3.20`.
const SLH_DSA: &[(&str, &str)] = &[
    ("Sha2_128s", "SHA2-128s"),
    ("Sha2_128f", "SHA2-128f"),
    ("Sha2_192s", "SHA2-192s"),
    ("Sha2_192f", "SHA2-192f"),
    ("Sha2_256s", "SHA2-256s"),
    ("Sha2_256f", "SHA2-256f"),
    ("Shake128s", "SHAKE-128s"),
    ("Shake128f", "SHAKE-128f"),
    ("Shake192s", "SHAKE-192s"),
    ("Shake192f", "SHAKE-192f"),
    ("Shake256s", "SHAKE-256s"),
    ("Shake256f", "SHAKE-256f"),
];

const SLH_DSA_OIDS: [&str; 12] = [
    "2.16.840.1.101.3.4.3.20",
    "2.16.840.1.101.3.4.3.21",
    "2.16.840.1.101.3.4.3.22",
    "2.16.840.1.101.3.4.3.23",
    "2.16.840.1.101.3.4.3.24",
    "2.16.840.1.101.3.4.3.25",
    "2.16.840.1.101.3.4.3.26",
    "2.16.840.1.101.3.4.3.27",
    "2.16.840.1.101.3.4.3.28",
    "2.16.840.1.101.3.4.3.29",
    "2.16.840.1.101.3.4.3.30",
    "2.16.840.1.101.3.4.3.31",
];

/// Constant, IANA name, primitive, OID and curve.
type TlsGroup = (
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
);

/// The key exchange groups rustls exports, by constant name and IANA name.
/// The ring provider has the first three only.
const TLS_GROUPS: &[TlsGroup] = &[
    (
        "X25519",
        "X25519",
        "key-agree",
        Some(X25519_OID),
        Some("Curve25519"),
    ),
    (
        "SECP256R1",
        "secp256r1",
        "key-agree",
        Some(ECDH_OID),
        Some("P-256"),
    ),
    (
        "SECP384R1",
        "secp384r1",
        "key-agree",
        Some(ECDH_OID),
        Some("P-384"),
    ),
    ("X25519MLKEM768", "X25519MLKEM768", "combiner", None, None),
    (
        "SECP256R1MLKEM768",
        "SecP256r1MLKEM768",
        "combiner",
        None,
        None,
    ),
    (
        "SECP384R1MLKEM1024",
        "SecP384r1MLKEM1024",
        "combiner",
        None,
        None,
    ),
    (
        "MLKEM768",
        "MLKEM768",
        "kem",
        Some("2.16.840.1.101.3.4.4.2"),
        None,
    ),
    (
        "MLKEM1024",
        "MLKEM1024",
        "kem",
        Some("2.16.840.1.101.3.4.4.3"),
        None,
    ),
];

const TLS_BUILDERS: &[&str] = &[
    "builder",
    "builder_with_protocol_versions",
    "builder_with_provider",
    "builder_with_details",
];

pub(crate) const TLS_GROUP_OPERATION: &str = "tls-key-exchange-group";
pub(crate) const TLS_VERSION_OPERATION: &str = "tls-protocol-version";
pub(crate) const TLS_CONFIG_OPERATION: &str = "config-builder";

struct Table {
    rules: HashMap<String, Rule>,
    /// The first segment of every rule, the crates a full path may start with.
    roots: HashSet<String>,
    /// The paths that a rule or a re-exported prefix goes on from.
    beginnings: HashSet<String>,
}

fn table() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(build_table)
}

fn build_table() -> Table {
    let mut rules: HashMap<String, Rule> = HashMap::default();
    let mut add = |path: String, rule: Rule| {
        rules.insert(path, rule);
    };
    ring_like(&mut add, "ring");
    ring_like(&mut add, "aws_lc_rs");
    aws_lc_only(&mut add);
    rust_crypto(&mut add);
    post_quantum(&mut add);
    tls(&mut add);
    let roots = rules
        .keys()
        .map(|path| path.split("::").next().unwrap_or_default().to_string())
        .collect();
    let mut beginnings = HashSet::default();
    let reexported = REEXPORTS.iter().map(|(from, _)| from.join("::"));
    for path in rules.keys().cloned().chain(reexported) {
        beginnings.extend(
            path.match_indices("::")
                .map(|(at, _)| path[..at].to_string()),
        );
    }
    Table {
        rules,
        roots,
        beginnings,
    }
}

/// The constants ring and aws-lc-rs share.
fn ring_like(add: &mut impl FnMut(String, Rule), provider: &'static str) {
    let mut constant = |module: &str, name: &str, rule: Rule| {
        add(format!("{provider}::{module}::{name}"), rule.constant());
    };
    for (name, _, algorithm, oid) in HASHES {
        // ring has no SHA-224, SHA-512/224 or SHA-3.
        let ring_has = matches!(
            *algorithm,
            "SHA-1" | "SHA-256" | "SHA-384" | "SHA-512" | "SHA-512/256"
        );
        let aws_has = !matches!(*algorithm, "SHA-512/224" | "SHA3-224");
        if ring_has || (provider == "aws_lc_rs" && aws_has) {
            let mut rule = Rule::new(provider, "hash", "digest", *algorithm, Some(oid));
            if *algorithm == "SHA-1" {
                rule = rule.weak(SHA1_WEAK);
            }
            constant("digest", name, rule);
        }
    }
    for (suffix, hash) in [
        ("SHA1_FOR_LEGACY_USE_ONLY", "SHA-1"),
        ("SHA224", "SHA-224"),
        ("SHA256", "SHA-256"),
        ("SHA384", "SHA-384"),
        ("SHA512", "SHA-512"),
    ] {
        if provider == "ring" && hash == "SHA-224" {
            continue;
        }
        let short = hash.replace("SHA-", "SHA");
        constant(
            "hmac",
            &format!("HMAC_{suffix}"),
            Rule::new(
                provider,
                "mac",
                "mac",
                format!("HMAC-{short}"),
                hmac_oid(hash),
            ),
        );
        if hash != "SHA-224" {
            constant(
                "hkdf",
                &format!("HKDF_{suffix}"),
                Rule::new(
                    provider,
                    "kdf",
                    "derive",
                    format!("HKDF-{short}"),
                    hkdf_oid(hash),
                ),
            );
            let pbkdf2 = suffix.trim_end_matches("_FOR_LEGACY_USE_ONLY");
            constant(
                "pbkdf2",
                &format!("PBKDF2_HMAC_{pbkdf2}"),
                Rule::new(
                    provider,
                    "kdf",
                    "derive",
                    format!("PBKDF2-HMAC-{short}"),
                    Some(PBKDF2_OID),
                )
                .with("hash", hash),
            );
        }
    }
    for bits in ["128", "256"] {
        let (algorithm, oid) = aes_mode(bits, "GCM");
        constant(
            "aead",
            &format!("AES_{bits}_GCM"),
            Rule::new(provider, "ae", "aead", algorithm, oid),
        );
    }
    constant(
        "aead",
        "CHACHA20_POLY1305",
        Rule::new(
            provider,
            "ae",
            "aead",
            "ChaCha20-Poly1305",
            Some(CHACHA20_POLY1305_OID),
        ),
    );
    constant(
        "agreement",
        "X25519",
        Rule::new(
            provider,
            "key-agree",
            "key-agreement",
            "X25519",
            Some(X25519_OID),
        )
        .with("curve", "Curve25519"),
    );
    for curve in ["256", "384"] {
        constant(
            "agreement",
            &format!("ECDH_P{curve}"),
            ecdh(provider, curve),
        );
    }
    constant(
        "signature",
        "ED25519",
        Rule::new(
            provider,
            "signature",
            "signature",
            "Ed25519",
            Some(ED25519_OID),
        ),
    );
    signature_constants(provider, &mut constant);
    // The algorithm of a key built from a value that is not one of the
    // constants above is unknown.
    let unbound = if provider == "ring" {
        "Ring-AEAD"
    } else {
        "AWS-LC-AEAD"
    };
    add(
        format!("{provider}::aead::UnboundKey"),
        Rule::new(provider, "ae", "key-init", unbound, None).only(&["new"]),
    );
    for name in ["Ed25519KeyPair", "EcdsaKeyPair", "RsaKeyPair"] {
        let (algorithm, oid) = match name {
            "Ed25519KeyPair" => ("Ed25519", ED25519_OID),
            "EcdsaKeyPair" => ("ECDSA", "1.2.840.10045.2.1"),
            _ => ("RSA", RSA_OID),
        };
        add(
            format!("{provider}::signature::{name}"),
            Rule::new(provider, "signature", "key-use", algorithm, Some(oid)),
        );
    }
}

fn ecdh(provider: &'static str, curve: &str) -> Rule {
    Rule::new(
        provider,
        "key-agree",
        "key-agreement",
        format!("ECDH-P{curve}"),
        Some(ECDH_OID),
    )
    .with("curve", format!("P-{curve}"))
}

/// The ECDSA and RSA constants of `signature`. ring lacks the P-521,
/// secp256k1 and SHA-3 ones aws-lc-rs adds.
fn signature_constants(provider: &'static str, constant: &mut impl FnMut(&str, &str, Rule)) {
    let ecdsa = |curve: &str, hash: &str| {
        let curve_name = if curve == "P256K1" {
            "secp256k1".to_string()
        } else {
            curve.replacen('P', "P-", 1)
        };
        let mut rule = Rule::new(
            provider,
            "signature",
            "signature",
            format!("ECDSA-{}", hash.replace("SHA-", "SHA")),
            ecdsa_oid(hash),
        )
        .with("curve", curve_name);
        if hash == "SHA-1" {
            rule = rule.weak(SHA1_WEAK);
        }
        rule
    };
    let mut encoded = |curve: &str, suffix: &str, hash: &str, encodings: &[&str], signing: bool| {
        for encoding in encodings {
            let name = format!("ECDSA_{curve}_{suffix}_{encoding}");
            constant("signature", &name, ecdsa(curve, hash));
            if signing {
                constant("signature", &format!("{name}_SIGNING"), ecdsa(curve, hash));
            }
        }
    };
    const BOTH: &[&str] = &["FIXED", "ASN1"];
    encoded("P256", "SHA256", "SHA-256", BOTH, true);
    encoded("P384", "SHA384", "SHA-384", BOTH, true);
    if provider == "ring" {
        encoded("P256", "SHA384", "SHA-384", &["ASN1"], false);
        encoded("P384", "SHA256", "SHA-256", &["ASN1"], false);
    } else {
        // Verification only, and in ASN.1 form only for the mismatched pairs.
        for (curve, suffix, hash) in [
            ("P256", "SHA1", "SHA-1"),
            ("P256", "SHA384", "SHA-384"),
            ("P256", "SHA512", "SHA-512"),
            ("P384", "SHA256", "SHA-256"),
            ("P384", "SHA512", "SHA-512"),
        ] {
            encoded(curve, suffix, hash, &["ASN1"], false);
        }
        encoded("P521", "SHA1", "SHA-1", BOTH, false);
        for (curve, suffix, hash) in [
            ("P384", "SHA3_384", "SHA3-384"),
            ("P521", "SHA224", "SHA-224"),
            ("P521", "SHA256", "SHA-256"),
            ("P521", "SHA384", "SHA-384"),
            ("P521", "SHA512", "SHA-512"),
            ("P521", "SHA3_512", "SHA3-512"),
            ("P256K1", "SHA256", "SHA-256"),
            ("P256K1", "SHA3_256", "SHA3-256"),
        ] {
            encoded(curve, suffix, hash, BOTH, true);
        }
    }

    let pkcs1 = |hash: &str| {
        let mut rule = Rule::new(
            provider,
            "signature",
            "signature",
            "RSASSA-PKCS1-v1_5",
            rsa_pkcs1_oid(hash),
        )
        .with("hash", hash.to_string());
        if hash == "SHA-1" {
            rule = rule.weak(SHA1_WEAK);
        }
        rule
    };
    let pss = |hash: &str| {
        Rule::new(
            provider,
            "signature",
            "signature",
            "RSASSA-PSS",
            Some(RSA_PSS_OID),
        )
        .with("hash", hash.to_string())
    };
    for hash in ["SHA-256", "SHA-384", "SHA-512"] {
        let short = hash.replace("SHA-", "SHA");
        constant("signature", &format!("RSA_PKCS1_{short}"), pkcs1(hash));
        constant("signature", &format!("RSA_PSS_{short}"), pss(hash));
        constant(
            "signature",
            &format!("RSA_PKCS1_2048_8192_{short}"),
            pkcs1(hash),
        );
        constant(
            "signature",
            &format!("RSA_PSS_2048_8192_{short}"),
            pss(hash),
        );
    }
    constant("signature", "RSA_PKCS1_3072_8192_SHA384", pkcs1("SHA-384"));
    for (name, hash) in [
        ("RSA_PKCS1_1024_8192_SHA1_FOR_LEGACY_USE_ONLY", "SHA-1"),
        ("RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY", "SHA-1"),
        ("RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY", "SHA-256"),
        ("RSA_PKCS1_1024_8192_SHA512_FOR_LEGACY_USE_ONLY", "SHA-512"),
    ] {
        constant("signature", name, pkcs1(hash));
    }
}

/// What aws-lc-rs has and ring does not.
fn aws_lc_only(add: &mut impl FnMut(String, Rule)) {
    const P: &str = "aws_lc_rs";
    let mut constant = |path: String, rule: Rule| add(format!("{P}::{path}"), rule.constant());
    let (algorithm, oid) = aes_mode("192", "GCM");
    constant(
        "aead::AES_192_GCM".into(),
        Rule::new(P, "ae", "aead", algorithm, oid),
    );
    for bits in ["128", "256"] {
        // RFC 8452 assigns AES-GCM-SIV no object identifier.
        constant(
            format!("aead::AES_{bits}_GCM_SIV"),
            Rule::new(P, "ae", "aead", format!("AES-{bits}-GCM-SIV"), None),
        );
    }
    for bits in ["128", "192", "256"] {
        constant(
            format!("cipher::AES_{bits}"),
            Rule::new(P, "block-cipher", "cipher", format!("AES-{bits}"), None),
        );
    }
    for (name, algorithm) in [
        ("DES_FOR_LEGACY_USE_ONLY", "DES"),
        ("DES_EDE_FOR_LEGACY_USE_ONLY", "3DES"),
        ("DES_EDE3_FOR_LEGACY_USE_ONLY", "3DES"),
    ] {
        constant(
            format!("cipher::{name}"),
            Rule::new(P, "block-cipher", "cipher", algorithm, None)
                .weak("DES or Triple DES usage detected"),
        );
    }
    constant("agreement::ECDH_P521".into(), ecdh(P, "521"));
    for (bits, oid) in ML_KEM {
        constant(
            format!("kem::ML_KEM_{bits}"),
            Rule::new(
                P,
                "kem",
                "encapsulation",
                format!("ML-KEM-{bits}"),
                Some(oid),
            ),
        );
    }
    for (set, oid) in ML_DSA {
        let rule = Rule::new(
            P,
            "signature",
            "signature",
            format!("ML-DSA-{set}"),
            Some(oid),
        );
        for path in [
            format!("signature::ML_DSA_{set}"),
            format!("signature::ML_DSA_{set}_SIGNING"),
            format!("unstable::signature::ML_DSA_{set}"),
            format!("unstable::signature::ML_DSA_{set}_SIGNING"),
            format!("unstable::signature::MLDSA_{set}"),
            format!("unstable::signature::MLDSA_{set}_SIGNING"),
        ] {
            constant(path, rule.clone());
        }
    }
    for hash in ["SHA1", "SHA256", "SHA384", "SHA512"] {
        constant(
            format!("rsa::OAEP_{hash}_MGF1{hash}"),
            Rule::new(P, "pke", "encryption", "RSA-OAEP", Some(RSA_OAEP_OID))
                .with("hash", hash.replace("SHA", "SHA-")),
        );
    }
    for bits in ["2048", "3072", "4096", "8192"] {
        constant(
            format!("rsa::KeySize::Rsa{bits}"),
            Rule::new(P, "unknown", "keygen", "RSA", Some(RSA_OID)).with("keyBits", bits),
        );
    }
    for (name, operation) in [
        ("rsa::KeyPair", "key-use"),
        ("rsa::PrivateDecryptingKey", "key-use"),
        ("rsa::PublicEncryptingKey", "key-use"),
    ] {
        add(
            format!("{P}::{name}"),
            Rule::new(P, "unknown", operation, "RSA", Some(RSA_OID)),
        );
    }
}

fn rust_crypto(add: &mut impl FnMut(String, Rule)) {
    // Digests.
    for (_, type_name, algorithm, oid) in HASHES {
        let provider = match *algorithm {
            "SHA-1" => "sha1",
            name if name.starts_with("SHA3") => "sha3",
            _ => "sha2",
        };
        let mut rule = Rule::new(provider, "hash", "digest", *algorithm, Some(oid));
        if *algorithm == "SHA-1" {
            rule = rule.weak(SHA1_WEAK);
        }
        add(format!("{provider}::{type_name}"), rule);
    }
    for (name, algorithm, oid) in [
        ("Shake128", "SHAKE128", "2.16.840.1.101.3.4.2.11"),
        ("Shake256", "SHAKE256", "2.16.840.1.101.3.4.2.12"),
    ] {
        add(
            format!("sha3::{name}"),
            Rule::new("sha3", "xof", "digest", algorithm, Some(oid)),
        );
    }
    let md5 = Rule::new("md5", "hash", "digest", "MD5", Some("1.2.840.113549.2.5"))
        .weak("MD5 usage detected");
    add("md5::compute".into(), md5.clone().function());
    add("md5::Md5".into(), md5.clone());
    add("md5::Context".into(), md5);
    let blake3 = Rule::new("blake3", "hash", "digest", "BLAKE3", None);
    add("blake3::Hasher".into(), blake3.clone());
    for name in ["blake3::hash", "blake3::keyed_hash"] {
        add(name.into(), blake3.clone().function());
    }

    // Ciphers. The block ciphers are also the arguments of the AEAD types.
    for bits in ["128", "192", "256"] {
        for suffix in ["", "Enc", "Dec"] {
            add(
                format!("aes::Aes{bits}{suffix}"),
                Rule::new("aes", "block-cipher", "cipher", format!("AES-{bits}"), None),
            );
        }
    }
    for bits in ["128", "256"] {
        let (algorithm, oid) = aes_mode(bits, "GCM");
        add(
            format!("aes_gcm::Aes{bits}Gcm"),
            Rule::new("aes_gcm", "ae", "aead", algorithm, oid),
        );
        add(
            format!("aes_gcm_siv::Aes{bits}GcmSiv"),
            Rule::new(
                "aes_gcm_siv",
                "ae",
                "aead",
                format!("AES-{bits}-GCM-SIV"),
                None,
            ),
        );
        for (name, algorithm) in [
            ("SivAead", format!("AES-{bits}-SIV")),
            ("PmacSivAead", format!("AES-{bits}-PMAC-SIV")),
        ] {
            add(
                format!("aes_siv::Aes{bits}{name}"),
                Rule::new("aes_siv", "ae", "aead", algorithm, None),
            );
        }
    }
    for (path, provider, kind, mode) in [
        ("aes_gcm::AesGcm", "aes_gcm", "ae", "GCM"),
        ("aes_gcm_siv::AesGcmSiv", "aes_gcm_siv", "ae", "GCM-SIV"),
        ("ccm::Ccm", "ccm", "ae", "CCM"),
        ("eax::Eax", "eax", "ae", "EAX"),
        ("ocb3::Ocb3", "ocb3", "ae", "OCB"),
        ("cbc::Encryptor", "cbc", "block-cipher", "CBC"),
        ("cbc::Decryptor", "cbc", "block-cipher", "CBC"),
    ] {
        add(
            path.into(),
            Rule::new(provider, kind, "aead", format!("AES-{mode}"), None)
                .generic(Generic::AesMode),
        );
    }
    for (name, algorithm, oid) in [
        (
            "ChaCha20Poly1305",
            "ChaCha20-Poly1305",
            Some(CHACHA20_POLY1305_OID),
        ),
        ("XChaCha20Poly1305", "XChaCha20-Poly1305", None),
        ("ChaCha8Poly1305", "ChaCha8-Poly1305", None),
        ("ChaCha12Poly1305", "ChaCha12-Poly1305", None),
        ("XChaCha8Poly1305", "XChaCha8-Poly1305", None),
        ("XChaCha12Poly1305", "XChaCha12-Poly1305", None),
    ] {
        add(
            format!("chacha20poly1305::{name}"),
            Rule::new("chacha20poly1305", "ae", "aead", algorithm, oid),
        );
    }

    // MACs and key derivation.
    for name in ["Hmac", "SimpleHmac"] {
        add(
            format!("hmac::{name}"),
            Rule::new("hmac", "mac", "mac", "HMAC", None).generic(Generic::Hash),
        );
    }
    add(
        "hkdf::Hkdf".into(),
        Rule::new("hkdf", "kdf", "derive", "HKDF", None).generic(Generic::Hash),
    );
    for name in ["pbkdf2_hmac", "pbkdf2_hmac_array"] {
        add(
            format!("pbkdf2::{name}"),
            Rule::new("pbkdf2", "kdf", "derive", "PBKDF2", Some(PBKDF2_OID))
                .generic(Generic::Hash)
                .function(),
        );
    }
    add(
        "argon2::Argon2".into(),
        Rule::new("argon2", "kdf", "hash-password", "Argon2", None),
    );
    add(
        "scrypt::scrypt".into(),
        Rule::new(
            "scrypt",
            "kdf",
            "derive",
            "scrypt",
            Some("1.3.6.1.4.1.11591.4.11"),
        )
        .function(),
    );
    add(
        "jsonwebtoken::EncodingKey".into(),
        Rule::new("jsonwebtoken", "other", "encode-key", "JWT", None).only(&["from_secret"]),
    );

    // RSA.
    for name in ["RsaPrivateKey", "RsaPublicKey"] {
        add(
            format!("rsa::{name}"),
            Rule::new("rsa", "unknown", "key-use", "RSA", Some(RSA_OID)),
        );
    }
    add(
        "rsa::Oaep".into(),
        Rule::new("rsa", "pke", "encryption", "RSA-OAEP", Some(RSA_OAEP_OID)),
    );
    add(
        "rsa::pss::BlindedSigningKey".into(),
        Rule::new(
            "rsa",
            "signature",
            "key-use",
            "RSASSA-PSS",
            Some(RSA_PSS_OID),
        ),
    );
    for name in ["SigningKey", "VerifyingKey"] {
        add(
            format!("rsa::pss::{name}"),
            Rule::new(
                "rsa",
                "signature",
                "key-use",
                "RSASSA-PSS",
                Some(RSA_PSS_OID),
            ),
        );
        add(
            format!("rsa::pkcs1v15::{name}"),
            Rule::new("rsa", "signature", "key-use", "RSASSA-PKCS1-v1_5", None),
        );
    }

    // Elliptic curves.
    for name in ["SigningKey", "VerifyingKey"] {
        add(
            format!("ed25519_dalek::{name}"),
            Rule::new(
                "ed25519_dalek",
                "signature",
                "key-use",
                "Ed25519",
                Some(ED25519_OID),
            ),
        );
    }
    for name in [
        "EphemeralSecret",
        "ReusableSecret",
        "StaticSecret",
        "PublicKey",
        "x25519",
    ] {
        let mut rule = Rule::new(
            "x25519_dalek",
            "key-agree",
            "key-agreement",
            "X25519",
            Some(X25519_OID),
        )
        .with("curve", "Curve25519");
        rule.function = name == "x25519";
        add(format!("x25519_dalek::{name}"), rule);
    }
    for (provider, curve, hash) in [
        ("p256", "P-256", "SHA-256"),
        ("p384", "P-384", "SHA-384"),
        ("p521", "P-521", "SHA-512"),
        ("k256", "secp256k1", "SHA-256"),
    ] {
        for name in ["SigningKey", "VerifyingKey"] {
            add(
                format!("{provider}::ecdsa::{name}"),
                Rule::new(
                    provider,
                    "signature",
                    "key-use",
                    format!("ECDSA-{}", hash.replace("SHA-", "SHA")),
                    ecdsa_oid(hash),
                )
                .with("curve", curve),
            );
        }
        for name in ["ecdh::EphemeralSecret", "ecdh::diffie_hellman"] {
            let mut rule = Rule::new(
                provider,
                "key-agree",
                "key-agreement",
                format!("ECDH-{}", curve.replace('-', "")),
                Some(ECDH_OID),
            )
            .with("curve", curve);
            rule.function = name.ends_with("diffie_hellman");
            add(format!("{provider}::{name}"), rule);
        }
    }
}

/// The RustCrypto FIPS 203, 204 and 205 crates.
fn post_quantum(add: &mut impl FnMut(String, Rule)) {
    for (bits, oid) in ML_KEM {
        let rule = Rule::new(
            "ml_kem",
            "kem",
            "encapsulation",
            format!("ML-KEM-{bits}"),
            Some(oid),
        );
        for path in [
            format!("ml_kem::MlKem{bits}"),
            format!("ml_kem::MlKem{bits}Params"),
            format!("ml_kem::DecapsulationKey{bits}"),
            format!("ml_kem::EncapsulationKey{bits}"),
            format!("ml_kem::ml_kem_{bits}::MlKem{bits}"),
            format!("ml_kem::ml_kem_{bits}::DecapsulationKey"),
            format!("ml_kem::ml_kem_{bits}::EncapsulationKey"),
        ] {
            add(path, rule.clone());
        }
    }
    for (set, oid) in ML_DSA {
        add(
            format!("ml_dsa::MlDsa{set}"),
            Rule::new(
                "ml_dsa",
                "signature",
                "signature",
                format!("ML-DSA-{set}"),
                Some(oid),
            ),
        );
    }
    for ((type_name, set), oid) in SLH_DSA.iter().zip(SLH_DSA_OIDS) {
        add(
            format!("slh_dsa::{type_name}"),
            Rule::new(
                "slh_dsa",
                "signature",
                "signature",
                format!("SLH-DSA-{set}"),
                Some(oid),
            ),
        );
    }
}

fn tls(add: &mut impl FnMut(String, Rule)) {
    for (constant, iana, kind, oid, curve) in TLS_GROUPS {
        for provider in ["aws_lc_rs", "ring"] {
            if provider == "ring" && *kind != "key-agree" {
                continue;
            }
            let mut rule = Rule::new("rustls", kind, TLS_GROUP_OPERATION, *iana, *oid)
                .with("group", *iana)
                .with("cryptoProvider", provider)
                .constant();
            if let Some(curve) = curve {
                rule = rule.with("curve", *curve);
            }
            add(
                format!("rustls::crypto::{provider}::kx_group::{constant}"),
                rule,
            );
        }
    }
    for (constant, version) in [("TLS12", "1.2"), ("TLS13", "1.3")] {
        add(
            format!("rustls::version::{constant}"),
            Rule::new("rustls", "protocol", TLS_VERSION_OPERATION, "TLS", None)
                .with("tlsVersion", version)
                .constant(),
        );
    }
    for (name, role) in [("ClientConfig", "client"), ("ServerConfig", "server")] {
        add(
            format!("rustls::{name}"),
            Rule::new("rustls", "protocol", TLS_CONFIG_OPERATION, "TLS", None)
                .with("tlsRole", role)
                .only(TLS_BUILDERS),
        );
    }
}

/// Re-export paths that name the same item as a rule's path.
const REEXPORTS: &[(&[&str], &[&str])] = &[
    (&["tokio_rustls", "rustls"], &["rustls"]),
    (
        &["rustls", "client", "ClientConfig"],
        &["rustls", "ClientConfig"],
    ),
    (
        &["rustls", "server", "ServerConfig"],
        &["rustls", "ServerConfig"],
    ),
    (&["aes_gcm", "aes"], &["aes"]),
    (&["aes_gcm_siv", "aes"], &["aes"]),
    (&["ccm", "aes"], &["aes"]),
];

/// Rewrites a re-exported prefix to the path the rules name.
pub(crate) fn canonical_segments(segments: &mut Vec<String>) {
    for (from, to) in REEXPORTS {
        if segments.len() >= from.len() && segments.iter().zip(*from).all(|(a, b)| a == b) {
            segments.splice(..from.len(), to.iter().map(|part| part.to_string()));
        }
    }
}

/// Whether a path may start with this crate without a `use`.
pub(crate) fn is_rule_root(segment: &str) -> bool {
    table().roots.contains(segment) || segment == "tokio_rustls"
}

/// A rule matched by a canonical path.
pub(crate) struct RuleMatch {
    pub(crate) rule: &'static Rule,
    /// How many leading segments name the item; the rest are its members.
    pub(crate) length: usize,
}

/// Finds the rule whose item the canonical path names. The longest item wins,
/// so `rsa::pss::SigningKey` is not read as a member of something shorter.
pub(crate) fn lookup(segments: &[String]) -> Option<RuleMatch> {
    let table = table();
    for length in (1..=segments.len()).rev() {
        let Some(rule) = table.rules.get(&segments[..length].join("::")) else {
            continue;
        };
        let rest = &segments[length..];
        let used = if !rule.methods.is_empty() {
            rest.first()
                .is_some_and(|method| rule.methods.contains(&method.as_str()))
        } else {
            rule.allows_members || rest.is_empty()
        };
        return used.then_some(RuleMatch { rule, length });
    }
    None
}

/// Whether the segments behind a canonical path decide which rule it has: a rule
/// has this path, or goes on from it.
pub(crate) fn is_open(segments: &[String]) -> bool {
    let table = table();
    let path = segments.join("::");
    table.rules.contains_key(&path) || table.beginnings.contains(&path)
}

/// The operation a call of an associated function performs, when its name
/// says more than the rule does.
pub(crate) fn member_operation(rule: &Rule, member: &str) -> &'static str {
    match member {
        // The builders keep the rule's operation.
        _ if rule.operation == TLS_CONFIG_OPERATION => rule.operation,
        "new_from_slice" => "key-init",
        "new" | "from_bytes" | "from_slice" if rule.operation != "hash-password" => "key-init",
        "generate" | "generate_key" | "generate_keypair" | "random" => "keygen",
        "digest" => "digest",
        _ => rule.operation,
    }
}

/// The algorithm of a `Generic` rule once its type argument is known.
pub(crate) fn apply_generic(rule: &Rule, argument: &Rule) -> Option<Rule> {
    let mut applied = rule.clone();
    // The applied rule no longer depends on an argument.
    applied.generic = Generic::None;
    match rule.generic {
        Generic::None => return None,
        Generic::Hash => {
            if argument.kind != "hash" {
                return None;
            }
            let hash = argument.algorithm.as_str();
            let short = hash.replace("SHA-", "SHA");
            applied.algorithm = match rule.provider {
                "hmac" => format!("HMAC-{short}"),
                "hkdf" => format!("HKDF-{short}"),
                _ => format!("PBKDF2-HMAC-{short}"),
            };
            applied.oid = match rule.provider {
                "hmac" => hmac_oid(hash),
                "hkdf" => hkdf_oid(hash),
                _ => rule.oid,
            };
            if hash_oid(hash).is_some() {
                applied.properties.push(("hash", hash.to_string()));
            }
        }
        Generic::AesMode => {
            if argument.provider != "aes" {
                return None;
            }
            let bits = argument.algorithm.strip_prefix("AES-")?;
            let mode = rule.algorithm.strip_prefix("AES-")?;
            (applied.algorithm, applied.oid) = aes_mode(bits, mode);
        }
    }
    Some(applied)
}

/// The crypto library a `use` path or a full path belongs to, with its family.
pub(crate) fn classify_crypto_import_path(path: &str) -> Option<(&'static str, &'static str)> {
    let normalized = normalize_pattern_text(path).replace('-', "_");
    let mut segments = normalized.split("::");
    let root = segments.next().unwrap_or(normalized.as_str());
    if matches!(root, "ring" | "aws_lc_rs") {
        let module = segments.next().unwrap_or_default();
        let module = if module == "unstable" {
            segments.next().unwrap_or_default()
        } else {
            module
        };
        let family = match module {
            "aead" => "aead",
            "digest" => "hash",
            "hmac" => "mac",
            "hkdf" | "pbkdf2" | "kdf" => "kdf",
            "kem" => "kem",
            "signature" | "agreement" | "rsa" => "asymmetric",
            _ => "crypto",
        };
        return Some((if root == "ring" { "ring" } else { "aws_lc_rs" }, family));
    }
    CRYPTO_CRATES
        .iter()
        .find(|(name, _)| *name == root)
        .copied()
}

const CRYPTO_CRATES: &[(&str, &str)] = &[
    ("aes", "block-cipher"),
    ("aes_gcm", "aead"),
    ("aes_gcm_siv", "aead"),
    ("aes_siv", "aead"),
    ("argon2", "kdf"),
    ("aws_lc_sys", "crypto"),
    ("blake2", "hash"),
    ("blake3", "hash"),
    ("boring", "protocol"),
    ("cbc", "block-cipher"),
    ("ccm", "aead"),
    ("chacha20", "stream-cipher"),
    ("chacha20poly1305", "aead"),
    ("cmac", "mac"),
    ("crypto_box", "aead"),
    ("ctr", "block-cipher"),
    ("curve25519_dalek", "asymmetric"),
    ("eax", "aead"),
    ("ecdsa", "asymmetric"),
    ("ed25519", "asymmetric"),
    ("ed25519_dalek", "asymmetric"),
    ("ed448_goldilocks", "asymmetric"),
    ("fips203", "kem"),
    ("fips204", "asymmetric"),
    ("fips205", "asymmetric"),
    ("hkdf", "kdf"),
    ("hmac", "mac"),
    ("hpke", "asymmetric"),
    ("jsonwebtoken", "token"),
    ("k256", "asymmetric"),
    ("md5", "hash"),
    ("ml_dsa", "asymmetric"),
    ("ml_kem", "kem"),
    ("native_tls", "protocol"),
    ("ocb3", "aead"),
    ("openssl", "protocol"),
    ("oqs", "crypto"),
    ("p256", "asymmetric"),
    ("p384", "asymmetric"),
    ("p521", "asymmetric"),
    ("pbkdf2", "kdf"),
    ("poly1305", "mac"),
    ("rcgen", "certificate"),
    ("rsa", "asymmetric"),
    ("rustls", "protocol"),
    ("rustls_pemfile", "certificate"),
    ("rustls_post_quantum", "protocol"),
    ("scrypt", "kdf"),
    ("sha1", "hash"),
    ("sha2", "hash"),
    ("sha3", "hash"),
    ("slh_dsa", "asymmetric"),
    ("tokio_rustls", "protocol"),
    ("webpki", "certificate"),
    ("x25519_dalek", "asymmetric"),
    ("x448", "asymmetric"),
    ("x509_parser", "certificate"),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn segments(path: &str) -> Vec<String> {
        path.split("::").map(str::to_string).collect()
    }

    fn algorithm(path: &str) -> Option<String> {
        lookup(&segments(path)).map(|found| found.rule.algorithm.clone())
    }

    #[test]
    fn rules_name_the_published_items() {
        assert_eq!(
            algorithm("aws_lc_rs::agreement::ECDH_P521").as_deref(),
            Some("ECDH-P521")
        );
        // ring has no P-521 agreement and no KEM.
        assert_eq!(algorithm("ring::agreement::ECDH_P521"), None);
        assert_eq!(algorithm("ring::kem::ML_KEM_768"), None);
        assert_eq!(
            algorithm("rustls::crypto::ring::kx_group::X25519MLKEM768"),
            None
        );
        assert_eq!(
            algorithm("aes_gcm::Aes256Gcm::new").as_deref(),
            Some("AES-256-GCM")
        );
        // A constant is not a namespace.
        assert_eq!(algorithm("ring::digest::SHA256::output_len"), None);
        // Naming the config type alone builds nothing.
        assert_eq!(algorithm("rustls::ClientConfig"), None);
    }

    #[test]
    fn slh_dsa_sets_follow_the_csor_order() {
        for (path, oid) in [
            ("slh_dsa::Sha2_128s", "2.16.840.1.101.3.4.3.20"),
            ("slh_dsa::Sha2_256f", "2.16.840.1.101.3.4.3.25"),
            ("slh_dsa::Shake256f", "2.16.840.1.101.3.4.3.31"),
        ] {
            assert_eq!(lookup(&segments(path)).expect(path).rule.oid, Some(oid));
        }
    }
}
