//! Refusal of URLs that name internal packages.
//!
//! The batch's optional `policy` object lists trusted hosts and the literal
//! parts of the internal package patterns. A request to any other host whose
//! path or query contains one of those parts is never sent. cdxgen filters
//! internal names before it hands a batch over, so this is a second check,
//! and the only one that sees where a redirect leads.
//!
//! Nothing here echoes the policy: the `Debug` form shows counts only and the
//! errors name a field by position, never by value.

use serde_json::Value;
use url::Url;

/// A host as the policy compares it: lowercased, without a trailing dot, with
/// an optional port. Comparison is exact, never by suffix.
#[derive(Clone, PartialEq, Eq)]
struct HostRule {
    host: String,
    /// `None` matches every port.
    port: Option<u16>,
}

impl HostRule {
    fn parse(entry: &str) -> Option<Self> {
        let (host, port) = if entry.starts_with('[') {
            let end = entry.find(']')? + 1;
            let (host, rest) = entry.split_at(end);
            match rest.strip_prefix(':') {
                Some(port) => (host.to_string(), Some(port)),
                None if rest.is_empty() => (host.to_string(), None),
                None => return None,
            }
        } else {
            match entry.matches(':').count() {
                0 => (entry.to_string(), None),
                1 => {
                    let (host, port) = entry.split_once(':')?;
                    (host.to_string(), Some(port))
                }
                // An IPv6 address written without brackets.
                _ => (format!("[{entry}]"), None),
            }
        };
        let port = match port {
            Some(port) => Some(port.parse().ok()?),
            None => None,
        };
        let host = normalize_host(&url::Host::parse(&host).ok()?.to_string());
        (!host.is_empty()).then_some(Self { host, port })
    }

    fn matches(&self, host: &str, port: Option<u16>) -> bool {
        self.host == host && self.port.is_none_or(|p| Some(p) == port)
    }
}

fn normalize_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Clone)]
struct Token {
    text: String,
    anchored: bool,
    /// The only hosts the token applies to; `None` for every untrusted host.
    hosts: Option<Vec<HostRule>>,
}

/// A compiled `policy` object.
#[derive(Clone)]
pub struct InternalPolicy {
    trusted: Vec<HostRule>,
    tokens: Vec<Token>,
}

impl std::fmt::Debug for InternalPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "InternalPolicy({} trusted host(s), {} token(s))",
            self.trusted.len(),
            self.tokens.len()
        )
    }
}

impl InternalPolicy {
    /// Compile the `policy` object of a batch.
    ///
    /// Anything unexpected is an error, including an unknown field, because a
    /// part of the policy that is silently skipped is a name that gets sent.
    ///
    /// # Errors
    ///
    /// A message naming the offending field by position, never its value.
    pub fn from_value(value: &Value) -> Result<Self, String> {
        let object = object_with(value, "policy", &["trustedHosts", "internalTokens"])?;
        let trusted = match object.get("trustedHosts") {
            Some(hosts) => host_rules(hosts, "trustedHosts")?,
            None => Vec::new(),
        };
        let entries = object
            .get("internalTokens")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("internalTokens must be an array"))?;
        let mut tokens = Vec::with_capacity(entries.len());
        for (i, entry) in entries.iter().enumerate() {
            let at = format!("internalTokens[{i}]");
            let token = object_with(entry, &at, &["text", "anchored", "hosts"])?;
            let text = token
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid(&format!("{at}.text must be a string")))?;
            let anchored = token
                .get("anchored")
                .and_then(Value::as_bool)
                .ok_or_else(|| invalid(&format!("{at}.anchored must be a boolean")))?;
            let mut text = normalize_text(text);
            if anchored {
                text = text.trim_start_matches('/').to_string();
            }
            if text.is_empty() {
                return Err(invalid(&format!("{at}.text is empty")));
            }
            let hosts = match token.get("hosts") {
                Some(hosts) => {
                    let at = format!("{at}.hosts");
                    let rules = host_rules(hosts, &at)?;
                    if rules.is_empty() {
                        return Err(invalid(&format!("{at} is empty")));
                    }
                    Some(rules)
                }
                None => None,
            };
            tokens.push(Token {
                text,
                anchored,
                hosts,
            });
        }
        Ok(Self { trusted, tokens })
    }

    /// The host to report when `url` must not be sent, or `None` when it may.
    /// A URL that does not parse, or has no host, is refused and reported
    /// as `?`.
    pub fn refused_host(&self, url: &str) -> Option<String> {
        match Url::parse(url) {
            Ok(parsed) => self.refused_url(&parsed),
            Err(_) => Some("?".to_string()),
        }
    }

    /// [`Self::refused_host`] for a URL that is already parsed.
    pub fn refused_url(&self, url: &Url) -> Option<String> {
        let Some(raw_host) = url.host_str() else {
            return Some("?".to_string());
        };
        let host = normalize_host(raw_host);
        let port = url.port_or_known_default();
        if self.trusted.iter().any(|rule| rule.matches(&host, port)) {
            return None;
        }
        let target = Target::new(url);
        self.tokens
            .iter()
            .filter(|token| {
                token
                    .hosts
                    .as_ref()
                    .is_none_or(|rules| rules.iter().any(|rule| rule.matches(&host, port)))
            })
            .any(|token| target.contains(token))
            .then(|| raw_host.to_string())
    }
}

/// The parts of a URL the tokens are compared with, decoded.
struct Target {
    path: String,
    /// The whole query, once with `+` kept and once with `+` read as a space.
    queries: Vec<String>,
    /// Each query value (or bare item), in the same two readings.
    values: Vec<String>,
}

impl Target {
    fn new(url: &Url) -> Self {
        let mut queries = Vec::new();
        let mut values = Vec::new();
        if let Some(query) = url.query() {
            queries = readings(query);
            // Split before decoding, so an encoded `&` or `=` stays in its
            // value.
            for item in query.split('&') {
                let value = item.split_once('=').map_or(item, |(_, value)| value);
                values.extend(readings(value));
            }
        }
        Self {
            path: decode(url.path()),
            queries,
            values,
        }
    }

    fn contains(&self, token: &Token) -> bool {
        let text = token.text.as_str();
        if !token.anchored {
            return self.path.contains(text) || self.queries.iter().any(|q| q.contains(text));
        }
        // Every position after a `/` starts a segment. The token may span
        // several segments, as `com/acme` does.
        self.path
            .match_indices('/')
            .any(|(i, _)| self.path[i + 1..].starts_with(text))
            || self
                .values
                .iter()
                .any(|v| v.trim_start_matches('/').starts_with(text))
    }
}

/// A query component decoded with `+` kept, and with `+` as a space when it
/// has one.
fn readings(raw: &str) -> Vec<String> {
    let mut out = vec![decode(raw)];
    if raw.contains('+') {
        out.push(decode(&raw.replace('+', " ")));
    }
    out
}

/// Percent-decode once, then [`normalize_text`]. A malformed escape stays as
/// written and bytes that are not UTF-8 become U+FFFD, so the rest of the
/// string is still compared.
fn decode(raw: &str) -> String {
    let bytes = percent_encoding::percent_decode_str(raw);
    normalize_text(&bytes.decode_utf8_lossy())
}

/// Lowercase, drop the `!` of a Go module proxy case escape (`!x`), and fold
/// runs of `/` into one.
fn normalize_text(text: &str) -> String {
    let lower = text.to_lowercase();
    let mut out = String::with_capacity(lower.len());
    let mut chars = lower.chars().peekable();
    while let Some(c) = chars.next() {
        let go_escape = c == '!' && chars.peek().is_some_and(|next| next.is_alphabetic());
        let repeated_slash = c == '/' && out.ends_with('/');
        if !go_escape && !repeated_slash {
            out.push(c);
        }
    }
    out
}

fn invalid(what: &str) -> String {
    format!("invalid policy: {what}")
}

fn object_with<'a>(
    value: &'a Value,
    at: &str,
    fields: &[&str],
) -> Result<&'a serde_json::Map<String, Value>, String> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid(&format!("{at} must be an object")))?;
    if object.keys().any(|key| !fields.contains(&key.as_str())) {
        return Err(invalid(&format!("{at} has an unknown field")));
    }
    Ok(object)
}

fn host_rules(value: &Value, at: &str) -> Result<Vec<HostRule>, String> {
    value
        .as_array()
        .ok_or_else(|| invalid(&format!("{at} must be an array")))?
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            entry
                .as_str()
                .and_then(HostRule::parse)
                .ok_or_else(|| invalid(&format!("{at}[{i}] is not a host name")))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn policy(value: Value) -> InternalPolicy {
        InternalPolicy::from_value(&value).expect("policy compiles")
    }

    fn one(text: &str, anchored: bool) -> InternalPolicy {
        policy(json!({
            "trustedHosts": [],
            "internalTokens": [{ "text": text, "anchored": anchored }],
        }))
    }

    fn assert_refused(policy: &InternalPolicy, refused: bool, urls: &[&str]) {
        for url in urls {
            assert_eq!(policy.refused_host(url).is_some(), refused, "{url}");
        }
    }

    #[test]
    fn npm_scopes_are_found_however_they_are_encoded() {
        let policy = one("@cdxcanary/", true);
        assert_refused(
            &policy,
            true,
            &[
                "https://registry.npmjs.org/@cdxcanary/billing",
                "https://registry.npmjs.org/@cdxcanary%2Fbilling",
                "https://registry.npmjs.org/@cdxcanary%2fbilling",
                "https://registry.npmjs.org/%40cdxcanary%2Fbilling",
                "https://registry.npmjs.org/%40CdxCanary/billing",
                "https://registry.npmjs.org//@cdxcanary//billing",
                "https://registry.npmjs.org/%2F@cdxcanary/billing",
                "https://registry.npmjs.org/x/../@cdxcanary/billing",
                "https://registry.npmjs.org\\@cdxcanary\\billing",
                "https://api.example.org/pkg?name=%40cdxcanary%2Fbilling",
                "https://api.example.org/pkg?name=/@cdxcanary/billing",
                "https://api.example.org/pkg?a=1&@cdxcanary/billing",
            ],
        );
        assert_refused(
            &policy,
            false,
            &[
                "https://registry.npmjs.org/cdxcanary",
                "https://registry.npmjs.org/not@cdxcanary/billing",
                "https://registry.npmjs.org/left-pad#@cdxcanary/billing",
                // One level of decoding only.
                "https://registry.npmjs.org/%2540cdxcanary/billing",
            ],
        );
    }

    #[test]
    fn an_anchored_token_matches_only_at_a_segment_or_value_start() {
        let anchored = one("cdxcanary-", true);
        let unanchored = one("cdxcanary-", false);
        let urls = [
            "https://pypi.org/pypi/not-cdxcanary-thing/json",
            "https://api.example.org/s?q=a+cdxcanary-thing",
            "https://api.example.org/s?cdxcanary-key=1x",
        ];
        assert_refused(&anchored, false, &urls);
        assert_refused(&unanchored, true, &urls);
        assert_refused(
            &anchored,
            true,
            &[
                "https://pypi.org/pypi/cdxcanary-thing/json",
                "https://api.example.org/s?q=cdxcanary-thing",
                "https://api.example.org/s?q=x%26y&r=cdxcanary-thing",
            ],
        );
    }

    #[test]
    fn a_token_may_span_segments() {
        let policy = one("com/cdxcanary", true);
        assert_refused(
            &policy,
            true,
            &[
                "https://repo1.maven.org/maven2/com/cdxcanary/lib/1.0/lib-1.0.pom",
                "https://repo1.maven.org/maven2/com//cdxcanary/lib",
                "https://repo1.maven.org/maven2/com%2Fcdxcanary/lib",
            ],
        );
        assert_refused(
            &policy,
            false,
            &["https://repo1.maven.org/maven2/telecom/cdxcanary/lib"],
        );
    }

    #[test]
    fn a_plus_is_literal_in_a_path_and_either_thing_in_a_query() {
        assert_refused(
            &one("cdxcanary++", true),
            true,
            &[
                "https://e.org/cdxcanary++",
                "https://e.org/x?n=cdxcanary++",
                "https://e.org/x?n=cdxcanary%2B%2B",
            ],
        );
        let spaced = one("cdxcanary lib", true);
        assert_refused(&spaced, true, &["https://e.org/x?n=cdxcanary+lib"]);
        assert_refused(&spaced, false, &["https://e.org/cdxcanary+lib"]);
    }

    #[test]
    fn go_case_escapes_are_removed() {
        let policy = one("github.com/cdxcanary/billing", true);
        assert_refused(
            &policy,
            true,
            &[
                "https://proxy.golang.org/github.com/!cdx!canary/!billing/@v/list",
                "https://proxy.golang.org/github.com/%21cdx%21canary/billing/@v/list",
            ],
        );
    }

    #[test]
    fn bad_escapes_and_bad_utf8_do_not_hide_a_name() {
        let policy = one("@cdxcanary/", true);
        assert_refused(
            &policy,
            true,
            &[
                "https://e.org/%zz/@cdxcanary/a",
                "https://e.org/%4/%40cdxcanary/a",
                "https://e.org/%ff%fe/%40cdxcanary/a",
                "https://e.org/%40cdxcanary/%c0%af",
                "https://e.org/x?q=%&r=%40cdxcanary/%e2%82",
            ],
        );
        assert_refused(&policy, false, &["https://e.org/%zz/%ff"]);
    }

    #[test]
    fn a_url_that_cannot_be_judged_is_refused() {
        let policy = one("@cdxcanary/", true);
        for url in [
            "not a url",
            "https://",
            "https://[bad/x",
            "data:text/plain,x",
            "file:///tmp/x",
        ] {
            assert_eq!(policy.refused_host(url).as_deref(), Some("?"), "{url}");
        }
    }

    #[test]
    fn trusted_hosts_match_exactly() {
        let policy = policy(json!({
            "trustedHosts": ["NPM.Corp.Invalid.", "port.corp.invalid:8443", "[::1]", "127.0.0.1"],
            "internalTokens": [{ "text": "@cdxcanary/", "anchored": true }],
        }));
        assert_refused(
            &policy,
            false,
            &[
                "https://npm.corp.invalid/@cdxcanary/a",
                "http://npm.CORP.invalid.:8080/@cdxcanary/a",
                "https://user:pw@npm.corp.invalid/@cdxcanary/a",
                "https://port.corp.invalid:8443/@cdxcanary/a",
                "http://[0:0:0:0:0:0:0:1]:9/@cdxcanary/a",
                "http://127.1:9/@cdxcanary/a",
            ],
        );
        assert_refused(
            &policy,
            true,
            &[
                "https://evil-npm.corp.invalid/@cdxcanary/a",
                "https://a.npm.corp.invalid/@cdxcanary/a",
                "https://npm.corp.invalid.example.org/@cdxcanary/a",
                "https://corp.invalid/@cdxcanary/a",
                "https://port.corp.invalid/@cdxcanary/a",
                "https://npm.corp.invalid@registry.npmjs.org/@cdxcanary/a",
                "https://npm.corp.invalid:443@registry.npmjs.org/@cdxcanary/a",
                "https://registry.npmjs.org\\@npm.corp.invalid/@cdxcanary/a",
            ],
        );
    }

    #[test]
    fn a_host_limited_token_applies_to_those_hosts_only() {
        let policy = policy(json!({
            "internalTokens": [{
                "text": "@cdxcanary/",
                "anchored": true,
                "hosts": ["Registry.NPMJS.org"],
            }],
        }));
        assert_refused(
            &policy,
            true,
            &[
                "https://registry.npmjs.org/@cdxcanary/a",
                "https://registry.npmjs.org./@cdxcanary/a",
            ],
        );
        assert_refused(
            &policy,
            false,
            &[
                "https://pypi.org/@cdxcanary/a",
                "https://sub.registry.npmjs.org/@cdxcanary/a",
            ],
        );
    }

    #[test]
    fn a_broken_policy_is_refused_without_echoing_it() {
        for value in [
            json!("cdxcanary"),
            json!({}),
            json!({ "internalTokens": ["cdxcanary"] }),
            json!({ "internalTokens": [{ "text": "", "anchored": true }] }),
            json!({ "internalTokens": [{ "text": "//", "anchored": true }] }),
            json!({ "internalTokens": [{ "text": "cdxcanary" }] }),
            json!({ "internalTokens": [{ "text": "cdxcanary", "anchored": "cdxcanary" }] }),
            json!({ "internalTokens": [{ "text": "cdxcanary", "anchored": true, "hosts": [] }] }),
            json!({ "internalTokens": [{ "text": "x", "anchored": true, "cdxcanary": 1 }] }),
            json!({ "internalTokens": [], "trustedHosts": ["https://cdxcanary/"] }),
            json!({ "internalTokens": [], "trustedHosts": ["cdxcanary:port"] }),
            json!({ "internalTokens": [], "trustedHosts": "cdxcanary" }),
            json!({ "internalTokens": [], "cdxcanary": [] }),
        ] {
            let message = InternalPolicy::from_value(&value).expect_err("rejected");
            assert!(message.starts_with("invalid policy: "), "{message}");
            assert!(!message.contains("cdxcanary"), "{message}");
        }
    }

    #[test]
    fn debug_output_shows_counts_only() {
        let policy = policy(json!({
            "trustedHosts": ["cdxcanary.corp.invalid"],
            "internalTokens": [{ "text": "@cdxcanary/", "anchored": true }],
        }));
        assert!(!format!("{policy:?}").contains("cdxcanary"));
    }
}
