# cdxrs: Rust-native BOM validation and fetch

cdxrs is an optimization, not a requirement. It is a Rust binary that cdxgen routes two operations through when present: BOM validation and batched registry metadata fetch. cdxgen carries a JavaScript implementation of both and falls back to it whenever the binary is unavailable: missing, wrong major version, disabled, or failed.

The fallback is silent by design, and cdxgen's golden test asserts that `CDXGEN_RS_DISABLE=all` produces byte-identical output, which is what makes taking it silently safe. That constraint shapes the tool: a subcommand earns its place only when it measurably beats the JavaScript path on a real corpus.

## Install

```bash
cd thirdparty/cdxrs
cargo build --release
target/release/cdxrs --help
```

Or point cdxgen at a custom build with `CDXRS_CMD`.

## Command surface

```
cdxrs [OPTIONS] [COMMAND]

  info            Print BOM summary statistics
  schema-version  Print the supported CycloneDX spec versions
  validate        Validate a CycloneDX BOM (schema + semantic checks)
  fetch           Fetch a batch of registry URLs in parallel, with an on-disk cache

  -i, --input <INPUT>           Input file path ("-" for stdin) [default: -]
  -o, --output <OUTPUT>         Output file path ("-" or omitted for stdout)
      --max-input-bytes <BYTES> Maximum input size (default: 2 GB)
```

cdxgen routes only `validate` and `fetch`. The other two exist for direct use and for the bridge's probes: `--version` for the major version, and `schema-version`, whose `capabilities` list names optional behaviour: `fetch-github-token`, `fetch-internal-policy`, and `fetch-deps-dev` for builds that know the limits for deps.dev. cdxgen sends the requests to deps.dev to cdxrs only when it sees that marker, and makes them itself otherwise.

## validate

```console
$ cdxrs validate --input bom.json
{
  "valid": true,
  "specVersion": "1.7",
  "findings": [
    {
      "id": "metadata.component-version-missing",
      "severity": "warning",
      "path": "/metadata/component/version",
      "message": "Version is missing for metadata.component. ..."
    }
  ],
  "summary": { "error": 0, "warning": 1, "info": 0 }
}
```

Validation has two layers. Schema validation runs against vendored CycloneDX 1.6 and 1.7 schemas. Semantic rules then check what a schema cannot express: purl well-formedness, SPDX license expressions, metadata completeness. The catalogue of rules is documented in cdxgen's `docs/VALIDATION_RULES.md`, which is the contract both the Rust and JavaScript implementations satisfy.

`valid` is false only when at least one `error` finding exists. Warnings never invalidate a BOM, so the field can gate CI without warning noise becoming a build break.

Coverage includes the CycloneDX 1.7 additions cdxgen emits: root-level `citations`, `algorithmFamily` and `ellipticCurve`, and `metadata.distributionConstraints.tlp`.

## fetch

`fetch` takes a batch of registry URLs and fetches them in parallel with per-host concurrency limits, a TTL- and size-bounded on-disk cache, and credential redaction. It exists because registry metadata is a large fraction of scan wall time and most of the latency is waiting on sockets, which is exactly where a small native process with tight connection handling wins.

The URLs come from the scanned lockfiles, so every size and name derived from them is treated as untrusted. Three bounds follow from that:

- A single body is capped at 50 MiB decoded (`--max-body-bytes`), abandoned mid-stream.
- A body whose decoded size passes 100x the bytes received for it (once past 1 MiB decoded) is refused; gzip is decoded by cdxrs itself so the two sizes can be compared, because a decompressing HTTP client deletes `Content-Length` on the way past, after which no ratio exists. Registry metadata does not compress anywhere near 100:1.
- The whole batch may hold at most 512 MiB of bodies in total (`--max-total-bytes`, 0 disables). Bodies served from the cache count as well as fetched ones, and a body refused for its size or for malformed JSON gives its share back. Requests that would cross the limit come back as individual failures (`batch decoded-body budget exhausted`), counted in `stats.budgetExhausted`.

Bodies are held as the JSON text received, checked to be well formed but never parsed into a tree, so the budget is also a bound on memory: a parsed tree of small values takes about 30 times the bytes of its text. Coalesced duplicates share one body rather than a copy per caller. A result refused by any of these limits carries `refused: true`, which tells the caller that fetching the same URL again elsewhere would only fetch the same body.

The cache directory for a host is `<cache dir>/cdxrs-fetch/<host>/`, and the host is validated before it becomes a directory name: `.`, `..`, percent-encoded dot spellings, separators, characters Windows forbids, reserved device names and trailing dots are all refused, so such a URL is neither cached nor swept.

`fetch` reads no credential from its environment. A request may carry a `githubToken` field, which cdxgen sets only on GitHub API URLs it composed itself (the repository licence lookups), never on a URL taken from the scanned project. cdxrs sends that token as `Authorization: Bearer` with that request alone, and only when the URL is https on the default port to `github.com` or `api.github.com` with no userinfo; any other request goes out without it. A host that receives the token gets its authenticated concurrency and rate budget for that run. A redirect to another host, port or scheme drops the header. The token keeps the request out of the anonymous cache entries for the same URL, and it is never written to the cache, logged or echoed. A 403 or 429 that reports a spent quota comes back with `quotaExhausted: true` and, when the host said, `retryAfterSecs`, so cdxgen can pause the host. cdxrs builds that support this list `fetch-github-token` under `capabilities` in `cdxrs schema-version`, and cdxgen sends GitHub requests to cdxrs only when it sees that marker.

### Internal package names

A batch may carry a `policy` object next to `requests`, which tells cdxrs which URLs it must not send because they name the organization's own packages. cdxgen filters those names before it hands a batch over, so this is a second check, and the only one that sees where a redirect leads.

```json
{
  "requests": [
    {
      "id": "https://registry.npmjs.org/@acme%2Fbilling",
      "url": "https://registry.npmjs.org/@acme%2Fbilling"
    }
  ],
  "policy": {
    "trustedHosts": ["npm.corp.invalid", "mirror.corp.invalid:8443"],
    "internalTokens": [
      { "text": "@acme/", "anchored": true },
      { "text": "com/acme/", "anchored": true, "hosts": ["repo1.maven.org"] },
      { "text": "acme-internal", "anchored": false }
    ]
  }
}
```

The request above is answered without being sent:

```json
{
  "id": "https://registry.npmjs.org/@acme%2Fbilling",
  "ok": false,
  "status": "refused-internal",
  "error": "refused-internal",
  "fromCache": false,
  "revalidated": false
}
```

A URL is refused when its host is not in `trustedHosts` and its path or query contains one of the tokens.

| Field | Meaning |
| --- | --- |
| `trustedHosts` | Optional. Hosts that may receive internal names. A name is compared whole and without regard to case or a trailing dot, never by suffix, so `corp.invalid` does not cover `npm.corp.invalid`. An entry with a port covers that port only; without one it covers every port. |
| `internalTokens[].text` | The literal part of a pattern, folded and lowercased by the caller. It may not be empty. |
| `internalTokens[].anchored` | `true`: the token must begin a path segment or a query value, so `acme-` matches `/pypi/acme-lib/json` and not `/pypi/not-acme-lib/json`. `false`: it may appear anywhere in the path or query. |
| `internalTokens[].hosts` | Optional, not empty. The token applies to these hosts only, written as in `trustedHosts`. Without it the token applies to every untrusted host. |

Before comparing, the path and the query are percent-decoded once, lowercased, stripped of the `!` in Go module proxy case escapes (`!acme` becomes `acme`), and runs of `/` are folded into one. The host is the one the request would go to, so user info such as `https://npm.corp.invalid@registry.npmjs.org/` does not pass for it. A `+` in a query is compared both as written and as a space. A malformed percent escape is left as written and bytes that are not UTF-8 are replaced, so neither hides the rest of the URL. A URL that does not parse, or has no host, is refused while a policy is present.

The host name itself and the fragment are not searched. An anchored token is matched at the start of a query value only, not inside it, so a value such as `q=g:"com.acme"` needs an unanchored token.

A refused request takes no connection or rate limit slot and is neither read from nor written to the cache, offline mode included. Every redirect is checked the same way before it is followed, and a refused one is reported as `refused-internal` without falling back to a cached copy. With a policy, cdxrs also sends no `Referer` when it follows a redirect, because the previous URL may name an internal package on a trusted host.

Refusals are counted in `stats.refusedInternal` (requests) and `stats.hosts.<host>.refusedInternal` (fetches kept from that host, which after a redirect is the redirect target). A URL that does not parse is counted under `?`. The per-host stderr records carry the same count, and no log record holds a refused URL, a token or a package name. While a policy is present, warnings about other responses name the origin only, without the path.

A policy with a missing, mistyped or unknown field is a protocol error: cdxrs exits with code 1 and sends nothing. The error names the field by position and never quotes it. A batch with no `policy` (or `null`) is handled as it always was. The JSON Schema for both envelopes is `thirdparty/cdxrs/schemas/fetch/batch.schema.json`.

A build that enforces the policy lists `fetch-internal-policy` under `capabilities` in `cdxrs schema-version`. An older build ignores the field, so a caller must see that entry before it relies on the policy.

### Extra certificate authority

cdxrs verifies TLS with the platform's own trust store (through `rustls-platform-verifier`): the keychain on macOS, the system certificate APIs on Windows and the system certificate files on Linux. Set `CDXRS_EXTRA_CA_FILE` to a PEM file to trust the certificate authorities in it as well, for example those of a recording or inspecting proxy. A file that cannot be read, holds no certificate or holds a broken one stops the run with exit code 1.

`SSL_CERT_FILE` keeps the meaning the platform gives it. On Linux and other non-Apple Unix systems it (with `SSL_CERT_DIR`) replaces the system certificate files, and `CDXRS_EXTRA_CA_FILE` adds to whatever it names. macOS and Windows do not read it.

## Byte-identical round-trips

The I/O path uses untyped JSON values, so unknown fields survive and key order stays deterministic. A BOM that goes through cdxrs validate comes out the same BOM. This is a hard requirement for a tool that sits inside a generation pipeline: an accelerator that rewrites the document it was asked to check is a bug factory.

## Version pinning and fallback behavior

cdxgen pins cdxrs by major version. On a mismatch the bridge logs once and uses JavaScript; it does not error. Operationally that sets a release order: publish the plugins package before releasing a cdxgen version that expects a new cdxrs major, and nothing anywhere will complain.

Output size has a limit too. The bridge collects a subcommand's stdout into a single JavaScript string, and V8 strings cannot exceed 0x1fffffe8 (~512 MB) characters, so cdxgen stops a child whose stdout passes that ceiling (lowerable via `CDXGEN_RS_MAX_STDOUT_BYTES`) instead of dying at the concat (cdxgen issue 4393). A workspace-scale `fetch` batch of full npm packuments crossed it, so cdxgen sends `fetch` at most 250 URLs per run and splits a run that still overflows in half; only a single URL that is too large on its own falls back to JavaScript. `cdxrs fetch --output <file>` writes the envelope to a file instead of stdout, which `thirdparty/cdxrs/tests/fetch.rs` covers.

If you suspect the accelerator never ran, do not look for errors, look for the absence of speed:

```bash
CDXGEN_RS_DISABLE=all cdxgen -t pnpm -o /tmp/a.json .
cdxgen -t pnpm -o /tmp/b.json .
cmp /tmp/a.json /tmp/b.json   # identical output, different wall time
```
