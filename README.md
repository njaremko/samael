# Samael

[![Crates.io][crates-badge]][crates-url]
[![docs.rs][docs-badge]][docs-url]
[![MIT licensed][mit-badge]][mit-url]

[crates-badge]: https://img.shields.io/crates/v/samael.svg
[crates-url]: https://crates.io/crates/samael
[docs-badge]: https://docs.rs/samael/badge.svg
[docs-url]: https://docs.rs/samael
[mit-badge]: https://img.shields.io/crates/l/samael
[mit-url]: https://github.com/njaremko/samael/blob/master/LICENSE

A 100% pure-Rust SAML 2.0 library with **zero C dependencies** and `#![forbid(unsafe_code)]`.

Samael works out of the box with standard `cargo build` on Linux (including static musl), macOS, Windows, and WebAssembly (WASI). It targets Rust edition `2024` with a minimum supported Rust version (MSRV) of **`1.89`**.

Upgrading from `0.0.x`? See [MIGRATING.md](https://github.com/njaremko/samael/blob/master/MIGRATING.md).

Pull requests are welcome.

## Workspace architecture

The workspace is split into five lockstep-versioned (`0.1.0`) crates so metadata, schema, and cryptographic layers compile in parallel:

| Crate | Purpose |
| --- | --- |
| `samael` | Root facade: re-exports, `prelude`, extension traits, `service_provider` (`sp`), and `idp` (`idp`) |
| `samael-core` | Protocol-independent primitives: namespaces, `Copy` algorithm enums, `ToXml` / `ToXmlDocument` / `XmlWriter` / `ParseError`, RFC 3986 URL helpers, `TimingPolicy`, `Attribute`, `EncryptionMethod` / `Mgf`, `KeyInfo`, and `Signature` AST (zero crypto, zero `url`) |
| `samael-metadata` | SAML 2.0 metadata and MDUI types (`EntityDescriptor`, `EntitiesDescriptor`, `Binding`, `NameIdFormat`, helpers; zero crypto) |
| `samael-schema` | SAML 2.0 core, protocol, and XML-Enc AST types (`AuthnRequest`, `Response`, `Assertion`, `EncryptedAssertion`, etc.; zero crypto) |
| `samael-crypto` | Pure-Rust keys/certificates (`PrivateKey`, `PublicKey`, `Certificate`, `SigningCredentials`), C14N 1.0, XMLDSig, HTTP-Redirect signing/verification, and optional XML-Enc |

## Cargo feature flags

All feature flags are strictly additive:

```toml
default = ["sp", "idp", "sha1"]
```

| Feature | Enables |
| --- | --- |
| `metadata` | `samael-metadata` |
| `schema` | `samael-schema` |
| `crypto` | `samael-crypto` (keys, certificates, XMLDSig, C14N 1.0, HTTP-Redirect) |
| `xmlenc` | `crypto` + XML-Enc assertion decryption (`aes`, `aes-gcm`, `cbc`) |
| `cert-builder` | `crypto` + `samael-crypto/cert-builder` (self-signed X.509 certificate builder, DER-encoded directly via `der` with zero `sha1` dependency; also enabled by `idp`) |
| `sp` | Service Provider (`metadata`, `schema`, `crypto`, `xmlenc`, HTTP-Redirect DEFLATE via pure-Rust `flate2`/`miniz_oxide`, `AuthnRequestBindingExt`) |
| `idp` | Identity Provider (`metadata`, `schema`, `crypto`, `cert-builder`, HTTP-Redirect DEFLATE via pure-Rust `flate2`/`miniz_oxide`) |
| `sha1` | Compiles legacy SHA-1 support (`Sha1`, `RsaSha1`, `rsa-oaep-mgf1p`, and `xmlenc11#rsa-oaep` SHA-1 digest / MGF1-SHA1 variants). No-op without `crypto`; **never** adds SHA-1 to `SignaturePolicy::default()`. |
| `rsa-1-5` | *(Off by default.)* Implies `xmlenc` + `crypto` and compiles legacy `xmlenc#rsa-1_5` key transport decryption. Still requires runtime opt-in via `DecryptionConfig::allow_rsa_1_5(true)` (gated on `rsa-1-5`) in `ServiceProvider`, `EncryptedAssertionExt::decrypt_to_xml_allowing_rsa_1_5` in the schema extension trait, or `KeyTransportParams::with_allow_rsa_1_5(true)` in low-level `samael-crypto`. The signed-outer-`Response` restriction is enforced by `ServiceProvider` (low-level `EncryptedAssertionExt` and `decrypt_assertion_key_info` do not verify outer signatures). Distinct from RSASSA-PKCS1-v1_5 signing, which is mandatory in SAML. |

Standalone `samael-crypto` exposes `default = ["xmlenc", "sha1"]`, plus `cert-builder` and `rsa-1-5` (which implies `xmlenc`).

No native C libraries are required to build or use `samael`. (`xmlsec1`, `openssl`, and `libxml2` are included in `nix develop` solely for fixture generation scripts, the `#[ignore]` `xmlsec_interop` differential test, and external conformance suites.)

## Supported algorithms

- **XMLDSig & HTTP-Redirect signatures:**
  - *Allowed by default (`SignaturePolicy::default()`):* `rsa-sha256`, `rsa-sha384`, `rsa-sha512`, `ecdsa-sha256` (P-256), `ecdsa-sha384` (P-384), `ecdsa-sha512` (P-521), with a minimum RSA key size of **2048 bits** (configurable via `SignaturePolicy::with_min_rsa_bits`).
  - *Opt-in legacy:* `rsa-sha224`, and `rsa-sha1` (requires the `sha1` feature).
  - *Dropped in `0.1.0`:* `ecdsa-sha224`, `dsa-sha256`, and `sha256-rsa-MGF1` (unrecognized algorithm URIs still round-trip losslessly in the XML AST via `AlgorithmUri::Unknown`).
- **XMLDSig digests:**
  - *Allowed by default:* `sha256`, `sha384`, `sha512`.
  - *Opt-in legacy:* `sha224`, and `sha1` (requires the `sha1` feature).
- **XML Canonicalization 1.0:**
  - *Allowed by default:* Exclusive C14N 1.0 (with and without comments, including `ec:InclusiveNamespaces`).
  - *Opt-in explicit:* Inclusive C14N 1.0 (with and without comments). Single-transform `[enveloped-signature]` references use implicit Inclusive C14N 1.0 without comments per W3C XMLDSig §4.3.3.5 only when `SignaturePolicy` allows `C14nAlgorithm::Inclusive`.
- **XML-Enc key transport (`xmlenc` feature):**
  - `http://www.w3.org/2009/xmlenc11#rsa-oaep` (SHA-1/256/384/512 × MGF1-SHA1/256/384/512; SHA-1 variants require `sha1`)
  - `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` (requires `sha1`)
  - `http://www.w3.org/2001/04/xmlenc#rsa-1_5` *(requires **both** the `rsa-1-5` Cargo feature and runtime opt-in — `DecryptionConfig::allow_rsa_1_5(true)` (gated on `rsa-1-5`), `EncryptedAssertionExt::decrypt_to_xml_allowing_rsa_1_5`, or `KeyTransportParams::with_allow_rsa_1_5(true)`; restricted to signed outer `Response` envelopes by `ServiceProvider`)*
- **XML-Enc content encryption (`xmlenc` feature):**
  - `aes128-gcm`, `aes192-gcm`, `aes256-gcm`
  - `aes128-cbc`, `aes192-cbc`, `aes256-cbc` *(disabled on unsigned `Response` envelopes by default; opt in via `DecryptionConfig::allow_unsigned_cbc(true)`)*

## Usage

Add `samael` to `Cargo.toml` (no `openssl` or system package required):

```toml
[dependencies]
samael = "0.1.0"

# Recommended for fast RSA key generation in debug builds (this repository already sets it;
# alternatively scope optimization to `rsa`, `crypto-bigint`, and `crypto-primes`):
[profile.dev.package."*"]
opt-level = 2
```

### Service Provider (SP)

```rust,no_run
use std::fs;
use samael::prelude::*;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let idp_metadata = EntityDescriptor::from_xml(&fs::read_to_string("idp-metadata.xml")?)?;
    let key = PrivateKey::from_pem(&fs::read("sp-key.pem")?)?;
    let cert = Certificate::from_pem(&fs::read("sp-cert.pem")?)?;
    let creds = SigningCredentials::new(key, cert)?;

    let sp = ServiceProvider::builder(
        "https://sp.example.com/metadata",
        "https://sp.example.com/saml/acs",
    )
    .signing_credentials(creds)
    .authn_requests_signed(true)
    .build_with_idp(idp_metadata)?;

    let _metadata_xml = sp.metadata()?.to_xml_document()?;
    let sso_url = sp.idp_sso_url(Binding::HttpRedirect).ok_or("missing SSO URL")?;
    let req = sp.make_authn_request(sso_url)?;
    let _redirect_url = sp.redirect_authn_request(&req, "relay-state")?;
    // Or, instead of HTTP-Redirect, send the request via HTTP-POST:
    // let sso_url = sp.idp_sso_url(Binding::HttpPost).ok_or("missing POST SSO URL")?;
    // let req = sp.make_authn_request(sso_url)?;
    // let _post_html = sp.post_authn_request(&req, "relay-state")?.to_html_form();

    // In your POST /saml/acs handler, verify the base64 `SAMLResponse` form parameter
    // against the `req.id` from whichever binding above initiated the login:
    let encoded_saml_response = "...";
    let verified: VerifiedAssertion =
        sp.parse_post_response(encoded_saml_response, ExpectedRequest::One(&req.id))?;
    // Persist `verified.assertion_id()` until `verified.replay_until()` to block replays.
    println!(
        "subject={:?} replay_until={}",
        verified.subject_name_id(),
        verified.replay_until()
    );
    Ok(())
}
```

### Identity Provider (IdP)

```rust,no_run
use std::fs;
use samael::prelude::*;

fn handle_redirect_authn_request(raw_query: &str) -> Result<String, Box<dyn std::error::Error>> {
    let key = PrivateKey::from_pem(&fs::read("idp-key.pem")?)?;
    let cert = Certificate::from_pem(&fs::read("idp-cert.pem")?)?;
    let idp = IdentityProvider::new(SigningCredentials::new(key, cert)?);
    let sp = SpMetadata::from_xml(&fs::read_to_string("sp-metadata.xml")?)?;

    // Or `UnverifiedAuthnRequest::from_post(saml_request_b64)?` for HTTP-POST.
    let validated = UnverifiedAuthnRequest::from_redirect_query(raw_query)?
        .verify_and_validate(&sp, "https://idp.example.com/sso")?;
    // Check the resolved ACS binding and local session policy (`force_authn`, `is_passive`, etc.).
    if validated.acs_binding() != Binding::HttpPost.uri() {
        return Err("unsupported ACS binding".into());
    }

    // Defaults to `ResponseSigning::ResponseAndAssertion` when SP metadata sets
    // `WantAssertionsSigned="true"`, otherwise `ResponseSigning::Response`.
    let params =
        AuthnResponseParams::for_request("https://idp.example.com", &validated, "alice@example.com");
    Ok(idp.sign_authn_response(&params)?)
}
```

## Building and testing from a repository checkout

```sh
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --check
cargo test -p samael --all-features --test xmlsec_interop -- --ignored # requires `xmlsec1` and `openssl` on PATH
```

WebAssembly targets checked in CI:

```sh
cargo check --locked --target wasm32-unknown-unknown -p samael --no-default-features --features metadata,schema
cargo check --locked --workspace --target wasm32-wasip2 --all-features
```

On `wasm32-unknown-unknown`, there is no default OS clock or RNG: use `*_at` / `*_with_rng` methods (or enable `jiff/js`), and when enabling `crypto`, `sp`, or `idp`, prefer `wasm32-wasip2` or configure `getrandom`'s `wasm_js` backend alongside `jiff/js`.

For deterministic simulation testing (DST) and reproducible signing, decryption, or ID/certificate generation, `samael-crypto` (and root `samael` under `crypto`, intentionally omitted from `prelude`) exposes `EntropySource`, `EntropyError`, `SystemRng`, and `*_with_rng` / `*_and_rng` variants alongside `samael::timing::truncate_millis` (re-exported from `samael_core::timing::truncate_millis`; exercised by `tests/sso_dst/`). Property-based tests use `hegeltest` (`static-engine`, pure-Rust in-process dev-dependency; all workspace Hegel tests are unpinned and scale with `HEGEL_TEST_CASES`, except the `#[ignore]` subprocess-spawning `xmllint` differential C14N test in `tests/conformance_suites.rs`, which pins `test_cases = 32`), including stateful models such as `SsoStateMachine` in `tests/sso_dst/`. Third-party interoperability and regression tests against vendored `ruby-saml` and `node-saml` fixtures live in `tests/third_party_saml.rs` (run as part of `cargo test --workspace --all-features`).

This repository also includes a pure [Nix](https://nixos.org) flake (pinned to `nixos-26.11`, Rust `1.100.1`, and `xmlsec` `1.3.12`):

- `nix build` builds the workspace (`--locked --workspace --all-features`).
- `nix flake check` runs `samael`, `samael-clippy`, `samael-doc` (`--all-features`), `samael-fmt`, `samael-audit`, `samael-nextest`, `samael-features` (feature-matrix checks for `samael` including `sp,idp,rsa-1-5` and standalone `samael-crypto`, dependency-isolation assertions, `--no-default-features`/`cert-builder`/`sp`/`idp`/`xmlenc`/`schema_crypto` feature-scoped tests, `xmlsec_interop` `--no-run` without `sha1`, `sso_dst` executed without `rsa-1-5`, `third_party_saml` `--no-run` with `sp,sha1`, `conformance_suites` `--no-run` with `sp,idp,sha1,rsa-1-5`, the non-test `getrandom`/`SysRng` guard across `crates/*/src`, `src`, `tests/sso_dst`, and `tests/common` outside `samael-crypto/src/rng.rs`, workspace doctests via `--workspace --all-features --doc`, offline `samael-core` packaging via `cargo package --no-verify`, and `cargo package --list` manifest assertions verifying `LICENSE`/`README.md` inclusion (plus `CHANGELOG.md`/`MIGRATING.md` for `samael`) and fixture exclusion across all 5 crates), `samael-xmlsec-diff` (runs the `#[ignore]` `xmlsec_interop` test with `xmlsec` and `openssl`), `samael-conformance` (runs the `#[ignore]` `tests/conformance_suites.rs` external conformance suites with `libxml2` (`xmllint`), covering `lsh123/xmlsec`, W3C `xmlconf`, `C2SP/wycheproof`, OASIS SAML 2.0 XSDs via `xmllint`, and `mattermost/xml-roundtrip-validator`, plus `xmllint` differential C14N), and `samael-msrv` (checks `--workspace --all-features` on Rust `1.89.0`). All non-MSRV Cargo checks build with `RUSTFLAGS="-D warnings"`.
- `nix develop` enters a dev shell with the Rust toolchain, `cargo-audit`, `cargo-nextest`, `xmlsec`, `openssl`, and `libxml2`.

## Security notes

- **Replay protection:** `samael` is stateless. Callers **must** persist every accepted `VerifiedAssertion::assertion_id()` until `VerifiedAssertion::replay_until()` (which accounts for matched/valid bearer confirmations, `Conditions/@NotOnOrAfter`, and configured clock skew) and reject duplicates, and should consume matched `AuthnRequest` IDs after a single use.
- **IdP-initiated SSO:** Choose request-correlation expectations explicitly per call with `ExpectedRequest` (`One`, `AnyOf`, `IdpInitiated`, or `SpOrIdpInitiated`). Only pass `IdpInitiated` or `SpOrIdpInitiated` when your threat model requires unsolicited responses.
- **Metadata advertisement vs. assertion-signature enforcement:** `ServiceProviderBuilder::want_assertions_signed` (default `true`) only sets the `WantAssertionsSigned` attribute advertised in generated SP metadata; it does not reject unsigned inner `Assertion`s delivered inside a signed outer `Response` (SAML 2.0 Profiles §4.1.4.2). To require at runtime that every accepted `Assertion` (plain or encrypted) carries its own verified IdP signature, enable `ServiceProviderBuilder::require_assertions_signed(true)` (default `false`; rejects unsigned assertions inside a signed outer `Response` with `SpError::AssertionNotSigned`, while an unsigned outer `Response` carrying an encrypted assertion collapses decryption and inner-signature failures to opaque `SpError::DecryptionFailed`).
- **XML size, root, and attribute limits:** `FromStr` (`.parse()`) implementations on metadata and schema types are unbounded; for untrusted XML, use `from_xml` (bounded at `DEFAULT_MAX_XML_BYTES`, 4 MiB), `from_xml_with_max_bytes`, `SpMetadata::from_xml`, or `ServiceProvider` response verification. All metadata and schema parsers enforce strict XML Namespaces 1.0 (rejecting unbound element and attribute prefixes) and validate the root element name/namespace during deserialization; `samael-core` XML deserialization caps element count at `DEFAULT_MAX_XML_NODES` (`131_072`, returning `ParseError::MaxNodesExceeded`) and per-element attributes at `MAX_XML_ATTRS_PER_ELEMENT` (`2048`), enforces strict UTC `xs:dateTime` timestamps (per SAML 2.0 Core §1.3.3), and trims only XML 1.0 whitespace during semantic validation. `samael-metadata` caps role descriptors at `MAX_ROLE_DESCRIPTORS_PER_ENTITY` (`64`) per kind per entity (up to `384` total across the 6 kinds) and contact people at `MAX_CONTACT_PEOPLE_PER_ENTITY` (`64`), `ServiceProvider` / `SpMetadata` cap examined metadata signing certificates at `samael::MAX_METADATA_SIGNING_CERTS` (`128`, deduplicating identical certificates within each descriptor), and `samael-schema` enforces `MAX_ENCRYPTED_KEYS` (`8`) per list (`EncryptedKeyInfo::encrypted_keys` and `EncryptedAssertion::encrypted_keys`) during deserialization (and `8` combined during decryption), `MAX_SUBJECT_CONFIRMATIONS` (`32`), and `MAX_AUTHN_STATEMENTS` (`64`). `samael-crypto`'s XMLDSig DOM parser caps cumulative attributes (including `xmlns` declarations) at `(max_xml_nodes * 8).min(65_536)`, and decrypted-assertion root inspection (and unsigned Case 1b inner assertion parsing) honors `SignaturePolicy::{max_xml_depth, max_xml_nodes}` (defaulting to `DEFAULT_MAX_XML_DEPTH` / `DEFAULT_MAX_XML_NODES` on `EncryptedAssertionExt`). The workspace uses a single `quick-xml` parser with `samael-crypto`'s flat arena DOM (`roxmltree` and `xmlparser` removed), using `≤ ~2.9×` retained (`11.6 MiB`) and `~3.9×` steady / `~4.7×` realloc-overlap peak memory relative to 4 MiB inputs (up to `~11×`–`17.6×` of actual input length at full 131,072-node capacity, or `~22×`–`35.2×` right after the 65,537-node doubling cliff, capped at `5.5 MiB` for `nodes`), `176 B` retained on `=`-dense 4 MiB input, and `0 B` `nodes`/`ns_decls` with scoped `<= 1024` `xmlns` URIs on unsigned probes lacking `Signature`/`EncryptedAssertion`/`ID`/`xml:id` attributes.
- **IdP HTTP-Redirect DEFLATE inflation:** The `idp` feature includes `flate2`/`miniz_oxide` and provides `UnverifiedAuthnRequest::from_redirect_url{,_with_max_bytes}` and `from_redirect_query{,_with_max_bytes}` for strict query validation (including `SAMLEncoding` validation per Bindings §3.4.4), bounded raw-DEFLATE decompression (default `DEFAULT_MAX_XML_BYTES`) with trailing-byte rejection, strict XML Namespaces 1.0 and root-namespace parsing, embedded-`<ds:Signature>` rejection, `has_signature()` presence inspection (returning `true` for half-signed `SigAlg`-only or `Signature`-only redirects without verifying them), `into_unverified_request()`, consuming `validate_unsigned{,_at,_with_timing_at}` (explicit opt-in when SP metadata does not require signed requests), and consuming `verify_and_validate{,_at,_with_policy_at}` / `verify_with_sp` + `validate` handling (enforcing cross-SP binding, `SignaturePolicy` XML size/node/depth limits, and XML `NCName` `ID` checks). Callers using `UrlVerifier` manually with `from_xml{,_with_max_bytes}` **must** bound raw-DEFLATE decompression themselves (for example with `DeflateDecoder::take(max_bytes as u64 + 1)`).
- **X.509 certificate validity and CA filtering:** X.509 `notBefore`/`notAfter` dates are ignored by default (following SAML2Int convention; only metadata `validUntil` is enforced) unless `ServiceProviderBuilder::enforce_certificate_validity(true)` or `SpMetadata::with_certificate_validity_enforced(true)` is enabled. `BasicConstraints` decoding follows RFC 5280, and CA certificates (`BasicConstraints` `ca=true`) are filtered in `O(N)` across all `<ds:X509Data>` entries inside each `<ds:KeyInfo>` when at least one non-CA certificate is present. `Certificate::from_pem` rejects PEM blocks whose label is not `CERTIFICATE`. Upstream `x509-cert` limits `BasicConstraints` `pathLenConstraint` to `u8` (`<= 255`).
- **RSA PKCS#1 v1.5 (`rsa-1_5`):** Disabled at compile time and runtime by default due to Bleichenbacher/Marvin-class timing attacks. Prefer `rsa-oaep` or `rsa-oaep-mgf1p`. Enabling `rsa-1_5` requires both the `rsa-1-5` Cargo feature and explicit runtime opt-in (`DecryptionConfig::allow_rsa_1_5(true)`, gated on `rsa-1-5`, for `ServiceProvider`; `EncryptedAssertionExt::decrypt_to_xml_allowing_rsa_1_5` for the schema extension trait; or `KeyTransportParams::with_allow_rsa_1_5(true)` in low-level `samael-crypto`); `ServiceProvider` permits it only inside signed outer `Response` envelopes (low-level `EncryptedAssertionExt` and `decrypt_assertion_key_info` do not verify outer signatures).
- **Unsigned non-AEAD decryption and OAEP timing hardening:** `DecryptionConfig::allow_unsigned_cbc` defaults to `false`; the pre-decode gate on unsigned outer `Response` envelopes rejects any non-AEAD content encryption algorithm (`!ContentEncryptionAlgorithm::is_aead()`) unless explicitly opted in. Prefer AES-GCM or a signed outer `Response`. Low-level `EncryptedAssertionExt::decrypt_to_xml` and unsigned-outer-`Response` (Case 3) decryption evaluate all supported `<EncryptedKey>` candidates without early exit (`constant_candidate_count = true`) and unconditionally run constant-time content decryption (`decrypt_assertion_value_bytes_with_rng`, including on OAEP failures) so `GHASH`/AES work does not distinguish OAEP outcome or CEK length.
- **Minimum RSA key size and exponent:** `SignaturePolicy::default()` enforces `min_rsa_bits = 2048` on XML signing, XML verification, HTTP-Redirect signing (`sign_url` and `signed_redirect`), and HTTP-Redirect verification (`UrlVerifier`), and RSA keys require public exponent `e >= 65537`. ECDSA key generation (`PrivateKey::generate*`) rejection-samples past the zero scalar (`d = 0`), and EC key decoding rejects invalid `0x05`-prefixed points and short scalars. Use `sign_url_with` / `signed_redirect_with_policy` (or `sign_url_with_rng` / `signed_redirect_with_policy_and_rng`, with `SignaturePolicy::with_min_rsa_bits` or custom algorithms) when non-default algorithms or legacy smaller keys are required.
- **Timestamp saturation and `InResponseTo` syntax:** `NotOnOrAfter` + `max_clock_skew` checks (`on_or_after_expired_at`) saturate at `Timestamp::MAX` so `NotOnOrAfter == Timestamp::MAX` expires when `now == Timestamp::MAX`, and IdP response building rejects `in_response_to` values that are not valid XML NCNames.
- **Upstream `rsa 0.10.0` and `rfc6979`/`ecdsa` caveats:** Upstream `rsa 0.10.0` documents remaining PKCS#1 v1.5 (`rsa-1_5`) timing caveats (`RustCrypto/RSA#626`), ignores the leading `Y` octet during RSAES-OAEP decryption instead of checking `Y == 0x00` (RFC 8017 §7.1.2 step 3.g), omits `qinv` (as well as the secret prime `p` inside `BoxedMontyParams`) in `PrecomputedValues::zeroize`, and leaves transient heap allocations unzeroized during RSA operations. Upstream `rfc6979` / `ecdsa` likewise may leave deterministic ECDSA signing nonce intermediates on the stack without explicit zeroization.
- **Unsupported encrypted elements:** `<saml2:EncryptedID>` and `<saml2:EncryptedAttribute>` are currently unsupported (`<saml2:EncryptedID>` / `<saml2:BaseID>` fail deserialization inside `<LogoutRequest>` and are ignored inside `<Subject>`/`<Assertion>`; `ServiceProviderBuilder` and `IdentityProvider` also reject `nameid-format:encrypted`). Structured child elements inside `<saml2:AttributeValue>` (such as `<saml2:NameID>` in `eduPersonTargetedID`) are rejected during deserialization.
