# Changelog

## 0.1.0

### Breaking changes

- Replaced `chrono` with `jiff` (`Timestamp` / `SignedDuration`) across public APIs (#104).
- Replaced legacy XML serialization (`TryFrom<Event>` / `to_string()`) with the streaming `ToXml` trait (`write_xml`, `write_xml_document`, `to_vec`, `to_xml`, `to_xml_document`, `to_writer`) returning `XmlWriteError` (never emitting duplicate `<?xml ...?>` declarations).
- Kept `xmlsec` enabled by default and made it strictly additive; opt out with `default-features = false` to disable XML signing, verification, and decryption (all fail closed with `CryptoDisabled`). Removed `CryptoProvider::PrivateKey` and `format_timestamp_millis`.
- Unified XML signature verification on `CryptoProvider::verify_and_extract_signed` returning verified pre-digest XML (`VerifiedXml`), removing `verify_signed_xml` and the legacy `ReduceMode::ValidateAndMark` / `ValidateAndMarkNoAncestors` DOM-diffing pipeline.
- Hardened Service Provider defaults to fail closed: strong SHA-256+ `SignaturePolicy` by default (SHA-1 requires explicit opt-in), `rsa-1_5` key transport disabled unless `allow_rsa_1_5` is set, AES-CBC decryption on unsigned `Response` envelopes disabled by default (`allow_unsigned_cbc = false`), empty `idp_signing_certs` rejected, `metadata_url`/`acs_url`/`slo_url` defaulting to `None` (no localhost defaults), `AudienceRestriction` required with AND-across / OR-within semantics, and `InResponseTo` strictly enforced even when `allow_idp_initiated` is `true`.
- Hand-wrote `ServiceProviderBuilder` (dropping the `derive_builder` dependency) with an infallible `.build()` and `impl Into<String>` setters.
- Changed `IdentityProvider::sign_authn_response` to accept `AuthnResponseParams` and return the signed XML `String` directly (without re-parsing), changed `SPMetadataExtractor::try_from_xml` to return concrete `idp::error::Error`, and separated `SelfSignedAuthnRequest` from `VerifiedAuthnRequest` (with `UnverifiedAuthnRequest.request` private).
- Changed `service_provider::Error`, `idp::error::Error`, and `UrlVerifierError` to typed `Send + Sync + 'static` errors (preserving underlying `CryptoError` and omitting pending request IDs / raw certs from `Display`), marked public error enums `#[non_exhaustive]`, and removed unused error variants.
- Removed the `metadata::de` re-export module (use `FromStr` / `.parse()` on metadata types directly).
- Boxed both `EntityDescriptorType` variants (`Box<EntitiesDescriptor>` and `Box<EntityDescriptor>`), switched `EntityDescriptorIterator` to depth-first traversal (DFS), fixed `xmlns:saml2` serialization on `EntityDescriptor` / `EntitiesDescriptor`, enforced a single-pass nesting depth limit with an iterative `Drop`, changed role descriptor `cache_duration` from `Option<usize>` to `Option<String>`, fixed `IdpSsoDescriptor.signature` to `Option<Signature>`, changed `EncryptedAssertion.encrypted_key` to `Vec<EncryptedKey>`, and changed `EncryptedKeyInfo.ds` to `Option<String>`. Note that metadata `<Extensions>` (including `UiInfo`) and unrecognized `Conditions` are not serialized by `ToXml`.
- Removed `staticlib` from `[lib] crate-type` (now `["rlib"]`) and raised the minimum supported Rust version to `1.88` (`rust-version = "1.88"`, matching locked dependencies).

### Security

- Enforced `xmlsec1`-level transform, URI, and manifest allowlists (blocking XSLT/XPath pre-verification DoS, #105) alongside DTD/DOCTYPE rejection, SAML Core §5.4.4 transform count/ordering and single `<ds:Reference>` enforcement, configurable size/signature/reference bounds, and structural enveloped-signature verification.
- Hardened `libxml2` parser options (`XML_PARSE_RECOVER` disabled, `XML_PARSE_NONET` enabled) and restricted references accepted by `XmlSec::sign_xml`.
- Added an `<EncryptedKey>` cap (8) and bounded the `quick-xml` event buffer.
- Fixed `AudienceRestriction` validation to require all restrictions to match (AND across elements, OR within each) and to require `<Conditions>` and `<AudienceRestriction>` (#106).
- Fixed fail-open verification in `NoCrypto::verify_signed_xml` and when `idp_signing_certs()` is empty, and eliminated XML Signature Wrapping and `pub request` TOCTOU in `UnverifiedAuthnRequest`.
- Prevented XML injection during serialization by replacing `BytesText::from_escaped` with `BytesText::new` on all leaf text nodes.
- Prevented XSS and invalid URL schemes in `AuthnRequest::post` by HTML-escaping rendered values and restricting destinations to `http`/`https`.
- Fixed `xmlSecCheckVersionExt` to require `rc == 1` (previously `rc < 0` silently accepted ABI mismatch `0`), plus FFI soundness fixes (`as_bytes_with_nul()`, single-use `XmlSecSignatureContext`, `NonNull` `XmlSecKey` with `try_clone`, and `xmlSecKeyDataFormat` `to_raw()` for Windows MSVC, #99).
- Fixed panics and missing ISO 10126 unpadding in encrypted assertion decryption, added `allow_unsigned_cbc` (default `false`) with opaque error collapse on unsigned encrypted `Response` decryption, checked `value_method` before RSA key unwrap, added key-length and `Type` checks, zeroized sensitive key buffers, and removed the UTF-8 truncation/slicing fallback.
- Increased `AuthnRequest`, `Response`, and `Assertion` IDs to 160-bit CSPRNG entropy via `openssl::rand::rand_bytes`.
- Hardened `UrlVerifier` and `sign_url` for HTTP-Redirect signatures against panics, simultaneous `SAMLRequest` + `SAMLResponse` parameters, HTTP Parameter Pollution (including percent-encoded duplicate query keys), valueless query parameters, missing payloads, `SigAlg`/key-type mismatches, pre-existing query parameters, and ASN.1 DER vs IEEE P1363 ECDSA encoding.

### Added

- Added AES-192 and AES-256 content encryption support (`aes192-gcm`, `aes256-gcm`, `aes192-cbc`, `aes256-cbc`) alongside AES-128, plus `rsa-oaep` (XMLENC 1.1) key transport (#102).
- Added `mdui:UIInfo` metadata support (#93).
- Added `<Extensions>` support on `EntitiesDescriptor` (#92).
- Added ECDSA signing support for the IdP and sign-then-encrypt assertion validation on the SP.
- Added RSA-SHA256/384/512 and ECDSA P-256/P-384/P-521 support to `UrlVerifier`.
- Exposed `ZeroizingBytes` and `ZeroizingString` in `crypto`.
- Added `[package.metadata.docs.rs]` (`no-default-features = true`) and enabled library doctests.

### Build, CI, and dependencies

- Switched `xmlsec1` discovery in `bindings.rs` to `pkg-config` (`xmlsec1-openssl`), removing reliance on `xmlsec1-config`, configured `bindgen` with `default-features = false, features = ["runtime"]` (dropping `logging` and `prettyplease`), dropped `derive_builder`, relaxed `libxml` from `=0.3.3` to `0.3.6` (#69), and configured `docs.rs` builds with `no-default-features = true` (#73).
- Migrated the Nix flake from nightly Rust and `devenv` to stable Rust and `craneLib.devShell` with pure evaluation (no `--accept-flake-config` or `--no-pure-eval`), anchored `src` / `testSrc` / `auditSrc` source filters, split `nativeBuildInputs` and `buildInputs` (scoping `libiconv` to macOS, resolving Clang resource headers via `lib.getLib`, and dropping unnecessary GNU C++ `-isystem` flags), isolated `--no-default-features` checks without `xmlsec`/`libxml2`/`libxslt`/`libtool`/`libclang`, added `samael-no-default-features-doc` and `samael-msrv` checks (omitting `samael-doctest` while no doctests exist), and enabled `-D warnings` for clippy and rustdoc.
- Replaced `.github/workflows/deploy.yml` with commit-SHA-pinned `.github/workflows/build.yml` triggered on pushes to `master`, pull requests, a weekly schedule, and manual dispatch (canceling in-progress runs only on non-`master` refs), plus an audit job checking against the latest `rustsec/advisory-db` on non-`pull_request` events (PRs audit against the locked `advisory-db` via `nix flake check`).
- Removed `chrono`, unused/superseded dependencies, `devenv`/`nix-filter` flake inputs, and the stale `RUSTSEC-2020-0071` ignore from `.cargo/audit.toml`.

## 0.0.19 – 0.0.22

Intermediate `0.0.x` releases were published prior to `0.1.0` without individual entries recorded in this changelog (including initial `EncryptedAssertion` decryption support).

## 0.0.18

- Fix typo in `AttributeConsumingServiceIndex` attribute name in AuthnRequest
- Re-export `RequestedAttribute` from metadata module
- Make `service_provider::Error` implement `Clone`

## 0.0.17

- Expose the `ToXml` trait, and make it consistent with libraries like `serde_json`

## 0.0.16

- Add support for basic `RequestedAuthnContext` de-/serialization in `AuthnRequest`
- Add support for Elliptic-curve cryptography
- Use enum for signature and digest algorithm
- Add EntityDescriptorType enum to allow parsing of arbitrarily nested EntityDescriptors and EntitiesDescriptors

## 0.0.15

- Updates dependencies
- Removes bad openssl import that broke builds against recent openssl releases
- Fix failing test due to expired certs

## 0.0.14

- Check blocks against each cert individually (Thanks @janst97)

## 0.0.13

- Ability to serialize logout requests
