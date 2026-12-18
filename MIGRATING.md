# Migrating from 0.1.x to 0.2.0

`samael` 0.2.0 removes all C/FFI dependencies (`xmlsec1`, `libxml2`, `openssl`, `bindgen`), splits the crate into a five-crate workspace, replaces `openssl` and `url` types in the public API, and tightens SP, IdP, and XML defaults. Common types and extension traits are now re-exported from `samael::prelude::*`. For the full release list, see [CHANGELOG.md](CHANGELOG.md).

## 1. Requirements and `Cargo.toml`

Upgrade to **Rust 1.89+** (`samael` targets **edition 2024**). Remove system packages (`xmlsec1`, `libxml2`, `openssl`, `libxslt`, `libtool`, `libclang`, `pkg-config`, and macOS `libiconv`) and any direct `openssl` or `url` dependency you only kept for `samael`.

```toml
# Before (0.1.x)
samael = "0.1.0"
openssl = "0.10"
url = "2.5"

# After (0.2.0) — default features are ["sp", "idp", "sha1"]
samael = "0.2.0"

# Optional: speed up RSA key generation in debug builds
[profile.dev.package."*"]
opt-level = 2
```

The `xmlsec` feature is removed. Root features are strictly additive: `metadata`, `schema`, `crypto`, `xmlenc`, `cert-builder`, `sp` (implies `metadata`, `schema`, `crypto`, `xmlenc`), `idp` (implies `metadata`, `schema`, `crypto`, `cert-builder`), `sha1`, and `rsa-1-5`. `sha1` compiles legacy SHA-1 support but **never** adds it to `SignaturePolicy::default()`; `rsa-1-5` is off by default, implies `xmlenc`, and still requires runtime `DecryptionConfig::allow_rsa_1_5(true)`.

Minimal consumers can depend on the lockstep-versioned (`0.2.0`) workspace crates directly:

| Crate | Scope |
| --- | --- |
| `samael-core` | Namespaces, algorithm enums, `ToXml`, `XmlWriter`, `ParseError`, URL helpers, `TimingPolicy`, `Attribute`, `KeyInfo`, `Signature` (no crypto) |
| `samael-metadata` | SAML 2.0 metadata and MDUI types (no crypto) |
| `samael-schema` | SAML 2.0 core, protocol, and XML-Enc AST types (no crypto) |
| `samael-crypto` | Keys, certificates, C14N 1.0, XMLDSig, HTTP-Redirect; features `xmlenc` and `sha1` (default), plus opt-in `cert-builder` and `rsa-1-5` |
| `samael` | Root facade: re-exports, `prelude`, extension traits, `service_provider`, `idp` |

## 2. Keys, certificates, and secrets

Opaque, backend-agnostic types replace `openssl` types, `CertificateDer`, and `Zeroizing*` wrappers. All key/certificate types are `Arc`-backed for `O(1)` cloning.

```rust
// Before (0.1.x)
use openssl::pkey::PKey;
use openssl::x509::X509;
use samael::crypto::{CertificateDer, ZeroizingBytes};

let key = PKey::private_key_from_pem(&key_pem)?;
let cert = CertificateDer::from(X509::from_pem(&cert_pem)?.to_der()?);
let secret = ZeroizingBytes(raw_bytes);

// After (0.2.0)
use samael::prelude::*;

let key = PrivateKey::from_pem(&key_pem)?;       // unencrypted PKCS#8, PKCS#1, or SEC1 PEM
let cert = Certificate::from_pem(&cert_pem)?;    // requires CERTIFICATE label
let creds = SigningCredentials::new(key.clone(), cert)?; // checks key matches cert
let secret = SecretBytes::from(raw_bytes);
```

- `Certificate::from_pem` strictly rejects non-`CERTIFICATE` PEM block labels (such as `TRUSTED CERTIFICATE`), leading text, trailing data, and OpenSSL bag attributes outside PEM markers with `CryptoError::InvalidPem`. Use `from_der` or `from_base64` for raw DER or `<ds:X509Certificate>` text.
- `PrivateKey` also exposes `from_pkcs8_der`, `from_rsa_pkcs1_der`, `from_ec_sec1_der`, `generate(KeySpec)`, `to_pkcs8_der`, `to_pkcs8_pem`, and `public_key()`. `PublicKey` exposes `from_pem`, `from_spki_der`, `from_rsa_pem`/`from_rsa_der`, `from_ec_pem`/`from_ec_der`, and `to_spki_pem`.
- `SecretBytes` and `SecretString` hide their inner buffer, redact `Debug`, compare in constant time, and implement `ZeroizeOnDrop` (`SecretString` implements `TryFrom<SecretBytes>`).
- `CertificateParams` moved to `samael-crypto` (re-exported at root, `prelude`, and `samael::idp`), is `#[non_exhaustive]` (construct via `CertificateParams::new`), and sits behind `cert-builder`.

## 3. Service Provider setup and multi-tenant reuse

`ServiceProvider` fields are now private behind getters, and `ServiceProviderBuilder` validates eagerly instead of exposing an infallible `build()`. `metadata_url` and `allow_idp_initiated` are removed; `acs_url` and `slo_url` reject `#fragment`. Both `SpConfig` and `ServiceProvider` clone in `O(1)`.

```rust
// Before (0.1.x)
use samael::service_provider::ServiceProvider;

let sp = ServiceProvider {
    entity_id: Some("https://sp.example.com".into()),
    acs_url: Some("https://sp.example.com/acs".into()),
    key: Some(key),
    certificate: Some(cert),
    idp_metadata,
    allow_idp_initiated: false,
    ..ServiceProvider::default()
};

// After (0.2.0)
use samael::prelude::*;

let decryption = DecryptionConfig::from_credentials(&creds)?
    .with_fallback_key(previous_rsa_key)?; // up to MAX_DECRYPTION_KEYS (4) total

let config: SpConfig = ServiceProvider::builder(
    "https://sp.example.com",
    "https://sp.example.com/acs",
)
.signing_credentials(creds)
.decryption(decryption)
.require_assertions_signed(true)
.build_config()?; // or `.build_with_idp(idp_metadata)?` for a single tenant

let sp_a = config.with_idp(idp_metadata_a)?;
let sp_b = config.with_idp(idp_metadata_b)?;
```

- **Signing vs. decryption separation:** In 0.1.x, setting `certificate` emitted both `use="signing"` and `use="encryption"` `<md:KeyDescriptor>` elements. In 0.2.0, `signing_credentials` emits `use="signing"` only, and `decryption` emits `use="encryption"` only for RSA keys carrying a certificate. Use `DecryptionConfig::new(rsa_key)` (with optional `.with_certificate(cert)`) for a dedicated decryption key, or `from_credentials(&creds)` to reuse the signing bundle. For key rotation, `DecryptionConfig` accepts `with_fallback_key`, `with_fallback_key_and_certificate`, and `with_fallback_credentials` up to `samael::MAX_DECRYPTION_KEYS` (`4`; excess keys return `ConfigError::TooManyDecryptionKeys { max }`). `allow_rsa_1_5` (signed outer `Response`s only; also requires the `rsa-1-5` feature) and `allow_unsigned_cbc` moved onto `DecryptionConfig` (both default `false`).
- **Verification flags:**
  - `want_assertions_signed` (default `true`): metadata advertisement only (`WantAssertionsSigned`); accepts unsigned assertions inside a signed outer `Response`.
  - `require_assertions_signed` (default `false`): rejects unsigned plain or encrypted assertions at runtime with `SpError::AssertionNotSigned`, even inside a signed outer `Response`.
  - `enforce_certificate_validity` (default `false`): filters IdP signing certificates by X.509 `notBefore`/`notAfter` in addition to metadata `validUntil`.

## 4. Creating and sending `AuthnRequest`s

`make_authentication_request` is now `make_authn_request`, `ServiceProvider::sso_binding_location` is now `idp_sso_url(Binding)`, and both `EntityDescriptor::{sso,slo}_binding_location` and `IdpSsoDescriptor::{sso,slo}_binding_location` are renamed to `{sso,slo}_binding_location_ignoring_expiry` (prefer `*_at` to enforce metadata expiry). Signing and binding methods moved onto the sealed extension traits `AuthnRequestSignExt` (`schema` + `crypto`) and `AuthnRequestBindingExt` (`sp`), both included in `samael::prelude::*`.

```rust
// Before (0.1.x)
use samael::metadata::HTTP_REDIRECT_BINDING;

let sso = sp.sso_binding_location(HTTP_REDIRECT_BINDING).ok_or("missing SSO URL")?;
let req = sp.make_authentication_request(&sso)?;
let html: Option<String> = req.post("relay")?;
let url: Option<url::Url> = req.signed_redirect("relay", &key)?;
let signed_xml: String = req.to_signed_xml(&private_key_der)?;

// After (0.2.0)
use samael::prelude::*;

let sso = sp.idp_sso_url(Binding::HttpRedirect).ok_or("missing SSO URL")?;
let req = sp.make_authn_request(sso)?;
let html: String = req.post("relay")?;
let signed_html: String = req.signed_post("relay", &creds)?;
let url: String = req.redirect("relay")?;
let signed_url: String = req.signed_redirect("relay", &key)?;
let signed_xml: String = req.to_signed_xml(&creds)?;
```

Missing `destination` now returns `Err(SpError::MissingDestination)` instead of `Ok(None)`, and redirect helpers return `String` rather than `url::Url`. Use `post_payload` / `signed_post_payload` (returning `Result<PostBinding, SpError>`) to render your own form without inline script. Outgoing `signed_post` and `signed_redirect` use `SignaturePolicy::default()`, not `sp.signature_policy()`; pass a custom policy via `signed_post_with_policy`, `signed_redirect_with` (or `signed_redirect_with_alg_policy_and_rng`), or `to_signed_xml_with_policy`.

## 5. Verifying SAML responses

`parse_base64_response` is renamed to `parse_post_response`. Both `parse_post_response` and `parse_xml_response` (plus their `*_at` variants) replace `Option<&[&str]>` and `allow_idp_initiated` with an explicit `ExpectedRequest` per call and return `VerifiedAssertion` instead of raw `Assertion`.

```rust
// Before (0.1.x)
let assertion = sp.parse_base64_response(&encoded_b64, Some(&[&req.id]))?;
let idp_init = sp.parse_xml_response(&xml, None)?; // required allow_idp_initiated = true
let assertion = encrypted.decrypt(&key)?;

// After (0.2.0)
use samael::prelude::*;

let verified: VerifiedAssertion =
    sp.parse_post_response(&encoded_b64, ExpectedRequest::One(&req.id))?;
let idp_init = sp.parse_xml_response(&xml, ExpectedRequest::IdpInitiated)?;

// Persist `assertion_id()` until `replay_until()` to block replays.
let subject = verified.subject_name_id();
let email = verified.attribute("email");
let raw: &Assertion = &verified; // Deref<Target = Assertion>

// Low-level decryption (no signature verification; allows AES-CBC without outer signature):
let plaintext: SecretString = encrypted.decrypt_to_xml(&key, false)?;
```

- `ExpectedRequest` variants: `One(&str)`, `AnyOf(&[&str])` (`&[]` fails closed), `IdpInitiated`, and `SpOrIdpInitiated { allowed_ids: &[&str] }`.
- `VerifiedAssertion` implements `Deref<Target = Assertion>` and provides `assertion`, `into_assertion`, `assertion_id`, `replay_until`, `not_on_or_after`, `in_response_to`, `subject_name_id`, `subject_name_id_format`, `attributes`, `attribute`, `attribute_values`, `session_index`, `authn_instant` (returning `Timestamp` directly rather than `Option<Timestamp>`), `authn_context_class_ref`, `session_not_on_or_after`, `response_id` (`None` when the outer `Response` was unsigned), `response_was_signed`, `assertion_was_signed`, `was_encrypted`, `signing_cert`, and `signing_cert_index`.
- `EncryptedAssertion::decrypt` is removed. Use `EncryptedAssertionExt::decrypt_to_xml(&key, allow_rsa_1_5)` (`schema` + `xmlenc`), which returns `Result<SecretString, CryptoError>`, evaluates all `<EncryptedKey>` candidates without early exit, and does not verify signatures.

## 6. Identity Provider and `SpMetadata`

`samael::idp` submodules (previously `error`, `response_builder`, `sp_extractor`, `verified_request`) are now private; import their items from `samael::idp::*` (common types are also in `samael::prelude::*`).

```rust
// Before (0.1.x)
use samael::crypto::SignaturePolicy;
use samael::idp::sp_extractor::SPMetadataExtractor;
use samael::idp::verified_request::UnverifiedAuthnRequest;
use samael::idp::{
    AuthnResponseParams, IdentityProvider, DEFAULT_NAME_ID_FORMAT, DEFAULT_RESPONSE_VALIDITY,
};

let idp = IdentityProvider::from_private_key_pem(&idp_key_pem)?;
let sp = SPMetadataExtractor::try_from_xml(&sp_xml)?;
let certs = sp.verification_certs()?;
let verified = UnverifiedAuthnRequest::from_xml(&req_xml)?
    .try_verify_with_certs(&certs, &SignaturePolicy::default())?;
let validated = verified.validate(sp.entity_descriptor(), sso_url, delay, skew, now)?;

let params = AuthnResponseParams {
    idp_x509_cert_der: &idp_cert_der,
    subject_name_id: "alice@example.com",
    subject_name_id_format: DEFAULT_NAME_ID_FORMAT,
    audience: &sp.issuer()?,
    acs_url: &validated.acs_url,
    issuer: "https://idp.example.com",
    in_response_to_id: Some(&validated.request.id),
    attributes: &[],
    validity: DEFAULT_RESPONSE_VALIDITY,
    session_index: None,
    session_not_on_or_after: None,
};
let signed_xml = idp.sign_authn_response(&params)?;

// After (0.2.0)
use samael::prelude::*;

let idp = IdentityProvider::new(SigningCredentials::new(idp_key, idp_cert)?);
// Or: IdentityProvider::with_self_signed(idp_key, &CertificateParams::new("idp", "idp", 365))?

let sp = SpMetadata::from_xml(&sp_xml)?;
let validated = UnverifiedAuthnRequest::from_post(&req_b64)? // or `from_redirect_url(&url)?` / `from_redirect_query(&query)?` / `from_xml(&req_xml)?`
    .verify_with_sp(&sp, &SignaturePolicy::default())?       // or `verify_with_cert` / `verify_with_certs`
    .validate(&sp, sso_url, TimingPolicy::default())?;

let attrs = [ResponseAttribute::new("email", "alice@example.com")];
let params = AuthnResponseParams::for_request("https://idp.example.com", &validated, "alice@example.com")
    .attributes(&attrs);
let _template = idp.build_response_template(&params)?; // or `build_response_template_at(&params, now)`
let signed_xml = idp.sign_authn_response(&params)?;
```

- `IdentityProvider::new` is infallible and accepts `SigningCredentials` (so `AuthnResponseParams` no longer carries `idp_x509_cert_der`). `PrivateKey::generate` + `IdentityProvider::with_self_signed{,_at}` (or `SigningCredentials::generate_self_signed{,_at}`) replace `generate_new` + `create_certificate`.
- `AuthnResponseParams` (`#[non_exhaustive]`, `Copy`) is built via `new` or `for_request` and builder setters. `ResponseAttribute` is `Copy` with `new`, `many`, and `from_required`.
- `UnverifiedAuthnRequest` adds `from_post{,_with_max_bytes}`, `from_redirect_{url,query}{,_with_max_bytes}` (with `IdpError::RedirectVerification`, `unverified_raw_relay_state()`, and `raw_relay_state()` on `VerifiedAuthnRequest` / `ValidatedAuthnRequest`; `idp` includes pure-Rust `flate2`/`miniz_oxide`), `has_signature()`, `into_unverified_request()`, `into_owned`, and `unverified_issuer`. `try_verify_*` is renamed to `verify_*`; `verify_self_signed` returns `SelfSignedAuthnRequest`, promoted via `trust_with(|cert| ...)`. `IdpError::InvalidCertificateEncoding(CryptoError)` now wraps its underlying `CryptoError` (match `InvalidCertificateEncoding(_)`).
- `VerifiedAuthnRequest::validate` (and `validate_at`) consumes `self`, takes `&SpMetadata`, and takes a validated `TimingPolicy` (default `90s` issue delay, `180s` clock skew; accepts `[now - delay - skew, now + skew]`). `ValidatedAuthnRequest` exposes private fields through getters (`request()`, `into_request()`, `sp_entity_id()`, `acs_url()`, `acs_binding()`, `signing_cert()`, `signing_cert_index()`, `raw_relay_state()`, `is_redirect()`) and implements `Deref<Target = AuthnRequest>` and `ToXml`.
- `SpMetadata` (`from_xml` bounded to `DEFAULT_MAX_XML_BYTES`, `from_descriptor`, `TryFrom<EntityDescriptor>`, `with_enforce_certificate_validity`) replaces `SPMetadataExtractor`: `entity_id()` is infallible, `acs()` returns `Result<&IndexedEndpoint, IdpError>`, `acs_for_request` takes `&AuthnRequest` (the 3-argument form is `acs_for_request_params`), and `required_attributes()` returns `Result<Vec<RequiredAttribute>, IdpError>` instead of swallowing `MetadataExpired`.

## 7. HTTP-Redirect URL signing and verification

The `url` crate is dropped. `sign_url` operates on `&str` / `String`, and `UrlVerifier` returns `Result<VerifiedRedirectQuery<'a>, UrlVerifierError>` instead of `Result<bool, UrlVerifierError>` (invalid signatures return `Err(UrlVerifierError::InvalidSignature)`).

```rust
// Before (0.1.x)
use samael::crypto::{sign_url, UrlVerifier};

let signed: url::Url = sign_url(unsigned_url, &key)?;
let verifier = UrlVerifier::from_x509(&cert_der)?;
let ok: bool = verifier.verify_signed_request_url(&signed)?;

// After (0.2.0)
use samael::prelude::*;

let signed: String = sign_url(&unsigned_url, &key)?;
let verifier = UrlVerifier::from_certificate(&cert)?; // or `new` (infallible, no `?`), `from_certificates`, `from_public_keys`
let verified = verifier.verify_request_url(&signed)?; // also `verify_response_url`, `verify_{request,response}_query`
let raw_payload = verified.raw_payload();
let key_idx = verified.matched_key_index();
```

`VerifiedRedirectQuery` also exposes `raw_relay_state()` and `signature_algorithm()`. When `from_certificates` skips an unsupported certificate, `matched_key_index()` still reports the matched certificate's original slice index. Call `UrlVerifier::with_policy` for custom verification rules. `sign_url` enforces `SignaturePolicy::default()` (`min_rsa_bits = 2048`); use `sign_url_with(url, &key, alg, &policy)` (or `sign_url_with_alg_policy_and_rng` with an explicit `EntropySource`) for custom algorithms or smaller legacy keys.

## 8. XML serialization, bounded parsing, and errors

- **`ToXml` and `XmlWriter`:** `ToXml::{write_xml, write_xml_document}` now take `&mut XmlWriter<W>` instead of `&mut quick_xml::Writer<W>`, removing the last `0.x` third-party type from the public API. `ToXml::to_writer_document` writes a standalone XML document (with `<?xml ...?>`) to any `W: Write`.
- **Bounded parsing:** `FromStr` (`.parse()`) is unbounded and now unified on `ParseError`. For untrusted XML, call `from_xml_with_max_bytes` (for example `EntityDescriptor::from_xml_with_max_bytes(&xml, DEFAULT_MAX_XML_BYTES)?`, where `DEFAULT_MAX_XML_BYTES` is `4 MiB` and exported from `samael::ns`, `metadata`, `schema`, and `crypto`) on `EntityDescriptor`, `EntitiesDescriptor`, `EntityDescriptorType`, `Response`, `Assertion`, `AuthnRequest`, `LogoutRequest`, or `LogoutResponse` — or use `SpMetadata::from_xml`, `UnverifiedAuthnRequest::from_xml`, or `ServiceProvider`.
- **Node, fragment, namespace, and signature-policy limits:** XML deserialization caps element count at `DEFAULT_MAX_XML_NODES` (`131_072`, returning `ParseError::MaxNodesExceeded { max }`), role descriptors at `MAX_ROLE_DESCRIPTORS_PER_ENTITY` (`64` per role kind), contact people at `MAX_CONTACT_PEOPLE_PER_ENTITY` (`64`), `SubjectConfirmation` elements at `MAX_SUBJECT_CONFIRMATIONS` (`32`), `AuthnStatement` elements at `MAX_AUTHN_STATEMENTS` (`64`), and `EncryptedKey` lists at `MAX_ENCRYPTED_KEYS` (`8`) per list during deserialization (`8` combined during decryption). Unprefixed child elements under bound-namespace parents, `remd`-namespaced elements, and cross-namespace known elements are treated as foreign during deserialization. ACS/SLO endpoints reject `#fragment` with `UrlError::FragmentNotAllowed` (redirect destinations still allow fragments). `SignaturePolicy::default()` enforces `min_rsa_bits = 2048` and Exclusive C14N 1.0 by default; `EcdsaSha224`, `DsaSha256`, and `Sha256RsaMGF1` are dropped, and `SignatureAlgorithm` adds `ALL` and `encoded_uri()`.
- **Boxed metadata fields, iterative `Drop`, and `RetrievalMethod::default()`:** `EntityDescriptorType::EntityDescriptor(Box<EntityDescriptor>)`, `EntitiesDescriptor.signature` (`Option<Box<Signature>>`), and `EntityDescriptor.organization` (`Option<Box<Organization>>`) are now boxed alongside the six role descriptors' `signature`, `extensions`, and `organization` fields. `EntitiesDescriptor` and `StatusCode` implement iterative `Drop` (use `let mut d = EntitiesDescriptor::default();` with field assignment instead of `..Default::default()`). `RetrievalMethod` now implements `Default`.
- **Metadata signing certificate cap:** `samael::MAX_METADATA_SIGNING_CERTS` (`128`, exported under `sp` or `idp`) is now public. Exceeding it during `ServiceProvider` construction returns `ConfigError::TooManyIdpSigningCertificates { actual, max }` (rather than `ConfigError::InvalidIdpCertificate`), and `IdpError::TooManyCertificates` / `InvalidCertificateEncoding` and `ConfigError::InvalidIdpCertificate` drop duplicated wording from their `Display` strings.
- **Opaque error payloads:** Third-party error payloads are replaced with opaque variants (leaving zero `0.x` third-party types in the public API): `ParseError::Xml(String)`, `crypto::Base64DecodeError::Invalid(String)`, `UrlVerifierError::InvalidBase64(String)`, `UrlVerifierError::InvalidUrl(UrlError)`, `UrlVerifierError::InvalidRedirectUrl(String)`, and `SpError::InvalidDestinationUrl(UrlError)`.
- **`service_provider::Error` (now also re-exported as `SpError`) and `idp_signing_certs_at`:**
  - `ResponseBadStatusCode` is now `{ code, sub_code, message }` (added `sub_code: Option<String>` and `message: Option<String>`; `Display` omits `message` to avoid logging untrusted IdP text).
  - `AssertionMissingAuthnInstant` rejects `<AuthnStatement>` elements without `AuthnInstant`.
  - `AssertionInvalidIssuerFormat` is renamed to `InvalidIssuerFormat`.
  - `MetadataExpired { time: String }` becomes `MetadataExpired { valid_until: Timestamp }`, and other `SpError` timestamp fields now hold `Timestamp` instead of `String`.
  - `ServiceProvider::idp_signing_certs_at` (and `idp_signing_certs`) now return `Err(SpError::MissingIdpSigningCertificates)` instead of `Ok(vec![])` when no active signing certificates remain.
  - `ServiceProvider::parse_post_response` maps invalid Base64 and invalid UTF-8 to `SpError::ParseSamlResponse(ParseError::InvalidValue(_))` and `SpError::Utf8` is removed; `IdpError::InvalidCertificateEncoding(CryptoError)` wraps the source `CryptoError`.

## 9. Quick-reference rename table

| `0.1.x` | `0.2.0` |
| --- | --- |
| `openssl::pkey::PKey<Private>` / `PKey<Public>` | `PrivateKey` / `PublicKey` |
| `openssl::x509::X509` / `crypto::CertificateDer` | `Certificate` |
| `crypto::ZeroizingBytes` / `ZeroizingString` | `SecretBytes` / `SecretString` |
| `crypto::Allowed{Signature,Digest}Algorithm` | `{Signature,Digest}Algorithm` |
| `idp::{KeyType, Rsa, Elliptic}` | `KeySpec` |
| `ServiceProviderBuilder::default().build()` | `ServiceProvider::builder(id, acs).build_config()?` / `.build_with_idp(meta)?` |
| `ServiceProvider::{key, certificate, intermediates}` | `.signing_credentials(SigningCredentials)` + `.decryption(DecryptionConfig)` |
| `ServiceProvider::allow_idp_initiated` + `Option<&[&str]>` | `ExpectedRequest` per call |
| `ServiceProvider::{sso,slo}_binding_location(&str)` | `idp_{sso,slo}_url(Binding)` |
| `EntityDescriptor::{sso,slo}_binding_location` | `EntityDescriptor::{sso,slo}_binding_location_ignoring_expiry` (or `*_at`) |
| `IdpSsoDescriptor::{sso,slo}_binding_location` | `IdpSsoDescriptor::{sso,slo}_binding_location_ignoring_expiry` (or `*_at`) |
| `ServiceProvider::make_authentication_request{,_at}` | `make_authn_request{,_at}` |
| `ServiceProvider::parse_base64_response{,_at}` | `parse_post_response{,_at}` |
| `AuthnRequest::{to_signed_xml, post, redirect, signed_redirect}` | `AuthnRequestSignExt` / `AuthnRequestBindingExt` |
| `EncryptedAssertion::{decrypt, decrypt_to_xml}` | `EncryptedAssertionExt::decrypt_to_xml` (returns `Result<SecretString, CryptoError>`) |
| `IdentityProvider::from_private_key_*` / `generate_new` | `IdentityProvider::new(SigningCredentials)` / `with_self_signed{,_at}` |
| `idp::sp_extractor::SPMetadataExtractor` | `SpMetadata` |
| `SPMetadataExtractor::{try_from_xml, issuer, verification_certs}` | `SpMetadata::{from_xml, entity_id, signing_certs}` |
| `SPMetadataExtractor::acs_for_request(i, u, b)` | `SpMetadata::acs_for_request(&req)` / `acs_for_request_params(i, u, b)` |
| `UnverifiedAuthnRequest::try_verify_*` | `verify_*` (plus `verify_with_sp{,_at}`, `from_post`, `from_redirect_{url,query}`) |
| `UrlVerifier::from_{x509, x509_cert_pem, rsa_*, ec_*}` | `UrlVerifier::{new, from_certificate, from_certificates, from_public_keys}` |
| `UrlVerifier::verify_signed_{request,response}_url` | `verify_{request,response}_url` (returns `VerifiedRedirectQuery` with `raw_payload` / `raw_relay_state`) |
| `UrlVerifier::verify_percent_encoded_*_uri_string` | `verify_{request,response}_url` / `verify_{request,response}_query` |
| `quick_xml::Writer<W>` (in `ToXml`) | `XmlWriter<W>` |
| `service_provider::Error::FailedToValidateSignature` / `FailedToDecryptAssertion` | `SpError::SignatureValidation` / `DecryptionFailed` |
| `service_provider::Error::MissingPrivateKeySP` / `AssertionInvalidIssuerFormat` | `SpError::MissingDecryptionKey` / `InvalidIssuerFormat` |
| `service_provider::Error::FailedToParseSaml{Response,Assertion}` | `SpError::ParseSaml{Response,Assertion}` (`SpError::Utf8` removed) |
| `schema::{NameID, SubjectNameID}` | `NameId` |
| `metadata::{AuthnAuthority,AttributeAuthority,Pdp}Descriptors` | `metadata::{AuthnAuthority,AttributeAuthority,Pdp}Descriptor` |
