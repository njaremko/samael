# Migrating from 0.0.x to 0.1.0

`samael` 0.1.0 removes all C/FFI dependencies (`xmlsec1`, `libxml2`, `openssl`, `bindgen`), splits the crate into a five-crate workspace, replaces `openssl`, `chrono`, and `url` types in the public API, replaces legacy `TryFrom<Event>` XML serialization with streaming `ToXml`, and tightens SP, IdP, and XML defaults. Common types and extension traits are now re-exported from `samael::prelude::*`. For the full release list, see [CHANGELOG.md](CHANGELOG.md).

## 1. Requirements and `Cargo.toml`

Upgrade to **Rust 1.89+** (`samael` targets **edition 2024**). Remove system packages (`xmlsec1`, `libxml2`, `openssl`, `libxslt`, `libtool`, `libclang`, `pkg-config`, and macOS `libiconv`) and any direct `openssl`, `openssl-probe`, `chrono`, or `url` dependency you only kept for `samael`.

```toml
# Before (0.0.x)
samael = "0.0.22"
openssl = "0.10"
chrono = "0.4"
url = "2.5"

# After (0.1.0) — default features are ["sp", "idp", "sha1"]
samael = "0.1.0"

# Optional: speed up RSA key generation in debug builds
[profile.dev.package."*"]
opt-level = 2
```

The `xmlsec` feature is removed. Root features are strictly additive: `metadata`, `schema`, `crypto`, `xmlenc`, `cert-builder`, `sp` (implies `metadata`, `schema`, `crypto`, `xmlenc`), `idp` (implies `metadata`, `schema`, `crypto`, `cert-builder`), `sha1`, and `rsa-1-5`. `sha1` compiles legacy SHA-1 support but **never** adds it to `SignaturePolicy::default()`; `rsa-1-5` is off by default, implies `xmlenc`, and still requires explicit runtime opt-in (`DecryptionConfig::allow_rsa_1_5(true)`, gated on `rsa-1-5`, for `ServiceProvider`; `EncryptedAssertionExt::decrypt_to_xml_allowing_rsa_1_5` for the schema extension trait; or `KeyTransportParams::with_allow_rsa_1_5(true)` in low-level `samael-crypto`).

Minimal consumers can depend on the lockstep-versioned (`0.1.0`) workspace crates directly:

| Crate | Scope |
| --- | --- |
| `samael-core` | Namespaces, algorithm enums, `ToXml`, `XmlWriter`, `ParseError`, URL helpers, `TimingPolicy`, `Attribute`, `KeyInfo`, `Signature` (no crypto) |
| `samael-metadata` | SAML 2.0 metadata and MDUI types (no crypto) |
| `samael-schema` | SAML 2.0 core, protocol, and XML-Enc AST types (no crypto) |
| `samael-crypto` | Keys, certificates, C14N 1.0, XMLDSig, HTTP-Redirect; features `xmlenc` and `sha1` (default), plus opt-in `cert-builder` and `rsa-1-5` |
| `samael` | Root facade: re-exports, `prelude`, extension traits, `service_provider`, `idp` |

## 2. Keys, certificates, secrets, and timestamps

Opaque, backend-agnostic types replace `openssl` types and `CertificateDer`, and `jiff` (`Timestamp` / `SignedDuration`, re-exported from root `samael` and `prelude`) replaces `chrono` (`DateTime<Utc>` / `Duration`). All key and certificate types are `Arc`-backed for `O(1)` cloning.

```rust
// Before (0.0.x)
use openssl::pkey::PKey;
use openssl::x509::X509;
use samael::crypto::CertificateDer;

let key = PKey::private_key_from_pem(&key_pem)?;
let cert = CertificateDer::from(X509::from_pem(&cert_pem)?.to_der()?);

// After (0.1.0)
use samael::prelude::*;

let key = PrivateKey::from_pem(&key_pem)?;           // unencrypted PKCS#8, PKCS#1, or SEC1 PEM
let cert = Certificate::from_pem(&cert_pem)?;        // requires CERTIFICATE label
let creds = SigningCredentials::new(key.clone(), cert)?; // checks key matches cert
let secret = SecretBytes::from(raw_bytes);           // redacted Debug, ZeroizeOnDrop
```

- `Certificate::from_pem` strictly rejects non-`CERTIFICATE` PEM block labels (such as `TRUSTED CERTIFICATE`), leading text, trailing data, and OpenSSL bag attributes outside PEM markers with `CryptoError::InvalidPem`. Use `from_der` or `from_base64` for raw DER or `<ds:X509Certificate>` text.
- `PrivateKey` also exposes `from_pkcs8_der`, `from_rsa_pkcs1_der`, `from_ec_sec1_der`, `generate(KeySpec)`, `to_pkcs8_der`, `to_pkcs8_pem`, and `public_key()`. `PublicKey` exposes `from_pem`, `from_spki_der`, and `to_spki_pem`.
- `SecretBytes` and `SecretString` hide their inner buffer, redact `Debug`, compare in constant time, and implement `ZeroizeOnDrop` (`SecretString` implements `TryFrom<SecretBytes>`).
- `CertificateParams` moved to `samael-crypto` (re-exported at root, `prelude`, and `samael::idp`), is `#[non_exhaustive]` (construct via `CertificateParams::new`), and sits behind `cert-builder`.
- Replace `chrono::DateTime<Utc>` and `chrono::Duration` with `samael::Timestamp` and `samael::SignedDuration` (`jiff`).

## 3. Service Provider setup and multi-tenant reuse

`ServiceProvider` fields are now private behind getters, and `ServiceProviderBuilder` (hand-written, dropping `derive_builder`) requires `entity_id` and `acs_url` eagerly instead of defaulting `metadata_url`, `acs_url`, and `slo_url` to `http://localhost:8080/saml/...`. `metadata_url`, `allow_idp_initiated`, and `allowed_signature_algorithms` are removed (`SignaturePolicy` replaces `allowed_signature_algorithms`, defaulting to SHA-256+ and `min_rsa_bits = 2048` instead of allowing all algorithms); `slo_url` defaults to `None`, and `acs_url`/`slo_url` reject `#fragment`. Both `SpConfig` and `ServiceProvider` clone in `O(1)`.

```rust
// Before (0.0.x)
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

// After (0.1.0)
use samael::prelude::*;

let decryption = DecryptionConfig::from_credentials(&creds)?
    .with_fallback_key(previous_rsa_key)?; // up to MAX_DECRYPTION_KEYS (4) total

let config: SpConfig = ServiceProvider::builder(
    "https://sp.example.com",
    "https://sp.example.com/acs",
)
.signing_credentials(creds.clone())
.authn_requests_signed(true)
.decryption(decryption)
.require_assertions_signed(true)
.build_config()?; // or `.build_with_idp(idp_metadata)?` for a single tenant

let sp_a = config.with_idp(idp_metadata_a)?;
let sp_b = config.with_idp(idp_metadata_b)?;
```

- **Signing vs. decryption separation:** In `0.0.x`, setting `certificate` emitted two `<md:KeyDescriptor>` elements (both tagged `use="signing"`, with encryption methods on the second). In `0.1.0`, `signing_credentials` emits `use="signing"` only, and `decryption` emits `use="encryption"` only for RSA keys carrying a certificate. Use `DecryptionConfig::new(rsa_key)` (with optional `.with_certificate(cert)`) for a dedicated decryption key, or `from_credentials(&creds)` to reuse the signing bundle. For key rotation, `DecryptionConfig` accepts `with_fallback_key`, `with_fallback_key_and_certificate`, and `with_fallback_credentials` up to `samael::MAX_DECRYPTION_KEYS` (`4`; excess keys return `ConfigError::TooManyDecryptionKeys { max }`). `allow_rsa_1_5` (gated on the `rsa-1-5` feature; signed outer `Response`s only) and `allow_unsigned_cbc` are configured on `DecryptionConfig` and both default to `false` (whereas `0.0.x` allowed both unconditionally).
- **Verification flags:**
  - `want_assertions_signed` (default `true`): metadata advertisement only (`WantAssertionsSigned`); accepts unsigned assertions inside a signed outer `Response`.
  - `require_assertions_signed` (default `false`): requires every accepted plain or encrypted assertion to carry its own verified IdP signature, even inside a signed outer `Response` (returning `SpError::AssertionNotSigned` for signed outer responses; unsigned outer responses with encrypted assertions always collapse decryption and inner-signature failures to opaque `SpError::DecryptionFailed`).
  - `enforce_certificate_validity` (default `false`): filters IdP signing certificates by X.509 `notBefore`/`notAfter` in addition to metadata `validUntil`.

## 4. Creating and sending `AuthnRequest`s

`make_authentication_request` is now `make_authn_request` (on both `SpConfig` and `ServiceProvider`), and `ServiceProvider::{sso,slo}_binding_location(&str)` are now `idp_{sso,slo}_url(impl AsRef<str>)` (plus `idp_slo_endpoint{,_at}` returning `Option<&Endpoint>` to preserve `ResponseLocation`; `EntityDescriptor` and `IdpSsoDescriptor` also provide `{sso,slo}_binding_location_at` and `{sso,slo}_binding_location_ignoring_expiry`). Signing and binding methods moved onto the sealed extension traits `AuthnRequestSignExt` (`schema` + `crypto`) and `AuthnRequestBindingExt` (`sp`), both included in `samael::prelude::*`.

```rust
// Before (0.0.x)
use samael::metadata::HTTP_REDIRECT_BINDING;

let sso = sp.sso_binding_location(HTTP_REDIRECT_BINDING).ok_or("missing SSO URL")?;
let req = sp.make_authentication_request(&sso)?;
let html: Option<String> = req.post("relay")?;
let url: Option<url::Url> = req.signed_redirect("relay", &key)?;
let signed_xml: String = req.to_signed_xml(&private_key_der)?;

// After (0.1.0)
use samael::prelude::*;

// HTTP-Redirect binding:
let redirect_sso = sp.idp_sso_url(Binding::HttpRedirect).ok_or("missing Redirect SSO URL")?;
let redirect_req = sp.make_authn_request(redirect_sso)?;
let url: String = redirect_req.redirect("relay")?;
let signed_url: String = redirect_req.signed_redirect("relay", &key)?;
let _sp_url: String = sp.redirect_authn_request(&redirect_req, "relay")?; // signs when authn_requests_signed(true)

// Or HTTP-POST binding (resolve `Binding::HttpPost` separately; retain `post_req.id` for ACS verification):
let post_sso = sp.idp_sso_url(Binding::HttpPost).ok_or("missing POST SSO URL")?;
let post_req = sp.make_authn_request(post_sso)?;
let post: PostBinding = post_req.post("relay")?;
let html: String = post.to_html_form();
let signed_post: PostBinding = post_req.signed_post("relay", &creds)?;
let _sp_post: PostBinding = sp.post_authn_request(&post_req, "relay")?; // signs when authn_requests_signed(true)
let signed_xml: String = post_req.to_signed_xml(&creds)?;
```

Missing `destination` now returns `Err(SpError::MissingDestination)` instead of `Ok(None)`, outbound `RelayState` enforces the SAML 2.0 80-byte limit (`SpError::RelayStateTooLong`), and redirect helpers return `String` rather than `url::Url`. `post` / `signed_post` return `Result<PostBinding, SpError>` (call `.to_html_form()` to render an auto-submitting HTML form, or access `.action`, `.saml_request`, and `.relay_state` directly). The explicitly signed `AuthnRequestBindingExt` helpers (`signed_post`, `signed_redirect`) and `AuthnRequestSignExt::to_signed_xml` use `SignaturePolicy::default()`, not `sp.signature_policy()`; prefer `sp.post_authn_request` / `sp.redirect_authn_request` (which sign automatically when `authn_requests_signed(true)` is enabled and honor `sp.signature_policy()`), or pass a custom policy via `signed_post_with_policy`, `signed_redirect_with_policy` (or `signed_redirect_with_policy_and_rng`), or `to_signed_xml_with_policy`.

## 5. Verifying SAML responses

`parse_base64_response` is renamed to `parse_post_response`, and `parse_{base64,xml}_response_with_mode` / `ReduceMode` are removed (verification always extracts verified pre-digest XML). Both `parse_post_response` and `parse_xml_response` (plus their `*_at` variants) replace `Option<&[&str]>` and `allow_idp_initiated` with an explicit `ExpectedRequest` per call and return `VerifiedAssertion` instead of raw `Assertion`. `<Conditions>` and `<AudienceRestriction>` are now required (AND-across / OR-within), `InResponseTo` is strictly enforced, and empty `idp_signing_certs` fails closed.

```rust
// Before (0.0.x)
let assertion = sp.parse_base64_response(&encoded_b64, Some(&[&req.id]))?;
let idp_init = sp.parse_xml_response(&xml, None)?; // required allow_idp_initiated = true
let assertion = encrypted.decrypt(&key)?;

// After (0.1.0)
use samael::prelude::*;

// Pass the ID of the outbound request you actually sent (e.g. `&redirect_req.id` or `&post_req.id`).
let verified: VerifiedAssertion =
    sp.parse_post_response(&encoded_b64, ExpectedRequest::One(&redirect_req.id))?;
let idp_init = sp.parse_xml_response(&xml, ExpectedRequest::IdpInitiated)?;

// Persist `assertion_id()` until `replay_until()` to block replays.
let subject = verified.subject_name_id();
let email = verified.attribute("email");
let raw: &Assertion = &verified; // Deref<Target = Assertion>

// Low-level decryption (no signature verification; rejects `rsa-1_5`; allows AES-CBC without outer signature):
let plaintext: SecretString = encrypted.decrypt_to_xml(&key)?;
```

- `ExpectedRequest` variants: `One(&str)`, `AnyOf(&[&str])` (`&[]` fails closed), `IdpInitiated`, and `SpOrIdpInitiated { allowed_ids: &[&str] }`.
- `VerifiedAssertion` implements `Deref<Target = Assertion>` and provides `assertion`, `into_assertion`, `assertion_id`, `replay_until`, `not_on_or_after`, `in_response_to`, `subject_confirmation_data`, `subject_name_id`, `subject_name_id_format`, `attributes`, `attribute`, `attribute_values`, `session_index`, `authn_instant` (returning `Timestamp` directly rather than `Option<Timestamp>`), `authn_context_class_ref`, `session_not_on_or_after`, `response_id` (`None` when the outer `Response` was unsigned), `response_was_signed`, `assertion_was_signed`, `was_encrypted`, `signing_cert`, and `signing_cert_index`.
- `EncryptedAssertion::decrypt` is removed. Use `EncryptedAssertionExt::decrypt_to_xml(&key)` (`schema` + `xmlenc`; or `decrypt_to_xml_allowing_rsa_1_5(&key)` with the `rsa-1-5` feature), which returns `Result<SecretString, CryptoError>`, evaluates all `<EncryptedKey>` candidates without early exit, and does not verify signatures.

## 6. Identity Provider and `SpMetadata`

`samael::idp` submodules (previously `error`, `response_builder`, `sp_extractor`, `verified_request`) are now private; import their items from `samael::idp::*` (common types are also in `samael::prelude::*`).

```rust
// Before (0.0.x)
use samael::idp::sp_extractor::SPMetadataExtractor;
use samael::idp::verified_request::UnverifiedAuthnRequest;
use samael::idp::IdentityProvider;
use samael::traits::ToXml;

let idp = IdentityProvider::from_rsa_private_key_der(&idp_key_der)?;
let sp = SPMetadataExtractor::try_from_xml(&sp_xml)?;
let cert = sp.verification_cert()?;
let verified = UnverifiedAuthnRequest::from_xml(&req_xml)?
    .try_verify_with_cert(&cert)?;

let signed_response = idp.sign_authn_response(
    &idp_cert_der,
    "alice@example.com",
    &sp.issuer()?,
    &sp.acs()?.url,
    "https://idp.example.com",
    &verified.id,
    &[],
)?;
let signed_xml = signed_response.to_string()?;

// After (0.1.0)
use samael::prelude::*;

let idp = IdentityProvider::new(SigningCredentials::new(idp_key, idp_cert)?);
// Or: IdentityProvider::with_self_signed(idp_key, &CertificateParams::new("idp", 365))?

let sp = SpMetadata::from_xml(&sp_xml)?;
let validated = UnverifiedAuthnRequest::from_post(&req_b64)? // or `from_redirect_url(&url)?` / `from_redirect_query(&query)?` / `from_xml(&req_xml)?`
    .verify_and_validate(&sp, sso_url)?;                     // or `verify_with_sp` + `validate`, or `validate_unsigned`

let attrs = [ResponseAttribute::new("email", "alice@example.com")];
let params = AuthnResponseParams::for_request("https://idp.example.com", &validated, "alice@example.com")
    .attributes(&attrs);
let _template = idp.build_response_template(&params)?; // or `build_response_template_at(&params, now)`
let signed_xml = idp.sign_authn_response(&params)?;
```

- `IdentityProvider::new` is infallible and accepts `SigningCredentials` (so signing certificates are no longer passed per call), with optional `.with_signature_policy(...)`. `PrivateKey::generate` + `IdentityProvider::with_self_signed{,_at}` (or `SigningCredentials::generate_self_signed{,_at}`) replace `generate_new` + `create_certificate`.
- `IdentityProvider::sign_authn_response` (and `sign_authn_response_with_rng`) accepts `&AuthnResponseParams` (`#[non_exhaustive]`, `Copy`, built via `new`, `for_request(issuer, validated, subject_name_id)`, or `for_sp{,_at}(issuer, sp, subject_name_id[, now])` with `.signing(ResponseSigning)` and `.authn_instant(Timestamp)`) and returns the signed XML `String` directly instead of re-parsing into `Response`. `for_request` and `for_sp{,_at}` default to `ResponseSigning::ResponseAndAssertion` when SP metadata sets `WantAssertionsSigned="true"`; `for_request` enforces `NameIDPolicy` (`Format` and `SPNameQualifier`, rejecting `nameid-format:encrypted`) and exact `RequestedAuthnContext` fulfillment (rejecting exact `AuthnContextDeclRef` requests since the builder emits `AuthnContextClassRef`). `ResponseAttribute` is `Copy` with `new`, `many`, and `from_required`.
- `UnverifiedAuthnRequest.request` is private; use `unverified_request()`, `unverified_issuer()`, or `into_unverified_request()`. `UnverifiedAuthnRequest` adds `from_post{,_with_max_bytes}`, `from_redirect_{url,query}{,_with_max_bytes}` (with `SAMLEncoding` validation, `IdpError::RedirectVerification`, `unverified_raw_relay_state()`, and `raw_relay_state()` on `VerifiedAuthnRequest` / `ValidatedAuthnRequest`), `has_signature()`, `into_owned()`, and consuming `verify_and_validate{,_at,_with_policy_at}` and `validate_unsigned{,_at,_with_timing_at}` (when SP metadata does not require signed requests). `try_verify_*` is renamed to `verify_*` and takes `&SignaturePolicy`; `verify_self_signed` returns `SelfSignedAuthnRequest`, promoted via `trust_with(|req, cert| ...)`. `IdpError::InvalidCertificateEncoding(CryptoError)` wraps its underlying `CryptoError`.
- `VerifiedAuthnRequest::validate` (and `validate_at`) consumes `self`, enforces that `verify_with_sp` requests are validated against the same SP entity ID, takes `&SpMetadata`, mandatory `expected_destination: &str`, and a validated `TimingPolicy` (for example `verified.validate(&sp, sso_url, timing)?`; default `90s` issue delay, `180s` clock skew; accepts `[now - delay - skew, now + skew]`), and returns `ValidatedAuthnRequest` with getters (`request()`, `into_request()`, `is_signed()`, `request_id()`, `force_authn()`, `is_passive()`, `name_id_policy()`, `requested_authn_context()`, `sp_entity_id()`, `acs_url()`, `acs_binding()`, `signing_cert()`, `signing_cert_index()`, `raw_relay_state()`, `is_redirect()`) plus `Deref<Target = AuthnRequest>` and `ToXml`.
- `SpMetadata` (`from_xml` bounded to `DEFAULT_MAX_XML_BYTES`, `from_descriptor`, `TryFrom<EntityDescriptor>`, cheap `with_certificate_validity_enforced`) replaces `SPMetadataExtractor` and returns concrete `IdpError`: `entity_id()` is infallible, `acs()` returns `Result<&IndexedEndpoint, IdpError>`, `acs_for_request` takes `&AuthnRequest` (the 3-argument form is `acs_for_request_params`), `wants_assertions_signed{,_at}` and `authn_requests_signed{,_at}` expose SP signing preferences, `signing_certs{,_at}` / `signing_cert` replace `verification_cert`, and `required_attributes{,_at}` / `required_attributes_for_request{,_at}` return `Result<Vec<RequiredAttribute>, IdpError>` (with `friendly_name` and `MetadataExpired` propagation).

## 7. HTTP-Redirect URL signing and verification

The `url` crate is dropped. `sign_url` operates on `&str` / `String`, `UrlVerifier` returns `Result<VerifiedRedirectQuery<'a>, UrlVerifierError>` instead of `Result<bool, Box<dyn Error>>` (invalid signatures return `Err(UrlVerifierError::InvalidSignature)`), and ECDSA HTTP-Redirect signatures use IEEE P1363 raw `r || s` encoding (RFC 9231 §2.3.6) instead of OpenSSL's ASN.1 DER encoding.

```rust
// Before (0.0.x)
use samael::crypto::{sign_url, UrlVerifier};

let signed: url::Url = sign_url(unsigned_url, &key)?;
let verifier = UrlVerifier::from_x509(&cert_der)?;
let ok: bool = verifier.verify_signed_request_url(&signed)?;

// After (0.1.0)
use samael::{prelude::*, sign_url};

let signed: String = sign_url(&unsigned_url, &key)?;
let verifier = UrlVerifier::from_certificate(&cert)?; // or `new` (infallible, no `?`), `from_certificates`, `from_public_keys`
let verified = verifier.verify_request_url(&signed)?; // also `verify_response_url`, `verify_{request,response}_query`
let raw_payload = verified.raw_payload();
let key_idx = verified.matched_key_index();
```

`VerifiedRedirectQuery` also exposes `raw_relay_state()` and `signature_algorithm()`. When `from_certificates` skips an unsupported certificate, `matched_key_index()` still reports the matched certificate's original slice index. Call `UrlVerifier::with_policy` for custom verification rules. `sign_url` enforces `SignaturePolicy::default()` (`min_rsa_bits = 2048`); use `sign_url_with(url, &key, alg, &policy)` (or `sign_url_with_rng` with an explicit `EntropySource`) for custom algorithms or smaller legacy keys.

## 8. XML serialization, bounded parsing, and errors

- **Streaming `ToXml`, `ToXmlDocument`, and `XmlWriter`:** Legacy `ToXml<'a>` (`TryFrom<Event>` / `to_string()`) is replaced by streaming `ToXml` (`write_xml`, `to_vec`, `to_xml`, `to_writer`) and `ToXmlDocument` (`write_xml_document`, `to_xml_document`, `to_writer_document`), returning `Result<_, XmlWriteError>`, validating XML 1.0 characters, and never emitting duplicate `<?xml ...?>` declarations. Writers take `&mut XmlWriter<W>` instead of `quick_xml::Writer<W>`, leaving zero `0.x` third-party types in the documented public serialization API.
- **Bounded parsing and `metadata::de` removal:** `samael::metadata::de` is removed. `FromStr` (`.parse()`) is unbounded and unified on `ParseError`. For untrusted XML, call `from_xml` (bounded at `DEFAULT_MAX_XML_BYTES`, 4 MiB) or `from_xml_with_max_bytes` on `EntityDescriptor`, `EntitiesDescriptor`, `EntityDescriptorType`, `Response`, `Assertion`, `AuthnRequest`, `LogoutRequest`, or `LogoutResponse` — or use `SpMetadata::from_xml`, `UnverifiedAuthnRequest::from_xml`, or `ServiceProvider`.
- **Node, fragment, namespace, and signature-policy limits:** XML deserialization caps element count at `DEFAULT_MAX_XML_NODES` (`131_072`, returning `ParseError::MaxNodesExceeded { max }`), role descriptors at `MAX_ROLE_DESCRIPTORS_PER_ENTITY` (`64` per role kind), contact people at `MAX_CONTACT_PEOPLE_PER_ENTITY` (`64`), `SubjectConfirmation` elements at `MAX_SUBJECT_CONFIRMATIONS` (`32`), `AuthnStatement` elements at `MAX_AUTHN_STATEMENTS` (`64`), and `EncryptedKey` lists at `MAX_ENCRYPTED_KEYS` (`8`) per list during deserialization (`8` combined during decryption). Children without a namespace under bound-namespace parents, `remd`-namespaced elements, and cross-namespace known elements are treated as foreign during deserialization. Endpoint `#fragment` rejection via `validate_http_endpoint_url` (`UrlError::FragmentNotAllowed`) applies to SP ACS/SLO configuration (`ServiceProviderBuilder`, returning `ConfigError`), the selected ACS in `SpMetadata` (returning `IdpError::InvalidAcsUrl`), and IdP response building `acs_url` (returning `IdpError::InvalidConfiguration`), while raw `samael-metadata` endpoint fields remain unvalidated AST strings and redirect destinations still allow fragments. `SignaturePolicy::default()` enforces SHA-256+, `min_rsa_bits = 2048`, and Exclusive C14N 1.0 by default; `EcdsaSha224`, `DsaSha256`, and `Sha256RsaMGF1` are dropped, and `SignatureAlgorithm` adds `ALL` and `encoded_uri()`.
- **Boxed metadata fields, iterative `Drop`, and schema/metadata updates:** `EntityDescriptorType::EntitiesDescriptor(Box<EntitiesDescriptor>)`, `EntityDescriptorType::EntityDescriptor(Box<EntityDescriptor>)`, `EntitiesDescriptor.signature`, `EntityDescriptor.{signature, organization, affiliation_descriptor}`, and all six role descriptors' `signature`, `extensions`, and `organization` fields are now boxed (`Option<Box<...>>`). `EntitiesDescriptor` and `StatusCode` implement iterative `Drop` (use `let mut d = EntitiesDescriptor::default();` with field assignment instead of `..Default::default()`). `EntitiesDescriptor::iter()` yields `(&EntityDescriptor, Option<Timestamp>)` depth-first (propagating ancestor `validUntil`); `EntityDescriptor.entity_id`, `Attribute.name`, `Response.status`, `StatusCode.value`, `SubjectConfirmation.method`, and `Logout{Request,Response}` required attributes are non-optional; `IdpSsoDescriptor.signature` changed from `Option<String>` to `Option<Box<Signature>>`; role descriptor `cache_duration` changed from `Option<usize>` to `Option<String>`; `Option<Vec<T>>` fields across metadata/schema are normalized to `Vec<T>`; `EncryptedAssertion.encrypted_keys` and `EncryptedKeyInfo.encrypted_keys` are `Vec<EncryptedKey>`; `EncryptedKeyInfo.ds` is removed; `RetrievalMethod` implements `Default`; `AttributeValue.value` distinguishes explicit `xsi:nil="true"` (`None`) from empty text (`Some("")`) and preserves custom `xsi:type` namespaces in Clark notation (`{uri}LocalName`); `NameIdFormat` uses `uri()`/`from_uri()` and renamed variants (`Unspecified`, `Transient`, `EmailAddress`, `Persistent`, `Entity`); `StatusDetail` exposes `has_elements: bool` instead of `content`; `LogoutRequest.name_id` is a non-optional `NameId`; `AuthnContext` requires at least one of `AuthnContextClassRef`, `AuthnContextDecl`, or `AuthnContextDeclRef` and exposes `has_inline_decl: bool` (rejecting lossy serialization when `true`); and `SpConfig` exposes `post_authn_request{,_with_rng}` and `redirect_authn_request{,_with_rng}` alongside `ServiceProvider`.
- **Metadata signing certificate cap:** `samael::MAX_METADATA_SIGNING_CERTS` (`128`, exported under `sp` or `idp`) is enforced (`ConfigError::TooManyIdpSigningCertificates { actual, max }` / `IdpError::TooManyCertificates`).
- **Typed `#[non_exhaustive]` errors with opaque payloads:** `SpError` (`service_provider::Error`), `IdpError` (`idp::Error`), and `UrlVerifierError` are typed `Send + Sync + 'static` `#[non_exhaustive]` errors (replacing `Box<dyn Error>` returns and third-party payloads with opaque variants such as `ParseError::Xml(String)`, `crypto::Base64DecodeError::Invalid(String)`, `UrlVerifierError::InvalidBase64(String)`, `UrlVerifierError::InvalidUrl(UrlError)`, `UrlVerifierError::InvalidRedirectUrl(String)`, `UrlVerifierError::RelayStateTooLong { actual }`, and `SpError::InvalidDestinationUrl(UrlError)`):
  - `SpError::ResponseBadStatusCode` is now `{ code, sub_code, message }` (`Display` omits `message` to avoid logging untrusted IdP text).
  - `SpError::AssertionMissingAuthnInstant` rejects `<AuthnStatement>` elements without `AuthnInstant`; `SpError::InvalidIssuerFormat` rejects non-`entity` `<Issuer Format="...">`, `SpError::InvalidIssuerQualifier` rejects `NameQualifier`/`SPNameQualifier`/`SPProvidedID` on entity-format issuers, `SpError::InvalidPostRelayState` rejects NUL (`\0`) or unpaired `\r`/`\n` in outbound HTTP-POST `RelayState`, and `ConfigError::InvalidNameIdFormat` rejects relative (scheme-less) `authn_name_id_format` URIs.
  - `SpError` timestamp fields now hold `Timestamp` instead of `String` (including `MetadataExpired { valid_until: Timestamp }`).
  - `ServiceProvider::idp_signing_certs` / `idp_signing_certs_at` now return `Result<Vec<Certificate>, SpError>` (`Err(SpError::MissingIdpSigningCertificates)` when no active signing certificates remain, rather than `Ok(None)`).
  - `IdpError::InvalidCertificateEncoding(CryptoError)` wraps the source `CryptoError`.

## 9. Quick-reference rename table

| `0.0.x` | `0.1.0` |
| --- | --- |
| `openssl::pkey::PKey<Private>` / `PKey<Public>` | `PrivateKey` / `PublicKey` |
| `openssl::x509::X509` / `crypto::CertificateDer` | `Certificate` |
| `chrono::DateTime<Utc>` / `chrono::Duration` | `Timestamp` / `SignedDuration` (`jiff`) |
| `crypto::AllowedSignatureAlgorithm` / `ServiceProvider.allowed_signature_algorithms` | `SignatureAlgorithm` / `SignaturePolicy` |
| `crypto::{CryptoProvider, ReduceMode, verify_signed_xml, reduce_xml_to_signed*}` | `verify_and_extract_signed` / `verify_and_extract_self_signed` (`VerifiedXml`) |
| `idp::{KeyType, Rsa, Elliptic}` | `KeySpec` |
| `ServiceProviderBuilder::default().build()?` | `ServiceProvider::builder(id, acs).build_config()?` / `.build_with_idp(meta)?` |
| `ServiceProvider::{key, certificate, intermediates}` | `.signing_credentials(SigningCredentials)` + `.decryption(DecryptionConfig)` |
| `ServiceProvider::allow_idp_initiated` + `Option<&[&str]>` | `ExpectedRequest` per call |
| `ServiceProvider::{sso,slo}_binding_location(&str)` | `ServiceProvider::idp_{sso,slo}_url(Binding)` (plus `*_at`) |
| `ServiceProvider::make_authentication_request` | `make_authn_request{,_at}` |
| `ServiceProvider::parse_{base64,xml}_response{,_with_mode}` | `parse_{post,xml}_response{,_at}` (returning `VerifiedAssertion`) |
| `AuthnRequest::{to_signed_xml, post, redirect, signed_redirect}` | `AuthnRequestSignExt` / `AuthnRequestBindingExt` |
| `AuthnRequest::issuer_at()` | `AuthnRequest.issue_instant` (`Timestamp` field) |
| `EncryptedAssertion::decrypt` | `EncryptedAssertionExt::decrypt_to_xml` (returning `Result<SecretString, CryptoError>`) |
| `IdentityProvider::{from_rsa_private_key_der, generate_new, create_certificate}` | `IdentityProvider::new(SigningCredentials)` / `with_self_signed{,_at}` |
| `IdentityProvider::sign_authn_response(7 args) -> Result<Response, ...>` | `IdentityProvider::sign_authn_response(&AuthnResponseParams) -> Result<String, IdpError>` |
| `idp::sp_extractor::SPMetadataExtractor` | `SpMetadata` |
| `SPMetadataExtractor::{try_from_xml, issuer, verification_cert}` | `SpMetadata::{from_xml, entity_id, signing_certs, signing_cert}` |
| `UnverifiedAuthnRequest::try_verify_{with_cert, self_signed}` | `verify_{with_cert, with_certs, with_sp, self_signed}` + `from_{post, redirect_url, redirect_query}` + `validate` |
| `UrlVerifier::from_{x509, x509_cert_pem, rsa_*, ec_*}` | `UrlVerifier::{new, from_certificate, from_certificates, from_public_keys}` |
| `UrlVerifier::verify_signed_{request,response}_url` | `verify_{request,response}_url` (returns `VerifiedRedirectQuery` with `raw_payload` / `raw_relay_state`) |
| `UrlVerifier::verify_percent_encoded_*_uri_string` | `verify_{request,response}_url` / `verify_{request,response}_query` |
| `traits::ToXml<'a>` (`TryFrom<Event>` / `to_string()`) | streaming `ToXml` (`write_xml(&mut XmlWriter<W>)`, `to_xml()`) + `ToXmlDocument` (`to_xml_document()`) |
| `metadata::de::from_str` | `from_xml` (4 MiB bounded), `from_xml_with_max_bytes`, or `FromStr` (`.parse()`) |
| `service_provider::Error::FailedToValidateSignature` / `FailedToDecryptAssertion` | `SpError::SignatureValidation` / `DecryptionFailed` |
| `service_provider::Error::MissingPrivateKeySP` | `SpError::MissingDecryptionKey` |
| `service_provider::Error::FailedToParseSaml{Response,Assertion}` | `SpError::ParseSaml{Response,Assertion}` |
| `schema::{NameID, SubjectNameID}` | `NameId` |
| `metadata::{AuthnAuthority,AttributeAuthority,Pdp}Descriptors` | `metadata::{AuthnAuthority,AttributeAuthority,Pdp}Descriptor` |
