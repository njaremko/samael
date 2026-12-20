#![forbid(unsafe_code)]

//! Interoperability and security regression tests against verbatim MIT-licensed
//! third-party SAML 2.0 fixtures under `test_vectors/third_party/`:
//! - `ruby-saml/` (134 files including `LICENSE`: 58 responses, 33 invalid
//!   responses, 15 metadata documents, 20 certificates/keys, 7 logout requests)
//! - `node-saml/static/` (77 files: 17 valid signatures, 29 invalid signatures,
//!   18 top-level XML fixtures, 8 certs/private keys, 2 public keys, 3 JSON
//!   redirect fixtures)
//! - plus `node-saml/LICENSE` and `test_vectors/third_party/README.md` (213
//!   files total).
//!
//! # Documented strictness differences vs upstream
//!
//! 1. **Non-`Z` UTC timestamps (`+00:00` or omitted `Z`):** `samael` enforces
//!    strict `YYYY-MM-DDThh:mm:ss[.fff...]Z` per SAML Core §1.3.3. All
//!    `node-saml` `signatures/valid/*.xml` and `static/response*.xml` use
//!    `+00:00`, and all 7 `ruby-saml/logout_requests/*` omit `Z`
//!    (`2014-03-21T19:20:13`). `verify_and_extract_signed` passes on validly
//!    signed `node-saml` documents, while `ServiceProvider::parse_xml_response_at`
//!    rejects them with `ParseSamlResponse` / `ParseSamlAssertion`.
//! 2. **Multiple `<ds:Reference>` elements in one signature:** `node-saml`
//!    `valid/response.root-signed.assertion-signed.2advice-signed.xml` places 2
//!    references in one `<ds:Signature>`. `samael` enforces at most 1 reference
//!    per signature (`CryptoError::TooManyReferences { actual: 2, max: 1 }`).
//! 3. **Unsigned root with multiple signatures:** `node-saml`
//!    `valid/response.root-unsigned.assertion-signed.1advice-signed.xml` has an
//!    unsigned `Response` and 2 signatures (assertion + advice assertion).
//!    `samael`'s Case 2 requires `candidates.len() == 1` on unsigned responses
//!    (`CryptoError::InvalidSignature`).
//! 4. **RSA-PSS (`sha256-rsa-MGF1`):** `node-saml`
//!    `valid/response.root-signed.assertion-unsigned.sha256-rsa-mgf1.xml` uses
//!    RSA-PSS, which `samael` does not support
//!    (`CryptoError::SignatureAlgorithmNotAllowed`).
//! 5. **Unsigned sibling `<Assertion>` in unsigned `Response`:** `node-saml`
//!    `invalid/response.root-unsigned.assertion-signed.assertion-unsigned.xml`
//!    and `ruby-saml/responses/response_assertion_wrapped.xml.base64` carry one
//!    validly signed direct-child `Assertion` beside an unsigned `Assertion`.
//!    By design, `verify_and_extract_signed` (Case 2) extracts *only* the
//!    single signed assertion and discards the unsigned wrapper and unsigned
//!    sibling (so the forged `NameID` is never returned). This extract-only-signed
//!    Case 2 contract is settled: the unsigned sibling is discarded while an extra
//!    `<EncryptedAssertion>` is rejected outright, and the tests below parse each
//!    extracted `Assertion` and verify its exact `Subject`/`NameID`.
//! 6. **Encoded CR (`&#13;` / `&#xd;`) inside `<SignatureValue>`:**
//!    `samael-crypto`'s flat-arena XML parser expands `&#13;`/`&#xd;` to `\r` via
//!    `resolve_xml_general_ref`, and `decode_node_base64_bounded` strips `\r` via
//!    `is_xml_ws_byte`, so `response.root-signed.assertion-unsigned-{13,xd}-signature.xml`
//!    verify `Ok`.
//! 7. **`ruby-saml/responses/invalids/` intentionally accepted when trusting
//!    the embedded `FEIDE` RSA-1024 cert (`AF:E7:1C:28...`):**
//!    - `duplicated_attributes.xml.base64` (SAML Core §2.7.3 allows repeated
//!      `<Attribute Name="..."/>`; `samael` collects all values in order).
//!    - `empty_nameid.xml.base64` (`samael` allows empty `<NameID>` text).
//!    - `wrong_spnamequalifier.xml.base64` (`samael` does not check
//!      `SPNameQualifier == sp_entity_id`).
//!    - `no_issuer_response.xml.base64` (Case 2 verifies the signed assertion
//!      and ignores its unsigned wrapper. A signed or encrypted response would
//!      require a response issuer).
//!
//!    All four are verified rejected under an untrusted cert (`ruby-saml.crt`)
//!    and checked explicitly under their embedded cert.
//! 8. **Signature child order:** `invalid_signature_position.xml.base64` puts
//!    `<ds:Signature>` after `<saml:Assertion>` (still a direct child of
//!    `Response`). `samael` checks enveloped parentage (`target == sig_parent`),
//!    not XSD child order, so `verify_and_extract_signed` accepts it while
//!    `ServiceProvider::parse_xml_response_at` rejects it on
//!    `Recipient="recipient"` vs `Destination`.
//! 9. **Structured `<AttributeValue>` children:** `signed_nameid_in_atts.xml`,
//!    `signed_unqual_nameid_in_atts.xml`, and
//!    `node-saml/static/testshib encrypted response.xml` nest `<NameID>` inside
//!    `<AttributeValue>`. `samael` supports only simple text `AttributeValue`s
//!    and rejects these during XML deserialization (their XMLDSig signatures
//!    and `testshib` decryption still succeed).
//! 10. **`unsigned_message_aes{128,192,256}gcm_encrypted_signed_assertion.xml.base64`
//!     and `response_with_retrieval_method.xml`:** All four decrypt and verify
//!     cleanly (upstream `ruby-saml` only tested decryption on those fixtures).
//!     The GCM plaintexts are 1 byte longer than the CBC plaintexts (4075 vs
//!     4074, trailing `\n`), and `response_with_retrieval_method.xml`'s inner
//!     signature uses `InclusiveNamespaces PrefixList="xs"`.
//! 11. **Double-encoded certs and raw-DEFLATE `.base64` fixtures:** Several
//!     `ruby-saml` fixtures store `base64(PEM)` inside `<X509Certificate>`
//!     (`adfs_response_sha*.xml`, `adfs_response_xmlns.xml`, `idp_descriptor.xml`),
//!     and 10 `ruby-saml` `*base64` files are `base64(raw-DEFLATE(xml))`. The
//!     test helpers decode those strictly for loading the fixtures while passing
//!     standard `Certificate` objects to `samael`.
//! 12. **Empty signature reference URI:** `response_without_reference_uri.xml.base64`
//!     carries `URI=""`. SAML protocol messages require an ID reference, so even
//!     enabling Inclusive C14N does not make this whole-document reference valid.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose};
use flate2::bufread::DeflateDecoder;
use samael::crypto::{
    ContentEncryptionAlgorithm, DEFAULT_MAX_XML_BYTES, KeyTransportParams, XMLENC_RSA_OAEP_MGF1P,
    decode_encrypted_value, decrypt_assertion_key_info, decrypt_assertion_value_bytes,
    verify_and_extract_self_signed, verify_and_extract_signed, verify_and_extract_signed_with_keys,
};
use samael::key_info::{KeyInfo, X509Data};
use samael::metadata::{IdpSsoDescriptor, KeyDescriptor};
use samael::ns::SAML_PROTOCOL_NS;
use samael::prelude::*;
use samael::traits::trim_xml_ws;
use sha1::{Digest as _, Sha1};

const THIRD_PARTY_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/test_vectors/third_party");

fn fixture_path(rel: &str) -> PathBuf {
    Path::new(THIRD_PARTY_DIR).join(rel)
}

fn read_bytes(rel: &str) -> Vec<u8> {
    let path = fixture_path(rel);
    fs::read(&path).unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
}

fn read_text(rel: &str) -> String {
    let path = fixture_path(rel);
    fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read UTF-8 {}: {err}", path.display()))
}

fn strip_ascii_ws(input: &[u8]) -> Vec<u8> {
    input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect()
}

fn looks_like_xml(bytes: &[u8]) -> bool {
    let rest = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let trimmed = rest
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[][..], |idx| &rest[idx..]);
    trimmed.starts_with(b"<")
}

/// Decodes a `base64` (or `base64(raw-DEFLATE(...))`) payload used by `ruby-saml`.
fn decode_b64_or_deflated(raw: &[u8]) -> Option<Vec<u8>> {
    let compact = strip_ascii_ws(raw);
    let decoded = general_purpose::STANDARD.decode(&compact).ok()?;
    if looks_like_xml(&decoded) {
        return Some(decoded);
    }
    let mut inflated = Vec::new();
    let mut decoder = DeflateDecoder::new(decoded.as_slice());
    if decoder.read_to_end(&mut inflated).is_ok() && !inflated.is_empty() {
        Some(inflated)
    } else {
        Some(decoded)
    }
}

fn load_xml(rel: &str) -> String {
    let raw = read_bytes(rel);
    let bytes = if rel.ends_with(".base64") || rel.ends_with("_base64") {
        decode_b64_or_deflated(&raw)
            .unwrap_or_else(|| panic!("failed to base64-decode fixture {rel}"))
    } else {
        raw
    };
    String::from_utf8(bytes).unwrap_or_else(|err| panic!("fixture {rel} is not UTF-8: {err}"))
}

/// Extracts the first `<*:X509Certificate>` from `xml`, accepting both standard
/// base64 DER and `ruby-saml`'s double-encoded `base64(PEM)` ADFS fixtures.
fn extract_embedded_cert(xml: &str) -> Certificate {
    let mut search_from = 0usize;
    while let Some(rel_lt) = xml[search_from..].find('<') {
        let start = search_from + rel_lt;
        let Some(rel_gt) = xml[start..].find('>') else {
            break;
        };
        let tag = &xml[start + 1..start + rel_gt];
        let tag_name = tag
            .split(|c: char| c.is_ascii_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        let is_open_x509 = !tag.starts_with('/')
            && !tag.ends_with('/')
            && (tag_name == "X509Certificate" || tag_name.ends_with(":X509Certificate"));
        if is_open_x509 {
            let body_start = start + rel_gt + 1;
            let close_tag = format!("</{tag_name}>");
            if let Some(rel_end) = xml[body_start..].find(&close_tag) {
                let body = &xml[body_start..body_start + rel_end];
                if let Ok(cert) = Certificate::from_base64(body) {
                    return cert;
                }
                let compact = strip_ascii_ws(body.as_bytes());
                if let Ok(decoded) = general_purpose::STANDARD.decode(&compact)
                    && let Ok(cert) = Certificate::from_pem(&decoded)
                {
                    return cert;
                }
                panic!("embedded X509Certificate could not be parsed as DER or PEM");
            }
        }
        search_from = start + rel_gt + 1;
    }
    panic!("no <X509Certificate> element found in fixture XML");
}

fn ts(s: &str) -> Timestamp {
    s.parse::<Timestamp>()
        .unwrap_or_else(|err| panic!("invalid test timestamp {s:?}: {err}"))
}

fn ruby_saml_cert() -> Certificate {
    Certificate::from_pem(&read_bytes("ruby-saml/certificates/ruby-saml.crt"))
        .expect("ruby-saml.crt should parse")
}

fn ruby_saml_cert_2() -> Certificate {
    Certificate::from_pem(&read_bytes("ruby-saml/certificates/ruby-saml-2.crt"))
        .expect("ruby-saml-2.crt should parse")
}

fn ruby_saml_key() -> PrivateKey {
    PrivateKey::from_pem(&read_bytes("ruby-saml/certificates/ruby-saml.key"))
        .expect("ruby-saml.key should parse")
}

fn node_saml_cert() -> Certificate {
    Certificate::from_pem(&read_bytes("node-saml/static/cert.pem"))
        .expect("node-saml cert.pem should parse")
}

fn node_saml_testshib_key() -> PrivateKey {
    PrivateKey::from_pem(&read_bytes("node-saml/static/testshib encryption pvk.pem"))
        .expect("testshib encryption pvk.pem should parse")
}

fn policy_rsa1024_sha2() -> SignaturePolicy {
    SignaturePolicy::default().with_min_rsa_bits(1024)
}

fn policy_sha1() -> SignaturePolicy {
    SignaturePolicy::default()
        .allow_signature_algorithm(SignatureAlgorithm::RsaSha1)
        .allow_digest_algorithm(DigestAlgorithm::Sha1)
}

fn policy_rsa1024_sha1() -> SignaturePolicy {
    policy_sha1().with_min_rsa_bits(1024)
}

fn policy_sha1_inclusive() -> SignaturePolicy {
    policy_sha1().allow_canonicalization_algorithm(C14nAlgorithm::Inclusive)
}

fn policy_rsa1024_sha1_inclusive() -> SignaturePolicy {
    policy_rsa1024_sha1().allow_canonicalization_algorithm(C14nAlgorithm::Inclusive)
}

fn idp_metadata(entity_id: &str, cert: &Certificate) -> EntityDescriptor {
    EntityDescriptor {
        entity_id: entity_id.to_owned(),
        idp_sso_descriptors: vec![IdpSsoDescriptor {
            protocol_support_enumeration: Some(SAML_PROTOCOL_NS.to_owned()),
            key_descriptors: vec![KeyDescriptor {
                key_use: Some("signing".to_owned()),
                key_info: KeyInfo {
                    id: None,
                    x509_data: vec![X509Data {
                        certificates: vec![cert.to_base64()],
                    }],
                },
                encryption_methods: Vec::new(),
            }],
            ..IdpSsoDescriptor::default()
        }],
        ..EntityDescriptor::default()
    }
}

fn build_sp_config(
    sp_entity_id: &str,
    acs_url: &str,
    policy: SignaturePolicy,
    decryption: Option<DecryptionConfig>,
    require_assertions_signed: bool,
) -> SpConfig {
    let timing = TimingPolicy::new(
        SignedDuration::from_secs(90),
        SignedDuration::from_secs(180),
    )
    .expect("default-equivalent timing policy");
    let mut builder = ServiceProvider::builder(sp_entity_id, acs_url)
        .enforce_certificate_validity(false)
        .require_assertions_signed(require_assertions_signed)
        .timing_policy(timing)
        .signature_policy(policy);
    if let Some(dec) = decryption {
        builder = builder.decryption(dec);
    }
    builder
        .build_config()
        .expect("test SpConfig should be valid")
}

fn build_sp(
    sp_entity_id: &str,
    acs_url: &str,
    idp_entity_id: &str,
    cert: &Certificate,
    policy: SignaturePolicy,
    decryption: Option<DecryptionConfig>,
    require_assertions_signed: bool,
) -> ServiceProvider {
    build_sp_config(
        sp_entity_id,
        acs_url,
        policy,
        decryption,
        require_assertions_signed,
    )
    .with_idp(idp_metadata(idp_entity_id, cert))
    .expect("test ServiceProvider should bind IdP metadata")
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("failed to read_dir {}: {err}", dir.display()))
        .map(|entry| {
            entry
                .unwrap_or_else(|err| panic!("failed to read entry in {}: {err}", dir.display()))
                .path()
        })
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_files_recursive(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn sorted_filenames(rel_dir: &str) -> BTreeSet<String> {
    let dir = fixture_path(rel_dir);
    fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("failed to read_dir {}: {err}", dir.display()))
        .map(|entry| {
            let path = entry
                .unwrap_or_else(|err| panic!("failed to read entry in {}: {err}", dir.display()))
                .path();
            assert!(
                path.is_file(),
                "expected only files under {}, found {}",
                dir.display(),
                path.display()
            );
            path.file_name()
                .expect("file has name")
                .to_string_lossy()
                .into_owned()
        })
        .collect()
}

fn assert_xml_parsers_do_not_panic(xml: &str, certs: &[Certificate], policy: &SignaturePolicy) {
    let _ = EntityDescriptor::from_xml_with_max_bytes(xml, DEFAULT_MAX_XML_BYTES);
    let _ = EntitiesDescriptor::from_xml_with_max_bytes(xml, DEFAULT_MAX_XML_BYTES);
    let _ = Response::from_xml_with_max_bytes(xml, DEFAULT_MAX_XML_BYTES);
    let _ = LogoutRequest::from_xml_with_max_bytes(xml, DEFAULT_MAX_XML_BYTES);
    let _ = AuthnRequest::from_xml_with_max_bytes(xml, DEFAULT_MAX_XML_BYTES);
    let _ = verify_and_extract_signed(xml, certs, policy);
    let _ = verify_and_extract_self_signed(xml, 8, policy);
}

// ---------------------------------------------------------------------------
// 1. No-panic sweep across the entire third-party fixture corpus
// ---------------------------------------------------------------------------

#[test]
fn corpus_sweep_never_panics_on_any_third_party_fixture() {
    let mut ruby_files = Vec::new();
    collect_files_recursive(&fixture_path("ruby-saml"), &mut ruby_files);
    let mut node_files = Vec::new();
    collect_files_recursive(&fixture_path("node-saml/static"), &mut node_files);

    assert_eq!(
        ruby_files.len(),
        134,
        "expected 134 files under test_vectors/third_party/ruby-saml/"
    );
    assert_eq!(
        node_files.len(),
        77,
        "expected 77 files under test_vectors/third_party/node-saml/static/"
    );

    let certs = [ruby_saml_cert(), node_saml_cert()];
    let policy = SignaturePolicy::default()
        .with_signature_algorithms(SignatureAlgorithm::ALL.to_vec())
        .with_digest_algorithms(vec![
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha512,
            DigestAlgorithm::Sha224,
            DigestAlgorithm::Sha1,
        ])
        .with_canonicalization_algorithms(vec![
            C14nAlgorithm::Exclusive,
            C14nAlgorithm::ExclusiveWithComments,
            C14nAlgorithm::Inclusive,
            C14nAlgorithm::InclusiveWithComments,
        ])
        .with_min_rsa_bits(1024);

    for path in ruby_files.iter().chain(node_files.iter()) {
        let raw =
            fs::read(path).unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
        let name = path
            .file_name()
            .expect("fixture file has name")
            .to_string_lossy();
        let in_certs_dir = path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|p| p == "certificates");
        let is_key_or_cert = in_certs_dir
            || name.ends_with(".crt")
            || name.ends_with(".cert")
            || name.ends_with(".pem")
            || name.ends_with(".der")
            || name.ends_with(".key");

        if is_key_or_cert {
            let _ = Certificate::from_pem(&raw);
            let _ = Certificate::from_der(raw.as_slice());
            let _ = PrivateKey::from_pem(&raw);
            let _ = PrivateKey::from_pkcs8_der(&raw);
            let _ = PrivateKey::from_rsa_pkcs1_der(&raw);
            let _ = PrivateKey::from_ec_sec1_der(&raw);
            let _ = PublicKey::from_pem(&raw);
            if let Ok(text) = std::str::from_utf8(&raw) {
                let _ = Certificate::from_base64(text);
            }
            continue;
        }

        if let Ok(text) = std::str::from_utf8(&raw) {
            assert_xml_parsers_do_not_panic(text, &certs, &policy);
        }

        // Also feed decoded bytes for `.base64` / `_base64` and base64-encoded
        // `.xml` fixtures (e.g. `response_with_ampersands.xml`).
        if (name.ends_with(".base64") || name.ends_with("_base64") || !looks_like_xml(&raw))
            && let Some(decoded) = decode_b64_or_deflated(&raw)
            && let Ok(text) = std::str::from_utf8(&decoded)
        {
            assert_xml_parsers_do_not_panic(text, &certs, &policy);
        }
    }
}

// ---------------------------------------------------------------------------
// 2. ruby-saml invalid responses (`responses/invalids/*`, all 33 files)
// ---------------------------------------------------------------------------

#[test]
fn ruby_saml_invalid_responses_all_33_accounted_for() {
    let on_disk = sorted_filenames("ruby-saml/responses/invalids");
    let expected: BTreeSet<String> = [
        "duplicated_attributes.xml.base64",
        "empty_destination.xml.base64",
        "empty_nameid.xml.base64",
        "encrypted_new_attack.xml.base64",
        "invalid_audience.xml.base64",
        "invalid_issuer_assertion.xml.base64",
        "invalid_issuer_message.xml.base64",
        "invalid_signature_position.xml.base64",
        "invalid_subjectconfirmation_inresponse.xml.base64",
        "invalid_subjectconfirmation_nb.xml.base64",
        "invalid_subjectconfirmation_noa.xml.base64",
        "invalid_subjectconfirmation_recipient.xml.base64",
        "multiple_assertions.xml.base64",
        "multiple_signed.xml.base64",
        "no_authnstatement.xml.base64",
        "no_conditions.xml.base64",
        "no_id.xml.base64",
        "no_issuer_assertion.xml.base64",
        "no_issuer_response.xml.base64",
        "no_nameid.xml.base64",
        "no_saml2.xml.base64",
        "no_signature.xml.base64",
        "no_status.xml.base64",
        "no_status_code.xml.base64",
        "no_subjectconfirmation_data.xml.base64",
        "no_subjectconfirmation_method.xml.base64",
        "response_invalid_signed_element.xml.base64",
        "response_with_concealed_signed_assertion.xml",
        "response_with_doubled_signed_assertion.xml",
        "signature_wrapping_attack.xml.base64",
        "status_code_responder.xml.base64",
        "status_code_responer_and_msg.xml.base64",
        "wrong_spnamequalifier.xml.base64",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(on_disk, expected, "ruby-saml/responses/invalids inventory");
}

#[test]
fn ruby_saml_invalid_responses_rejected_by_service_provider() {
    let policy = policy_rsa1024_sha1();
    let default_cert = ruby_saml_cert();

    // (filename, use_embedded_cert, sp_entity_id, acs_url, idp_entity_id, irt, now)
    struct Case<'a> {
        file: &'a str,
        use_embedded_cert: bool,
        sp_entity_id: &'a str,
        acs_url: &'a str,
        idp_entity_id: &'a str,
        expected_req: ExpectedRequest<'a>,
        now: &'a str,
        check_err: fn(&SpError) -> bool,
        label: &'a str,
    }

    let cases = [
        Case {
            file: "signature_wrapping_attack.xml.base64",
            use_embedded_cert: true,
            sp_entity_id: "https://pitbulk.no-ip.org/newonelogin/demo1/metadata.php",
            acs_url: "https://pitbulk.no-ip.org/newonelogin/demo1/index.php?acs",
            idp_entity_id: "https://pitbulk.no-ip.org/simplesaml/saml2/idp/metadata.php",
            expected_req: ExpectedRequest::One("ONELOGIN_5d9e319c1b8a67da48227964c28d280e7860f804"),
            now: "2014-03-21T13:41:30Z",
            check_err: |e| {
                matches!(
                    e,
                    SpError::SignatureValidation(CryptoError::DuplicateIdAttribute { .. })
                )
            },
            label: "DuplicateIdAttribute",
        },
        Case {
            file: "response_with_concealed_signed_assertion.xml",
            use_embedded_cert: false,
            sp_entity_id: "example.com",
            acs_url: "https://example.com/endpoint",
            idp_entity_id: "idp.myexample.org",
            expected_req: ExpectedRequest::One("_f7201940-6055-012f-3bc1-782bcb13c426"),
            now: "2012-04-04T07:33:30Z",
            check_err: |e| {
                matches!(
                    e,
                    SpError::SignatureValidation(CryptoError::InvalidSignature)
                )
            },
            label: "InvalidSignature (concealed target != sig_parent)",
        },
        Case {
            file: "response_with_doubled_signed_assertion.xml",
            use_embedded_cert: false,
            sp_entity_id: "example.com",
            acs_url: "https://example.com/endpoint",
            idp_entity_id: "idp.myexample.org",
            expected_req: ExpectedRequest::One("_f7201940-6055-012f-3bc1-782bcb13c426"),
            now: "2012-04-04T07:33:30Z",
            check_err: |e| {
                matches!(
                    e,
                    SpError::SignatureValidation(CryptoError::InvalidSignature)
                )
            },
            label: "InvalidSignature (doubled target != sig_parent)",
        },
        Case {
            file: "encrypted_new_attack.xml.base64",
            use_embedded_cert: true,
            sp_entity_id: "http://app.muda.no/metadata",
            acs_url: "http://app.muda.no/sso/consume",
            idp_entity_id: "https://pitbulk.no-ip.org/simplesaml/saml2/idp/metadata.php",
            expected_req: ExpectedRequest::One("ONELOGIN_5d9e319c1b8a67da48227964c28d280e7860f804"),
            now: "2014-03-21T13:41:30Z",
            check_err: |e| {
                matches!(
                    e,
                    SpError::SignatureValidation(CryptoError::TransformNotAllowed { .. })
                )
            },
            label: "TransformNotAllowed (missing enveloped-signature)",
        },
        Case {
            file: "multiple_assertions.xml.base64",
            use_embedded_cert: true,
            sp_entity_id: "https://sp.example.com/metadata",
            acs_url: "https://sp.example.com/acs",
            idp_entity_id: "https://app.onelogin.com/saml/metadata/13590",
            expected_req: ExpectedRequest::IdpInitiated,
            now: "2010-11-18T21:58:00Z",
            check_err: |e| {
                matches!(
                    e,
                    SpError::SignatureValidation(CryptoError::InvalidSignature)
                )
            },
            label: "InvalidSignature (second assertion signature targets first)",
        },
        Case {
            file: "multiple_signed.xml.base64",
            use_embedded_cert: true,
            sp_entity_id: "https://pitbulk.no-ip.org/newonelogin/demo1/metadata.php",
            acs_url: "https://pitbulk.no-ip.org/newonelogin/demo1/index.php?acs",
            idp_entity_id: "https://pitbulk.no-ip.org/simplesaml/saml2/idp/metadata.php",
            expected_req: ExpectedRequest::One("ONELOGIN_5fe9d6e499b2f0913206aab3f7191729049bb807"),
            now: "2014-02-19T01:37:30Z",
            check_err: |e| {
                matches!(
                    e,
                    SpError::SignatureValidation(CryptoError::InvalidSignature)
                )
            },
            label: "InvalidSignature (two signatures on root)",
        },
        Case {
            file: "response_invalid_signed_element.xml.base64",
            use_embedded_cert: true,
            sp_entity_id: "https://pitbulk.no-ip.org/newonelogin/demo1/metadata.php",
            acs_url: "https://pitbulk.no-ip.org/newonelogin/demo1/index.php?acs",
            idp_entity_id: "https://pitbulk.no-ip.org/simplesaml/saml2/idp/metadata.php",
            expected_req: ExpectedRequest::One("ONELOGIN_5fe9d6e499b2f0913206aab3f7191729049bb807"),
            now: "2014-02-19T01:37:30Z",
            check_err: |e| {
                matches!(
                    e,
                    SpError::SignatureValidation(CryptoError::InvalidSignature)
                )
            },
            label: "InvalidSignature (signature inside Status)",
        },
        Case {
            file: "empty_destination.xml.base64",
            use_embedded_cert: true,
            sp_entity_id: "http://stuff.com/endpoints/metadata.php",
            acs_url: "https://pitbulk.no-ip.org/newonelogin/demo1/index.php?acs",
            idp_entity_id: "http://idp.example.com/",
            expected_req: ExpectedRequest::One("ONELOGIN_5fe9d6e499b2f0913206aab3f7191729049bb807"),
            now: "2014-02-19T01:37:30Z",
            check_err: |e| matches!(e, SpError::DestinationValidationError { .. }),
            label: "DestinationValidationError",
        },
        Case {
            file: "invalid_audience.xml.base64",
            use_embedded_cert: false,
            sp_entity_id: "http://stuff.com/endpoints/metadata.php",
            acs_url: "http://stuff.com/endpoints/endpoints/acs.php",
            idp_entity_id: "http://idp.example.com/",
            expected_req: ExpectedRequest::One("_57bcbf70-7b1f-012e-c821-782bcb13bb38"),
            now: "2011-06-17T14:54:30Z",
            check_err: |e| {
                matches!(
                    e,
                    SpError::AssertionConditionAudienceRestrictionFailed { .. }
                )
            },
            label: "AssertionConditionAudienceRestrictionFailed",
        },
        Case {
            file: "invalid_issuer_assertion.xml.base64",
            use_embedded_cert: false,
            sp_entity_id: "http://stuff.com/endpoints/metadata.php",
            acs_url: "http://stuff.com/endpoints/endpoints/acs.php",
            idp_entity_id: "http://idp.example.com/",
            expected_req: ExpectedRequest::One("_57bcbf70-7b1f-012e-c821-782bcb13bb38"),
            now: "2011-06-17T14:54:30Z",
            check_err: |e| matches!(e, SpError::AssertionIssuerMismatch { .. }),
            label: "AssertionIssuerMismatch",
        },
        Case {
            file: "invalid_issuer_message.xml.base64",
            use_embedded_cert: true,
            sp_entity_id: "http://stuff.com/endpoints/metadata.php",
            acs_url: "http://stuff.com/endpoints/endpoints/acs.php",
            idp_entity_id: "http://idp.example.com/",
            expected_req: ExpectedRequest::One("_57bcbf70-7b1f-012e-c821-782bcb13bb38"),
            now: "2011-06-17T14:54:30Z",
            check_err: |e| matches!(e, SpError::ResponseIssuerMismatch { .. }),
            label: "ResponseIssuerMismatch",
        },
        Case {
            file: "invalid_subjectconfirmation_inresponse.xml.base64",
            use_embedded_cert: true,
            sp_entity_id: "http://stuff.com/endpoints/metadata.php",
            acs_url: "http://stuff.com/endpoints/endpoints/acs.php",
            idp_entity_id: "http://idp.example.com/",
            expected_req: ExpectedRequest::One("_57bcbf70-7b1f-012e-c821-782bcb13bb38"),
            now: "2011-06-17T14:54:30Z",
            check_err: |e| matches!(e, SpError::AssertionInResponseToInvalid { .. }),
            label: "AssertionInResponseToInvalid",
        },
        Case {
            file: "invalid_subjectconfirmation_nb.xml.base64",
            use_embedded_cert: true,
            sp_entity_id: "http://stuff.com/endpoints/metadata.php",
            acs_url: "http://app.muda.no/sso/consume",
            idp_entity_id: "http://idp.example.com/",
            expected_req: ExpectedRequest::One("_57bcbf70-7b1f-012e-c821-782bcb13bb38"),
            now: "2011-06-17T14:54:30Z",
            check_err: |e| matches!(e, SpError::AssertionSubjectConfirmationNotBeforeForbidden),
            label: "AssertionSubjectConfirmationNotBeforeForbidden",
        },
        Case {
            file: "invalid_subjectconfirmation_noa.xml.base64",
            use_embedded_cert: true,
            sp_entity_id: "http://stuff.com/endpoints/metadata.php",
            acs_url: "http://stuff.com/endpoints/endpoints/acs.php",
            idp_entity_id: "http://idp.example.com/",
            expected_req: ExpectedRequest::One("_57bcbf70-7b1f-012e-c821-782bcb13bb38"),
            now: "2011-06-17T14:54:30Z",
            check_err: |e| matches!(e, SpError::AssertionSubjectConfirmationExpired { .. }),
            label: "AssertionSubjectConfirmationExpired",
        },
        Case {
            file: "invalid_subjectconfirmation_recipient.xml.base64",
            use_embedded_cert: true,
            sp_entity_id: "http://stuff.com/endpoints/metadata.php",
            acs_url: "http://stuff.com/endpoints/endpoints/acs.php",
            idp_entity_id: "http://idp.example.com/",
            expected_req: ExpectedRequest::One("_57bcbf70-7b1f-012e-c821-782bcb13bb38"),
            now: "2011-06-17T14:54:30Z",
            check_err: |e| matches!(e, SpError::AssertionRecipientMismatch { .. }),
            label: "AssertionRecipientMismatch",
        },
        Case {
            file: "no_authnstatement.xml.base64",
            use_embedded_cert: true,
            sp_entity_id: "https://pitbulk.no-ip.org/newonelogin/demo1/metadata.php",
            acs_url: "https://pitbulk.no-ip.org/newonelogin/demo1/index.php?acs",
            idp_entity_id: "https://pitbulk.no-ip.org/simplesaml/saml2/idp/metadata.php",
            expected_req: ExpectedRequest::One("ONELOGIN_5fe9d6e499b2f0913206aab3f7191729049bb807"),
            now: "2014-02-19T01:37:30Z",
            check_err: |e| matches!(e, SpError::AssertionMissingAuthnStatement),
            label: "AssertionMissingAuthnStatement",
        },
        Case {
            file: "no_conditions.xml.base64",
            use_embedded_cert: true,
            sp_entity_id: "https://pitbulk.no-ip.org/newonelogin/demo1/metadata.php",
            acs_url: "https://pitbulk.no-ip.org/newonelogin/demo1/index.php?acs",
            idp_entity_id: "https://pitbulk.no-ip.org/simplesaml/saml2/idp/metadata.php",
            expected_req: ExpectedRequest::One("ONELOGIN_5fe9d6e499b2f0913206aab3f7191729049bb807"),
            now: "2014-02-19T01:37:30Z",
            check_err: |e| matches!(e, SpError::AssertionMissingConditions),
            label: "AssertionMissingConditions",
        },
        Case {
            file: "no_issuer_assertion.xml.base64",
            use_embedded_cert: true,
            sp_entity_id: "https://pitbulk.no-ip.org/newonelogin/demo1/metadata.php",
            acs_url: "https://pitbulk.no-ip.org/newonelogin/demo1/index.php?acs",
            idp_entity_id: "https://pitbulk.no-ip.org/simplesaml/saml2/idp/metadata.php",
            expected_req: ExpectedRequest::One("ONELOGIN_5fe9d6e499b2f0913206aab3f7191729049bb807"),
            now: "2014-02-19T01:37:30Z",
            check_err: |e| matches!(e, SpError::ParseSamlResponse(_)),
            label: "ParseSamlResponse (missing required Assertion/Issuer)",
        },
        Case {
            file: "no_subjectconfirmation_data.xml.base64",
            use_embedded_cert: true,
            sp_entity_id: "http://stuff.com/endpoints/metadata.php",
            acs_url: "http://stuff.com/endpoints/endpoints/acs.php",
            idp_entity_id: "http://idp.example.com/",
            expected_req: ExpectedRequest::One("_57bcbf70-7b1f-012e-c821-782bcb13bb38"),
            now: "2011-06-17T14:54:30Z",
            check_err: |e| matches!(e, SpError::AssertionSubjectConfirmationMissing),
            label: "AssertionSubjectConfirmationMissing",
        },
        Case {
            file: "no_subjectconfirmation_method.xml.base64",
            use_embedded_cert: true,
            sp_entity_id: "http://stuff.com/endpoints/metadata.php",
            acs_url: "http://stuff.com/endpoints/endpoints/acs.php",
            idp_entity_id: "http://idp.example.com/",
            expected_req: ExpectedRequest::One("_57bcbf70-7b1f-012e-c821-782bcb13bb38"),
            now: "2011-06-17T14:54:30Z",
            check_err: |e| matches!(e, SpError::AssertionBearerSubjectConfirmationMissing),
            label: "AssertionBearerSubjectConfirmationMissing",
        },
        Case {
            // `samael` enforces enveloped parentage (target == sig_parent), not
            // XSD child ordering; `parse_xml_response_at` still rejects it due
            // to `Recipient="recipient"` != `Destination`.
            file: "invalid_signature_position.xml.base64",
            use_embedded_cert: false,
            sp_entity_id: "https://someone.example.com/audience",
            acs_url: "http://app.muda.no/sso/consume",
            idp_entity_id: "https://app.onelogin.com/saml2",
            expected_req: ExpectedRequest::One("_fc4a34b0-7efb-012e-caae-782bcb13bb38"),
            now: "2014-06-04T02:22:30Z",
            check_err: |e| matches!(e, SpError::AssertionRecipientMismatch { .. }),
            label: "AssertionRecipientMismatch",
        },
        Case {
            // Assertion-signed fixture with a stale inner digest; note that
            // Case 2 also intentionally skips parsing the unsigned outer Status.
            file: "no_status.xml.base64",
            use_embedded_cert: true,
            sp_entity_id: "https://sp.example.com/metadata",
            acs_url: "https://sp.example.com/acs",
            idp_entity_id: "https://app.onelogin.com/saml/metadata/13590",
            expected_req: ExpectedRequest::IdpInitiated,
            now: "2010-11-18T21:58:00Z",
            check_err: |e| {
                matches!(
                    e,
                    SpError::SignatureValidation(CryptoError::InvalidSignature)
                )
            },
            label: "InvalidSignature (stale assertion digest)",
        },
        Case {
            file: "no_status_code.xml.base64",
            use_embedded_cert: true,
            sp_entity_id: "https://sp.example.com/metadata",
            acs_url: "https://sp.example.com/acs",
            idp_entity_id: "https://app.onelogin.com/saml/metadata/13590",
            expected_req: ExpectedRequest::IdpInitiated,
            now: "2010-11-18T21:58:00Z",
            check_err: |e| {
                matches!(
                    e,
                    SpError::SignatureValidation(CryptoError::InvalidSignature)
                )
            },
            label: "InvalidSignature (stale assertion digest)",
        },
    ];

    for case in &cases {
        let xml = load_xml(&format!("ruby-saml/responses/invalids/{}", case.file));
        let cert = if case.use_embedded_cert {
            extract_embedded_cert(&xml)
        } else {
            default_cert.clone()
        };
        let sp = build_sp(
            case.sp_entity_id,
            case.acs_url,
            case.idp_entity_id,
            &cert,
            policy.clone(),
            None,
            false,
        );
        let Err(err) = sp.parse_xml_response_at(&xml, case.expected_req, ts(case.now)) else {
            panic!("{} must be rejected", case.file);
        };
        assert!(
            (case.check_err)(&err),
            "{}: expected {}, got {err:?}",
            case.file,
            case.label
        );
    }

    // Check the required fields independently of the stale assertion signatures above.
    for (file, field) in [
        ("no_status.xml.base64", "Status"),
        ("no_status_code.xml.base64", "StatusCode"),
    ] {
        let xml = load_xml(&format!("ruby-saml/responses/invalids/{file}"));
        let err = Response::from_xml_with_max_bytes(&xml, DEFAULT_MAX_XML_BYTES)
            .expect_err("missing status field must fail schema parsing");
        assert!(
            matches!(&err, ParseError::Xml(msg) if msg.contains(&format!("missing field `{field}`"))),
            "{file}: expected missing {field}, got {err:?}"
        );
    }

    // Unsigned invalid fixtures (6 files) are all rejected with MissingSignature.
    let unsigned_sp = build_sp(
        "https://example.com/newonelogin/demo1/metadata.php",
        "https://example.com/newonelogin/demo1/index.php?acs",
        "https://example.com/simplesaml/saml2/idp/metadata.php",
        &default_cert,
        policy.clone(),
        None,
        false,
    );
    for (file, now) in [
        ("no_id.xml.base64", "2014-02-19T01:06:00Z"),
        ("no_nameid.xml.base64", "2011-06-17T14:54:30Z"),
        ("no_saml2.xml.base64", "2006-07-17T22:27:00Z"),
        ("no_signature.xml.base64", "2014-02-19T01:37:30Z"),
        ("status_code_responder.xml.base64", "2011-08-24T16:37:00Z"),
        (
            "status_code_responer_and_msg.xml.base64",
            "2011-08-24T16:37:00Z",
        ),
    ] {
        let xml = load_xml(&format!("ruby-saml/responses/invalids/{file}"));
        let Err(err) =
            unsigned_sp.parse_xml_response_at(&xml, ExpectedRequest::IdpInitiated, ts(now))
        else {
            panic!("{file} must be rejected");
        };
        assert!(
            matches!(
                err,
                SpError::SignatureValidation(CryptoError::MissingSignature)
            ),
            "{file}: expected MissingSignature, got {err:?}"
        );
    }

    // Confirm `no_id` and `no_saml2` also fail strict `Response` parsing, while
    // the unsigned Responder fixtures preserve their non-Success status codes.
    for file in ["no_id.xml.base64", "no_saml2.xml.base64"] {
        assert!(
            Response::from_xml_with_max_bytes(
                &load_xml(&format!("ruby-saml/responses/invalids/{file}")),
                DEFAULT_MAX_XML_BYTES,
            )
            .is_err(),
            "{file} should fail Response schema parsing"
        );
    }
    let resp_status = Response::from_xml_with_max_bytes(
        &load_xml("ruby-saml/responses/invalids/status_code_responer_and_msg.xml.base64"),
        DEFAULT_MAX_XML_BYTES,
    )
    .expect("status_code_responer_and_msg parses");
    let status = resp_status.status;
    assert_eq!(
        status.status_code.value,
        "urn:oasis:names:tc:SAML:2.0:status:Responder"
    );
    assert!(
        status
            .status_message
            .and_then(|m| m.value)
            .is_some_and(|msg| !msg.is_empty())
    );

    // Remaining 4 files in `responses/invalids/` are cryptographically valid
    // under their embedded FEIDE RSA-1024 cert (`AF:E7:1C:28...`) and test
    // checks that `samael` intentionally does not enforce as errors:
    // - `duplicated_attributes`: repeated `<Attribute Name="uid">` is legal per SAML Core §2.7.3.
    // - `empty_nameid`: empty `<NameID/>` text is permitted (`subject_name_id() == Some("")`).
    // - `wrong_spnamequalifier`: `SPNameQualifier` is not compared against `sp_entity_id`.
    // - `no_issuer_response`: Case 2 skips the unsigned outer Response.
    let untrusted_cert = ruby_saml_cert();
    let permissive_cases = [
        (
            "duplicated_attributes.xml.base64",
            "http://localhost:8080/java-saml-jspsample/metadata.jsp",
            "http://localhost:8080/java-saml-jspsample/acs.jsp",
        ),
        (
            "empty_nameid.xml.base64",
            "https://pitbulk.no-ip.org/newonelogin/demo1/metadata.php",
            "https://pitbulk.no-ip.org/newonelogin/demo1/index.php?acs",
        ),
        (
            "wrong_spnamequalifier.xml.base64",
            "https://pitbulk.no-ip.org/newonelogin/demo1/metadata.php",
            "https://pitbulk.no-ip.org/newonelogin/demo1/index.php?acs",
        ),
        (
            "no_issuer_response.xml.base64",
            "https://pitbulk.no-ip.org/newonelogin/demo1/metadata.php",
            "https://pitbulk.no-ip.org/newonelogin/demo1/index.php?acs",
        ),
    ];
    for (file, sp_entity_id, acs_url) in permissive_cases {
        let xml = load_xml(&format!("ruby-saml/responses/invalids/{file}"));
        let idp_id = "https://pitbulk.no-ip.org/simplesaml/saml2/idp/metadata.php";
        let expected_req =
            ExpectedRequest::One("ONELOGIN_5fe9d6e499b2f0913206aab3f7191729049bb807");
        let now = ts("2014-02-19T01:37:30Z");

        // Rejected when the embedded cert is not trusted.
        let untrusted_sp = build_sp(
            sp_entity_id,
            acs_url,
            idp_id,
            &untrusted_cert,
            policy.clone(),
            None,
            false,
        );
        let Err(err) = untrusted_sp.parse_xml_response_at(&xml, expected_req, now) else {
            panic!("{file} must fail under untrusted cert");
        };
        assert!(
            matches!(
                err,
                SpError::SignatureValidation(CryptoError::InvalidSignature)
            ),
            "{file}: expected InvalidSignature, got {err:?}"
        );

        // Accepted when trusting its embedded cert; check extracted semantics.
        let embedded = extract_embedded_cert(&xml);
        let trusted_sp = build_sp(
            sp_entity_id,
            acs_url,
            idp_id,
            &embedded,
            policy.clone(),
            None,
            false,
        );
        let verified = trusted_sp
            .parse_xml_response_at(&xml, expected_req, now)
            .unwrap_or_else(|e| panic!("{file} should be accepted under embedded cert: {e:?}"));
        if file == "empty_nameid.xml.base64" {
            assert_eq!(verified.subject_name_id(), Some(""));
        } else if file == "duplicated_attributes.xml.base64" {
            let uids: Vec<&str> = verified.attribute_values("uid").collect();
            assert_eq!(
                uids,
                ["test", "test2"],
                "duplicate uid values in document order"
            );
        } else if file == "no_issuer_response.xml.base64" {
            assert!(!verified.response_was_signed());
            assert!(verified.assertion_was_signed());
        }
    }
}

// ---------------------------------------------------------------------------
// 3. ruby-saml attack & CVE regression responses
// ---------------------------------------------------------------------------

#[test]
fn ruby_saml_attack_and_cve_responses() {
    let policy = policy_rsa1024_sha1();
    let rcert = ruby_saml_cert();
    let cert1 = Certificate::from_pem(&read_bytes("ruby-saml/certificates/certificate1"))
        .expect("certificate1 parses");
    let rkey = ruby_saml_key();

    // Billion-laughs DTD / XXE -> DtdNotAllowed across both parser and XMLDSig.
    let xee = read_text("ruby-saml/responses/attackxee.xml");
    assert!(matches!(
        Response::from_xml_with_max_bytes(&xee, DEFAULT_MAX_XML_BYTES),
        Err(ParseError::DtdNotAllowed)
    ));
    assert!(matches!(
        verify_and_extract_signed(&xee, std::slice::from_ref(&rcert), &policy),
        Err(CryptoError::DtdNotAllowed)
    ));

    // XSW with BOM: unsigned Response wrapping a signed `<EntityDescriptor>`.
    let wrapped = load_xml("ruby-saml/responses/response_wrapped.xml.base64");
    let wrapped_cert = extract_embedded_cert(&wrapped);
    assert!(matches!(
        verify_and_extract_signed(&wrapped, &[wrapped_cert, rcert.clone()], &policy),
        Err(CryptoError::InvalidSignature)
    ));

    // XSW with unsigned forged assertion before a validly signed direct-child
    // assertion: `samael` Case 2 extracts *only* the signed assertion and never
    // exposes `bogus@onelogin.com`.
    let assertion_wrapped = load_xml("ruby-saml/responses/response_assertion_wrapped.xml.base64");
    let extracted =
        verify_and_extract_signed(&assertion_wrapped, std::slice::from_ref(&cert1), &policy)
            .expect("single signed direct-child assertion extracted");
    assert!(!extracted.root_was_signed());
    let extracted_assertion =
        Assertion::from_xml_with_max_bytes(extracted.xml(), DEFAULT_MAX_XML_BYTES)
            .expect("extracted signed assertion parses");
    assert_eq!(
        extracted_assertion.id,
        "pfx9516b0f3-4536-10f6-c6fa-9dd523e1498c"
    );
    assert_eq!(
        extracted_assertion
            .subject
            .as_ref()
            .and_then(|s| s.name_id.as_ref())
            .map(|n| n.value.as_str()),
        Some("test@onelogin.com")
    );
    assert!(!extracted.xml().contains("bogus@onelogin.com"));
    let wrapped_sp = build_sp(
        "audience",
        "https://sp.example.com/acs",
        "https://app.onelogin.com/saml2",
        &cert1,
        policy.clone(),
        None,
        false,
    );
    assert!(matches!(
        wrapped_sp.parse_xml_response_at(
            &assertion_wrapped,
            ExpectedRequest::IdpInitiated,
            ts("2011-06-04T02:22:30Z"),
        ),
        Err(SpError::AssertionRecipientMismatch { .. })
    ));

    // VU#475445 comment-in-NameID attacks + CDATA injection.
    let nta1 = load_xml("ruby-saml/responses/response_node_text_attack.xml.base64");
    assert!(matches!(
        verify_and_extract_signed(&nta1, &[rcert.clone(), cert1], &policy),
        Err(CryptoError::InvalidSignature)
    ));
    let nta1_parsed = Response::from_xml_with_max_bytes(&nta1, DEFAULT_MAX_XML_BYTES)
        .expect("nta1 parses as Response");
    let nta1_nid = nta1_parsed
        .assertion
        .and_then(|a| a.subject)
        .and_then(|s| s.name_id)
        .map(|n| n.value);
    assert_eq!(nta1_nid.as_deref(), Some("support@onelogin.com"));

    // Comment injected inside NameID (`test<!-- attack -->@onelogin.com`): C14N
    // strips comments so the signature verifies, and the parsed NameID must be
    // the full `test@onelogin.com` (never truncated at the comment).
    let nta2 = load_xml("ruby-saml/responses/response_node_text_attack2.xml.base64");
    let nta2_verified = verify_and_extract_signed(&nta2, std::slice::from_ref(&rcert), &policy)
        .expect("comment stripped by exc-c14n preserves valid signature");
    let nta2_resp = Response::from_xml_with_max_bytes(nta2_verified.xml(), DEFAULT_MAX_XML_BYTES)
        .expect("canonicalized nta2 parses");
    let nta2_nid = nta2_resp
        .assertion
        .and_then(|a| a.subject)
        .and_then(|s| s.name_id)
        .map(|n| n.value);
    assert_eq!(nta2_nid.as_deref(), Some("test@onelogin.com"));

    // CDATA injected inside NameID (`<![CDATA[.evil.com]]>`): alters digest.
    let nta3 = load_xml("ruby-saml/responses/response_node_text_attack3.xml.base64");
    assert!(matches!(
        verify_and_extract_signed(&nta3, std::slice::from_ref(&rcert), &policy),
        Err(CryptoError::InvalidSignature)
    ));

    // The fixture parses, but its whole-document reference cannot authenticate a SAML Response.
    let empty_uri = load_xml("ruby-saml/responses/response_without_reference_uri.xml.base64");
    let parsed = Response::from_xml_with_max_bytes(&empty_uri, DEFAULT_MAX_XML_BYTES)
        .expect("empty reference URI is syntactically valid XMLDSig");
    let refs = parsed
        .signature
        .expect("response signature")
        .signed_info
        .references;
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].uri.as_deref(), Some(""));
    let name_id = parsed
        .assertion
        .and_then(|a| a.subject)
        .and_then(|s| s.name_id);
    assert_eq!(
        name_id.as_ref().map(|n| n.value.as_str()),
        Some("saml@user.com")
    );
    assert!(matches!(
        verify_and_extract_signed(&empty_uri, std::slice::from_ref(&rcert), &policy),
        Err(CryptoError::TransformNotAllowed { transform })
            if transform == C14nAlgorithm::Inclusive.uri()
    ));
    let inc_sp = build_sp(
        "flat_world",
        "http://localhost:9001/v1/users/authorize/saml",
        "http://example.com",
        &rcert,
        policy_rsa1024_sha1_inclusive(),
        None,
        false,
    );
    assert!(matches!(
        inc_sp.parse_xml_response_at(
            &empty_uri,
            ExpectedRequest::One("_ed915a40-74fb-0132-5b16-48e0eb14a1c7"),
            ts("2015-01-02T22:49:00Z"),
        ),
        Err(SpError::SignatureValidation(CryptoError::InvalidReferenceUri { uri })) if uri.is_empty()
    ));
    let missing_uri = empty_uri.replacen(r#"<Reference URI="">"#, "<Reference>", 1);
    assert_ne!(missing_uri, empty_uri);
    assert!(matches!(
        verify_and_extract_signed(
            &missing_uri,
            std::slice::from_ref(&rcert),
            &policy_rsa1024_sha1_inclusive(),
        ),
        Err(CryptoError::InvalidReferenceUri { uri }) if uri == "<missing>"
    ));

    // XPath/eval injection payload.
    let eval_xml = read_text("ruby-saml/responses/response_eval.xml");
    assert!(matches!(
        verify_and_extract_signed(&eval_xml, std::slice::from_ref(&rcert), &policy),
        Err(CryptoError::InvalidSignature)
    ));

    // `no_signature_ns.xml`: default-namespaced Signature whose SignatureValue
    // does not match its declared rsa-sha1 SignatureMethod.
    let no_sig_ns = read_text("ruby-saml/responses/no_signature_ns.xml");
    let no_sig_ns_cert = extract_embedded_cert(&no_sig_ns);
    assert!(matches!(
        verify_and_extract_signed(&no_sig_ns, &[no_sig_ns_cert, rcert], &policy),
        Err(CryptoError::InvalidSignature)
    ));

    // Unsigned outer Response + encrypted *unsigned* assertion -> opaque
    // `DecryptionFailed` even when `allow_unsigned_cbc(true)` is enabled.
    let enc_signer = extract_embedded_cert(&load_xml(
        "ruby-saml/responses/signed_message_encrypted_signed_assertion.xml.base64",
    ));
    let dec_cbc = DecryptionConfig::new(rkey.clone())
        .expect("RSA decryption key")
        .allow_unsigned_cbc(true);
    let enc_sp = build_sp(
        "http://rubysaml.com:3000/saml/metadata",
        "http://rubysaml.com:3000/saml/acs",
        "https://idp.example.com/simplesaml/saml2/idp/metadata.php",
        &enc_signer,
        policy_rsa1024_sha2(),
        Some(dec_cbc.clone()),
        false,
    );
    let enc_unsigned =
        load_xml("ruby-saml/responses/unsigned_message_encrypted_unsigned_assertion.xml.base64");
    assert!(matches!(
        enc_sp.parse_xml_response_at(
            &enc_unsigned,
            ExpectedRequest::One("_3ab7adb0-b06e-0132-5c3b-0090f5dedd77"),
            ts("2015-03-19T14:01:00Z"),
        ),
        Err(SpError::DecryptionFailed)
    ));

    // Unsigned outer Response + encrypted assertion whose decrypted root omits
    // `xmlns:saml` (unbound `saml:` prefix) -> opaque `DecryptionFailed`.
    let ds_root_cert = extract_embedded_cert(&load_xml(
        "ruby-saml/responses/response_with_ds_namespace_at_the_root.xml.base64",
    ));
    // Without `rsa-1-5`, `aes_sp` still refuses both `no_saml_ns` and `des192`
    // below with opaque `SpError::DecryptionFailed`.
    #[cfg(feature = "rsa-1-5")]
    let aes_dec = dec_cbc.allow_rsa_1_5(true);
    #[cfg(not(feature = "rsa-1-5"))]
    let aes_dec = dec_cbc;
    let aes_sp = build_sp(
        "http://sp.example.com/demo1/metadata.php",
        "http://sp.example.com/demo1/index.php?acs",
        "http://idp.example.com/metadata.php",
        &ds_root_cert,
        policy,
        Some(aes_dec),
        false,
    );
    let no_saml_ns = load_xml(
        "ruby-saml/responses/unsigned_message_encrypted_assertion_without_saml_namespace.xml.base64",
    );
    assert!(matches!(
        aes_sp.parse_xml_response_at(
            &no_saml_ns,
            ExpectedRequest::One("ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685"),
            ts("2014-07-17T01:02:00Z"),
        ),
        Err(SpError::DecryptionFailed)
    ));

    // Unsupported 3DES (`tripledes-cbc`) + `rsa-1_5` -> opaque `DecryptionFailed`
    // via `ServiceProvider`, and `EncryptedAssertionValueMethodUnsupported` directly.
    let des192 = load_xml(
        "ruby-saml/responses/unsigned_message_des192_encrypted_signed_assertion.xml.base64",
    );
    assert!(matches!(
        aes_sp.parse_xml_response_at(
            &des192,
            ExpectedRequest::One("ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685"),
            ts("2014-07-17T01:02:00Z"),
        ),
        Err(SpError::DecryptionFailed)
    ));
    let des192_resp = Response::from_xml_with_max_bytes(&des192, DEFAULT_MAX_XML_BYTES)
        .expect("des192 response parses");
    let des192_ea = des192_resp
        .encrypted_assertion
        .expect("EncryptedAssertion present");
    #[cfg(feature = "rsa-1-5")]
    let result = des192_ea.decrypt_to_xml_allowing_rsa_1_5(&rkey);
    #[cfg(not(feature = "rsa-1-5"))]
    let result = des192_ea.decrypt_to_xml(&rkey);
    assert!(matches!(
        result,
        Err(CryptoError::EncryptedAssertionValueMethodUnsupported { method })
            if method == "http://www.w3.org/2001/04/xmlenc#tripledes-cbc"
    ));
}

#[test]
fn inline_cve_2024_2025_parser_differential_and_xpath_regressions() {
    // Mutate a real, validly signed `ruby-saml` response (`valid_response.xml.base64`)
    // to exercise CVE-2024-45409 / CVE-2025-25291 / CVE-2025-25292 /
    // CVE-2025-66567 / CVE-2025-66568 classes directly.
    let base = load_xml("ruby-saml/responses/valid_response.xml.base64");
    let cert = ruby_saml_cert();
    let policy = policy_rsa1024_sha1();
    assert!(
        verify_and_extract_signed(&base, std::slice::from_ref(&cert), &policy).is_ok(),
        "baseline valid_response must verify"
    );

    // 1. DOCTYPE / ENTITY differential (CVE-2025-25291 / CVE-2025-25292).
    let with_doctype = base.replacen(
        "<samlp:Response",
        "<!DOCTYPE samlp:Response [ <!ENTITY x \"y\"> ]>\n<samlp:Response",
        1,
    );
    assert!(matches!(
        verify_and_extract_signed(&with_doctype, std::slice::from_ref(&cert), &policy),
        Err(CryptoError::DtdNotAllowed)
    ));

    // 2. Duplicate ID attribute injected on a nested element.
    let dup_id = base.replacen(
        "<samlp:Status>",
        r#"<samlp:Status ID="pfxd7a13e68-5796-a145-71b6-686687cfbe08">"#,
        1,
    );
    assert!(matches!(
        verify_and_extract_signed(&dup_id, std::slice::from_ref(&cert), &policy),
        Err(CryptoError::DuplicateIdAttribute { .. })
    ));

    // 3. Cross-collision between `ID` and `xml:id`.
    let xml_id_collision = base.replacen(
        "<samlp:Status>",
        r#"<samlp:Status xml:id="pfxd7a13e68-5796-a145-71b6-686687cfbe08">"#,
        1,
    );
    assert!(matches!(
        verify_and_extract_signed(&xml_id_collision, std::slice::from_ref(&cert), &policy),
        Err(CryptoError::DuplicateIdAttribute { .. })
    ));

    // 4. `xml:id` alone is not accepted as a SAML Core §5.4.2 reference target.
    let xml_id_only = base.replacen(
        r#"ID="pfxd7a13e68-5796-a145-71b6-686687cfbe08""#,
        r#"xml:id="pfxd7a13e68-5796-a145-71b6-686687cfbe08""#,
        1,
    );
    assert!(matches!(
        verify_and_extract_signed(&xml_id_only, std::slice::from_ref(&cert), &policy),
        Err(CryptoError::InvalidReferenceUri { .. })
    ));

    // 5. Extra `<ds:DigestValue>` inside `<ds:Reference>` (CVE-2024-45409 style).
    let extra_digest = base.replacen(
        "</ds:DigestValue>",
        "</ds:DigestValue><ds:DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAA=</ds:DigestValue>",
        1,
    );
    assert!(matches!(
        verify_and_extract_signed(&extra_digest, std::slice::from_ref(&cert), &policy),
        Err(CryptoError::InvalidSignature)
    ));

    // 6. True CVE-2024-45409 (unscoped `//ds:DigestValue` returning the first
    //    digest in document order): use an assertion-signed fixture with
    //    `<ds:SignedInfo>` and `<ds:SignatureValue>` kept completely intact,
    //    tamper the assertion's `NameID`, compute the real SHA-1 digest of the
    //    tampered assertion's exc-c14n, and smuggle it into `<samlp:Extensions>`
    //    *before* `<ds:Signature>`.
    let dv_start = base.find("<ds:DigestValue>").expect("DigestValue open") + 16;
    let dv_end = base.find("</ds:DigestValue>").expect("DigestValue close");
    let real_dv = &base[dv_start..dv_end];

    const ORIG_SA2_NID: &str = "e40c0890745ce9250ad223b59090cc6dc5d1f5a1";
    const ORIG_SA2_DV: &str = "tn77j1c1D4J7Oi3k5VUZR6b9se4=";
    let sa2 = load_xml("ruby-saml/responses/response_with_signed_assertion_2.xml.base64");
    let sa2_cert = Certificate::from_base64(&read_text(
        "ruby-saml/certificates/certificate_without_head_foot",
    ))
    .expect("certificate_without_head_foot parses");
    let sa2_policy = policy_sha1();
    let sa2_verified =
        verify_and_extract_signed(&sa2, std::slice::from_ref(&sa2_cert), &sa2_policy)
            .expect("baseline assertion-signed fixture verifies");
    assert!(!sa2_verified.root_was_signed());
    assert_eq!(
        general_purpose::STANDARD.encode(Sha1::digest(sa2_verified.xml().as_bytes())),
        ORIG_SA2_DV,
        "pre-digest canonical XML must hash to the fixture's DigestValue"
    );
    let tampered_sa2_c14n = sa2_verified
        .xml()
        .replacen(ORIG_SA2_NID, "admin@evil.example", 1);
    assert_ne!(tampered_sa2_c14n, sa2_verified.xml());
    let tampered_sa2_dv =
        general_purpose::STANDARD.encode(Sha1::digest(tampered_sa2_c14n.as_bytes()));
    let cve_2024_45409 = sa2
        .replacen(
            "<samlp:Status>",
            &format!(
                r#"<samlp:Extensions><ds:DigestValue xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{tampered_sa2_dv}</ds:DigestValue></samlp:Extensions><samlp:Status>"#
            ),
            1,
        )
        .replacen(ORIG_SA2_NID, "admin@evil.example", 1);
    assert!(
        cve_2024_45409.contains(&format!("<ds:DigestValue>{ORIG_SA2_DV}</ds:DigestValue>")),
        "SignedInfo DigestValue must remain intact for CVE-2024-45409"
    );
    assert!(
        cve_2024_45409
            .find(&tampered_sa2_dv)
            .expect("smuggled DigestValue present")
            < cve_2024_45409
                .find("<ds:Signature")
                .expect("ds:Signature present")
    );
    assert!(matches!(
        verify_and_extract_signed(
            &cve_2024_45409,
            std::slice::from_ref(&sa2_cert),
            &sa2_policy
        ),
        Err(CryptoError::InvalidSignature)
    ));

    // 7. Nested `<ds:Signature>` inside `<ds:KeyInfo>`.
    let nested_sig = base.replacen(
        "</ds:KeyInfo>",
        r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/></ds:KeyInfo>"#,
        1,
    );
    assert!(matches!(
        verify_and_extract_signed(&nested_sig, std::slice::from_ref(&cert), &policy),
        Err(CryptoError::InvalidSignature)
    ));

    // 8. Signature namespace spoofing (`xmlns:ds="urn:evil"`).
    let spoofed_ns = base.replace("http://www.w3.org/2000/09/xmldsig#", "urn:evil");
    assert!(matches!(
        verify_and_extract_signed(&spoofed_ns, std::slice::from_ref(&cert), &policy),
        Err(CryptoError::MissingSignature)
    ));

    // 9. Trailing second root element.
    let trailing_root = format!("{base}<evil/>");
    assert!(matches!(
        verify_and_extract_signed(&trailing_root, std::slice::from_ref(&cert), &policy),
        Err(CryptoError::InvalidXml(_))
    ));
    assert!(matches!(
        Response::from_xml_with_max_bytes(&trailing_root, DEFAULT_MAX_XML_BYTES),
        Err(ParseError::TrailingContent)
    ));

    // 10. Void C14N: empty-string SHA-1 / SHA-256 DigestValue and visibly
    //     utilized relative namespace URI `xmlns:x="foo"`.
    const EMPTY_SHA1_B64: &str = "2jmj7l5rSw0yVb/vlWAYkK/YBwk=";
    const EMPTY_SHA256_B64: &str = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
    let void_sha1 = base.replacen(
        &format!("<ds:DigestValue>{real_dv}</ds:DigestValue>"),
        &format!("<ds:DigestValue>{EMPTY_SHA1_B64}</ds:DigestValue>"),
        1,
    );
    assert_ne!(void_sha1, base);
    assert!(matches!(
        verify_and_extract_signed(&void_sha1, std::slice::from_ref(&cert), &policy),
        Err(CryptoError::InvalidSignature)
    ));

    let adfs_sha256 = read_text("ruby-saml/responses/adfs_response_xmlns.xml");
    let adfs_sha256_cert = extract_embedded_cert(&adfs_sha256);
    let void_sha256 = adfs_sha256.replacen(
        "<DigestValue>5mUndDm7OQSGNYVTevsJw3JRVZiwvlDnR2nprJ+6Mhc=</DigestValue>",
        &format!("<DigestValue>{EMPTY_SHA256_B64}</DigestValue>"),
        1,
    );
    assert_ne!(void_sha256, adfs_sha256);
    assert!(matches!(
        verify_and_extract_signed(
            &void_sha256,
            std::slice::from_ref(&adfs_sha256_cert),
            &SignaturePolicy::default(),
        ),
        Err(CryptoError::InvalidSignature)
    ));

    let rel_ns = base.replacen(
        "<samlp:Response ",
        r#"<samlp:Response xmlns:x="foo" x:a="1" "#,
        1,
    );
    assert_ne!(rel_ns, base);
    let rel_ns_void = rel_ns.replacen(
        &format!("<ds:DigestValue>{real_dv}</ds:DigestValue>"),
        &format!("<ds:DigestValue>{EMPTY_SHA1_B64}</ds:DigestValue>"),
        1,
    );
    assert_ne!(rel_ns_void, rel_ns);
    // The XMLDSig parser rejects relative namespaces before comparing either digest.
    for xml in [&rel_ns, &rel_ns_void] {
        assert!(matches!(
            verify_and_extract_signed(xml, std::slice::from_ref(&cert), &policy),
            Err(CryptoError::InvalidXml(msg)) if msg.contains("relative namespace URI")
        ));
    }

    // 11. Attribute pollution: literal duplicate and namespace-expanded duplicate.
    for attr_pollution in [
        base.replacen("<samlp:Status>", r#"<samlp:Status x="1" x="2">"#, 1),
        base.replacen(
            "<samlp:Status>",
            r#"<samlp:Status xmlns:p="urn:x" xmlns:q="urn:x" p:a="1" q:a="2">"#,
            1,
        ),
    ] {
        assert_ne!(attr_pollution, base);
        assert!(matches!(
            verify_and_extract_signed(&attr_pollution, std::slice::from_ref(&cert), &policy),
            Err(CryptoError::InvalidXml(_))
        ));
    }

    // 12. Prefixed and wrong-case ID / XMLDSig attributes (Fragile Lock).
    for bad_ref in [
        base.replacen(
            r#"ID="pfxd7a13e68-5796-a145-71b6-686687cfbe08""#,
            r#"xmlns:p="urn:x" p:ID="pfxd7a13e68-5796-a145-71b6-686687cfbe08""#,
            1,
        ),
        base.replacen(
            r#"ID="pfxd7a13e68-5796-a145-71b6-686687cfbe08""#,
            r#"id="pfxd7a13e68-5796-a145-71b6-686687cfbe08""#,
            1,
        ),
        base.replacen(
            r##"URI="#pfxd7a13e68-5796-a145-71b6-686687cfbe08""##,
            r##"xmlns:p="urn:x" p:URI="#pfxd7a13e68-5796-a145-71b6-686687cfbe08""##,
            1,
        ),
    ] {
        assert_ne!(bad_ref, base);
        assert!(matches!(
            verify_and_extract_signed(&bad_ref, std::slice::from_ref(&cert), &policy),
            Err(CryptoError::InvalidReferenceUri { .. })
        ));
    }
    let prefixed_alg = base.replacen(
        r#"<ds:SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>"#,
        r#"<ds:SignatureMethod xmlns:p="urn:x" p:Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1"/>"#,
        1,
    );
    assert_ne!(prefixed_alg, base);
    assert!(matches!(
        verify_and_extract_signed(&prefixed_alg, std::slice::from_ref(&cert), &policy),
        Err(CryptoError::InvalidSignature)
    ));

    // 13. Mixed-namespace child inside `<ds:Signature>` (outer stays in XML_DSIG_NS).
    let mixed_ns_dv = base.replacen(
        "<ds:DigestValue>",
        r#"<ds:DigestValue xmlns:ds="urn:evil">"#,
        1,
    );
    assert_ne!(mixed_ns_dv, base);
    assert!(matches!(
        verify_and_extract_signed(&mixed_ns_dv, std::slice::from_ref(&cert), &policy),
        Err(CryptoError::InvalidSignature)
    ));

    // 14. Reserved / invalid `xmlns` bindings.
    for bad_xmlns in [
        base.replacen(
            "<samlp:Status>",
            r#"<samlp:Status xmlns:xml="urn:evil">"#,
            1,
        ),
        base.replacen("<samlp:Status>", r#"<samlp:Status xmlns:a="">"#, 1),
    ] {
        assert_ne!(bad_xmlns, base);
        assert!(matches!(
            verify_and_extract_signed(&bad_xmlns, std::slice::from_ref(&cert), &policy),
            Err(CryptoError::InvalidXml(_))
        ));
    }

    // 15. Quoted `]>` inside DTD internal subset and mixed-case `<!doctype a>`.
    for dtd in [
        base.replacen(
            "<samlp:Response",
            "<!DOCTYPE a [ <!ENTITY x \"]>\"> ]>\n<samlp:Response",
            1,
        ),
        base.replacen("<samlp:Response", "<!doctype a>\n<samlp:Response", 1),
    ] {
        assert_ne!(dtd, base);
        assert!(matches!(
            verify_and_extract_signed(&dtd, std::slice::from_ref(&cert), &policy),
            Err(CryptoError::DtdNotAllowed)
        ));
        assert!(matches!(
            Response::from_xml_with_max_bytes(&dtd, DEFAULT_MAX_XML_BYTES),
            Err(ParseError::DtdNotAllowed)
        ));
    }
}

// ---------------------------------------------------------------------------
// 4. ruby-saml valid responses, encrypted assertions, metadata, certs, SLO
// ---------------------------------------------------------------------------

#[test]
fn ruby_saml_adfs_and_inclusive_namespace_responses() {
    // `adfs_response_sha1.xml` carries the non-standard URI
    // `http://www.w3.org/2001/04/xmldsig-more#rsa-sha1` (RFC 3275 defines
    // `http://www.w3.org/2000/09/xmldsig#rsa-sha1`), so `samael` rejects it
    // even when RSA-SHA1 is enabled.
    let adfs_sha1 = read_text("ruby-saml/responses/adfs_response_sha1.xml");
    let adfs_sha1_cert = extract_embedded_cert(&adfs_sha1);
    let adfs_sha1_sp = build_sp(
        "example.com",
        "https://someone.example.com/endpoint",
        "http://login.example.com/issuer",
        &adfs_sha1_cert,
        policy_rsa1024_sha1(),
        None,
        true,
    );
    assert!(matches!(
        adfs_sha1_sp.parse_xml_response_at(
            &adfs_sha1,
            ExpectedRequest::One("_fc4a34b0-7efb-012e-caae-782bcb13bb38"),
            ts("2011-06-22T12:50:00Z"),
        ),
        Err(SpError::SignatureValidation(
            CryptoError::SignatureAlgorithmNotAllowed { ref algorithm }
        )) if algorithm == "http://www.w3.org/2001/04/xmldsig-more#rsa-sha1"
    ));

    // `adfs_response_sha384.xml` uses the non-standard URI
    // `http://www.w3.org/2001/04/xmlenc#sha384` (RFC 6931 §2.1.3 defines
    // `http://www.w3.org/2001/04/xmldsig-more#sha384`), so `samael` rejects it.
    let adfs_sha384 = read_text("ruby-saml/responses/adfs_response_sha384.xml");
    let adfs_sha384_cert = extract_embedded_cert(&adfs_sha384);
    assert!(matches!(
        verify_and_extract_signed(
            &adfs_sha384,
            std::slice::from_ref(&adfs_sha384_cert),
            &policy_rsa1024_sha2(),
        ),
        Err(CryptoError::DigestAlgorithmNotAllowed { ref algorithm })
            if algorithm == "http://www.w3.org/2001/04/xmlenc#sha384"
    ));

    for (file, policy, needs_rsa1024_only) in [
        ("adfs_response_sha256.xml", policy_rsa1024_sha2(), true),
        ("adfs_response_sha512.xml", policy_rsa1024_sha2(), true),
        // `adfs_response_xmlns.xml` uses a 2048-bit RSA key + RSA-SHA256.
        ("adfs_response_xmlns.xml", SignaturePolicy::default(), false),
    ] {
        let xml = read_text(&format!("ruby-saml/responses/{file}"));
        let cert = extract_embedded_cert(&xml);

        if needs_rsa1024_only {
            assert!(
                matches!(
                    verify_and_extract_signed(
                        &xml,
                        std::slice::from_ref(&cert),
                        &SignaturePolicy::default(),
                    ),
                    Err(CryptoError::KeyTooSmall {
                        bits: 1024,
                        min_bits: 2048
                    })
                ),
                "{file}: default policy must reject 1024-bit RSA"
            );
        }

        let sp = build_sp(
            "example.com",
            "https://someone.example.com/endpoint",
            "http://login.example.com/issuer",
            &cert,
            policy,
            None,
            true,
        );
        let verified = sp
            .parse_xml_response_at(
                &xml,
                ExpectedRequest::One("_fc4a34b0-7efb-012e-caae-782bcb13bb38"),
                ts("2011-06-22T12:50:00Z"),
            )
            .unwrap_or_else(|err| panic!("{file} should verify: {err:?}"));
        assert!(!verified.response_was_signed());
        assert!(verified.assertion_was_signed());
        assert_eq!(verified.subject_name_id(), Some("hello@example.com"));
    }

    // `inclusive_namespaces.xml`: Okta assertion-signed with
    // `InclusiveNamespaces PrefixList="xs"`; outer Response is unsigned (2011)
    // and intentionally ignored by Case 2.
    let incl = read_text("ruby-saml/responses/inclusive_namespaces.xml");
    let incl_cert = extract_embedded_cert(&incl);
    let incl_sp = build_sp(
        "https://auth0145.auth0.com",
        "https://auth0145.auth0.com",
        "http://www.okta.com/k7xkhq0jUHUPQAXVMUAN",
        &incl_cert,
        policy_rsa1024_sha1(),
        None,
        true,
    );
    let incl_verified = incl_sp
        .parse_xml_response_at(
            &incl,
            ExpectedRequest::IdpInitiated,
            ts("2013-08-03T21:55:00Z"),
        )
        .expect("inclusive_namespaces.xml should verify");
    assert_eq!(incl_verified.subject_name_id(), Some("admin@kluglabs.com"));
}

#[test]
fn ruby_saml_other_valid_and_partial_responses() {
    let rcert = ruby_saml_cert();
    let policy_1024_sha1 = policy_rsa1024_sha1();

    // `valid_response*.xml.base64` (all 3 are raw-DEFLATE + base64, signed by
    // `ruby-saml.crt` with RSA-1024 / SHA-1). Their XMLDSig signatures verify,
    // while `ServiceProvider` rejects them because `Recipient="recipient"` does
    // not match `Destination="http://app.muda.no/sso/consume"`.
    for file in [
        "valid_response.xml.base64",
        "valid_response_with_formatted_x509certificate.xml.base64",
        "valid_response_without_x509certificate.xml.base64",
    ] {
        let xml = load_xml(&format!("ruby-saml/responses/{file}"));
        assert!(matches!(
            verify_and_extract_signed(
                &xml,
                std::slice::from_ref(&rcert),
                &SignaturePolicy::default(),
            ),
            Err(CryptoError::SignatureAlgorithmNotAllowed { .. })
        ));
        assert!(matches!(
            verify_and_extract_signed(&xml, std::slice::from_ref(&rcert), &policy_sha1()),
            Err(CryptoError::KeyTooSmall {
                bits: 1024,
                min_bits: 2048
            })
        ));
        let verified =
            verify_and_extract_signed(&xml, std::slice::from_ref(&rcert), &policy_1024_sha1)
                .unwrap_or_else(|err| panic!("{file} signature should verify: {err:?}"));
        assert!(verified.root_was_signed());

        let sp = build_sp(
            "https://someone.example.com/audience",
            "http://app.muda.no/sso/consume",
            "https://app.onelogin.com/saml2",
            &rcert,
            policy_1024_sha1.clone(),
            None,
            false,
        );
        assert!(matches!(
            sp.parse_xml_response_at(
                &xml,
                ExpectedRequest::One("_fc4a34b0-7efb-012e-caae-782bcb13bb38"),
                ts("2014-06-04T02:22:30Z"),
            ),
            Err(SpError::AssertionRecipientMismatch { .. })
        ));
    }

    // Without embedded `<X509Certificate>`, self-signed extraction fails with
    // `EmptyCertificates` while out-of-band verification above succeeds.
    let no_cert_xml =
        load_xml("ruby-saml/responses/valid_response_without_x509certificate.xml.base64");
    assert!(matches!(
        verify_and_extract_self_signed(&no_cert_xml, 4, &policy_1024_sha1),
        Err(CryptoError::EmptyCertificates)
    ));

    // `response_with_ds_namespace_at_the_root.xml.base64`: full SP acceptance.
    let ds_root = load_xml("ruby-saml/responses/response_with_ds_namespace_at_the_root.xml.base64");
    let ds_root_cert = extract_embedded_cert(&ds_root);
    let ds_root_sp = build_sp(
        "http://sp.example.com/demo1/metadata.php",
        "http://sp.example.com/demo1/index.php?acs",
        "http://idp.example.com/metadata.php",
        &ds_root_cert,
        policy_1024_sha1.clone(),
        None,
        true,
    );
    let ds_root_verified = ds_root_sp
        .parse_xml_response_at(
            &ds_root,
            ExpectedRequest::One("ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685"),
            ts("2014-07-17T01:02:00Z"),
        )
        .expect("response_with_ds_namespace_at_the_root should verify");
    assert_eq!(
        ds_root_verified.subject_name_id(),
        Some("_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7")
    );
    assert_eq!(ds_root_verified.attribute("uid"), Some("test"));

    // `response_with_signed_assertion_2.xml.base64`: 2048-bit RSA SHA-1, cert
    // matches `ruby-saml/certificates/certificate_without_head_foot`.
    let sa2_cert = Certificate::from_base64(&read_text(
        "ruby-saml/certificates/certificate_without_head_foot",
    ))
    .expect("certificate_without_head_foot should parse via from_base64");
    let sa2 = load_xml("ruby-saml/responses/response_with_signed_assertion_2.xml.base64");
    let sa2_sp = build_sp(
        "rpm.newrelic.com",
        "https://rpm.newrelic.com/accounts/136857/sso/saml/finalize",
        "https://sso.wellspringworldwide.com/simplesaml/saml2/idp/metadata.php",
        &sa2_cert,
        policy_sha1(),
        None,
        true,
    );
    let sa2_verified = sa2_sp
        .parse_xml_response_at(
            &sa2,
            ExpectedRequest::One("_9e1f35d0-778f-0130-1da9-042b2b4fd265"),
            ts("2013-03-25T15:36:30Z"),
        )
        .expect("response_with_signed_assertion_2 should verify");
    assert!(!sa2_verified.response_was_signed());
    assert!(sa2_verified.assertion_was_signed());
    assert_eq!(
        sa2_verified.subject_name_id(),
        Some("e40c0890745ce9250ad223b59090cc6dc5d1f5a1")
    );

    // `response_with_signed_assertion_3.xml` & `response_with_signed_message_and_assertion.xml`:
    // both verify at XMLDSig level against `ruby-saml.crt`, and fail SP checks
    // because `SubjectConfirmationData` omits `NotOnOrAfter` (and the latter
    // also has differing Response/Assertion issuers).
    let sa3 = read_text("ruby-saml/responses/response_with_signed_assertion_3.xml");
    let sa3_sig = verify_and_extract_signed(&sa3, std::slice::from_ref(&rcert), &policy_1024_sha1)
        .expect("response_with_signed_assertion_3 XMLDSig should verify");
    assert!(!sa3_sig.root_was_signed());
    assert!(sa3_sig.has_signed_direct_assertion());
    let sa3_sp = build_sp(
        "example.com",
        "https://example.com/endpoint",
        "idp.myexample.org",
        &rcert,
        policy_1024_sha1.clone(),
        None,
        true,
    );
    assert!(matches!(
        sa3_sp.parse_xml_response_at(
            &sa3,
            ExpectedRequest::One("_f7201940-6055-012f-3bc1-782bcb13c426"),
            ts("2012-04-04T07:33:30Z"),
        ),
        Err(SpError::AssertionSubjectConfirmationNotOnOrAfterMissing)
    ));

    let both = read_text("ruby-saml/responses/response_with_signed_message_and_assertion.xml");
    let both_sig =
        verify_and_extract_signed(&both, std::slice::from_ref(&rcert), &policy_1024_sha1)
            .expect("response_with_signed_message_and_assertion XMLDSig should verify");
    assert!(both_sig.root_was_signed());
    assert!(both_sig.has_signed_direct_assertion());
    assert!(matches!(
        sa3_sp.parse_xml_response_at(
            &both,
            ExpectedRequest::IdpInitiated,
            ts("2012-04-04T07:33:30Z"),
        ),
        Err(SpError::ResponseIssuerMismatch { .. })
    ));

    // `starfield_response.xml.base64`: 2048-bit RSA SHA-1 with inclusive C14N.
    let starfield = load_xml("ruby-saml/responses/starfield_response.xml.base64");
    assert!(matches!(
        verify_and_extract_self_signed(&starfield, 4, &policy_sha1()),
        Err(CryptoError::TransformNotAllowed { .. })
    ));
    let (sf_verified, _) = verify_and_extract_self_signed(&starfield, 4, &policy_sha1_inclusive())
        .expect("starfield_response verifies with inclusive C14N");
    assert!(sf_verified.root_was_signed());

    // `signed_nameid_in_atts.xml` and `signed_unqual_nameid_in_atts.xml`:
    // valid XMLDSig under `ruby-saml.crt`, but `samael` rejects `<NameID>`
    // elements nested inside `<AttributeValue>` during XML deserialization.
    for file in [
        "signed_nameid_in_atts.xml",
        "signed_unqual_nameid_in_atts.xml",
    ] {
        let xml = read_text(&format!("ruby-saml/responses/{file}"));
        let sig = verify_and_extract_signed(&xml, std::slice::from_ref(&rcert), &policy_1024_sha1)
            .unwrap_or_else(|err| panic!("{file} XMLDSig should verify: {err:?}"));
        assert!(sig.root_was_signed());
        assert!(
            Response::from_xml_with_max_bytes(sig.xml(), DEFAULT_MAX_XML_BYTES).is_err(),
            "{file}: nested <NameID> inside <AttributeValue> must be rejected"
        );
    }

    // `open_saml_response.xml` and `simple_saml_php.xml` contain redacted
    // placeholder `<X509Certificate>` strings; they parse cleanly as ASTs and
    // fail signature verification cleanly.
    for (file, expected_id) in [
        (
            "open_saml_response.xml",
            "jVFQbyEpSfUwqhZtJtarIaGoshwuAQMDwLoiMhzJXsv",
        ),
        (
            "simple_saml_php.xml",
            "pfxc32aed67-820f-4296-0c20-205a10dd5787",
        ),
    ] {
        let xml = read_text(&format!("ruby-saml/responses/{file}"));
        let parsed = Response::from_xml_with_max_bytes(&xml, DEFAULT_MAX_XML_BYTES)
            .unwrap_or_else(|err| panic!("{file} should parse: {err:?}"));
        assert_eq!(parsed.id, expected_id);
        assert!(matches!(
            verify_and_extract_self_signed(&xml, 4, &policy_1024_sha1),
            Err(CryptoError::InvalidCertificate { .. })
        ));
    }

    // `response_with_signed_assertion.xml.base64` also has a redacted 5-char
    // placeholder cert and fails verification cleanly.
    let sa1 = load_xml("ruby-saml/responses/response_with_signed_assertion.xml.base64");
    assert!(Response::from_xml_with_max_bytes(&sa1, DEFAULT_MAX_XML_BYTES).is_ok());
    assert!(verify_and_extract_signed(&sa1, &[rcert], &policy_1024_sha1).is_err());
}

#[test]
fn ruby_saml_encrypted_assertion_matrix() {
    let rkey = ruby_saml_key();
    let enc_cert = extract_embedded_cert(&load_xml(
        "ruby-saml/responses/signed_message_encrypted_signed_assertion.xml.base64",
    ));
    let idp_id = "https://idp.example.com/simplesaml/saml2/idp/metadata.php";
    let sp_id = "http://rubysaml.com:3000/saml/metadata";
    let acs = "http://rubysaml.com:3000/saml/acs";
    let dec_default = DecryptionConfig::new(rkey.clone()).expect("RSA decryption key");

    // Signed outer Response + AES-128-CBC + signed inner Assertion (RSA-1024 / SHA-512):
    // succeeds WITHOUT `allow_unsigned_cbc` and WITH `require_assertions_signed(true)`.
    let sm_es =
        load_xml("ruby-saml/responses/signed_message_encrypted_signed_assertion.xml.base64");
    let sp_strict = build_sp(
        sp_id,
        acs,
        idp_id,
        &enc_cert,
        policy_rsa1024_sha2(),
        Some(dec_default.clone()),
        true,
    );
    let verified = sp_strict
        .parse_xml_response_at(
            &sm_es,
            ExpectedRequest::One("_77062470-b06e-0132-5c3e-0090f5dedd77"),
            ts("2015-03-19T14:02:30Z"),
        )
        .expect("signed_message_encrypted_signed_assertion should succeed");
    assert!(verified.response_was_signed());
    assert!(verified.assertion_was_signed());
    assert!(verified.was_encrypted());
    assert_eq!(
        verified.subject_name_id(),
        Some("98e2bb61075e951b37d6b3be6954a54b340d86c7")
    );
    assert_eq!(verified.attribute("uid"), Some("test"));

    // Signed outer Response + AES-128-CBC + unsigned inner Assertion:
    // - Missing decryption key -> `MissingDecryptionKey`
    // - `require_assertions_signed(true)` -> `AssertionNotSigned`
    // - `require_assertions_signed(false)` -> succeeds without `allow_unsigned_cbc`
    let sm_eu =
        load_xml("ruby-saml/responses/signed_message_encrypted_unsigned_assertion.xml.base64");
    let sm_eu_req = ExpectedRequest::One("_626035b0-b06e-0132-5c3d-0090f5dedd77");
    let sm_eu_now = ts("2015-03-19T14:02:00Z");

    let sp_no_key = build_sp(
        sp_id,
        acs,
        idp_id,
        &enc_cert,
        policy_rsa1024_sha2(),
        None,
        false,
    );
    assert!(matches!(
        sp_no_key.parse_xml_response_at(&sm_eu, sm_eu_req, sm_eu_now),
        Err(SpError::MissingDecryptionKey)
    ));
    assert!(matches!(
        sp_strict.parse_xml_response_at(&sm_eu, sm_eu_req, sm_eu_now),
        Err(SpError::AssertionNotSigned)
    ));
    let sp_relaxed = build_sp(
        sp_id,
        acs,
        idp_id,
        &enc_cert,
        policy_rsa1024_sha2(),
        Some(dec_default.clone()),
        false,
    );
    let sm_eu_ok = sp_relaxed
        .parse_xml_response_at(&sm_eu, sm_eu_req, sm_eu_now)
        .expect("signed_message_encrypted_unsigned_assertion succeeds");
    assert!(sm_eu_ok.response_was_signed());
    assert!(!sm_eu_ok.assertion_was_signed());
    assert!(sm_eu_ok.was_encrypted());
    assert_eq!(sm_eu_ok.attribute("uid"), Some("test"));

    // Unsigned outer Response + AES-128-CBC + signed inner Assertion:
    // blocked by default (`allow_unsigned_cbc == false`), accepted when opted in.
    let um_es =
        load_xml("ruby-saml/responses/unsigned_message_encrypted_signed_assertion.xml.base64");
    let um_es_req = ExpectedRequest::One("_50f13de0-b06e-0132-5c3c-0090f5dedd77");
    let um_es_now = ts("2015-03-19T14:01:30Z");
    assert!(matches!(
        sp_relaxed.parse_xml_response_at(&um_es, um_es_req, um_es_now),
        Err(SpError::DecryptionFailed)
    ));
    let sp_cbc = build_sp(
        sp_id,
        acs,
        idp_id,
        &enc_cert,
        policy_rsa1024_sha2(),
        Some(dec_default.clone().allow_unsigned_cbc(true)),
        true,
    );
    let um_es_ok = sp_cbc
        .parse_xml_response_at(&um_es, um_es_req, um_es_now)
        .expect("unsigned_message_encrypted_signed_assertion succeeds with allow_unsigned_cbc");
    assert!(!um_es_ok.response_was_signed());
    assert!(um_es_ok.assertion_was_signed());
    assert!(um_es_ok.was_encrypted());

    // `unsigned_encrypted_adfs.xml`: unsigned outer Response + encrypted unsigned
    // inner Assertion. Rejected by `ServiceProvider`, decrypts via low-level API.
    let adfs_enc = read_text("ruby-saml/responses/unsigned_encrypted_adfs.xml");
    assert!(matches!(
        sp_cbc.parse_xml_response_at(
            &adfs_enc,
            ExpectedRequest::One("_3ab7adb0-b06e-0132-5c3b-0090f5dedd77"),
            ts("2015-03-19T14:01:00Z"),
        ),
        Err(SpError::DecryptionFailed)
    ));
    let adfs_resp = Response::from_xml_with_max_bytes(&adfs_enc, DEFAULT_MAX_XML_BYTES)
        .expect("unsigned_encrypted_adfs parses");
    let adfs_pt = adfs_resp
        .encrypted_assertion
        .expect("EncryptedAssertion present")
        .decrypt_to_xml(&rkey)
        .expect("unsigned_encrypted_adfs decrypts with ruby-saml.key");
    assert!(
        adfs_pt
            .as_str()
            .contains("98e2bb61075e951b37d6b3be6954a54b340d86c7")
    );

    // AES-{128,192,256}-{CBC,GCM} unsigned-envelope fixtures (inner assertion
    // signed by `response_with_ds_namespace_at_the_root.xml.base64`'s RSA-1024 cert).
    let ds_cert = extract_embedded_cert(&load_xml(
        "ruby-saml/responses/response_with_ds_namespace_at_the_root.xml.base64",
    ));
    let aes_sp_no_cbc = build_sp(
        "http://sp.example.com/demo1/metadata.php",
        "http://sp.example.com/demo1/index.php?acs",
        "http://idp.example.com/metadata.php",
        &ds_cert,
        policy_rsa1024_sha1(),
        Some(dec_default.clone()),
        true,
    );
    let aes_sp_cbc = build_sp(
        "http://sp.example.com/demo1/metadata.php",
        "http://sp.example.com/demo1/index.php?acs",
        "http://idp.example.com/metadata.php",
        &ds_cert,
        policy_rsa1024_sha1(),
        Some(dec_default.clone().allow_unsigned_cbc(true)),
        true,
    );
    let aes_req = ExpectedRequest::One("ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685");
    let aes_now = ts("2014-07-17T01:02:00Z");

    for file in [
        "unsigned_message_aes128_encrypted_signed_assertion.xml.base64",
        "unsigned_message_aes192_encrypted_signed_assertion.xml.base64",
        "unsigned_message_aes256_encrypted_signed_assertion.xml.base64",
    ] {
        let xml = load_xml(&format!("ruby-saml/responses/{file}"));
        assert!(
            matches!(
                aes_sp_no_cbc.parse_xml_response_at(&xml, aes_req, aes_now),
                Err(SpError::DecryptionFailed)
            ),
            "{file} must be rejected without allow_unsigned_cbc"
        );
        let ok = aes_sp_cbc
            .parse_xml_response_at(&xml, aes_req, aes_now)
            .unwrap_or_else(|err| panic!("{file} should succeed with allow_unsigned_cbc: {err:?}"));
        assert!(ok.was_encrypted());
        assert_eq!(
            ok.subject_name_id(),
            Some("_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7")
        );
        assert_eq!(ok.attribute("uid"), Some("test"));
    }

    for file in [
        "unsigned_message_aes128gcm_encrypted_signed_assertion.xml.base64",
        "unsigned_message_aes192gcm_encrypted_signed_assertion.xml.base64",
        "unsigned_message_aes256gcm_encrypted_signed_assertion.xml.base64",
    ] {
        let xml = load_xml(&format!("ruby-saml/responses/{file}"));
        let ok = aes_sp_no_cbc
            .parse_xml_response_at(&xml, aes_req, aes_now)
            .unwrap_or_else(|err| {
                panic!("{file} should succeed without allow_unsigned_cbc: {err:?}")
            });
        assert!(ok.was_encrypted());
        assert_eq!(
            ok.subject_name_id(),
            Some("_ce3d2948b4cf20146dee0a0b3dd6f69b6cf86f62d7")
        );
        assert_eq!(ok.attribute("uid"), Some("test"));
    }

    // `response_with_retrieval_method.xml`: Okta RSA-2048 SHA-256 signed outer
    // Response + AES-256-CBC + sibling `EncryptedKey` + signed inner Assertion.
    let rm_xml = read_text("ruby-saml/responses/response_with_retrieval_method.xml");
    let rm_cert = extract_embedded_cert(&rm_xml);
    let rm_sp = build_sp(
        "http://sp.example.com/saml/metadata",
        "http://sp.example.com/saml/acs",
        "http://www.okta.com/exk4jkh2xxJIrTmGP0x7",
        &rm_cert,
        SignaturePolicy::default(),
        Some(dec_default),
        true,
    );
    let rm_ok = rm_sp
        .parse_xml_response_at(
            &rm_xml,
            ExpectedRequest::One("_a20019d0-ccdb-0133-0c29-3888e3304166"),
            ts("2016-03-15T12:59:30Z"),
        )
        .expect("response_with_retrieval_method.xml should verify with default policy");
    assert!(rm_ok.response_was_signed());
    assert!(rm_ok.assertion_was_signed());
    assert!(rm_ok.was_encrypted());
    assert_eq!(rm_ok.subject_name_id(), Some("user1"));
}

#[test]
fn ruby_saml_metadata_all_15_files() {
    let on_disk = sorted_filenames("ruby-saml/metadata");
    assert_eq!(on_disk.len(), 15, "expected 15 ruby-saml metadata files");

    let single_entities = [
        (
            "idp_descriptor.xml",
            "https://hello.example.com/access/saml/idp.xml",
            1usize,
            0usize,
        ),
        (
            "idp_descriptor_2.xml",
            "https://hello.example.com/access/saml/idp.xml",
            1,
            0,
        ),
        (
            "idp_descriptor_3.xml",
            "https://idp.example.com/idp/shibboleth",
            1,
            0,
        ),
        (
            "idp_descriptor_4.xml",
            "https://hello.example.com/access/saml/idp.xml",
            1,
            0,
        ),
        (
            "idp_descriptor_5.xml",
            "https://hello.example.com/access/saml/idp.xml",
            1,
            0,
        ),
        (
            "idp_descriptor_6.xml",
            "https://hello.example.com/access/saml/idp.xml",
            1,
            0,
        ),
        (
            "idp_different_slo_response_location.xml",
            "https://hello.example.com/access/saml/idp.xml",
            1,
            0,
        ),
        (
            "idp_metadata_different_sign_and_encrypt_cert.xml",
            "https://app.onelogin.com/saml/metadata/383123",
            1,
            0,
        ),
        (
            "idp_metadata_multi_certs.xml",
            "https://idp.examle.com/saml/metadata",
            1,
            0,
        ),
        (
            "idp_metadata_multi_signing_certs.xml",
            "https://idp.examle.com/saml/metadata",
            1,
            0,
        ),
        (
            "idp_metadata_same_sign_and_encrypt_cert.xml",
            "https://app.onelogin.com/saml/metadata/383123",
            1,
            0,
        ),
        (
            "idp_without_slo_response_location.xml",
            "https://hello.example.com/access/saml/idp.xml",
            1,
            0,
        ),
        (
            "no_idp_descriptor.xml",
            "https://sp.example.com/sp.xml",
            0,
            1,
        ),
    ];

    let mut seen = BTreeSet::new();
    for (file, expected_eid, expected_idps, expected_sps) in single_entities {
        seen.insert(file.to_owned());
        let xml = read_text(&format!("ruby-saml/metadata/{file}"));
        let desc = EntityDescriptor::from_xml_with_max_bytes(&xml, DEFAULT_MAX_XML_BYTES)
            .unwrap_or_else(|err| panic!("{file} should parse as EntityDescriptor: {err:?}"));
        assert_eq!(desc.entity_id, expected_eid, "{file}");
        assert_eq!(desc.idp_sso_descriptors.len(), expected_idps, "{file}");
        assert_eq!(desc.sp_sso_descriptors.len(), expected_sps, "{file}");
    }

    for file in [
        "idp_multiple_descriptors.xml",
        "idp_multiple_descriptors_2.xml",
    ] {
        seen.insert(file.to_owned());
        let xml = read_text(&format!("ruby-saml/metadata/{file}"));
        // Both upstream fixtures typo lowercase `binding=`/`location=` on
        // `<md:AssertionConsumerService>` (SAML Metadata §2.2.2 requires `Binding`/`Location`).
        assert!(
            matches!(
                EntitiesDescriptor::from_xml_with_max_bytes(&xml, DEFAULT_MAX_XML_BYTES),
                Err(ParseError::Xml(_))
            ),
            "{file} raw lowercase binding/location must be rejected"
        );
        let fixed = xml
            .replace(" binding=\"", " Binding=\"")
            .replace(" location=\"", " Location=\"");
        let agg = EntitiesDescriptor::from_xml_with_max_bytes(&fixed, DEFAULT_MAX_XML_BYTES)
            .unwrap_or_else(|err| panic!("{file} (with fixed casing) should parse: {err:?}"));
        let expires = ts("2014-04-17T18:02:33.910Z");
        let leaves: Vec<_> = agg
            .iter()
            .map(|(entity, valid_until)| {
                assert_eq!(valid_until, Some(expires), "{file}: {}", entity.entity_id);
                entity
            })
            .collect();
        assert_eq!(leaves.len(), 3, "{file}");
        let total_idps: usize = leaves.iter().map(|e| e.idp_sso_descriptors.len()).sum();
        let total_sps: usize = leaves.iter().map(|e| e.sp_sso_descriptors.len()).sum();
        assert_eq!(total_idps, 2, "{file}");
        assert_eq!(total_sps, 1, "{file}");
        assert_eq!(leaves[0].entity_id, "https://biz.example.com/app");
        assert_eq!(
            leaves[1].entity_id,
            "https://foo.example.com/access/saml/idp.xml"
        );
        assert_eq!(
            leaves[2].entity_id,
            "https://bar.example.com/access/saml/idp.xml"
        );
    }
    assert_eq!(on_disk, seen, "all 15 metadata files checked");

    // Verify eager IdP metadata binding via `SpConfig::with_idp`.
    let cfg = build_sp_config(
        "https://sp.example.com/metadata",
        "https://sp.example.com/acs",
        SignaturePolicy::default(),
        None,
        false,
    );
    let no_idp = EntityDescriptor::from_xml_with_max_bytes(
        &read_text("ruby-saml/metadata/no_idp_descriptor.xml"),
        DEFAULT_MAX_XML_BYTES,
    )
    .expect("no_idp_descriptor parses");
    assert!(matches!(
        cfg.with_idp(no_idp),
        Err(ConfigError::MissingIdpSigningCertificates)
    ));

    // `idp_descriptor.xml` double-encodes PEM inside `<X509Certificate>`.
    let bad_pem_in_xml = EntityDescriptor::from_xml_with_max_bytes(
        &read_text("ruby-saml/metadata/idp_descriptor.xml"),
        DEFAULT_MAX_XML_BYTES,
    )
    .expect("idp_descriptor parses");
    assert!(matches!(
        cfg.with_idp(bad_pem_in_xml),
        Err(ConfigError::InvalidIdpCertificate(_))
    ));

    // `idp_descriptor_4.xml` has valid DER cert and `validUntil=2014-04-17T18:02:33.910Z`.
    let idp4 = EntityDescriptor::from_xml_with_max_bytes(
        &read_text("ruby-saml/metadata/idp_descriptor_4.xml"),
        DEFAULT_MAX_XML_BYTES,
    )
    .expect("idp_descriptor_4 parses");
    let sp4 = cfg.with_idp(idp4).expect("idp_descriptor_4 binds");
    assert_eq!(
        sp4.idp_signing_certs_at(ts("2014-04-17T00:00:00Z"))
            .expect("active before validUntil")
            .len(),
        1
    );
    assert!(matches!(
        sp4.idp_signing_certs_at(ts("2014-04-18T00:00:00Z")),
        Err(SpError::MetadataExpired { .. })
    ));

    // `idp_metadata_multi_certs.xml` has 2 distinct signing certs + 1 encryption cert.
    let multi = EntityDescriptor::from_xml_with_max_bytes(
        &read_text("ruby-saml/metadata/idp_metadata_multi_certs.xml"),
        DEFAULT_MAX_XML_BYTES,
    )
    .expect("idp_metadata_multi_certs parses");
    let sp_multi = cfg.with_idp(multi).expect("multi-cert metadata binds");
    assert_eq!(
        sp_multi
            .idp_signing_certs_at(ts("2017-06-01T00:00:00Z"))
            .expect("active certs")
            .len(),
        2
    );

    // `idp_metadata_multi_signing_certs.xml` has one corrupted signing cert.
    let multi_bad = EntityDescriptor::from_xml_with_max_bytes(
        &read_text("ruby-saml/metadata/idp_metadata_multi_signing_certs.xml"),
        DEFAULT_MAX_XML_BYTES,
    )
    .expect("idp_metadata_multi_signing_certs parses");
    assert!(matches!(
        cfg.with_idp(multi_bad),
        Err(ConfigError::InvalidIdpCertificate(_))
    ));
}

#[test]
fn ruby_saml_certificates_and_keys() {
    let on_disk = sorted_filenames("ruby-saml/certificates");
    assert_eq!(on_disk.len(), 20, "expected 20 ruby-saml cert/key files");

    let cert_a = ruby_saml_cert();
    let cert_b = ruby_saml_cert_2();
    assert_ne!(cert_a.fingerprint_sha256(), cert_b.fingerprint_sha256());

    let key_a = ruby_saml_key();
    assert_eq!(key_a.rsa_bits(), Some(1024));
    assert!(cert_a.matches_key(&key_a).expect("matches_key"));

    assert!(
        Certificate::from_der(read_bytes("ruby-saml/certificates/certificate.der").as_slice())
            .is_ok(),
        "certificate.der should parse"
    );
    assert!(
        Certificate::from_pem(&read_bytes("ruby-saml/certificates/certificate1")).is_ok(),
        "certificate1 should parse"
    );
    let raw_b64_cert = read_text("ruby-saml/certificates/certificate_without_head_foot");
    assert!(Certificate::from_pem(raw_b64_cert.as_bytes()).is_err());
    assert!(Certificate::from_base64(&raw_b64_cert).is_ok());

    // Corrupted / improperly formatted certificates must be rejected.
    // Note: `formatted_certificate` and `formatted_chained_certificate` also
    // contain redacted/corrupted ASN.1 DER in upstream `ruby-saml`.
    for file in [
        "formatted_certificate",
        "formatted_chained_certificate",
        "invalid_certificate1",
        "invalid_certificate2",
        "invalid_certificate3",
        "invalid_chained_certificate1",
    ] {
        let bytes = read_bytes(&format!("ruby-saml/certificates/{file}"));
        assert!(
            Certificate::from_pem(&bytes).is_err(),
            "{file} must be rejected by Certificate::from_pem"
        );
        assert!(
            Certificate::from_der(bytes.as_slice()).is_err(),
            "{file} must be rejected by Certificate::from_der"
        );
        if let Ok(text) = std::str::from_utf8(&bytes) {
            assert!(
                Certificate::from_base64(text).is_err(),
                "{file} must be rejected by Certificate::from_base64"
            );
        }
    }

    // Corrupted / unframed / DSA private keys must be rejected.
    // (`formatted_private_key` and `formatted_rsa_private_key` wrap a DSA
    // sequence rather than a valid RSA PKCS#8 / PKCS#1 key.)
    for file in [
        "formatted_private_key",
        "formatted_rsa_private_key",
        "invalid_private_key1",
        "invalid_private_key2",
        "invalid_private_key3",
        "invalid_rsa_private_key1",
        "invalid_rsa_private_key2",
        "invalid_rsa_private_key3",
    ] {
        let bytes = read_bytes(&format!("ruby-saml/certificates/{file}"));
        assert!(
            PrivateKey::from_pem(&bytes).is_err(),
            "{file} must be rejected by PrivateKey::from_pem"
        );
        assert!(
            PrivateKey::from_pkcs8_der(&bytes).is_err(),
            "{file} must be rejected by PrivateKey::from_pkcs8_der"
        );
        assert!(
            PrivateKey::from_rsa_pkcs1_der(&bytes).is_err(),
            "{file} must be rejected by PrivateKey::from_rsa_pkcs1_der"
        );
    }
}

#[test]
fn ruby_saml_logout_requests() {
    let on_disk = sorted_filenames("ruby-saml/logout_requests");
    assert_eq!(
        on_disk.len(),
        7,
        "expected 7 ruby-saml logout_request files"
    );

    // All 7 fixtures omit trailing `Z` on `IssueInstant='2014-03-21T19:20:13'`,
    // so strict SAML Core §1.3.3 UTC parsing rejects every raw fixture.
    for file in &on_disk {
        let xml = load_xml(&format!("ruby-saml/logout_requests/{file}"));
        assert!(
            LogoutRequest::from_xml_with_max_bytes(&xml, DEFAULT_MAX_XML_BYTES).is_err(),
            "{file} omits trailing Z on IssueInstant and must fail strict parsing"
        );
    }

    // With trailing `Z` restored, valid logout requests parse cleanly and
    // `invalid_slo_request.xml` fails on duplicate `<Issuer>` / `<NameID>`.
    let add_z = |xml: String| xml.replacen("2014-03-21T19:20:13", "2014-03-21T19:20:13Z", 1);
    for file in [
        "slo_request.xml",
        "slo_request.xml.base64",
        "slo_request_deflated.xml.base64",
        "slo_request_with_name_id_format.xml",
        "slo_request_with_session_index.xml",
    ] {
        let xml = add_z(load_xml(&format!("ruby-saml/logout_requests/{file}")));
        let req = LogoutRequest::from_xml_with_max_bytes(&xml, DEFAULT_MAX_XML_BYTES)
            .unwrap_or_else(|err| panic!("{file} (with Z) should parse: {err:?}"));
        assert_eq!(req.id, "_c0348950-935b-0131-1060-782bcb56fcaa", "{file}");
        assert_eq!(req.version, "2.0", "{file}");
        assert_eq!(req.issue_instant, ts("2014-03-21T19:20:13Z"), "{file}");
        if file == "slo_request_with_session_index.xml" {
            assert_eq!(
                req.session_indexes,
                vec!["_ea853497-c58a-408a-bc23-c849752d9741"]
            );
        }
    }

    let enc_slo = add_z(load_xml(
        "ruby-saml/logout_requests/slo_request_encrypted_nameid.xml",
    ));
    assert!(
        matches!(
            LogoutRequest::from_xml_with_max_bytes(&enc_slo, DEFAULT_MAX_XML_BYTES),
            Err(ParseError::Xml(msg)) if msg.contains("EncryptedID")
        ),
        "slo_request_encrypted_nameid.xml uses unsupported EncryptedID and must fail"
    );

    let invalid_slo = add_z(read_text(
        "ruby-saml/logout_requests/invalid_slo_request.xml",
    ));
    assert!(
        LogoutRequest::from_xml_with_max_bytes(&invalid_slo, DEFAULT_MAX_XML_BYTES).is_err(),
        "invalid_slo_request.xml has duplicate Issuer/NameID and must fail"
    );
}

// ---------------------------------------------------------------------------
// 5. node-saml signature suite, metadata, encrypted response, logout requests
// ---------------------------------------------------------------------------

#[test]
fn node_saml_invalid_signatures_all_29_files() {
    let on_disk = sorted_filenames("node-saml/static/signatures/invalid");
    let cert = node_saml_cert();
    let policy = policy_sha1();
    let ts_key = node_saml_testshib_key();

    // 27 of the 29 files fail `verify_and_extract_signed` outright.
    type DirectRejection = (&'static str, fn(&CryptoError) -> bool);
    let direct_rejections: &[DirectRejection] = &[
        ("logoutrequest.root-signed.duplicate-root-id.xml", |e| {
            matches!(e, CryptoError::DuplicateIdAttribute { .. })
        }),
        (
            "logoutrequest.root-signed.reference-uri-without-hash.xml",
            |e| matches!(e, CryptoError::InvalidReferenceUri { .. }),
        ),
        (
            "logoutrequest.root-signed.signature-in-extensions.xml",
            |e| matches!(e, CryptoError::InvalidSignature),
        ),
        (
            "response.root-carries-assertion-signature.assertion-unsigned.xml",
            |e| matches!(e, CryptoError::InvalidSignature),
        ),
        (
            "response.root-resigned-by-attacker-assertion-unsigned-attackers-cert-at-keyinfo.xml",
            |e| matches!(e, CryptoError::InvalidSignature),
        ),
        (
            "response.root-signed-2references.assertion-unsigned.xml",
            |e| matches!(e, CryptoError::TooManyReferences { actual: 2, max: 1 }),
        ),
        (
            "response.root-signed-transforms.assertion-unsigned.xml",
            |e| matches!(e, CryptoError::TransformNotAllowed { .. }),
        ),
        ("response.root-signed-twice.assertion-unsigned.xml", |e| {
            matches!(e, CryptoError::InvalidSignature)
        }),
        (
            "response.root-signed-uri-with-quote.assertion-unsigned.xml",
            |e| matches!(e, CryptoError::InvalidReferenceUri { .. }),
        ),
        (
            "response.root-signed-uri-without-hash.assertion-unsigned.xml",
            |e| matches!(e, CryptoError::InvalidReferenceUri { .. }),
        ),
        ("response.root-signed.assertion-invalidly-signed.xml", |e| {
            matches!(e, CryptoError::InvalidSignature)
        }),
        (
            "response.root-signed.assertion-signed.1advice-signed.xml",
            |e| matches!(e, CryptoError::InvalidSignature),
        ),
        (
            "response.root-signed.assertion-signed.1advice-unsigned.xml",
            |e| matches!(e, CryptoError::InvalidSignature),
        ),
        (
            "response.root-signed.assertion-signed.2advice-signed.xml",
            |e| matches!(e, CryptoError::TooManyReferences { actual: 2, max: 1 }),
        ),
        (
            "response.root-signed.assertion-signed.2advice-unsigned.xml",
            |e| matches!(e, CryptoError::InvalidSignature),
        ),
        ("response.root-signed.assertion-signed.xml", |e| {
            matches!(e, CryptoError::InvalidSignature)
        }),
        (
            "response.root-signed.assertion-unsigned.1advice-unsigned.xml",
            |e| matches!(e, CryptoError::InvalidSignature),
        ),
        (
            "response.root-signed.assertion-unsigned.2advice-unsigned.xml",
            |e| matches!(e, CryptoError::InvalidSignature),
        ),
        ("response.root-signed.assertion-unsigned.xml", |e| {
            matches!(e, CryptoError::InvalidSignature)
        }),
        ("response.root-signed.multiple-root-elements.xml", |e| {
            matches!(e, CryptoError::InvalidXml(_))
        }),
        (
            "response.root-unsigned.assertion-signed-transforms.xml",
            |e| matches!(e, CryptoError::TransformNotAllowed { .. }),
        ),
        (
            "response.root-unsigned.assertion-signed.1advice-signed.xml",
            |e| matches!(e, CryptoError::InvalidSignature),
        ),
        (
            "response.root-unsigned.assertion-signed.1advice-unsigned.xml",
            |e| matches!(e, CryptoError::InvalidSignature),
        ),
        ("response.root-unsigned.assertion-signed.xml", |e| {
            matches!(e, CryptoError::InvalidSignature)
        }),
        (
            "response.root-unsigned.assertion-unsigned.1advice-unsigned.xml",
            |e| matches!(e, CryptoError::MissingSignature),
        ),
        (
            "response.root-unsigned.assertion-unsigned.2advice-unsigned.xml",
            |e| matches!(e, CryptoError::MissingSignature),
        ),
        ("response.root-unsigned.assertion-unsigned.xml", |e| {
            matches!(e, CryptoError::MissingSignature)
        }),
    ];

    let sp = build_sp(
        "onesaml_login",
        "https://evil-corp.madness.com/sso/callback",
        "https://evil-corp.com",
        &cert,
        policy.clone(),
        Some(DecryptionConfig::new(ts_key.clone()).expect("testshib key")),
        false,
    );
    let now = ts("2020-09-25T16:01:00Z");

    let mut seen = BTreeSet::new();
    for &(file, check) in direct_rejections {
        seen.insert(file.to_owned());
        let xml = read_text(&format!("node-saml/static/signatures/invalid/{file}"));
        let Err(err) = verify_and_extract_signed(&xml, std::slice::from_ref(&cert), &policy) else {
            panic!("{file} must be rejected");
        };
        assert!(check(&err), "{file}: unexpected error {err:?}");
        assert!(
            sp.parse_xml_response_at(&xml, ExpectedRequest::IdpInitiated, now)
                .is_err(),
            "{file} must also be rejected by ServiceProvider"
        );
    }

    // #28: `response.root-signed.assertion-invalidly-signed-encrypted.xml`.
    // Its outer Response signature IS valid; the tampered signature lives
    // inside the encrypted assertion (which also omits `xmlns:saml`).
    let enc_invalid = "response.root-signed.assertion-invalidly-signed-encrypted.xml";
    seen.insert(enc_invalid.to_owned());
    let enc_invalid_xml = read_text(&format!(
        "node-saml/static/signatures/invalid/{enc_invalid}"
    ));
    let outer = verify_and_extract_signed(&enc_invalid_xml, std::slice::from_ref(&cert), &policy)
        .expect("outer Response signature is valid");
    assert!(outer.root_was_signed());
    assert!(outer.has_encrypted_assertion());
    assert!(matches!(
        sp.parse_xml_response_at(&enc_invalid_xml, ExpectedRequest::IdpInitiated, now),
        Err(SpError::ParseSamlResponse(_))
    ));
    // Also inspect the encrypted inner assertion directly (after normalizing
    // the outer `+00:00` timestamp purely so `Response` can deserialize the
    // `EncryptedAssertion` node): `ts_key` decrypts the raw RSA-OAEP +
    // AES-128-CBC ciphertext, after which `decrypt_to_xml` rejects the inner
    // `<saml:Assertion>` because it omits `xmlns:saml` (opaque `DecryptionFailed`).
    // Even after restoring `xmlns:saml`, the tampered inner assertion fails XMLDSig.
    let norm_outer = enc_invalid_xml.replacen("+00:00", "Z", 1);
    let parsed_outer = Response::from_xml_with_max_bytes(&norm_outer, DEFAULT_MAX_XML_BYTES)
        .expect("outer Response with Z parses");
    let enc_assertion = parsed_outer
        .encrypted_assertion
        .expect("EncryptedAssertion present");
    assert!(matches!(
        enc_assertion.decrypt_to_xml(&ts_key),
        Err(CryptoError::DecryptionFailed)
    ));
    let ed = enc_assertion.data.as_ref().expect("EncryptedData present");
    let (value_cv, _) = ed.value_info().expect("EncryptedData value_info");
    let key_cv = ed
        .key_info
        .as_ref()
        .and_then(|ki| ki.encrypted_keys.first())
        .and_then(|ek| ek.cipher_data.as_ref())
        .and_then(|cd| cd.cipher_value.as_ref())
        .expect("EncryptedKey CipherValue present");
    let cek = decrypt_assertion_key_info(
        &key_cv.value,
        &KeyTransportParams::new(XMLENC_RSA_OAEP_MGF1P),
        &ts_key,
    )
    .expect("testshib 4096-bit key unwraps EncryptedKey");
    let encoded_val = decode_encrypted_value(&value_cv.value).expect("valid CipherValue base64");
    let inner_bytes = decrypt_assertion_value_bytes(
        &encoded_val,
        ContentEncryptionAlgorithm::Aes128Cbc,
        cek.as_slice(),
    )
    .expect("unwrapped CEK decrypts inner assertion");
    let inner_xml = std::str::from_utf8(inner_bytes.as_slice()).expect("inner assertion is UTF-8");
    assert!(matches!(
        verify_and_extract_signed(inner_xml, std::slice::from_ref(&cert), &policy),
        Err(CryptoError::InvalidXml(_))
    ));
    let inner_with_ns = inner_xml.replacen(
        "<saml:Assertion ",
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" "#,
        1,
    );
    assert!(matches!(
        verify_and_extract_signed(&inner_with_ns, std::slice::from_ref(&cert), &policy),
        Err(CryptoError::InvalidSignature)
    ));

    // #29: `response.root-unsigned.assertion-signed.assertion-unsigned.xml`.
    // `samael` Case 2 extracts ONLY the single signed direct-child assertion
    // (`vincent.vega@evil-corp.com`), completely dropping the unsigned sibling
    // (`jules.winnfield@evil-corp.com`). `ServiceProvider::parse_xml_response_at`
    // rejects it with `ParseSamlAssertion` (non-`Z` `+00:00` timestamp).
    let sibling = "response.root-unsigned.assertion-signed.assertion-unsigned.xml";
    seen.insert(sibling.to_owned());
    let sibling_xml = read_text(&format!("node-saml/static/signatures/invalid/{sibling}"));
    let sibling_verified =
        verify_and_extract_signed(&sibling_xml, std::slice::from_ref(&cert), &policy)
            .expect("Case 2 extracts the single signed direct-child assertion");
    assert!(!sibling_verified.root_was_signed());
    let sibling_norm = sibling_verified.xml().replace("+00:00", "Z");
    let sibling_assertion =
        Assertion::from_xml_with_max_bytes(&sibling_norm, DEFAULT_MAX_XML_BYTES)
            .expect("extracted signed assertion parses after normalizing +00:00");
    assert_eq!(
        sibling_assertion.id,
        "pfx59cc269d-c4b9-8780-add2-0d79aebd8047"
    );
    assert_eq!(
        sibling_assertion
            .subject
            .as_ref()
            .and_then(|s| s.name_id.as_ref())
            .map(|n| trim_xml_ws(n.value.as_str())),
        Some("vincent.vega@evil-corp.com")
    );
    assert!(
        !sibling_verified
            .xml()
            .contains("jules.winnfield@evil-corp.com")
    );
    assert!(matches!(
        sp.parse_xml_response_at(&sibling_xml, ExpectedRequest::IdpInitiated, now),
        Err(SpError::ParseSamlAssertion(_))
    ));

    assert_eq!(
        on_disk, seen,
        "all 29 node-saml/static/signatures/invalid files accounted for"
    );
}

#[test]
fn node_saml_valid_signatures_all_17_files() {
    let on_disk = sorted_filenames("node-saml/static/signatures/valid");
    let cert = node_saml_cert();
    let policy = policy_sha1();
    let sp = build_sp(
        "onesaml_login",
        "https://evil-corp.madness.com/sso/callback",
        "https://evil-corp.com",
        &cert,
        policy.clone(),
        None,
        false,
    );
    let now = ts("2020-09-25T16:01:00Z");

    let accepted: &[(&str, bool, bool)] = &[
        (
            "response.root-signed.assertion-signed.1advice-signed.xml",
            true,
            true,
        ),
        (
            "response.root-signed.assertion-signed.1advice-unsigned.xml",
            true,
            true,
        ),
        (
            "response.root-signed.assertion-signed.2advice-unsigned.xml",
            true,
            true,
        ),
        ("response.root-signed.assertion-signed.xml", true, true),
        (
            "response.root-signed.assertion-unsigned-13-signature.xml",
            true,
            false,
        ),
        (
            "response.root-signed.assertion-unsigned-13.xml",
            true,
            false,
        ),
        (
            "response.root-signed.assertion-unsigned-encrypted.xml",
            true,
            false,
        ),
        (
            "response.root-signed.assertion-unsigned-xd-signature.xml",
            true,
            false,
        ),
        (
            "response.root-signed.assertion-unsigned-xd.xml",
            true,
            false,
        ),
        (
            "response.root-signed.assertion-unsigned.1advice-unsigned.xml",
            true,
            false,
        ),
        (
            "response.root-signed.assertion-unsigned.2advice-unsigned.xml",
            true,
            false,
        ),
        ("response.root-signed.assertion-unsigned.xml", true, false),
        (
            "response.root-unsigned.assertion-signed.1advice-unsigned.xml",
            false,
            true,
        ),
        ("response.root-unsigned.assertion-signed.xml", false, true),
    ];

    let mut seen = BTreeSet::new();
    for &(file, expect_root_signed, expect_assertion_signed) in accepted {
        seen.insert(file.to_owned());
        let xml = read_text(&format!("node-saml/static/signatures/valid/{file}"));
        let verified = verify_and_extract_signed(&xml, std::slice::from_ref(&cert), &policy)
            .unwrap_or_else(|err| panic!("{file} should verify: {err:?}"));
        assert_eq!(verified.root_was_signed(), expect_root_signed, "{file}");
        assert_eq!(
            verified.has_signed_direct_assertion(),
            expect_assertion_signed,
            "{file}"
        );
        if file.ends_with("-13.xml") || file.ends_with("-xd.xml") {
            assert!(
                verified.xml().contains("123 Main St.&#xD;\nSuite 11"),
                "{file}: C14N 1.0 must emit uppercase &#xD; for encoded CR"
            );
        }
        // All `node-saml` valid fixtures carry `+00:00` timestamps, rejected by
        // `samael`'s strict SAML Core §1.3.3 UTC `Z` parser.
        let Err(sp_err) =
            sp.parse_xml_response_at(&xml, ExpectedRequest::One("_e8df3fe5f04237d25670"), now)
        else {
            panic!("{file} must fail SP parsing on +00:00 timestamp");
        };
        if expect_root_signed {
            assert!(
                matches!(sp_err, SpError::ParseSamlResponse(_)),
                "{file}: expected ParseSamlResponse, got {sp_err:?}"
            );
        } else {
            assert!(
                matches!(sp_err, SpError::ParseSamlAssertion(_)),
                "{file}: expected ParseSamlAssertion, got {sp_err:?}"
            );
        }
    }

    // `1advice-signed` is RSA-SHA256 / 2048-bit and verifies even under default policy.
    let advice_sha256 = read_text(
        "node-saml/static/signatures/valid/response.root-signed.assertion-signed.1advice-signed.xml",
    );
    assert!(
        verify_and_extract_signed(
            &advice_sha256,
            std::slice::from_ref(&cert),
            &SignaturePolicy::default(),
        )
        .is_ok()
    );

    // Public-key verification + CRLF / bare-CR normalization.
    let both_xml =
        read_text("node-saml/static/signatures/valid/response.root-signed.assertion-signed.xml");
    let pub_key = PublicKey::from_pem(&read_bytes("node-saml/static/pub.pem"))
        .expect("node-saml pub.pem should parse");
    assert!(verify_and_extract_signed_with_keys(&both_xml, &[pub_key], &policy).is_ok());
    let crlf_xml = both_xml.replace('\n', "\r\n");
    let cr_xml = both_xml.replace('\n', "\r");
    assert!(verify_and_extract_signed(&crlf_xml, std::slice::from_ref(&cert), &policy).is_ok());
    assert!(verify_and_extract_signed(&cr_xml, std::slice::from_ref(&cert), &policy).is_ok());

    // 3 intentionally rejected upstream "valid" fixtures:
    type IntentionalRejection = (&'static str, fn(&CryptoError) -> bool);
    let intentional_rejections: &[IntentionalRejection] = &[
        (
            // Single `<ds:Signature>` carries 2 `<ds:Reference>` elements.
            "response.root-signed.assertion-signed.2advice-signed.xml",
            |e| matches!(e, CryptoError::TooManyReferences { actual: 2, max: 1 }),
        ),
        (
            // RSA-PSS (`sha256-rsa-MGF1`) is unsupported by `samael`.
            "response.root-signed.assertion-unsigned.sha256-rsa-mgf1.xml",
            |e| matches!(e, CryptoError::SignatureAlgorithmNotAllowed { .. }),
        ),
        (
            // Unsigned root with 2 `<ds:Signature>` elements (`candidates.len() == 2`).
            "response.root-unsigned.assertion-signed.1advice-signed.xml",
            |e| matches!(e, CryptoError::InvalidSignature),
        ),
    ];
    for &(file, check) in intentional_rejections {
        seen.insert(file.to_owned());
        let xml = read_text(&format!("node-saml/static/signatures/valid/{file}"));
        let Err(err) = verify_and_extract_signed(&xml, std::slice::from_ref(&cert), &policy) else {
            panic!("{file} should be rejected by samael");
        };
        assert!(check(&err), "{file}: unexpected error {err:?}");
    }

    assert_eq!(
        on_disk, seen,
        "all 17 node-saml/static/signatures/valid files accounted for"
    );
}

#[test]
fn node_saml_metadata_logout_encrypted_and_subject_confirmations() {
    let cert = node_saml_cert();
    let policy = policy_sha1();

    // All 8 `EntityDescriptor` metadata files parse cleanly.
    for (file, expected_eid, expected_kds) in [
        ("acme_tools_com.xml", "acme_tools_com", 1usize),
        (
            "expected metadata without key.xml",
            "http://example.serviceprovider.com",
            0,
        ),
        (
            "expected metadata.xml",
            "http://example.serviceprovider.com",
            1,
        ),
        (
            "expectedMetadataWithBothKeys.xml",
            "http://example.serviceprovider.com",
            2,
        ),
        (
            "expectedMetadataWithEncryptionAndTwoSigningKeys.xml",
            "http://example.serviceprovider.com",
            3,
        ),
        (
            "expected_metadata_attributeConsumingServices.xml",
            "http://example.serviceprovider.com",
            1,
        ),
        (
            "expected_metadata_metadataExtensions.xml",
            "http://example.serviceprovider.com",
            1,
        ),
        (
            "signedMetadata.xml",
            "http://example.serviceprovider.com",
            1,
        ),
    ] {
        let xml = read_text(&format!("node-saml/static/{file}"));
        let desc = EntityDescriptor::from_xml_with_max_bytes(&xml, DEFAULT_MAX_XML_BYTES)
            .unwrap_or_else(|err| panic!("{file} should parse: {err:?}"));
        assert_eq!(desc.entity_id, expected_eid, "{file}");
        assert_eq!(desc.sp_sso_descriptors.len(), 1, "{file}");
        assert_eq!(
            desc.sp_sso_descriptors[0].key_descriptors.len(),
            expected_kds,
            "{file}"
        );
    }

    // `signedMetadata.xml` verifies under `acme_tools_com.cert` with default policy.
    let acme_cert = Certificate::from_pem(&read_bytes("node-saml/static/acme_tools_com.cert"))
        .expect("acme_tools_com.cert parses");
    let acme_b64 = read_text("node-saml/static/acme_tools_com_without_header_and_footer.cert");
    assert!(Certificate::from_pem(acme_b64.as_bytes()).is_err());
    let acme_cert_b64 = Certificate::from_base64(&acme_b64).expect("acme base64 cert parses");
    assert_eq!(
        acme_cert.fingerprint_sha256(),
        acme_cert_b64.fingerprint_sha256()
    );

    let single_line_key = read_bytes("node-saml/static/single_line_acme_tools_com.key");
    assert!(PrivateKey::from_pem(&single_line_key).is_err());
    let single_line_der = general_purpose::STANDARD
        .decode(strip_ascii_ws(&single_line_key))
        .expect("single_line_acme_tools_com.key is valid base64");
    assert_eq!(
        PrivateKey::from_pkcs8_der(&single_line_der)
            .expect("single-line PKCS#8 key parses")
            .rsa_bits(),
        Some(2048)
    );

    let signed_md = read_text("node-saml/static/signedMetadata.xml");
    let verified_md =
        verify_and_extract_signed(&signed_md, &[acme_cert], &SignaturePolicy::default())
            .expect("signedMetadata.xml verifies under default policy");
    assert!(verified_md.root_was_signed());
    assert_eq!(verified_md.root_local_name(), "EntityDescriptor");
    // `signedMetadata.xml` has no `<KeyInfo>` inside `<Signature>` (only on `<md:KeyDescriptor>`),
    // so self-signed extraction reports `EmptyCertificates`.
    assert!(matches!(
        verify_and_extract_self_signed(&signed_md, 4, &SignaturePolicy::default()),
        Err(CryptoError::EmptyCertificates)
    ));

    // `testshib encrypted response.xml`: decrypts cleanly with `testshib encryption pvk.pem`
    // and its decrypted assertion is validly self-signed (RSA-2048 SHA-256 with
    // `InclusiveNamespaces PrefixList="xs"`), while `ServiceProvider` rejects it
    // because `eduPersonTargetedID` nests `<saml2:NameID>` inside `<saml2:AttributeValue>`.
    let testshib_xml = read_text("node-saml/static/testshib encrypted response.xml");
    let testshib_key = node_saml_testshib_key();
    assert_eq!(testshib_key.rsa_bits(), Some(4096));
    let testshib_resp = Response::from_xml_with_max_bytes(&testshib_xml, DEFAULT_MAX_XML_BYTES)
        .expect("testshib encrypted response parses");
    let testshib_inner = testshib_resp
        .encrypted_assertion
        .expect("EncryptedAssertion present")
        .decrypt_to_xml(&testshib_key)
        .expect("testshib encrypted assertion decrypts");
    let (_, testshib_idp_cert) =
        verify_and_extract_self_signed(testshib_inner.as_str(), 4, &SignaturePolicy::default())
            .expect("testshib decrypted assertion signature verifies");
    assert!(
        testshib_inner
            .as_str()
            .contains("_32990a6fe34e615a7657a8fe2056d885")
    );
    let testshib_sp = build_sp(
        "http://subspacesw.com",
        "http://localhost/browserSamlLogin",
        "https://idp.testshib.org/idp/shibboleth",
        &testshib_idp_cert,
        SignaturePolicy::default(),
        Some(
            DecryptionConfig::new(testshib_key)
                .expect("testshib key")
                .allow_unsigned_cbc(true),
        ),
        true,
    );
    assert!(matches!(
        testshib_sp.parse_xml_response_at(
            &testshib_xml,
            ExpectedRequest::One("_3138d675d6ed416d43d6"),
            ts("2014-06-02T17:49:10Z"),
        ),
        Err(SpError::DecryptionFailed)
    ));

    // Logout requests: good vs bad signature vs expired `NotOnOrAfter`.
    let good_slo = read_text("node-saml/static/logout_request_with_good_signature.xml");
    let good_slo_verified =
        verify_and_extract_signed(&good_slo, std::slice::from_ref(&cert), &policy)
            .expect("logout_request_with_good_signature verifies");
    assert_eq!(good_slo_verified.root_local_name(), "LogoutRequest");
    let good_slo_req =
        LogoutRequest::from_xml_with_max_bytes(good_slo_verified.xml(), DEFAULT_MAX_XML_BYTES)
            .expect("good logout request parses");
    assert_eq!(good_slo_req.id, "pfxd4d369e8-9ea1-780c-aff8-a1d11a9862a1");
    assert_eq!(
        good_slo_req.name_id.as_ref().map(|n| n.value.as_str()),
        Some("ONELOGIN_f92cc1834efc0f73e9c09f482fce80037a6251e7")
    );

    let bad_slo = read_text("node-saml/static/logout_request_with_bad_signature.xml");
    assert!(matches!(
        verify_and_extract_signed(&bad_slo, std::slice::from_ref(&cert), &policy),
        Err(CryptoError::InvalidSignature)
    ));

    let exp_slo = read_text("node-saml/static/logout_request_with_bad_expiration.xml");
    let exp_slo_verified =
        verify_and_extract_signed(&exp_slo, std::slice::from_ref(&cert), &policy)
            .expect("logout_request_with_bad_expiration signature is valid");
    let exp_slo_req =
        LogoutRequest::from_xml_with_max_bytes(exp_slo_verified.xml(), DEFAULT_MAX_XML_BYTES)
            .expect("expired logout request parses");
    assert_eq!(
        exp_slo_req.not_on_or_after,
        Some(ts("2022-08-17T22:17:51Z"))
    );

    let si_slo = read_text("node-saml/static/logout_request_with_session_index.xml");
    let si_slo_verified = verify_and_extract_signed(&si_slo, std::slice::from_ref(&cert), &policy)
        .expect("logout_request_with_session_index verifies");
    let si_slo_req =
        LogoutRequest::from_xml_with_max_bytes(si_slo_verified.xml(), DEFAULT_MAX_XML_BYTES)
            .expect("session_index logout request parses");
    assert!(!si_slo_req.session_indexes.is_empty());

    let enc_nid_slo = read_text("node-saml/static/logout_request_with_encrypted_name_id.xml");
    let enc_nid_verified =
        verify_and_extract_signed(&enc_nid_slo, std::slice::from_ref(&cert), &policy)
            .expect("logout_request_with_encrypted_name_id verifies");
    // node-saml's fixture places `<EncryptedID>` in no namespace (foreign) and omits `<saml:NameID>`.
    assert!(
        matches!(
            LogoutRequest::from_xml_with_max_bytes(enc_nid_verified.xml(), DEFAULT_MAX_XML_BYTES),
            Err(ParseError::Xml(msg)) if msg.contains("NameID")
        ),
        "logout_request_with_encrypted_name_id lacks a valid NameID and must fail"
    );

    // `SubjectConfirmation` variants: all three fail closed with `InvalidSignature`
    // (and `SpError::SignatureValidation(CryptoError::InvalidSignature)`) on their
    // stale inner Assertion signature, and carry the expected `SubjectConfirmation`
    // counts when parsed after normalizing timestamps to `Z`.
    let sp = build_sp(
        "onesaml_login",
        "https://evil-corp.madness.com/sso/callback",
        "https://evil-corp.com",
        &cert,
        policy.clone(),
        None,
        false,
    );
    for (file, expected_sc_count, expect_any_scd_noa) in [
        (
            "response.root-signed.message-signed-double-subjectconfirmation.xml",
            4usize,
            true,
        ),
        (
            "response.root-signed.message-signed-empty-subjectconfirmation.xml",
            1,
            false,
        ),
        (
            "response.root-signed.message-signed-no-subjectconfirmation.xml",
            0,
            false,
        ),
    ] {
        let xml = read_text(&format!("node-saml/static/{file}"));
        // All three `node-saml` fixtures have a valid outer Response signature (verified with
        // `xmlsec1`) but a stale/invalid inner Assertion signature digest (upstream tests set
        // `wantAssertionsSigned: false` and skip verifying inner signatures); `samael` fails
        // closed with `InvalidSignature` whenever any embedded `<ds:Signature>` is invalid.
        assert!(
            matches!(
                verify_and_extract_signed(&xml, std::slice::from_ref(&cert), &policy),
                Err(CryptoError::InvalidSignature)
            ),
            "{file}: broken inner Assertion signature must fail closed"
        );
        assert!(matches!(
            sp.parse_xml_response_at(
                &xml,
                ExpectedRequest::One("_e8df3fe5f04237d25670"),
                ts("2020-09-25T16:01:00Z"),
            ),
            Err(SpError::SignatureValidation(CryptoError::InvalidSignature))
        ));

        let normalized = xml.replace("+00:00", "Z");
        let parsed = Response::from_xml_with_max_bytes(&normalized, DEFAULT_MAX_XML_BYTES)
            .unwrap_or_else(|err| panic!("{file} (normalized) should parse: {err:?}"));
        let scs = parsed
            .assertion
            .expect("Assertion present")
            .subject
            .expect("Subject present")
            .subject_confirmations;
        assert_eq!(scs.len(), expected_sc_count, "{file}");
        let any_noa = scs.iter().any(|sc| {
            sc.subject_confirmation_data
                .as_ref()
                .and_then(|d| d.not_on_or_after)
                .is_some()
        });
        assert_eq!(any_noa, expect_any_scd_noa, "{file}");
    }
}
