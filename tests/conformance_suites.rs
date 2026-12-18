#![forbid(unsafe_code)]

//! External conformance suites for `samael`, executed by `nix flake check`
//! (`samael-conformance`) or locally with `-- --ignored` and `SAMAEL_*` env vars:
//!
//! - `SAMAEL_XMLCONF`: W3C XML 1.0 / Namespaces 1.0 Conformance Test Suite
//! - `SAMAEL_XML_ROUNDTRIP_VALIDATOR`: `mattermost/xml-roundtrip-validator` Go test corpus
//! - `SAMAEL_XMLSEC_TESTS`: `lsh123/xmlsec` XMLDSig, XML-Enc, and NIST CAVP AES-GCM vectors
//! - `SAMAEL_PYTHON3_SAML`: `SAML-Toolkits/python3-saml` bundled OASIS SAML 2.0 XSDs (via `xmllint`)
//! - `SAMAEL_WYCHEPROOF`: `C2SP/wycheproof` `testvectors_v1` subset (AES-GCM, RSA-OAEP, RSA-PKCS#1
//!   v1.5, ECDSA SPKI/DER/P1363, RSA PKCS#1 v1.5 signature SPKI)

mod common;

use std::collections::{BTreeSet, HashMap};
use std::env;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64::{Engine as _, engine::general_purpose};
use hegel::TestCase;
use hegel::generators as gs;
use rsa::pkcs8::DecodePublicKey as _;
use serde_json::Value;
use sha2::{Sha256, Sha384, Sha512};

use samael::algorithms::{
    AlgorithmUri, C14nAlgorithm, ContentEncryptionAlgorithm, DigestAlgorithm, MgfAlgorithm,
    SignatureAlgorithm,
};
use samael::crypto::{
    Certificate, CryptoError, DEFAULT_MAX_XML_BYTES, KeyAlgorithm, KeySpec, KeyTransportParams,
    PrivateKey, PublicKey, SignaturePolicy, SigningCredentials, TRANSFORM_ENVELOPED,
    TRANSFORM_EXCL_C14N, TRANSFORM_INCL_C14N, UrlVerifier, UrlVerifierError, XMLENC_RSA_1_5,
    XMLENC_RSA_OAEP, XMLENC_RSA_OAEP_MGF1P, decode_encrypted_value, decrypt_assertion_key_info,
    decrypt_assertion_value_bytes, decrypt_assertion_value_bytes_ct, percent_decode_form_strict,
    rfc3986_percent_encode, sign_url, sign_xml, verify_and_extract_self_signed,
    verify_and_extract_signed, verify_and_extract_signed_with_keys,
};
use samael::key_info::{KeyInfo, X509Data};
use samael::metadata::{
    Binding, ContactPerson, EncryptionMethod as MetadataEncryptionMethod, Endpoint,
    EntitiesDescriptor, EntityDescriptor, EntityDescriptorType, IdpSsoDescriptor, IndexedEndpoint,
    KeyDescriptor, LocalizedName, Organization, RoleExtensions, SpSsoDescriptor, UiInfo,
};
use samael::ns::{NAMEID_FORMAT_ENTITY, SAML_ASSERTION_NS, SAML_PROTOCOL_NS, SAML_STATUS_SUCCESS};
use samael::schema::{
    Assertion, AudienceRestriction, CipherData, CipherValue, Conditions, EncryptedData,
    EncryptedKey, EncryptionMethod, Issuer, LogoutRequest, LogoutResponse, Mgf, NameId,
    NameIdPolicy, OneTimeUse, Response, Status, StatusCode, StatusMessage,
};
use samael::signature::{DigestMethod, Signature};
use samael::traits::{
    IgnoredElement, ParseError, ToXml, deserialize_xml, deserialize_xml_bounded_strict_root,
};
use samael::{
    AuthnContextComparison, AuthnRequest, AuthnRequestSignExt, AuthnResponseParams,
    EncryptedAssertionExt, IdentityProvider, RequestedAuthnContext, ResponseAttribute,
    SignedDuration, Timestamp,
};

const IDP_RSA_KEY_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test_vectors/idp_private_key.der",
));
const IDP_RSA_CERT_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test_vectors/idp_cert.der",
));
const EC_KEY_PEM: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test_vectors/ec_private.pem",
));
const EC_CERT_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test_vectors/ec_cert.der",
));

const WRAP_NS: &str = "urn:samael:conformance";

fn require_env_dir(var: &str) -> PathBuf {
    let raw = env::var(var).unwrap_or_else(|_| {
        panic!(
            "missing required environment variable `{var}`; set `SAMAEL_*` or run `nix flake check`"
        )
    });
    let path = PathBuf::from(raw);
    assert!(
        path.is_dir(),
        "environment variable `{var}` points to non-directory: {}",
        path.display()
    );
    path
}

fn read_bytes(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
}

fn read_utf8(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
}

fn collect_xml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("failed to read dir {}: {err}", dir.display()));
    for entry in entries {
        let entry = entry.expect("failed to read directory entry");
        let path = entry.path();
        if path.is_dir() {
            collect_xml_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "xml") {
            out.push(path);
        }
    }
}

fn rel_display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn wrap_for_strict_ns(xml: &str) -> String {
    let stripped = xml.strip_prefix('\u{FEFF}').unwrap_or(xml);
    let body = if let Some(after_prefix) = stripped.strip_prefix("<?xml")
        && after_prefix
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_whitespace)
        && let Some(end) = after_prefix.find("?>")
    {
        &after_prefix[end + 2..]
    } else {
        stripped
    };
    format!(r#"<_w xmlns="{WRAP_NS}">{body}</_w>"#)
}

fn check_strict_ns_rejected(xml: &str, label: &str) {
    let wrapped = wrap_for_strict_ns(xml);
    let res = deserialize_xml_bounded_strict_root::<IgnoredElement>(
        &wrapped,
        DEFAULT_MAX_XML_BYTES,
        &["_w"],
        WRAP_NS,
    );
    assert!(
        res.is_err(),
        "expected `deserialize_xml_bounded_strict_root` to reject `{label}`, got Ok"
    );
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert!(
        hex.len().is_multiple_of(2),
        "hex string has odd length {}: {hex:?}",
        hex.len()
    );
    let nibble = |b: u8| -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("invalid hex byte 0x{b:02x}"),
        }
    };
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[hi, lo]| (nibble(hi) << 4) | nibble(lo))
        .collect()
}

fn decode_b64_ws(input: &str) -> Vec<u8> {
    let compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    general_purpose::STANDARD
        .decode(compact)
        .unwrap_or_else(|err| panic!("invalid base64: {err}"))
}

fn has_prolog_doctype(xml: &str) -> bool {
    let bytes = xml.as_bytes();
    let mut i = if bytes.starts_with(b"\xEF\xBB\xBF") {
        3
    } else {
        0
    };
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let rest = &bytes[i..];
        if rest.starts_with(b"<!--") {
            match find_bytes(&rest[4..], b"-->") {
                Some(end) => i += 4 + end + 3,
                None => break,
            }
        } else if rest.starts_with(b"<?") {
            match find_bytes(&rest[2..], b"?>") {
                Some(end) => i += 2 + end + 2,
                None => break,
            }
        } else if rest.starts_with(b"<!DOCTYPE") {
            return true;
        } else {
            // Stop once the root element `<...`, a non-DOCTYPE `<!...` markup
            // declaration, or stray prolog text begins.
            break;
        }
    }
    false
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_xmlconf_entities(xml: &str) -> Vec<String> {
    let bytes = xml.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        if rest.starts_with(b"<!--") {
            match find_bytes(&rest[4..], b"-->") {
                Some(end) => {
                    i += 4 + end + 3;
                    continue;
                }
                None => break,
            }
        }
        if rest.starts_with(b"<!ENTITY") && rest.get(8).is_some_and(u8::is_ascii_whitespace) {
            i += 8;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if bytes[i..].starts_with(b"SYSTEM")
                && bytes.get(i + 6).is_some_and(u8::is_ascii_whitespace)
            {
                i += 6;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if let Some(&quote @ (b'"' | b'\'')) = bytes.get(i) {
                    i += 1;
                    let start = i;
                    while i < bytes.len() && bytes[i] != quote {
                        i += 1;
                    }
                    if i < bytes.len() {
                        out.push(xml[start..i].to_owned());
                        i += 1;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    out
}

#[derive(Default)]
struct XmlConfEntry {
    id: String,
    kind: String,
    uri: String,
    recommendation: String,
    edition: String,
    namespace: String,
}

fn parse_xmlconf_tests(xml: &str) -> Vec<XmlConfEntry> {
    let bytes = xml.as_bytes();
    let mut entries = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        if rest.starts_with(b"<!--") {
            match find_bytes(&rest[4..], b"-->") {
                Some(end) => {
                    i += 4 + end + 3;
                    continue;
                }
                None => break,
            }
        }
        if rest.starts_with(b"<?") {
            match find_bytes(&rest[2..], b"?>") {
                Some(end) => {
                    i += 2 + end + 2;
                    continue;
                }
                None => break,
            }
        }
        if rest.starts_with(b"<TEST") && rest.get(5).is_some_and(u8::is_ascii_whitespace) {
            i += 5;
            let mut entry = XmlConfEntry::default();
            loop {
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i >= bytes.len() || bytes[i] == b'>' {
                    i += usize::from(i < bytes.len());
                    break;
                }
                if bytes[i..].starts_with(b"/>") {
                    i += 2;
                    break;
                }
                let name_start = i;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && bytes[i] != b'='
                    && bytes[i] != b'>'
                {
                    i += 1;
                }
                let name = &xml[name_start..i];
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if bytes.get(i) != Some(&b'=') {
                    i += 1;
                    continue;
                }
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                let Some(&quote @ (b'"' | b'\'')) = bytes.get(i) else {
                    break;
                };
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                let val = xml.get(val_start..i).unwrap_or_default().to_owned();
                if i < bytes.len() {
                    i += 1;
                }
                match name {
                    "ID" => entry.id = val,
                    "TYPE" => entry.kind = val,
                    "URI" => entry.uri = val,
                    "RECOMMENDATION" => entry.recommendation = val,
                    "EDITION" => entry.edition = val,
                    "NAMESPACE" => entry.namespace = val,
                    _ => {}
                }
            }
            if !entry.uri.is_empty() {
                entries.push(entry);
            }
            continue;
        }
        i += 1;
    }
    entries
}

/// W3C `xmlconf` `not-wf` DTD-free XML 1.0 + NS 1.0 cases deliberately accepted by non-strict
/// `deserialize_xml` (which leaves `reject_unbound_prefixes = false`). Each entry here is still
/// strictly asserted to fail under `deserialize_xml_bounded_strict_root`.
const XMLCONF_NOT_WF_ALLOWLIST: &[&str] = &[
    // `eduni/namespaces/1.0/025.xml`: unbound element prefix `<a:foo/>`.
    "rmt-ns10-025",
    // `eduni/namespaces/1.0/026.xml`: unbound attribute prefix `<foo a:attr="1"/>`.
    "rmt-ns10-026",
];

#[test]
#[ignore = "requires external conformance suites (set SAMAEL_* env vars or run nix flake check)"]
fn w3c_xmlconf_conformance() {
    let root = require_env_dir("SAMAEL_XMLCONF");
    let master_xml = read_utf8(&root.join("xmlconf.xml"));
    let sub_catalogs = parse_xmlconf_entities(&master_xml);
    assert!(
        sub_catalogs.len() >= 20,
        "expected >= 20 sub-catalogs in xmlconf.xml, found {}",
        sub_catalogs.len()
    );

    let dummy_cert = Certificate::from_der(IDP_RSA_CERT_DER).expect("valid fixture cert");
    let dummy_ec_key = PrivateKey::from_pem(EC_KEY_PEM).expect("valid fixture EC key");
    let policy = SignaturePolicy::default();

    let mut total_tests = 0usize;
    let mut utf8_tests = 0usize;
    let mut doctype_tests = 0usize;
    let mut doctype_exact_err = 0usize;
    let mut sig_doctype_exact_err = 0usize;
    let mut not_wf_checked = 0usize;
    let mut ns10_not_wf_checked = 0usize;
    let mut wf_dtd_free_checked = 0usize;
    let mut saw_allowlist: BTreeSet<String> = BTreeSet::new();
    let mut unexpected_ok: Vec<String> = Vec::new();
    let mut unexpected_wf_err: Vec<String> = Vec::new();

    for catalog_rel in &sub_catalogs {
        let catalog_path = root.join(catalog_rel);
        // Resolve test URIs against the sub-catalog's own parent directory rather than
        // `xmlconf.xml`'s `xml:base` (which has a known upstream typo `eduni/namespaces/misc/`
        // for `eduni/misc/ht-bh.xml`).
        let base_dir = catalog_path.parent().expect("sub-catalog has parent dir");
        let catalog_xml = read_utf8(&catalog_path);
        let is_xml11_catalog = catalog_rel.contains("1.1");
        let is_ns10_catalog = catalog_rel.contains("namespaces/1.0/")
            || catalog_rel.contains("namespaces/errata-1e/");

        for entry in parse_xmlconf_tests(&catalog_xml) {
            total_tests += 1;
            let file_path = base_dir.join(&entry.uri);
            assert!(
                file_path.is_file(),
                "missing xmlconf test file for `{}`: {}",
                entry.id,
                file_path.display()
            );
            let rel = rel_display(&root, &file_path);
            let raw = read_bytes(&file_path);
            let Ok(xml) = std::str::from_utf8(&raw) else {
                continue;
            };
            utf8_tests += 1;

            let de_res = deserialize_xml::<IgnoredElement>(xml);
            let sig_res =
                verify_and_extract_signed(xml, std::slice::from_ref(&dummy_cert), &policy);
            let self_sig_res = verify_and_extract_self_signed(xml, 8, &policy);
            assert!(
                sig_res.is_err(),
                "unexpected signature verification success on xmlconf `{rel}`"
            );
            assert!(
                self_sig_res.is_err(),
                "unexpected self-signed verification success on xmlconf `{rel}`"
            );

            let has_doctype = has_prolog_doctype(xml);
            if has_doctype {
                doctype_tests += 1;
                if matches!(de_res, Err(ParseError::DtdNotAllowed)) {
                    doctype_exact_err += 1;
                }
                if matches!(sig_res, Err(CryptoError::DtdNotAllowed)) {
                    sig_doctype_exact_err += 1;
                }
                assert!(
                    de_res.is_err(),
                    "expected DTD-containing xmlconf `{rel}` (`{}`) to be rejected",
                    entry.id
                );
                assert!(
                    !matches!(sig_res, Err(CryptoError::MissingSignature)),
                    "expected DTD-containing xmlconf `{rel}` (`{}`) to fail as malformed/DTD in `verify_and_extract_signed`, not MissingSignature",
                    entry.id
                );
                assert!(
                    !matches!(self_sig_res, Err(CryptoError::MissingSignature)),
                    "expected DTD-containing xmlconf `{rel}` (`{}`) to fail as malformed/DTD in `verify_and_extract_self_signed`, not MissingSignature",
                    entry.id
                );
                continue;
            }

            // `sign_xml` unconditionally runs `parse_xml` (`BUILD_DOM = true`), so comparing
            // `MissingSignature` vs malformed against `sig_res` keeps `BUILD_DOM` paths aligned.
            let sign_res = sign_xml(xml, &dummy_ec_key, &policy);
            assert!(
                sign_res.is_err(),
                "unexpected sign_xml success on xmlconf `{rel}` (`{}`)",
                entry.id
            );
            assert_eq!(
                matches!(sign_res, Err(CryptoError::MissingSignature)),
                matches!(sig_res, Err(CryptoError::MissingSignature)),
                "sign_xml vs verify_and_extract_signed mismatch on `{}` ({rel}): sign={sign_res:?}, sig={sig_res:?}",
                entry.id
            );

            if !entry.edition.is_empty() && !entry.edition.split_whitespace().any(|ed| ed == "5") {
                continue;
            }
            let is_xml11 =
                is_xml11_catalog || matches!(entry.recommendation.as_str(), "XML1.1" | "NS1.1");
            if is_xml11 {
                assert!(
                    de_res.is_err(),
                    "expected XML/NS 1.1 DTD-free `{}` ({rel}) to be rejected by `deserialize_xml`",
                    entry.id
                );
                assert!(
                    !matches!(sig_res, Err(CryptoError::MissingSignature)),
                    "expected XML/NS 1.1 DTD-free `{}` ({rel}) to be rejected as malformed by `dom.rs`, not MissingSignature",
                    entry.id
                );
                continue;
            }
            if entry.namespace == "no" {
                assert!(
                    !matches!(sig_res, Err(CryptoError::MissingSignature)),
                    "expected NAMESPACE=no DTD-free `{}` ({rel}) to be rejected as malformed by `dom.rs`, not MissingSignature",
                    entry.id
                );
                check_strict_ns_rejected(xml, &entry.id);
                continue;
            }

            match entry.kind.as_str() {
                "not-wf" => {
                    not_wf_checked += 1;
                    if is_ns10_catalog || entry.recommendation == "NS1.0" {
                        ns10_not_wf_checked += 1;
                    }
                    assert!(
                        !matches!(sig_res, Err(CryptoError::MissingSignature)),
                        "expected `dom.rs` to reject not-wf `{}` ({rel}) as malformed, not MissingSignature",
                        entry.id
                    );
                    if de_res.is_ok() {
                        if XMLCONF_NOT_WF_ALLOWLIST.contains(&entry.id.as_str()) {
                            saw_allowlist.insert(entry.id.clone());
                            check_strict_ns_rejected(xml, &entry.id);
                        } else {
                            unexpected_ok.push(format!("{} ({rel})", entry.id));
                        }
                    }
                }
                // In W3C XML 1.0, `TYPE="valid"` mandates a `<!DOCTYPE>`, so DTD-free well-formed
                // documents are tagged `TYPE="invalid"`.
                "valid" | "invalid" => {
                    wf_dtd_free_checked += 1;
                    if let Err(err) = de_res {
                        unexpected_wf_err.push(format!("{} ({rel}): {err}", entry.id));
                    }
                    assert!(
                        matches!(sig_res, Err(CryptoError::MissingSignature)),
                        "expected MissingSignature for unsigned well-formed `{}` ({rel}), got {sig_res:?}",
                        entry.id
                    );
                    assert!(
                        matches!(self_sig_res, Err(CryptoError::MissingSignature)),
                        "expected self-signed MissingSignature for unsigned well-formed `{}` ({rel}), got {self_sig_res:?}",
                        entry.id
                    );
                }
                "error" => {
                    assert_eq!(
                        de_res.is_ok(),
                        matches!(sig_res, Err(CryptoError::MissingSignature)),
                        "xml_de vs dom.rs disagreement on TYPE=error `{}` ({rel}): de={de_res:?}, sig={sig_res:?}",
                        entry.id
                    );
                }
                _ => {}
            }
        }
    }

    // Also sweep every UTF-8 `.xml` file on disk (including catalogs and `files/`) for zero panics.
    let mut all_xml = Vec::new();
    collect_xml_files(&root, &mut all_xml);
    all_xml.sort();
    let mut disk_utf8 = 0usize;
    for path in &all_xml {
        let raw = read_bytes(path);
        if let Ok(xml) = std::str::from_utf8(&raw) {
            disk_utf8 += 1;
            let _ = deserialize_xml::<IgnoredElement>(xml);
            assert!(
                verify_and_extract_signed(xml, std::slice::from_ref(&dummy_cert), &policy).is_err(),
                "unexpected signature verification success on disk xmlconf `{}`",
                rel_display(&root, path)
            );
        }
    }

    assert!(
        total_tests >= 2400,
        "expected >= 2400 xmlconf TEST entries, found {total_tests}"
    );
    assert!(
        utf8_tests >= 2200,
        "expected >= 2200 UTF-8 xmlconf tests, found {utf8_tests}"
    );
    assert!(
        disk_utf8 >= 2200,
        "expected >= 2200 UTF-8 .xml files on disk, found {disk_utf8}"
    );
    assert!(
        doctype_tests >= 1900,
        "expected >= 1900 DTD xmlconf tests, found {doctype_tests}"
    );
    assert!(
        doctype_exact_err >= 1000,
        "expected >= 1000 exact DtdNotAllowed errors, found {doctype_exact_err}"
    );
    assert!(
        sig_doctype_exact_err >= 1000,
        "expected >= 1000 exact CryptoError::DtdNotAllowed errors, found {sig_doctype_exact_err}"
    );
    assert_eq!(
        saw_allowlist.len(),
        XMLCONF_NOT_WF_ALLOWLIST.len(),
        "stale entries in XMLCONF_NOT_WF_ALLOWLIST: saw {saw_allowlist:?}"
    );
    assert!(
        not_wf_checked >= 190,
        "expected >= 190 DTD-free XML 1.0 not-wf tests, found {not_wf_checked}"
    );
    assert!(
        ns10_not_wf_checked >= 14,
        "expected >= 14 DTD-free NS 1.0 not-wf tests, found {ns10_not_wf_checked}"
    );
    assert!(
        wf_dtd_free_checked >= 60,
        "expected >= 60 DTD-free well-formed XML 1.0 tests, found {wf_dtd_free_checked}"
    );
    assert!(
        unexpected_ok.is_empty(),
        "xmlconf `not-wf` cases unexpectedly accepted by `deserialize_xml` ({}):\n{}",
        unexpected_ok.len(),
        unexpected_ok.join("\n")
    );
    assert!(
        unexpected_wf_err.is_empty(),
        "xmlconf DTD-free well-formed cases unexpectedly rejected by `deserialize_xml` ({}):\n{}",
        unexpected_wf_err.len(),
        unexpected_wf_err.join("\n")
    );
}

fn extract_go_xml_literals(src: &str, out: &mut BTreeSet<String>) {
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        if rest.starts_with(b"//") {
            match bytes[i + 2..].iter().position(|&b| b == b'\n') {
                Some(nl) => i += 2 + nl + 1,
                None => break,
            }
        } else if rest.starts_with(b"/*") {
            match find_bytes(&rest[2..], b"*/") {
                Some(end) => i += 2 + end + 2,
                None => break,
            }
        } else if bytes[i] == b'`' {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i] != b'`' {
                i += 1;
            }
            if i < bytes.len() {
                // Go spec discards carriage returns inside raw string literals.
                let val = src[start..i].replace('\r', "");
                if val.contains('<') || val.starts_with('&') {
                    out.insert(val);
                }
                i += 1;
            }
        } else if bytes[i] == b'"' {
            i += 1;
            let mut val = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' {
                    i += 1;
                    let Some(ch) = src[i..].chars().next() else {
                        break;
                    };
                    i += ch.len_utf8();
                    match ch {
                        'r' => val.push('\r'),
                        'n' => val.push('\n'),
                        't' => val.push('\t'),
                        '"' => val.push('"'),
                        '\\' => val.push('\\'),
                        other => {
                            val.push('\\');
                            val.push(other);
                        }
                    }
                } else {
                    let Some(ch) = src[i..].chars().next() else {
                        break;
                    };
                    i += ch.len_utf8();
                    val.push(ch);
                }
            }
            if i < bytes.len() {
                i += 1;
            }
            if val.contains('<') || val.starts_with('&') {
                out.insert(val);
            }
        } else if bytes[i] == b'\'' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'\'' {
                if bytes[i] == b'\\' {
                    i += 1;
                }
                let Some(ch) = src[i..].chars().next() else {
                    break;
                };
                i += ch.len_utf8();
            }
            if i < bytes.len() {
                i += 1;
            }
        } else {
            let Some(ch) = src[i..].chars().next() else {
                break;
            };
            i += ch.len_utf8();
        }
    }
}

#[test]
#[ignore = "requires external conformance suites (set SAMAEL_* env vars or run nix flake check)"]
fn mattermost_xml_roundtrip_validator() {
    let root = require_env_dir("SAMAEL_XML_ROUNDTRIP_VALIDATOR");
    let files = [
        "reader_test.go",
        "validator_test.go",
        "validator_go116_test.go",
        "validator_go117_test.go",
        "validator_go120_test.go",
    ];
    let mut extracted = BTreeSet::new();
    for name in files {
        let src = read_utf8(&root.join(name));
        extract_go_xml_literals(&src, &mut extracted);
    }
    assert!(
        extracted.len() >= 30,
        "expected >= 30 XML literals extracted from xml-roundtrip-validator, found {}",
        extracted.len()
    );

    const UNBOUND_PREFIX_PAYLOADS: &[&str] = &[
        r#"<x:Root></x:Root>"#,
        r#"<x:Root xmlns="http://example.com/"></x:Root>"#,
        r#"<Root xmlns="http://example.com/1" x:attr="y"/>"#,
        r#"<x:Root xmlns="http://example.com/1" x:attr="y" x:attr2="z"/>"#,
    ];

    let dummy_cert = Certificate::from_der(IDP_RSA_CERT_DER).expect("valid fixture cert");
    let dummy_ec_key = PrivateKey::from_pem(EC_KEY_PEM).expect("valid fixture EC key");
    let policy = SignaturePolicy::default();

    let mut parsed_benchmark_response = false;
    for payload in &extracted {
        let de_res = deserialize_xml::<IgnoredElement>(payload);
        let sig_res =
            verify_and_extract_signed(payload, std::slice::from_ref(&dummy_cert), &policy);
        let self_sig_res = verify_and_extract_self_signed(payload, 8, &policy);
        let sign_res = sign_xml(payload, &dummy_ec_key, &policy);
        assert!(
            sig_res.is_err(),
            "unexpected signature verification on extracted payload: {payload:?}"
        );
        assert!(
            self_sig_res.is_err(),
            "unexpected self-signed verification on extracted payload: {payload:?}"
        );
        assert!(
            sign_res.is_err(),
            "unexpected sign_xml success on extracted payload: {payload:?}"
        );
        assert_eq!(
            matches!(sign_res, Err(CryptoError::MissingSignature)),
            matches!(sig_res, Err(CryptoError::MissingSignature)),
            "sign_xml vs verify_and_extract_signed mismatch on {payload:?}: sign={sign_res:?}, sig={sig_res:?}"
        );
        if payload.starts_with("<samlp:Response ") {
            // `BenchmarkSAMLResponse` embeds a real RSA-SHA1 `<dsig:Signature>`, so under the
            // default policy it fails signature validation rather than returning MissingSignature.
            assert!(
                !matches!(sig_res, Err(CryptoError::MissingSignature)),
                "BenchmarkSAMLResponse unexpectedly returned MissingSignature: {sig_res:?}"
            );
            assert!(
                de_res.is_ok(),
                "BenchmarkSAMLResponse failed deserialize_xml: {de_res:?}"
            );
            let parsed = payload
                .parse::<Response>()
                .expect("BenchmarkSAMLResponse should parse as Response");
            assert_eq!(parsed.version, "2.0");
            parsed_benchmark_response = true;
        } else if !UNBOUND_PREFIX_PAYLOADS.contains(&payload.as_str()) {
            assert_eq!(
                de_res.is_ok(),
                matches!(sig_res, Err(CryptoError::MissingSignature)),
                "xml_de vs dom.rs disagreement on {payload:?}: de={de_res:?}, sig={sig_res:?}"
            );
        }
    }
    assert!(
        parsed_benchmark_response,
        "did not extract BenchmarkSAMLResponse from validator_test.go"
    );

    const MUST_REJECT: &[&str] = &[
        r#"<x::Root/>"#,
        r#"<Root><x::Element></::Element></Root>"#,
        r#"<Root><Element ::attr="foo"></Element></Root>"#,
        r#"<Root></x::Element></Root>"#,
        r#"<x:>"#,
        r#"</x:>"#,
        r#"<Root :="value"/>"#,
        r#"<Root x:="value"/>"#,
        r#"<Root xmlns="x" xmlns:="y"></Root>"#,
        r#"<Root><! <<!-- -->!-- x --> y></Root>"#,
        "<Root>\n\t\t\t<! <<!-- -->!-->\"--> \" >\n\t\t\t<! \">\" <X/>>\n\t\t</Root>",
        "<Root>\r\n    <! <<!-- -->!-- x --> y>\r\n    <Element ::attr=\"foo\"></x::Element>\r\n</Root>",
        "<Root>\r\n    <! <<!-- -->!-- x --> y>\r\n    <Element :attr=\"foo\"></x:Element>\r\n</Root>",
        r#"<! ">" <X/>>"#,
        r#"<!name <!-- comment --><nesting <more nesting>>>"#,
        r#"<! x<!-- -->y>"#,
        r#"<Root xmlns="http://example.com/1" xmlns="http://example.com/2"></Root>"#,
        r#"<?xml version="1.0" encoding="EUC-JP"?><Root></Root>"#,
        r#"&reference;"#,
        r#"<Root><!--"#,
        r#"<Root>]]></Root>"#,
        r#"<Root ::attr="x">]]><x::Element/></Root>"#,
        r#"<!token>"#,
        r#"</token>"#,
        r#"<token>"#,
        r#"<?token?>"#,
    ];
    for &attack in MUST_REJECT {
        assert!(
            extracted.contains(attack),
            "expected attack payload missing from extracted Go literals: {attack:?}"
        );
        assert!(
            deserialize_xml::<IgnoredElement>(attack).is_err(),
            "expected `deserialize_xml` to reject attack payload: {attack:?}"
        );
        assert!(
            !matches!(
                verify_and_extract_signed(attack, std::slice::from_ref(&dummy_cert), &policy),
                Err(CryptoError::MissingSignature)
            ),
            "expected `dom.rs` to reject attack payload as malformed, not MissingSignature: {attack:?}"
        );
    }

    const DOCTYPE_PAYLOAD: &str = r#"<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">"#;
    assert!(extracted.contains(DOCTYPE_PAYLOAD));
    assert!(matches!(
        deserialize_xml::<IgnoredElement>(DOCTYPE_PAYLOAD),
        Err(ParseError::DtdNotAllowed)
    ));
    assert!(matches!(
        verify_and_extract_signed(DOCTYPE_PAYLOAD, std::slice::from_ref(&dummy_cert), &policy),
        Err(CryptoError::DtdNotAllowed)
    ));

    // Unbound-prefix inputs accepted by Go's `encoding/xml` must fail under strict namespace mode.
    for unbound in UNBOUND_PREFIX_PAYLOADS {
        assert!(extracted.contains(*unbound));
        check_strict_ns_rejected(unbound, unbound);
        assert!(
            !matches!(
                verify_and_extract_signed(unbound, std::slice::from_ref(&dummy_cert), &policy),
                Err(CryptoError::MissingSignature)
            ),
            "expected `dom.rs` to reject unbound-prefix payload as malformed, not MissingSignature: {unbound:?}"
        );
    }
}

fn permissive_xmlsec_policy() -> SignaturePolicy {
    SignaturePolicy::default()
        .allow_canonicalization_algorithm(C14nAlgorithm::Inclusive)
        .allow_canonicalization_algorithm(C14nAlgorithm::InclusiveWithComments)
        .allow_signature_algorithm(SignatureAlgorithm::RsaSha1)
        .allow_signature_algorithm(SignatureAlgorithm::RsaSha224)
        .allow_digest_algorithm(DigestAlgorithm::Sha1)
        .allow_digest_algorithm(DigestAlgorithm::Sha224)
        .with_min_rsa_bits(1024)
}

#[test]
#[ignore = "requires external conformance suites (set SAMAEL_* env vars or run nix flake check)"]
fn xmlsec_xmldsig_sweep_and_positive_vectors() {
    let root = require_env_dir("SAMAEL_XMLSEC_TESTS").join("tests");
    let keys = root.join("keys");

    let rsa_2048_cert =
        Certificate::from_der(read_bytes(&keys.join("rsa/rsa-2048-cert.der"))).expect("rsa-2048");
    let rsa_4096_cert =
        Certificate::from_der(read_bytes(&keys.join("rsa/rsa-4096-cert.der"))).expect("rsa-4096");
    let ec_p256_cert = Certificate::from_der(read_bytes(&keys.join("ec/ec-prime256v1-cert.der")))
        .expect("ec-p256");
    let ec_p384_cert = Certificate::from_der(read_bytes(&keys.join("ec/ec-prime384v1-cert.der")))
        .expect("ec-p384");
    let ec_p521_cert = Certificate::from_der(read_bytes(&keys.join("ec/ec-prime521v1-cert.der")))
        .expect("ec-p521");
    let non_ca_cert =
        Certificate::from_pem(&read_bytes(&keys.join("non-ca-issued-cert.pem"))).expect("non-ca");
    let dummy_cert = Certificate::from_der(IDP_RSA_CERT_DER).expect("dummy cert");

    let key_pool = [
        rsa_2048_cert.clone(),
        rsa_4096_cert,
        ec_p256_cert.clone(),
        ec_p384_cert,
        ec_p521_cert,
        non_ca_cert.clone(),
        dummy_cert,
    ];

    let default_policy = SignaturePolicy::default();
    let incl_policy = default_policy
        .clone()
        .allow_canonicalization_algorithm(C14nAlgorithm::Inclusive);
    let permissive = permissive_xmlsec_policy();

    const EXPECTED_SIGNED_OK: &[&str] = &[
        "aleksey-xmldsig-01/enveloped-x509-non-ca-issuer.xml",
        "merlin-xmldsig-twenty-three.modern/signature-enveloped-ecdsa.xml",
        "phaos-xmldsig-three.modern/signature-ecdsa-enveloped.xml",
        "phaos-xmldsig-three.modern/signature-rsa-enveloped.xml",
        // Despite the legacy filename, xmlsec's `.modern` generator converted this to a valid
        // enveloped RSA-SHA256 `URI=""` signature whose `<RetrievalMethod>` points to the wrong
        // key; `samael` ignores `<RetrievalMethod>` and verifies against the caller's cert pool.
        "phaos-xmldsig-three.modern/signature-rsa-detached-xslt-transform-bad-retrieval-method.xml",
    ];
    const EXPECTED_SELF_SIGNED_OK: &[&str] = &[
        "aleksey-xmldsig-01/enveloped-x509-non-ca-issuer.xml",
        "phaos-xmldsig-three.modern/signature-ecdsa-enveloped.xml",
        "phaos-xmldsig-three.modern/signature-rsa-enveloped.xml",
        "phaos-xmldsig-three/signature-rsa-enveloped.xml",
    ];

    const SWEEP_DIRS: &[&str] = &[
        "merlin-exc-c14n-one",
        "merlin-exc-c14n-one.modern",
        "merlin-c14n-three",
        "merlin-c14n-three.modern",
        "merlin-xpath-filter2-three",
        "merlin-xpath-filter2-three.modern",
        "merlin-xmldsig-twenty-three",
        "merlin-xmldsig-twenty-three.modern",
        "aleksey-xmldsig-01",
        "merlin-xmlenc-five",
        "merlin-xmlenc-five.modern",
        "aleksey-xmlenc-01",
        "nist-aesgcm",
        "phaos-xmldsig-three",
        "phaos-xmldsig-three.modern",
        "phaos-xmlenc-three-01",
        "phaos-xmlenc-three-01.modern",
        "xmldsig11-interop-2012",
        "xmldsig11-interop-2012.modern",
        "xmlenc11-interop-2012",
        "xmlenc11-interop-2012.modern",
        "xmldsig2ed-tests",
        "xmldsig2ed-tests.modern",
    ];

    let mut files = Vec::new();
    for dir in SWEEP_DIRS {
        collect_xml_files(&root.join(dir), &mut files);
    }
    files.sort();
    assert!(
        files.len() >= 650,
        "expected >= 650 XML files across xmlsec sweep dirs, found {}",
        files.len()
    );

    let mut saw_signed_ok = BTreeSet::new();
    let mut saw_self_signed_ok = BTreeSet::new();
    for path in &files {
        let raw = read_bytes(path);
        let Ok(xml) = std::str::from_utf8(&raw) else {
            continue;
        };
        let rel = rel_display(&root, path);
        let _ = deserialize_xml::<IgnoredElement>(xml);
        if verify_and_extract_signed(xml, &key_pool, &permissive).is_ok() {
            assert!(
                EXPECTED_SIGNED_OK.contains(&rel.as_str()),
                "unexpected xmlsec `verify_and_extract_signed` success: {rel}"
            );
            saw_signed_ok.insert(rel.clone());
        }
        if verify_and_extract_self_signed(xml, 8, &permissive).is_ok() {
            assert!(
                EXPECTED_SELF_SIGNED_OK.contains(&rel.as_str()),
                "unexpected xmlsec `verify_and_extract_self_signed` success: {rel}"
            );
            saw_self_signed_ok.insert(rel);
        }
    }
    assert_eq!(saw_signed_ok.len(), EXPECTED_SIGNED_OK.len());
    assert_eq!(saw_self_signed_ok.len(), EXPECTED_SELF_SIGNED_OK.len());

    // Positive 1: RSA-SHA256 (2048-bit), inclusive C14N method, URI="", embedded cert chain.
    let non_ca_xml = read_utf8(&root.join("aleksey-xmldsig-01/enveloped-x509-non-ca-issuer.xml"));
    assert!(matches!(
        verify_and_extract_signed(
            &non_ca_xml,
            std::slice::from_ref(&non_ca_cert),
            &default_policy
        ),
        Err(CryptoError::TransformNotAllowed { .. })
    ));
    let verified = verify_and_extract_signed(
        &non_ca_xml,
        std::slice::from_ref(&non_ca_cert),
        &incl_policy,
    )
    .expect("enveloped-x509-non-ca-issuer should verify");
    assert!(verified.root_was_signed());
    assert_eq!(verified.root_local_name(), "Envelope");
    let (_, embedded) = verify_and_extract_self_signed(&non_ca_xml, 4, &incl_policy)
        .expect("self-signed enveloped-x509-non-ca-issuer should verify");
    assert_eq!(embedded.as_der(), non_ca_cert.as_der());
    let tampered = non_ca_xml.replace("Hello, World!", "Hello, Tampr!");
    assert!(matches!(
        verify_and_extract_signed(&tampered, std::slice::from_ref(&non_ca_cert), &incl_policy),
        Err(CryptoError::InvalidSignature)
    ));

    // Positive 2: ECDSA-SHA256 (P-256), URI="", verified via cert and raw SPKI `PublicKey`.
    let merlin_ec_xml =
        read_utf8(&root.join("merlin-xmldsig-twenty-three.modern/signature-enveloped-ecdsa.xml"));
    let ec_p256_pub =
        PublicKey::from_spki_der(&read_bytes(&keys.join("ec/ec-prime256v1-pubkey.der")))
            .expect("ec-p256 pubkey");
    assert!(
        verify_and_extract_signed(
            &merlin_ec_xml,
            std::slice::from_ref(&ec_p256_cert),
            &incl_policy
        )
        .expect("merlin modern ECDSA should verify with cert")
        .root_was_signed()
    );
    assert!(
        verify_and_extract_signed_with_keys(
            &merlin_ec_xml,
            std::slice::from_ref(&ec_p256_pub),
            &incl_policy,
        )
        .expect("merlin modern ECDSA should verify with PublicKey")
        .root_was_signed()
    );
    assert!(matches!(
        verify_and_extract_self_signed(&merlin_ec_xml, 4, &incl_policy),
        Err(CryptoError::EmptyCertificates)
    ));

    // Positive 3: Legacy Phaos RSA-SHA1 (1024-bit) — rejected by default policy, accepted with
    // explicit opt-in, and strips same-document comment from extracted canonical XML.
    let phaos_legacy = read_utf8(&root.join("phaos-xmldsig-three/signature-rsa-enveloped.xml"));
    assert!(verify_and_extract_self_signed(&phaos_legacy, 4, &default_policy).is_err());
    let (phaos_verified, _) = verify_and_extract_self_signed(&phaos_legacy, 4, &permissive)
        .expect("phaos legacy RSA-SHA1 should verify under permissive policy");
    assert!(phaos_verified.root_was_signed());
    assert!(!phaos_verified.xml().contains("Here's a comment"));

    // Positive 4 & 5: Modern Phaos RSA-SHA256 & ECDSA-SHA256 with 3-cert embedded chain.
    let phaos_rsa = read_utf8(&root.join("phaos-xmldsig-three.modern/signature-rsa-enveloped.xml"));
    assert!(
        verify_and_extract_signed(
            &phaos_rsa,
            std::slice::from_ref(&rsa_2048_cert),
            &incl_policy
        )
        .expect("phaos modern RSA should verify")
        .root_was_signed()
    );
    let phaos_ec =
        read_utf8(&root.join("phaos-xmldsig-three.modern/signature-ecdsa-enveloped.xml"));
    assert!(
        verify_and_extract_signed(&phaos_ec, std::slice::from_ref(&ec_p256_cert), &incl_policy)
            .expect("phaos modern ECDSA should verify")
            .root_was_signed()
    );

    // Targeted negative vectors (bad digest, truncated P-521 Java bug, XPath, DSA, HMAC, XSLT).
    let bad_digest_modern = read_utf8(
        &root.join("phaos-xmldsig-three.modern/signature-rsa-enveloped-bad-digest-val.xml"),
    );
    assert!(matches!(
        verify_and_extract_signed(
            &bad_digest_modern,
            std::slice::from_ref(&rsa_2048_cert),
            &permissive,
        ),
        Err(CryptoError::InvalidSignature)
    ));
    let bad_digest_legacy =
        read_utf8(&root.join("phaos-xmldsig-three/signature-rsa-enveloped-bad-digest-val.xml"));
    assert!(matches!(
        verify_and_extract_self_signed(&bad_digest_legacy, 4, &permissive),
        Err(CryptoError::InvalidSignature)
    ));
    // 130-byte P-521 signature missing leading zero bytes (RFC 9231 mandates 132 bytes).
    let java_ecdsa_bug = read_utf8(&root.join("aleksey-xmldsig-01/enveloped-ecdsa-java-bug.xml"));
    assert!(matches!(
        verify_and_extract_self_signed(&java_ecdsa_bug, 4, &permissive),
        Err(CryptoError::InvalidSignature)
    ));
    let xpath_asn1 =
        read_utf8(&root.join("aleksey-xmldsig-01/enveloped-sha256-ecdsa-sha256-with-asn1.xml"));
    assert!(matches!(
        verify_and_extract_signed(
            &xpath_asn1,
            std::slice::from_ref(&ec_p256_cert),
            &permissive
        ),
        Err(CryptoError::TransformNotAllowed { .. })
    ));
    let dsa_xml = read_utf8(&root.join("merlin-xmldsig-twenty-three/signature-enveloped-dsa.xml"));
    assert!(matches!(
        verify_and_extract_signed(&dsa_xml, std::slice::from_ref(&rsa_2048_cert), &permissive),
        Err(CryptoError::SignatureAlgorithmNotAllowed { .. })
    ));
    let hmac_xml =
        read_utf8(&root.join("merlin-xmldsig-twenty-three/signature-enveloping-hmac-sha1.xml"));
    assert!(
        verify_and_extract_signed(&hmac_xml, std::slice::from_ref(&rsa_2048_cert), &permissive)
            .is_err()
    );
    let xslt_xml = read_utf8(&root.join(
        "phaos-xmldsig-three/signature-rsa-detached-xslt-transform-bad-retrieval-method.xml",
    ));
    assert!(
        verify_and_extract_signed(&xslt_xml, std::slice::from_ref(&rsa_2048_cert), &permissive)
            .is_err()
    );
}

fn extract_encrypted_data_slice(xml: &str) -> Option<&str> {
    for (open, close) in [
        ("<xenc:EncryptedData", "</xenc:EncryptedData>"),
        ("<EncryptedData", "</EncryptedData>"),
    ] {
        if let Some(start) = xml.find(open)
            && let Some(rel_end) = xml[start..].find(close)
        {
            return Some(&xml[start..start + rel_end + close.len()]);
        }
    }
    None
}

fn extract_tag_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let start = xml.find(&open)?;
    let content_start = start + xml[start..].find('>')? + 1;
    let rel_end = xml[content_start..].find(&close)?;
    Some(xml[content_start..content_start + rel_end].trim())
}

fn decrypt_encrypted_data_xml(
    ed_xml: &str,
    key: &PrivateKey,
    allow_rsa_1_5: bool,
) -> Result<Vec<u8>, CryptoError> {
    let ed: EncryptedData = deserialize_xml(ed_xml)
        .unwrap_or_else(|err| panic!("failed to parse EncryptedData: {err}"));
    let (value_cv, value_uri) = ed.value_info().expect("EncryptedData value_info");
    let value_alg = ContentEncryptionAlgorithm::from_uri(value_uri).ok_or_else(|| {
        CryptoError::EncryptedAssertionValueMethodUnsupported {
            method: value_uri.to_owned(),
        }
    })?;
    let ek = ed
        .key_info
        .as_ref()
        .and_then(|ki| ki.encrypted_key.first())
        .expect("EncryptedData inline EncryptedKey");
    let em = ek
        .encryption_method
        .as_ref()
        .expect("EncryptedKey EncryptionMethod");
    let method = em.algorithm.as_deref().expect("EncryptedKey Algorithm");
    let key_cv = ek
        .cipher_data
        .as_ref()
        .and_then(|cd| cd.cipher_value.as_ref())
        .expect("EncryptedKey CipherValue");
    let params = KeyTransportParams::new(method)
        .with_digest_method(em.digest_method.as_ref().map(|dm| dm.algorithm.uri()))
        .with_mgf(em.mgf.as_ref().map(|m| m.algorithm.as_str()))
        .with_oaep_params(em.oaep_params.as_deref())
        .with_allow_rsa_1_5(allow_rsa_1_5);
    let cek = decrypt_assertion_key_info(&key_cv.value, &params, key)?;
    let encoded = decode_encrypted_value(&value_cv.value)?;
    let pt = decrypt_assertion_value_bytes(&encoded, value_alg, cek.as_slice())?;
    Ok(pt.as_slice().to_vec())
}

fn parse_nist_aesgcm_keys(keys_xml: &str) -> HashMap<String, Vec<u8>> {
    let mut map = HashMap::new();
    let mut rest = keys_xml;
    while let Some(start) = rest.find("<KeyInfo") {
        let Some(rel_end) = rest[start..].find("</KeyInfo>") else {
            break;
        };
        let block = &rest[start..start + rel_end];
        if let Some(name) = extract_tag_text(block, "KeyName")
            && let Some(key_b64) = extract_tag_text(block, "AESKeyValue")
        {
            map.insert(name.to_owned(), decode_b64_ws(key_b64));
        }
        rest = &rest[start + rel_end + "</KeyInfo>".len()..];
    }
    map
}

#[test]
#[ignore = "requires external conformance suites (set SAMAEL_* env vars or run nix flake check)"]
fn xmlsec_xmlenc_and_nist_aesgcm_vectors() {
    let root = require_env_dir("SAMAEL_XMLSEC_TESTS").join("tests");

    // No-panic `EncryptedData` parse sweep across XML-Enc vector directories.
    let mut enc_files = Vec::new();
    for dir in [
        "merlin-xmlenc-five",
        "merlin-xmlenc-five.modern",
        "aleksey-xmlenc-01",
        "phaos-xmlenc-three-01",
        "phaos-xmlenc-three-01.modern",
        "xmlenc11-interop-2012",
        "xmlenc11-interop-2012.modern",
    ] {
        collect_xml_files(&root.join(dir), &mut enc_files);
    }
    enc_files.sort();
    let mut parsed_ed_count = 0usize;
    for path in &enc_files {
        let raw = read_bytes(path);
        let Ok(xml) = std::str::from_utf8(&raw) else {
            continue;
        };
        if let Some(slice) = extract_encrypted_data_slice(xml) {
            parsed_ed_count += 1;
            let _ = deserialize_xml::<EncryptedData>(slice);
        }
    }
    assert!(
        parsed_ed_count >= 100,
        "expected >= 100 EncryptedData elements scanned, found {parsed_ed_count}"
    );

    // W3C XML-Enc 1.1 interop: RSA-OAEP + AES-128/192/256-GCM.
    let enc11 = root.join("xmlenc11-interop-2012");
    let rsa_2048 =
        PrivateKey::from_rsa_pkcs1_der(&read_bytes(&enc11.join("RSA-2048_SHA256WithRSA.der")))
            .expect("xmlenc11 RSA-2048 key");
    let rsa_3072 =
        PrivateKey::from_rsa_pkcs1_der(&read_bytes(&enc11.join("RSA-3072_SHA256WithRSA.der")))
            .expect("xmlenc11 RSA-3072 key");
    let rsa_4096 =
        PrivateKey::from_rsa_pkcs1_der(&read_bytes(&enc11.join("RSA-4096_SHA256WithRSA.der")))
            .expect("xmlenc11 RSA-4096 key");

    for (file, key) in [
        (
            "cipherText__RSA-2048__aes128-gcm__rsa-oaep-mgf1p.xml",
            &rsa_2048,
        ),
        (
            "cipherText__RSA-3072__aes192-gcm__rsa-oaep-mgf1p__Sha256.xml",
            &rsa_3072,
        ),
        (
            "cipherText__RSA-3072__aes256-gcm__rsa-oaep__Sha384-MGF_Sha1.xml",
            &rsa_3072,
        ),
    ] {
        let xml = read_utf8(&enc11.join(file));
        let pt = decrypt_encrypted_data_xml(&xml, key, false)
            .unwrap_or_else(|err| panic!("failed to decrypt xmlenc11 `{file}`: {err}"));
        let pt_str = std::str::from_utf8(&pt)
            .unwrap_or_else(|err| panic!("xmlenc11 `{file}` plaintext not UTF-8: {err}"));
        assert!(pt_str.contains("<PurchaseOrder"), "{file}: {pt_str}");
        assert!(pt_str.contains("1234 567890 12345"), "{file}: {pt_str}");
        assert!(
            deserialize_xml::<IgnoredElement>(pt_str).is_ok(),
            "xmlenc11 `{file}` plaintext was not well-formed XML"
        );
    }

    // Non-empty `<xenc:OAEPparams>` is intentionally rejected by `samael`.
    let psource_xml = read_utf8(
        &enc11.join("cipherText__RSA-4096__aes256-gcm__rsa-oaep__Sha512-MGF_Sha1_PSource.xml"),
    );
    assert!(matches!(
        decrypt_encrypted_data_xml(&psource_xml, &rsa_4096, false),
        Err(CryptoError::DecryptionFailed)
    ));

    // W3C XML-Enc 1.1 standalone AES-128-GCM example.
    let gcm_ex_xml = read_utf8(&enc11.join("xenc11-example-AES128-GCM.xml"));
    let gcm_ex_ed: EncryptedData =
        deserialize_xml(&gcm_ex_xml).expect("parse xenc11-example-AES128-GCM");
    let (gcm_ex_cv, _) = gcm_ex_ed.value_info().expect("gcm example value_info");
    let gcm_ex_key = read_bytes(&enc11.join("xenc11-example-AES128-GCM.key"));
    let gcm_ex_expected = read_bytes(&enc11.join("xenc11-example-AES128-GCM.data"));
    let gcm_ex_ct = decode_encrypted_value(&gcm_ex_cv.value).expect("decode gcm example");
    assert_eq!(
        decrypt_assertion_value_bytes(
            &gcm_ex_ct,
            ContentEncryptionAlgorithm::Aes128Gcm,
            &gcm_ex_key
        )
        .expect("decrypt gcm example")
        .as_slice(),
        gcm_ex_expected.as_slice()
    );

    // Aleksey XML-Enc RSA-OAEP + AES-256-CBC vectors (4096-bit key).
    let aleksey_rsa4k = PrivateKey::from_pem(&read_bytes(&root.join("keys/rsa/rsa-4096-key.pem")))
        .expect("keys/rsa/rsa-4096-key.pem");
    for file in [
        "enc-aes256-kt-rsa_oaep_enc11_sha512_mgf1_sha512.xml",
        "enc-aes256-kt-rsa_oaep_sha1.xml",
        "enc-aes256-kt-rsa_oaep_sha256.xml",
        "enc-aes256-kt-rsa_oaep_sha512.xml",
    ] {
        let full = read_utf8(&root.join("aleksey-xmlenc-01").join(file));
        let slice = extract_encrypted_data_slice(&full)
            .unwrap_or_else(|| panic!("missing EncryptedData in {file}"));
        let pt = decrypt_encrypted_data_xml(slice, &aleksey_rsa4k, false)
            .unwrap_or_else(|err| panic!("failed to decrypt aleksey `{file}`: {err}"));
        let pt_str = std::str::from_utf8(&pt).expect("aleksey plaintext UTF-8");
        assert!(pt_str.contains("4019 2445 0277 5567"), "{file}: {pt_str}");
        assert!(pt_str.contains("Bank of the Internet"), "{file}: {pt_str}");
    }

    // Merlin XML-Enc RSA-1_5 + AES-128-CBC (full document has `<!DOCTYPE`, must fail closed).
    let merlin_dir = root.join("merlin-xmlenc-five");
    let merlin_full = read_utf8(&merlin_dir.join("encrypt-element-aes128-cbc-rsa-1_5.xml"));
    assert!(matches!(
        deserialize_xml::<IgnoredElement>(&merlin_full),
        Err(ParseError::DtdNotAllowed)
    ));
    let merlin_slice =
        extract_encrypted_data_slice(&merlin_full).expect("merlin EncryptedData slice");
    let merlin_key = PrivateKey::from_rsa_pkcs1_der(&read_bytes(&merlin_dir.join("rsapriv.der")))
        .expect("merlin rsapriv.der");
    assert!(matches!(
        decrypt_encrypted_data_xml(merlin_slice, &merlin_key, false),
        Err(CryptoError::EncryptedAssertionKeyMethodUnsupported { .. })
    ));
    let merlin_pt = decrypt_encrypted_data_xml(merlin_slice, &merlin_key, true)
        .expect("merlin rsa-1_5 should decrypt when allowed");
    let merlin_pt_str = std::str::from_utf8(&merlin_pt).expect("merlin plaintext UTF-8");
    assert!(merlin_pt_str.contains("<PaymentInfo>"));
    assert!(merlin_pt_str.contains("</PaymentInfo>"));

    // NIST CAVP AES-128/192/256-GCM XML-Enc vectors (96-bit IV, 128-bit tag, empty AAD).
    let nist_dir = root.join("nist-aesgcm");
    let mut nist_valid = 0usize;
    let mut nist_invalid = 0usize;
    for (bits, alg) in [
        (128usize, ContentEncryptionAlgorithm::Aes128Gcm),
        (192usize, ContentEncryptionAlgorithm::Aes192Gcm),
        (256usize, ContentEncryptionAlgorithm::Aes256Gcm),
    ] {
        let keys_map = parse_nist_aesgcm_keys(&read_utf8(
            &nist_dir.join(format!("keys-aes{bits}-gcm.xml")),
        ));
        assert_eq!(keys_map.len(), 60, "expected 60 NIST AES-{bits}-GCM keys");
        let mut vec_files = Vec::new();
        collect_xml_files(&nist_dir.join(format!("aes{bits}")), &mut vec_files);
        vec_files.sort();
        for path in &vec_files {
            let xml = read_utf8(path);
            let key_name = extract_tag_text(&xml, "KeyName")
                .unwrap_or_else(|| panic!("missing KeyName in {}", path.display()));
            let key = keys_map
                .get(key_name)
                .unwrap_or_else(|| panic!("missing key `{key_name}` for {}", path.display()));
            let ed: EncryptedData = deserialize_xml(&xml)
                .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()));
            let (cv, uri) = ed.value_info().expect("NIST value_info");
            assert_eq!(uri, alg.uri());
            let encoded = decode_encrypted_value(&cv.value).expect("decode NIST CipherValue");
            let data_path = path.with_extension("data");
            let res = decrypt_assertion_value_bytes(&encoded, alg, key);
            let res_ct = decrypt_assertion_value_bytes_ct(&encoded, alg, key);
            if data_path.is_file() {
                nist_valid += 1;
                let expected = decode_b64_ws(&read_utf8(&data_path));
                assert_eq!(
                    res.unwrap_or_else(|err| panic!("NIST valid {} failed: {err}", path.display()))
                        .as_slice(),
                    expected.as_slice()
                );
                assert_eq!(
                    res_ct
                        .unwrap_or_else(|err| panic!(
                            "NIST valid ct {} failed: {err}",
                            path.display()
                        ))
                        .as_slice(),
                    expected.as_slice()
                );
            } else {
                nist_invalid += 1;
                assert!(
                    matches!(res, Err(CryptoError::DecryptionFailed)),
                    "NIST invalid {} unexpectedly returned {res:?}",
                    path.display()
                );
                assert!(
                    matches!(res_ct, Err(CryptoError::DecryptionFailed)),
                    "NIST invalid ct {} unexpectedly returned {res_ct:?}",
                    path.display()
                );
            }
        }
    }
    assert_eq!(nist_valid, 94);
    assert_eq!(nist_invalid, 86);
}

fn xmllint_validate(schemas_dir: &Path, schema_file: &str, label: &str, xml: &str) {
    let mut child = Command::new("xmllint")
        .arg("--noout")
        .arg("--nonet")
        .arg("--path")
        .arg(schemas_dir)
        .arg("--schema")
        .arg(schemas_dir.join(schema_file))
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn `xmllint`");
    {
        let mut stdin = child.stdin.take().expect("xmllint stdin pipe");
        stdin
            .write_all(xml.as_bytes())
            .expect("failed to write XML to xmllint stdin");
    }
    let output = child
        .wait_with_output()
        .expect("failed to wait for xmllint");
    assert!(
        output.status.success(),
        "XSD validation failed for `{label}` against `{schema_file}` (status: {}).\nstderr:\n{}\nxml:\n{xml}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "requires external conformance suites (set SAMAEL_* env vars or run nix flake check)"]
fn oasis_saml2_xsd_validation() {
    let schemas_dir = require_env_dir("SAMAEL_PYTHON3_SAML").join("src/onelogin/saml2/schemas");
    assert!(
        schemas_dir.is_dir(),
        "missing schemas dir: {}",
        schemas_dir.display()
    );

    let protocol_xsd = "saml-schema-protocol-2.0.xsd";
    let assertion_xsd = "saml-schema-assertion-2.0.xsd";
    let metadata_xsd = "saml-schema-metadata-2.0.xsd";

    let now: Timestamp = "2025-01-01T00:00:00Z".parse().expect("valid timestamp");
    let later = now
        .checked_add(SignedDuration::from_secs(300))
        .expect("later timestamp");
    let policy = SignaturePolicy::default();

    let rsa_key = PrivateKey::from_rsa_pkcs1_der(IDP_RSA_KEY_DER).expect("rsa key");
    let rsa_cert = Certificate::from_der(IDP_RSA_CERT_DER).expect("rsa cert");
    let rsa_creds = SigningCredentials::new(rsa_key.clone(), rsa_cert.clone()).expect("rsa creds");
    let ec_key = PrivateKey::from_pem(EC_KEY_PEM).expect("ec key");
    let ec_cert = Certificate::from_der(EC_CERT_DER).expect("ec cert");
    let ec_creds = SigningCredentials::new(ec_key, ec_cert).expect("ec creds");

    // 1-3. AuthnRequest: unsigned, RSA-signed, ECDSA-signed.
    let authn_req = AuthnRequest {
        id: "_req-xsd-1".to_owned(),
        version: "2.0".to_owned(),
        issue_instant: now,
        destination: Some("https://idp.example.com/saml/sso".to_owned()),
        issuer: Some(Issuer {
            format: Some(NAMEID_FORMAT_ENTITY.to_owned()),
            value: Some("https://sp.example.com/metadata".to_owned()),
            ..Issuer::default()
        }),
        name_id_policy: Some(NameIdPolicy {
            format: Some("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".to_owned()),
            sp_name_qualifier: Some("https://sp.example.com/metadata".to_owned()),
            allow_create: Some(true),
        }),
        conditions: Some(Conditions {
            not_before: Some(now),
            not_on_or_after: Some(later),
            audience_restrictions: vec![AudienceRestriction {
                audience: vec!["https://idp.example.com/metadata".to_owned()],
            }],
            one_time_use: Some(OneTimeUse {}),
            ..Conditions::default()
        }),
        requested_authn_context: Some(
            RequestedAuthnContext::class_ref(
                "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
            )
            .expect("valid authn context class ref")
            .with_comparison(AuthnContextComparison::Exact),
        ),
        force_authn: Some(true),
        is_passive: Some(false),
        assertion_consumer_service_url: Some("https://sp.example.com/saml/acs".to_owned()),
        protocol_binding: Some(Binding::HttpPost.uri().to_owned()),
        provider_name: Some("Example SP".to_owned()),
        ..AuthnRequest::default()
    };
    xmllint_validate(
        &schemas_dir,
        protocol_xsd,
        "AuthnRequest unsigned",
        &authn_req.to_xml_document().expect("AuthnRequest to_xml"),
    );
    xmllint_validate(
        &schemas_dir,
        protocol_xsd,
        "AuthnRequest signed RSA",
        &authn_req
            .to_signed_xml(&rsa_creds)
            .expect("AuthnRequest RSA sign"),
    );
    xmllint_validate(
        &schemas_dir,
        protocol_xsd,
        "AuthnRequest signed ECDSA",
        &authn_req
            .to_signed_xml(&ec_creds)
            .expect("AuthnRequest ECDSA sign"),
    );

    // 4-8. Response variants: unsigned, outer-signed, outer+inner-signed, inner-signed, encrypted.
    let idp = IdentityProvider::new(rsa_creds);
    let roles = ["admin", "staff"];
    let attrs = [
        ResponseAttribute::new("mail", "alice@example.com")
            .with_format("urn:oasis:names:tc:SAML:2.0:attrname-format:basic")
            .with_friendly_name("Email"),
        ResponseAttribute::many("roles", &roles),
    ];
    let params = AuthnResponseParams::new(
        "https://idp.example.com/metadata",
        "https://sp.example.com/metadata",
        "https://sp.example.com/saml/acs",
        "alice@example.com",
    )
    .in_response_to("_req-xsd-1")
    .attributes(&attrs)
    .session_index("_sess-1")
    .session_not_on_or_after(later);

    let mut resp_unsigned = idp
        .build_response_template_at(&params, now)
        .expect("build response template");
    resp_unsigned.signature = None;
    resp_unsigned
        .status
        .as_mut()
        .expect("response status")
        .status_message = Some(StatusMessage {
        value: Some("Authenticated".to_owned()),
    });
    xmllint_validate(
        &schemas_dir,
        protocol_xsd,
        "Response unsigned",
        &resp_unsigned
            .to_xml_document()
            .expect("Response unsigned to_xml"),
    );

    let resp_outer_signed = idp
        .sign_authn_response_at(&params, now)
        .expect("sign outer response");
    xmllint_validate(
        &schemas_dir,
        protocol_xsd,
        "Response signed outer",
        &resp_outer_signed,
    );

    let mut inner_assertion = resp_unsigned.assertion.clone().expect("response assertion");
    inner_assertion.id = "_assert-xsd-1".to_owned();
    let assertion_no_decl = inner_assertion
        .to_xml()
        .expect("assertion xml for encryption");
    let assertion_unsigned_xml = inner_assertion
        .to_xml_document()
        .expect("Assertion unsigned to_xml");
    xmllint_validate(
        &schemas_dir,
        assertion_xsd,
        "Assertion standalone unsigned",
        &assertion_unsigned_xml,
    );

    inner_assertion.signature = Some(Signature::template(
        &inner_assertion.id,
        rsa_cert.as_der(),
        SignatureAlgorithm::RsaSha256,
        DigestAlgorithm::Sha256,
    ));
    let assertion_signed_xml = sign_xml(
        &inner_assertion.to_xml().expect("Assertion template to_xml"),
        &rsa_key,
        &policy,
    )
    .expect("sign standalone assertion");
    xmllint_validate(
        &schemas_dir,
        assertion_xsd,
        "Assertion standalone signed",
        &assertion_signed_xml,
    );

    let signed_assertion: Assertion = assertion_signed_xml
        .parse()
        .expect("re-parse signed assertion");
    let mut resp_inner_only = resp_unsigned.clone();
    resp_inner_only.id = "_resp-inner-only".to_owned();
    resp_inner_only.assertion = Some(signed_assertion.clone());
    xmllint_validate(
        &schemas_dir,
        protocol_xsd,
        "Response signed assertion only",
        &resp_inner_only
            .to_xml_document()
            .expect("Response inner-only to_xml"),
    );

    let mut resp_both = resp_unsigned.clone();
    resp_both.id = "_resp-both".to_owned();
    resp_both.assertion = Some(signed_assertion);
    resp_both.signature = Some(Signature::template(
        &resp_both.id,
        rsa_cert.as_der(),
        SignatureAlgorithm::RsaSha256,
        DigestAlgorithm::Sha256,
    ));
    let resp_both_signed = sign_xml(
        &resp_both.to_xml().expect("Response both template to_xml"),
        &rsa_key,
        &policy,
    )
    .expect("sign outer response over signed assertion");
    xmllint_validate(
        &schemas_dir,
        protocol_xsd,
        "Response signed outer + inner",
        &resp_both_signed,
    );

    let cek = [0x42u8; 32];
    let rsa_pub = common::rsa_pub_from_private(&rsa_key);
    let wrapped_cek_v10 = rsa_pub
        .oaep_encrypt::<sha1::Sha1>(&cek)
        .expect("OAEP-SHA1 encrypt CEK");
    let wrapped_cek_v11 = rsa_pub
        .oaep_encrypt::<Sha256>(&cek)
        .expect("OAEP-SHA256 encrypt CEK");
    // `python3-saml` bundles `xenc-schema.xsd` (XML-Enc 1.0) without `xenc-schema-11.xsd`, so
    // validate the XML-Enc 1.0 `rsa-oaep-mgf1p` form against the unmodified OASIS schema (no
    // `xenc11:MGF` child) while separately verifying the XML-Enc 1.1 `rsa-oaep` decrypt path.
    let ek_v10 = EncryptedKey {
        encryption_method: Some(EncryptionMethod {
            algorithm: Some(samael::crypto::XMLENC_RSA_OAEP_MGF1P.to_owned()),
            digest_method: Some(DigestMethod {
                algorithm: AlgorithmUri::Known(DigestAlgorithm::Sha1),
            }),
            mgf: None,
            oaep_params: None,
        }),
        cipher_data: Some(CipherData {
            cipher_value: Some(CipherValue {
                value: general_purpose::STANDARD.encode(wrapped_cek_v10),
            }),
        }),
        ..EncryptedKey::default()
    };
    let ek_v11 = EncryptedKey {
        encryption_method: Some(EncryptionMethod {
            algorithm: Some(XMLENC_RSA_OAEP.to_owned()),
            digest_method: Some(DigestMethod {
                algorithm: AlgorithmUri::Known(DigestAlgorithm::Sha256),
            }),
            mgf: Some(Mgf {
                algorithm: MgfAlgorithm::Mgf1Sha256.uri().to_owned(),
            }),
            oaep_params: None,
        }),
        cipher_data: Some(CipherData {
            cipher_value: Some(CipherValue {
                value: general_purpose::STANDARD.encode(wrapped_cek_v11),
            }),
        }),
        ..EncryptedKey::default()
    };
    let ct = common::encrypt_content(
        ContentEncryptionAlgorithm::Aes256Gcm,
        &cek,
        assertion_no_decl.as_bytes(),
    );
    let encrypted_assertion_v11 = common::wrap_encrypted_assertion(
        ContentEncryptionAlgorithm::Aes256Gcm,
        vec![ek_v11],
        vec![],
        &ct,
    );
    assert_eq!(
        encrypted_assertion_v11
            .decrypt_to_xml(&rsa_key, false)
            .expect("decrypt XML-Enc 1.1 EncryptedAssertion round-trip")
            .as_str(),
        assertion_no_decl
    );
    let encrypted_assertion = common::wrap_encrypted_assertion(
        ContentEncryptionAlgorithm::Aes256Gcm,
        vec![ek_v10],
        vec![],
        &ct,
    );
    let decrypted = encrypted_assertion
        .decrypt_to_xml(&rsa_key, false)
        .expect("decrypt EncryptedAssertion round-trip");
    assert_eq!(decrypted.as_str(), assertion_no_decl);

    let mut resp_encrypted = resp_unsigned;
    resp_encrypted.id = "_resp-encrypted".to_owned();
    resp_encrypted.assertion = None;
    resp_encrypted.encrypted_assertion = Some(encrypted_assertion);
    xmllint_validate(
        &schemas_dir,
        protocol_xsd,
        "Response encrypted assertion",
        &resp_encrypted
            .to_xml_document()
            .expect("Response encrypted to_xml"),
    );

    // 9-10. LogoutRequest & LogoutResponse.
    let logout_req = LogoutRequest {
        id: Some("_slo-req-1".to_owned()),
        version: Some("2.0".to_owned()),
        issue_instant: Some(now),
        destination: Some("https://idp.example.com/saml/slo".to_owned()),
        consent: Some("urn:oasis:names:tc:SAML:2.0:consent:unspecified".to_owned()),
        reason: Some("urn:oasis:names:tc:SAML:2.0:logout:user".to_owned()),
        not_on_or_after: Some(later),
        issuer: Some(Issuer {
            value: Some("https://sp.example.com/metadata".to_owned()),
            ..Issuer::default()
        }),
        name_id: Some(NameId::with_format(
            "alice@example.com",
            "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
        )),
        session_indexes: vec!["_sess-1".to_owned()],
        signature: None,
    };
    xmllint_validate(
        &schemas_dir,
        protocol_xsd,
        "LogoutRequest",
        &logout_req.to_xml_document().expect("LogoutRequest to_xml"),
    );

    let logout_resp = LogoutResponse {
        id: Some("_slo-resp-1".to_owned()),
        in_response_to: Some("_slo-req-1".to_owned()),
        version: Some("2.0".to_owned()),
        issue_instant: Some(now),
        destination: Some("https://sp.example.com/saml/slo".to_owned()),
        consent: Some("urn:oasis:names:tc:SAML:2.0:consent:unspecified".to_owned()),
        issuer: Some(Issuer {
            value: Some("https://idp.example.com/metadata".to_owned()),
            ..Issuer::default()
        }),
        status: Some(Status {
            status_code: StatusCode {
                value: Some(SAML_STATUS_SUCCESS.to_owned()),
                nested: None,
            },
            status_message: Some(StatusMessage {
                value: Some("Logged out".to_owned()),
            }),
            status_detail: None,
        }),
        signature: None,
    };
    xmllint_validate(
        &schemas_dir,
        protocol_xsd,
        "LogoutResponse",
        &logout_resp
            .to_xml_document()
            .expect("LogoutResponse to_xml"),
    );

    // 11-13. Metadata: SP EntityDescriptor, IdP EntityDescriptor, nested EntitiesDescriptor.
    let org = Organization {
        organization_names: vec![LocalizedName {
            lang: Some("en".to_owned()),
            value: "Example Inc.".to_owned(),
        }],
        organization_display_names: vec![LocalizedName {
            lang: Some("en".to_owned()),
            value: "Example".to_owned(),
        }],
        organization_urls: vec![LocalizedName {
            lang: Some("en".to_owned()),
            value: "https://example.com".to_owned(),
        }],
    };
    let contacts = vec![
        ContactPerson {
            contact_type: Some("technical".to_owned()),
            company: Some("Example Inc.".to_owned()),
            given_name: Some("Ada".to_owned()),
            sur_name: Some("Lovelace".to_owned()),
            email_addresses: vec!["mailto:ops@example.com".to_owned()],
            telephone_numbers: vec!["+1-555-0100".to_owned()],
            remd_contact_type: None,
        },
        ContactPerson {
            contact_type: Some("other".to_owned()),
            remd_contact_type: Some("http://refeds.org/metadata/contactType/security".to_owned()),
            email_addresses: vec!["mailto:security@example.com".to_owned()],
            ..ContactPerson::default()
        },
    ];
    let key_info = KeyInfo {
        id: None,
        x509_data: vec![X509Data {
            certificates: vec![rsa_cert.to_base64()],
        }],
    };

    let sp_ed = EntityDescriptor {
        entity_id: Some("https://sp.example.com/metadata".to_owned()),
        id: Some("_ed-sp-1".to_owned()),
        valid_until: Some(later),
        cache_duration: Some("PT1H".to_owned()),
        sp_sso_descriptors: vec![SpSsoDescriptor {
            protocol_support_enumeration: Some(SAML_PROTOCOL_NS.to_owned()),
            authn_requests_signed: Some(true),
            want_assertions_signed: Some(true),
            // `RoleExtensions` / `UiInfo` is read-only and omitted by `ToXml`.
            extensions: Some(Box::new(RoleExtensions {
                ui_info: Some(UiInfo {
                    display_names: vec![LocalizedName {
                        lang: Some("en".to_owned()),
                        value: "Example SP".to_owned(),
                    }],
                    ..UiInfo::default()
                }),
            })),
            key_descriptors: vec![
                KeyDescriptor {
                    key_use: Some("signing".to_owned()),
                    key_info: key_info.clone(),
                    encryption_methods: Vec::new(),
                },
                KeyDescriptor {
                    key_use: Some("encryption".to_owned()),
                    key_info: key_info.clone(),
                    encryption_methods: vec![MetadataEncryptionMethod {
                        algorithm: ContentEncryptionAlgorithm::Aes256Gcm.uri().to_owned(),
                    }],
                },
            ],
            assertion_consumer_services: vec![IndexedEndpoint {
                binding: Binding::HttpPost.uri().to_owned(),
                location: "https://sp.example.com/saml/acs".to_owned(),
                response_location: None,
                index: 0,
                is_default: Some(true),
            }],
            ..SpSsoDescriptor::default()
        }],
        organization: Some(Box::new(org.clone())),
        contact_people: contacts.clone(),
        ..EntityDescriptor::default()
    };
    xmllint_validate(
        &schemas_dir,
        metadata_xsd,
        "EntityDescriptor SP",
        &sp_ed.to_xml_document().expect("SP EntityDescriptor to_xml"),
    );

    let idp_ed = EntityDescriptor {
        entity_id: Some("https://idp.example.com/metadata".to_owned()),
        id: Some("_ed-idp-1".to_owned()),
        valid_until: Some(later),
        idp_sso_descriptors: vec![IdpSsoDescriptor {
            protocol_support_enumeration: Some(SAML_PROTOCOL_NS.to_owned()),
            want_authn_requests_signed: Some(true),
            key_descriptors: vec![KeyDescriptor {
                key_use: Some("signing".to_owned()),
                key_info,
                encryption_methods: Vec::new(),
            }],
            single_logout_services: vec![Endpoint {
                binding: Binding::HttpRedirect.uri().to_owned(),
                location: "https://idp.example.com/saml/slo".to_owned(),
                response_location: None,
            }],
            name_id_formats: vec![
                "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".to_owned(),
            ],
            single_sign_on_services: vec![Endpoint {
                binding: Binding::HttpRedirect.uri().to_owned(),
                location: "https://idp.example.com/saml/sso".to_owned(),
                response_location: None,
            }],
            ..IdpSsoDescriptor::default()
        }],
        organization: Some(Box::new(org)),
        contact_people: contacts,
        ..EntityDescriptor::default()
    };
    xmllint_validate(
        &schemas_dir,
        metadata_xsd,
        "EntityDescriptor IdP",
        &idp_ed
            .to_xml_document()
            .expect("IdP EntityDescriptor to_xml"),
    );

    let mut nested_entities = EntitiesDescriptor::default();
    nested_entities.id = Some("_fed-nested".to_owned());
    nested_entities.name = Some("urn:example:sub".to_owned());
    nested_entities.descriptors = vec![EntityDescriptorType::EntityDescriptor(Box::new(idp_ed))];

    let mut entities = EntitiesDescriptor::default();
    entities.id = Some("_fed-root".to_owned());
    entities.name = Some("urn:example:federation".to_owned());
    entities.valid_until = Some(later);
    entities.descriptors = vec![
        EntityDescriptorType::EntitiesDescriptor(Box::new(nested_entities)),
        EntityDescriptorType::EntityDescriptor(Box::new(sp_ed)),
    ];
    xmllint_validate(
        &schemas_dir,
        metadata_xsd,
        "EntitiesDescriptor nested",
        &entities
            .to_xml_document()
            .expect("EntitiesDescriptor to_xml"),
    );

    // MDUI extension parsing (note `RoleExtensions` is read-only and `mdui:DiscoHints` is ignored).
    let mdui_xml = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:mdui="urn:oasis:names:tc:SAML:metadata:ui" entityID="https://sp.example.com/mdui" ID="_ed-mdui">
  <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:Extensions>
      <mdui:UIInfo>
        <mdui:DisplayName xml:lang="en">Example MDUI SP</mdui:DisplayName>
        <mdui:Description xml:lang="en">Service</mdui:Description>
      </mdui:UIInfo>
      <mdui:DiscoHints>
        <mdui:DomainHint>example.com</mdui:DomainHint>
      </mdui:DiscoHints>
    </md:Extensions>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example.com/acs" index="0"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#;
    xmllint_validate(
        &schemas_dir,
        metadata_xsd,
        "EntityDescriptor MDUI",
        mdui_xml,
    );
    let parsed_mdui: EntityDescriptor = mdui_xml.parse().expect("parse MDUI EntityDescriptor");
    let ui = parsed_mdui.sp_sso_descriptors[0]
        .extensions
        .as_ref()
        .and_then(|ext| ext.ui_info.as_ref())
        .expect("parsed UiInfo");
    assert_eq!(ui.display_names[0].value, "Example MDUI SP");
    xmllint_validate(
        &schemas_dir,
        metadata_xsd,
        "EntityDescriptor MDUI re-serialized",
        &parsed_mdui.to_xml_document().expect("MDUI re-serialize"),
    );
}

fn load_json(path: &Path) -> Value {
    serde_json::from_slice(&read_bytes(path))
        .unwrap_or_else(|err| panic!("failed to parse JSON {}: {err}", path.display()))
}

fn encode_der_uint(raw_be: &[u8]) -> Vec<u8> {
    let trimmed = raw_be
        .iter()
        .position(|&b| b != 0)
        .map_or(&raw_be[raw_be.len() - 1..], |idx| &raw_be[idx..]);
    let needs_pad = trimmed[0] & 0x80 != 0;
    let len = trimmed.len() + usize::from(needs_pad);
    let mut out = Vec::with_capacity(2 + len);
    out.push(0x02);
    out.push(u8::try_from(len).expect("DER integer length fits in u8"));
    if needs_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
    out
}

fn p1363_to_der(raw: &[u8]) -> Vec<u8> {
    assert!(raw.len().is_multiple_of(2) && !raw.is_empty());
    let (r, s) = raw.split_at(raw.len() / 2);
    let r_der = encode_der_uint(r);
    let s_der = encode_der_uint(s);
    let body_len = r_der.len() + s_der.len();
    let mut out = Vec::with_capacity(3 + body_len);
    out.push(0x30);
    if body_len < 0x80 {
        out.push(body_len as u8);
    } else {
        out.push(0x81);
        out.push(u8::try_from(body_len).expect("DER sequence length fits in u8"));
    }
    out.extend_from_slice(&r_der);
    out.extend_from_slice(&s_der);
    out
}

/// Known upstream `rsa` 0.10.0 caveat (documented in `crates/samael-crypto/src/xmlenc.rs`):
/// `oaep::decrypt_inner` discards the leading `Y` octet instead of verifying `Y == 0x00`
/// (RFC 8017 §7.1.2 step 3.g), so Wycheproof `tcId == 23` ("First byte is 1") decrypts.
const KNOWN_RSA_OAEP_NONZERO_Y_ALLOWLIST: &[(&str, u64)] = &[
    ("rsa_oaep_2048_sha256_mgf1sha256_test.json", 23),
    ("rsa_oaep_2048_sha1_mgf1sha1_test.json", 23),
];

#[test]
#[ignore = "requires external conformance suites (set SAMAEL_* env vars or run nix flake check)"]
fn wycheproof_crypto_glue() {
    let vec_dir = require_env_dir("SAMAEL_WYCHEPROOF").join("testvectors_v1");

    // 1. AES-GCM (96-bit IV, 128-bit tag, 128/192/256-bit key).
    let gcm_json = load_json(&vec_dir.join("aes_gcm_test.json"));
    let mut gcm_valid = 0usize;
    let mut gcm_invalid = 0usize;
    let mut gcm_aad_rejected = 0usize;
    for group in gcm_json["testGroups"].as_array().expect("testGroups array") {
        let iv_bits = group["ivSize"].as_u64().expect("ivSize");
        let tag_bits = group["tagSize"].as_u64().expect("tagSize");
        if iv_bits != 96 || tag_bits != 128 {
            continue;
        }
        let alg = match group["keySize"].as_u64().expect("keySize") {
            128 => ContentEncryptionAlgorithm::Aes128Gcm,
            192 => ContentEncryptionAlgorithm::Aes192Gcm,
            256 => ContentEncryptionAlgorithm::Aes256Gcm,
            _ => continue,
        };
        for tc in group["tests"].as_array().expect("tests array") {
            let key = decode_hex(tc["key"].as_str().expect("key"));
            let iv = decode_hex(tc["iv"].as_str().expect("iv"));
            let aad = tc["aad"].as_str().expect("aad");
            let msg = decode_hex(tc["msg"].as_str().expect("msg"));
            let ct = decode_hex(tc["ct"].as_str().expect("ct"));
            let tag = decode_hex(tc["tag"].as_str().expect("tag"));
            let result = tc["result"].as_str().expect("result");

            let mut encoded = Vec::with_capacity(iv.len() + ct.len() + tag.len());
            encoded.extend_from_slice(&iv);
            encoded.extend_from_slice(&ct);
            encoded.extend_from_slice(&tag);

            if !aad.is_empty() {
                assert!(matches!(
                    decrypt_assertion_value_bytes(&encoded, alg, &key),
                    Err(CryptoError::DecryptionFailed)
                ));
                assert!(matches!(
                    decrypt_assertion_value_bytes_ct(&encoded, alg, &key),
                    Err(CryptoError::DecryptionFailed)
                ));
                gcm_aad_rejected += 1;
                continue;
            }
            let res = decrypt_assertion_value_bytes(&encoded, alg, &key);
            let res_ct = decrypt_assertion_value_bytes_ct(&encoded, alg, &key);
            match result {
                "valid" => {
                    gcm_valid += 1;
                    assert_eq!(res.expect("valid AES-GCM").as_slice(), msg.as_slice());
                    assert_eq!(res_ct.expect("valid AES-GCM ct").as_slice(), msg.as_slice());
                }
                "invalid" => {
                    gcm_invalid += 1;
                    assert!(matches!(res, Err(CryptoError::DecryptionFailed)));
                    assert!(matches!(res_ct, Err(CryptoError::DecryptionFailed)));
                }
                _ => {}
            }
        }
    }
    assert!(gcm_valid >= 60, "gcm_valid={gcm_valid}");
    assert!(gcm_invalid >= 80, "gcm_invalid={gcm_invalid}");
    assert!(gcm_aad_rejected > 0, "expected non-empty AAD AES-GCM tests");

    // 2. RSA-OAEP (SHA-256/MGF1-SHA256 and SHA-1/MGF1-SHA1).
    let mut oaep_valid = 0usize;
    let mut oaep_invalid = 0usize;
    let mut oaep_labeled = 0usize;
    let mut saw_oaep_allowlist: BTreeSet<(&str, u64)> = BTreeSet::new();
    for (file, params) in [
        (
            "rsa_oaep_2048_sha256_mgf1sha256_test.json",
            KeyTransportParams::new(XMLENC_RSA_OAEP)
                .with_digest_method(Some(DigestAlgorithm::Sha256.uri()))
                .with_mgf(Some(MgfAlgorithm::Mgf1Sha256.uri())),
        ),
        (
            "rsa_oaep_2048_sha1_mgf1sha1_test.json",
            KeyTransportParams::new(XMLENC_RSA_OAEP_MGF1P)
                .with_digest_method(Some(DigestAlgorithm::Sha1.uri())),
        ),
    ] {
        let json = load_json(&vec_dir.join(file));
        for group in json["testGroups"].as_array().expect("testGroups") {
            let pkcs8 = decode_hex(group["privateKeyPkcs8"].as_str().expect("privateKeyPkcs8"));
            let priv_key = PrivateKey::from_pkcs8_der(&pkcs8).expect("OAEP PKCS#8 private key");
            for tc in group["tests"].as_array().expect("tests") {
                let tc_id = tc["tcId"].as_u64().expect("tcId");
                let label_hex = tc["label"].as_str().expect("label");
                let ct_b64 =
                    general_purpose::STANDARD.encode(decode_hex(tc["ct"].as_str().expect("ct")));
                let msg = decode_hex(tc["msg"].as_str().expect("msg"));
                let result = tc["result"].as_str().expect("result");

                if !label_hex.is_empty() {
                    let label_b64 = general_purpose::STANDARD.encode(decode_hex(label_hex));
                    let labeled_params = params.with_oaep_params(Some(&label_b64));
                    assert!(matches!(
                        decrypt_assertion_key_info(&ct_b64, &labeled_params, &priv_key),
                        Err(CryptoError::DecryptionFailed)
                    ));
                    assert!(matches!(
                        decrypt_assertion_key_info(&ct_b64, &params, &priv_key),
                        Err(CryptoError::DecryptionFailed)
                    ));
                    oaep_labeled += 1;
                    continue;
                }

                let res = decrypt_assertion_key_info(&ct_b64, &params, &priv_key);
                match result {
                    "valid" => {
                        oaep_valid += 1;
                        assert_eq!(
                            res.unwrap_or_else(|err| panic!("{file} tcId={tc_id}: {err}"))
                                .as_slice(),
                            msg.as_slice()
                        );
                    }
                    "invalid" => {
                        oaep_invalid += 1;
                        if res.is_ok() {
                            assert!(
                                KNOWN_RSA_OAEP_NONZERO_Y_ALLOWLIST.contains(&(file, tc_id)),
                                "unexpected OAEP decrypt Ok for invalid {file} tcId={tc_id}"
                            );
                            saw_oaep_allowlist.insert((file, tc_id));
                        } else {
                            assert!(matches!(res, Err(CryptoError::DecryptionFailed)));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    assert!(oaep_valid >= 18, "oaep_valid={oaep_valid}");
    assert!(oaep_invalid >= 35, "oaep_invalid={oaep_invalid}");
    assert!(oaep_labeled >= 14, "oaep_labeled={oaep_labeled}");
    assert_eq!(
        saw_oaep_allowlist.len(),
        KNOWN_RSA_OAEP_NONZERO_Y_ALLOWLIST.len(),
        "stale entries in KNOWN_RSA_OAEP_NONZERO_Y_ALLOWLIST: saw {saw_oaep_allowlist:?}"
    );

    // 3. RSA-PKCS#1 v1.5 decryption (implicit rejection in `rsa` 0.10.0).
    let pkcs1_json = load_json(&vec_dir.join("rsa_pkcs1_2048_test.json"));
    let pkcs1_denied = KeyTransportParams::new(XMLENC_RSA_1_5).with_allow_rsa_1_5(false);
    let pkcs1_allowed = KeyTransportParams::new(XMLENC_RSA_1_5).with_allow_rsa_1_5(true);
    let mut pkcs1_valid = 0usize;
    let mut pkcs1_invalid = 0usize;
    for group in pkcs1_json["testGroups"].as_array().expect("testGroups") {
        let pkcs8 = decode_hex(group["privateKeyPkcs8"].as_str().expect("privateKeyPkcs8"));
        let priv_key = PrivateKey::from_pkcs8_der(&pkcs8).expect("PKCS#1 PKCS#8 private key");
        for tc in group["tests"].as_array().expect("tests") {
            let ct = decode_hex(tc["ct"].as_str().expect("ct"));
            let ct_b64 = general_purpose::STANDARD.encode(&ct);
            let msg = decode_hex(tc["msg"].as_str().expect("msg"));
            let result = tc["result"].as_str().expect("result");
            match result {
                "valid" => {
                    pkcs1_valid += 1;
                    assert!(matches!(
                        decrypt_assertion_key_info(&ct_b64, &pkcs1_denied, &priv_key),
                        Err(CryptoError::EncryptedAssertionKeyMethodUnsupported { .. })
                    ));
                    assert_eq!(
                        decrypt_assertion_key_info(&ct_b64, &pkcs1_allowed, &priv_key)
                            .expect("valid RSA-1_5")
                            .as_slice(),
                        msg.as_slice()
                    );
                }
                "invalid" => {
                    pkcs1_invalid += 1;
                    let res = decrypt_assertion_key_info(&ct_b64, &pkcs1_allowed, &priv_key);
                    if ct.len() != 256 {
                        assert!(matches!(res, Err(CryptoError::DecryptionFailed)));
                    } else if let Ok(synthetic) = res {
                        // Implicit rejection returns deterministic pseudorandom bytes, never `msg`.
                        assert_ne!(synthetic.as_slice(), msg.as_slice());
                    } else {
                        assert!(matches!(res, Err(CryptoError::DecryptionFailed)));
                    }
                }
                _ => {}
            }
        }
    }
    assert!(pkcs1_valid >= 40, "pkcs1_valid={pkcs1_valid}");
    assert!(pkcs1_invalid >= 20, "pkcs1_invalid={pkcs1_invalid}");

    // 4. ECDSA (ASN.1 DER and IEEE P1363) SPKI parsing & `UrlVerifier` glue.
    // Note: `samael::crypto` does not expose a raw arbitrary-message `verify` / `verify_prehash`
    // API (both `UrlVerifier` and `verify_and_extract_signed_with_keys` hash framed SAML strings /
    // `<ds:SignedInfo>` XML), so Wycheproof's arbitrary `msg` positive cases cannot be verified
    // directly through `samael`'s public API. We verify every SPKI key parses cleanly, every
    // invalid/DER signature is rejected without panicking, and `samael` rejects ASN.1 DER
    // re-encodings of its own valid P1363 signatures across P-256, P-384, and P-521.
    let mut ecdsa_keys = 0usize;
    let mut ecdsa_sigs = 0usize;
    for (file, expected_key_alg, sig_alg, is_der) in [
        (
            "ecdsa_secp256r1_sha256_test.json",
            KeyAlgorithm::EcP256,
            SignatureAlgorithm::EcdsaSha256,
            true,
        ),
        (
            "ecdsa_secp384r1_sha384_test.json",
            KeyAlgorithm::EcP384,
            SignatureAlgorithm::EcdsaSha384,
            true,
        ),
        (
            "ecdsa_secp521r1_sha512_test.json",
            KeyAlgorithm::EcP521,
            SignatureAlgorithm::EcdsaSha512,
            true,
        ),
        (
            "ecdsa_secp256r1_sha256_p1363_test.json",
            KeyAlgorithm::EcP256,
            SignatureAlgorithm::EcdsaSha256,
            false,
        ),
        (
            "ecdsa_secp384r1_sha384_p1363_test.json",
            KeyAlgorithm::EcP384,
            SignatureAlgorithm::EcdsaSha384,
            false,
        ),
        (
            "ecdsa_secp521r1_sha512_p1363_test.json",
            KeyAlgorithm::EcP521,
            SignatureAlgorithm::EcdsaSha512,
            false,
        ),
    ] {
        let json = load_json(&vec_dir.join(file));
        let encoded_alg = sig_alg.encoded_uri();
        for group in json["testGroups"].as_array().expect("testGroups") {
            let spki = decode_hex(group["publicKeyDer"].as_str().expect("publicKeyDer"));
            let pk = PublicKey::from_spki_der(&spki)
                .unwrap_or_else(|err| panic!("failed to parse ECDSA SPKI in {file}: {err}"));
            assert_eq!(pk.key_algorithm(), expected_key_alg);
            ecdsa_keys += 1;
            let verifier = UrlVerifier::new(pk);
            for tc in group["tests"].as_array().expect("tests") {
                let sig_bytes = decode_hex(tc["sig"].as_str().expect("sig"));
                let sig_b64 = general_purpose::STANDARD.encode(sig_bytes);
                let query = format!(
                    "SAMLRequest=AAAA&SigAlg={encoded_alg}&Signature={}",
                    rfc3986_percent_encode(&sig_b64)
                );
                let res = verifier.verify_request_query(&query);
                ecdsa_sigs += 1;
                let result = tc["result"].as_str().expect("result");
                assert!(
                    res.is_err(),
                    "unexpected UrlVerifier acceptance for {file} (is_der={is_der}, result={result})"
                );
            }
        }
    }
    assert!(ecdsa_keys >= 600, "ecdsa_keys={ecdsa_keys}");
    assert!(ecdsa_sigs >= 1900, "ecdsa_sigs={ecdsa_sigs}");

    // Confirm `UrlVerifier` accepts fresh P1363 ECDSA signatures and rejects their ASN.1 DER form.
    for spec in [KeySpec::EcP256, KeySpec::EcP384, KeySpec::EcP521] {
        let key = PrivateKey::generate(spec).expect("generate EC key");
        let signed =
            sign_url("https://idp.example.com/sso?SAMLRequest=AAAA", &key).expect("sign_url EC");
        let (_, query) = signed.split_once('?').expect("query string");
        let verifier = UrlVerifier::new(key.public_key());
        assert!(verifier.verify_request_query(query).is_ok());

        let (prefix, sig_encoded) = query.rsplit_once("&Signature=").expect("Signature param");
        let sig_b64 = percent_decode_form_strict(sig_encoded).expect("pct decode");
        let sig_p1363 = general_purpose::STANDARD
            .decode(sig_b64)
            .expect("b64 decode");
        let sig_der = p1363_to_der(&sig_p1363);
        let der_query = format!(
            "{prefix}&Signature={}",
            rfc3986_percent_encode(&general_purpose::STANDARD.encode(sig_der))
        );
        assert!(matches!(
            verifier.verify_request_query(&der_query),
            Err(UrlVerifierError::InvalidSignature)
        ));
    }

    // 5. RSA PKCS#1 v1.5 signatures: SPKI enforcement (reject `e < 65537`), `UrlVerifier` no-panic,
    // and raw-message verification on the round-tripped `rsa::PublicKey`.
    let mut rsa_small_e_rejected = 0usize;
    let mut rsa_valid = 0usize;
    let mut rsa_invalid = 0usize;
    for (file, sig_alg) in [
        (
            "rsa_signature_2048_sha256_test.json",
            SignatureAlgorithm::RsaSha256,
        ),
        (
            "rsa_signature_3072_sha384_test.json",
            SignatureAlgorithm::RsaSha384,
        ),
        (
            "rsa_signature_4096_sha512_test.json",
            SignatureAlgorithm::RsaSha512,
        ),
    ] {
        let json = load_json(&vec_dir.join(file));
        let encoded_alg = sig_alg.encoded_uri();
        for group in json["testGroups"].as_array().expect("testGroups") {
            let spki = decode_hex(group["publicKeyDer"].as_str().expect("publicKeyDer"));
            let exp_hex = group["publicKey"]["publicExponent"]
                .as_str()
                .expect("publicExponent");
            let parsed_pk = PublicKey::from_spki_der(&spki);
            if exp_hex == "03" {
                assert!(matches!(
                    parsed_pk,
                    Err(CryptoError::InvalidPublicKey { .. })
                ));
                rsa_small_e_rejected += 1;
                continue;
            }
            let pk =
                parsed_pk.unwrap_or_else(|err| panic!("failed to parse RSA SPKI in {file}: {err}"));
            let round_tripped = pk.to_spki_der().expect("re-encode RSA SPKI");
            let rsa_pk =
                rsa::PublicKey::from_public_key_der(&round_tripped).expect("rsa crate SPKI");
            let verifier = UrlVerifier::new(pk);
            for tc in group["tests"].as_array().expect("tests") {
                let tc_id = tc["tcId"].as_u64().expect("tcId");
                let msg = decode_hex(tc["msg"].as_str().expect("msg"));
                let sig = decode_hex(tc["sig"].as_str().expect("sig"));
                let result = tc["result"].as_str().expect("result");

                let query = format!(
                    "SAMLRequest=AAAA&SigAlg={encoded_alg}&Signature={}",
                    rfc3986_percent_encode(&general_purpose::STANDARD.encode(&sig))
                );
                let url_res = verifier.verify_request_query(&query);
                assert!(
                    url_res.is_err(),
                    "unexpected UrlVerifier acceptance for {file} tcId={tc_id} (result={result})"
                );

                let raw_res = match sig_alg {
                    SignatureAlgorithm::RsaSha256 => rsa_pk.pkcs1v15_verify::<Sha256>(&msg, &sig),
                    SignatureAlgorithm::RsaSha384 => rsa_pk.pkcs1v15_verify::<Sha384>(&msg, &sig),
                    SignatureAlgorithm::RsaSha512 => rsa_pk.pkcs1v15_verify::<Sha512>(&msg, &sig),
                    _ => panic!("unexpected RSA algorithm: {sig_alg:?}"),
                };
                match result {
                    "valid" => {
                        rsa_valid += 1;
                        assert!(raw_res.is_ok(), "{file} tcId={tc_id} failed raw RSA verify");
                    }
                    "invalid" => {
                        rsa_invalid += 1;
                        assert!(
                            raw_res.is_err(),
                            "{file} tcId={tc_id} unexpectedly passed raw RSA verify"
                        );
                    }
                    _ => {}
                }
            }
        }
    }
    assert_eq!(rsa_small_e_rejected, 2);
    assert!(rsa_valid >= 20, "rsa_valid={rsa_valid}");
    assert!(rsa_invalid >= 740, "rsa_invalid={rsa_invalid}");
}

fn xmllint_c14n(flag: &str, xml: &str) -> String {
    let mut child = Command::new("xmllint")
        .arg(flag)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn `xmllint`");
    {
        let mut stdin = child.stdin.take().expect("xmllint stdin pipe");
        stdin
            .write_all(xml.as_bytes())
            .expect("failed to write XML to xmllint stdin");
    }
    let output = child
        .wait_with_output()
        .expect("failed to wait for xmllint");
    assert!(
        output.status.success(),
        "xmllint {flag} failed (status: {}):\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("xmllint C14N stdout was not UTF-8")
}

fn render_sig_template(uri: &str, c14n_alg: &str, prefix_list: Option<&str>) -> String {
    render_sig_template_with_alg(uri, SignatureAlgorithm::RsaSha256, c14n_alg, prefix_list)
}

fn render_sig_template_with_alg(
    uri: &str,
    sig_alg: SignatureAlgorithm,
    c14n_alg: &str,
    prefix_list: Option<&str>,
) -> String {
    let c14n_tx = match prefix_list {
        Some(prefixes) => format!(
            r#"<ds:Transform Algorithm="{c14n_alg}"><ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="{prefixes}"/></ds:Transform>"#
        ),
        None => format!(r#"<ds:Transform Algorithm="{c14n_alg}"/>"#),
    };
    format!(
        concat!(
            r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
            r#"<ds:SignedInfo>"#,
            r#"<ds:CanonicalizationMethod Algorithm="{}"/>"#,
            r#"<ds:SignatureMethod Algorithm="{}"/>"#,
            r#"<ds:Reference URI="{}">"#,
            r#"<ds:Transforms>"#,
            r#"<ds:Transform Algorithm="{}"/>"#,
            r#"{}"#,
            r#"</ds:Transforms>"#,
            r#"<ds:DigestMethod Algorithm="{}"/>"#,
            r#"<ds:DigestValue/>"#,
            r#"</ds:Reference>"#,
            r#"</ds:SignedInfo>"#,
            r#"<ds:SignatureValue/>"#,
            r#"</ds:Signature>"#,
        ),
        TRANSFORM_EXCL_C14N,
        sig_alg.uri(),
        uri,
        TRANSFORM_ENVELOPED,
        c14n_tx,
        DigestAlgorithm::Sha256.uri(),
    )
}

#[test]
#[ignore = "requires external conformance suites (set SAMAEL_* env vars or run nix flake check)"]
fn xmllint_differential_c14n() {
    let rsa_key = PrivateKey::from_rsa_pkcs1_der(IDP_RSA_KEY_DER).expect("rsa key");
    let rsa_cert = Certificate::from_der(IDP_RSA_CERT_DER).expect("rsa cert");
    let policy =
        SignaturePolicy::default().allow_canonicalization_algorithm(C14nAlgorithm::Inclusive);

    // Note: `xmllint --c14n` / `--exc-c14n` preserve comments, whereas XMLDSig §4.3.3.2 strips
    // comments on same-document references. For the comment case below, `oracle_xml` omits the
    // comment that `samael` strips.
    let cases = [
        (
            "exc-nested-ns-rebind",
            "--exc-c14n",
            TRANSFORM_EXCL_C14N,
            "#r1",
            r#"<r xmlns="urn:a" xmlns:p="urn:p" xmlns:drop="urn:drop" ID="r1" z="1" a="2">{{SIG}}<p:x xmlns=""><y/></p:x></r>"#,
            r#"<r xmlns="urn:a" xmlns:p="urn:p" xmlns:drop="urn:drop" ID="r1" z="1" a="2"><p:x xmlns=""><y/></p:x></r>"#,
        ),
        (
            "exc-empty-uri-outer-pis",
            "--exc-c14n",
            TRANSFORM_EXCL_C14N,
            "",
            r#"<?before-pi?><r xmlns:a="urn:a" xmlns:u="urn:u">{{SIG}}<a:c/></r><?after-pi?>"#,
            r#"<?before-pi?><r xmlns:a="urn:a" xmlns:u="urn:u"><a:c/></r><?after-pi?>"#,
        ),
        (
            "exc-cr-lf-tab-entities",
            "--exc-c14n",
            TRANSFORM_EXCL_C14N,
            "#r2",
            "<r ID=\"r2\" a=\"1&#xD;2&#xA;3&#x9;4\">{{SIG}}x&#xD;\ny</r>",
            "<r ID=\"r2\" a=\"1&#xD;2&#xA;3&#x9;4\">x&#xD;\ny</r>",
        ),
        (
            "exc-strips-comment",
            "--exc-c14n",
            TRANSFORM_EXCL_C14N,
            "#r3",
            r#"<r ID="r3">{{SIG}}<!-- drop --><c>hi</c></r>"#,
            r#"<r ID="r3"><c>hi</c></r>"#,
        ),
        (
            "incl-unused-ns-and-xml-attrs",
            "--c14n",
            TRANSFORM_INCL_C14N,
            "#r4",
            r#"<r xmlns:unused="urn:u" xml:lang="en" xml:space="preserve" ID="r4">{{SIG}}<c/></r>"#,
            r#"<r xmlns:unused="urn:u" xml:lang="en" xml:space="preserve" ID="r4"><c/></r>"#,
        ),
    ];

    for (label, flag, c14n_alg, uri, template, oracle_xml) in cases {
        let sig = render_sig_template(uri, c14n_alg, None);
        let doc = template.replace("{{SIG}}", &sig);
        let signed = sign_xml(&doc, &rsa_key, &policy)
            .unwrap_or_else(|err| panic!("sign_xml failed for `{label}`: {err}"));
        let verified = verify_and_extract_signed(&signed, std::slice::from_ref(&rsa_cert), &policy)
            .unwrap_or_else(|err| panic!("verify failed for `{label}`: {err}"));
        let expected = xmllint_c14n(flag, oracle_xml);
        assert_eq!(verified.xml(), expected, "C14N mismatch for `{label}`");
    }

    // `xmllint --exc-c14n` has no CLI prefix-list flag; verify `InclusiveNamespaces` directly.
    let prefix_sig = render_sig_template("#r5", TRANSFORM_EXCL_C14N, Some("#default keep"));
    let prefix_doc = format!(
        r#"<r xmlns="urn:def" xmlns:keep="urn:keep" xmlns:drop="urn:drop" ID="r5">{prefix_sig}<c/></r>"#
    );
    let prefix_signed = sign_xml(&prefix_doc, &rsa_key, &policy).expect("sign prefix_list");
    let prefix_verified =
        verify_and_extract_signed(&prefix_signed, std::slice::from_ref(&rsa_cert), &policy)
            .expect("verify prefix_list");
    assert_eq!(
        prefix_verified.xml(),
        r#"<r xmlns="urn:def" xmlns:keep="urn:keep" ID="r5"><c></c></r>"#
    );

    // Cross-check `VerifiedXml::xml()` against `xmllint --c14n` on `lsh123/xmlsec` vectors.
    let xmlsec_root = require_env_dir("SAMAEL_XMLSEC_TESTS").join("tests");
    let ec_p256_cert = Certificate::from_der(read_bytes(
        &xmlsec_root.join("keys/ec/ec-prime256v1-cert.der"),
    ))
    .expect("ec-p256 cert");
    let non_ca_cert = Certificate::from_pem(&read_bytes(
        &xmlsec_root.join("keys/non-ca-issued-cert.pem"),
    ))
    .expect("non-ca cert");
    for (rel, cert) in [
        (
            "aleksey-xmldsig-01/enveloped-x509-non-ca-issuer.xml",
            &non_ca_cert,
        ),
        (
            "merlin-xmldsig-twenty-three.modern/signature-enveloped-ecdsa.xml",
            &ec_p256_cert,
        ),
    ] {
        let xml = read_utf8(&xmlsec_root.join(rel));
        let verified = verify_and_extract_signed(&xml, std::slice::from_ref(cert), &policy)
            .unwrap_or_else(|err| panic!("verify `{rel}` failed: {err}"));
        let sig_start = xml.find("<Signature").expect("<Signature start");
        let sig_end = xml[sig_start..]
            .find("</Signature>")
            .expect("</Signature> end")
            + sig_start
            + "</Signature>".len();
        let stripped = format!("{}{}", &xml[..sig_start], &xml[sig_end..]);
        let expected = xmllint_c14n("--c14n", &stripped);
        assert_eq!(verified.xml(), expected, "C14N mismatch on `{rel}`");
    }
}

#[hegel::test(test_cases = 32)]
#[ignore = "requires external conformance suites (set SAMAEL_* env vars or run nix flake check)"]
fn hegel_xmllint_differential_c14n(tc: TestCase) {
    const NS_POOL: &[&str] = &["urn:ns:a", "urn:ns:b", "urn:ns:c"];
    const OPT_NS_POOL: &[Option<&str>] =
        &[None, Some("urn:ns:a"), Some("urn:ns:b"), Some("urn:ns:c")];
    const DEF_POOL: &[Option<&str>] = &[
        None,
        Some(""),
        Some("urn:ns:a"),
        Some("urn:ns:b"),
        Some("urn:ns:c"),
    ];
    const LANG_POOL: &[Option<&str>] = &[None, Some("en"), Some("fr"), Some("")];
    const SPACE_POOL: &[Option<&str>] = &[None, Some("default"), Some("preserve")];
    const TAG_PREFIXES: &[&str] = &["", "p:", "q:"];
    const ATTR_VALS: &[&str] = &[
        "v",
        "a &amp; b",
        "&lt;x&gt;&quot;y&quot;",
        "s 1&#x9;2&#xA;3&#xD;4",
        "  tab\tnl\nend",
    ];
    const LEAF_BODIES: &[&str] = &[
        "",
        "plain",
        "1 &lt; 2 &amp; 3 &gt; 0 &quot;q&quot;",
        "<![CDATA[1 < 2 & 3 > 0]]>",
    ];

    let ec_key = PrivateKey::from_pem(EC_KEY_PEM).expect("ec key");
    let ec_cert = Certificate::from_der(EC_CERT_DER).expect("ec cert");
    let policy =
        SignaturePolicy::default().allow_canonicalization_algorithm(C14nAlgorithm::Inclusive);

    let use_inclusive = tc.draw(gs::booleans());
    let is_case2 = tc.draw(gs::booleans());
    let add_comment = tc.draw(gs::booleans());

    let root_def = tc.draw(gs::sampled_from(DEF_POOL));
    let root_p = tc.draw(gs::sampled_from(NS_POOL));
    let root_q = tc.draw(gs::sampled_from(NS_POOL));
    let root_lang = tc.draw(gs::sampled_from(LANG_POOL));
    let root_space = tc.draw(gs::sampled_from(SPACE_POOL));
    let root_prefix = tc.draw(gs::sampled_from(TAG_PREFIXES));

    let mid_def = tc.draw(gs::sampled_from(DEF_POOL));
    let mid_p = tc.draw(gs::sampled_from(OPT_NS_POOL));
    let mid_q = tc.draw(gs::sampled_from(OPT_NS_POOL));
    let mid_lang = tc.draw(gs::sampled_from(LANG_POOL));
    let mid_space = tc.draw(gs::sampled_from(SPACE_POOL));
    let mid_prefix = tc.draw(gs::sampled_from(TAG_PREFIXES));
    let mid_has_attrs = tc.draw(gs::booleans());
    let mid_val = tc.draw(gs::sampled_from(ATTR_VALS));

    let leaf_def = tc.draw(gs::sampled_from(DEF_POOL));
    let leaf_p = tc.draw(gs::sampled_from(OPT_NS_POOL));
    let leaf_q = tc.draw(gs::sampled_from(OPT_NS_POOL));
    let leaf_prefix = tc.draw(gs::sampled_from(TAG_PREFIXES));
    let leaf_has_attrs = tc.draw(gs::booleans());
    let leaf_val = tc.draw(gs::sampled_from(ATTR_VALS));
    let leaf_body = tc.draw(gs::sampled_from(LEAF_BODIES));

    let fmt_decls = |def: Option<&str>, p: Option<&str>, q: Option<&str>| -> String {
        let mut s = String::new();
        if let Some(u) = def {
            s.push_str(&format!(r#" xmlns="{u}""#));
        }
        if let Some(u) = p {
            s.push_str(&format!(r#" xmlns:p="{u}""#));
        }
        if let Some(u) = q {
            s.push_str(&format!(r#" xmlns:q="{u}""#));
        }
        s
    };
    let fmt_xml_attrs = |lang: Option<&str>, space: Option<&str>| -> String {
        let mut s = String::new();
        if let Some(v) = lang {
            s.push_str(&format!(r#" xml:lang="{v}""#));
        }
        if let Some(v) = space {
            s.push_str(&format!(r#" xml:space="{v}""#));
        }
        s
    };
    let fmt_user_attrs = |eff_p: &str, eff_q: &str, val: &str, include: bool| -> String {
        if !include {
            return String::new();
        }
        let q_local = if eff_p == eff_q { "m" } else { "k" };
        format!(r#" z="1" a="{val}" p:k="{val}" q:{q_local}="2""#)
    };

    let root_decls = fmt_decls(root_def, Some(root_p), Some(root_q));
    let root_xml_attrs = fmt_xml_attrs(root_lang, root_space);
    let mid_decls = fmt_decls(mid_def, mid_p, mid_q);
    let mid_xml_attrs = fmt_xml_attrs(mid_lang, mid_space);
    let mid_eff_p = mid_p.unwrap_or(root_p);
    let mid_eff_q = mid_q.unwrap_or(root_q);
    let mid_attrs = fmt_user_attrs(mid_eff_p, mid_eff_q, mid_val, mid_has_attrs);

    let leaf_decls = fmt_decls(leaf_def, leaf_p, leaf_q);
    let leaf_eff_p = leaf_p.unwrap_or(mid_eff_p);
    let leaf_eff_q = leaf_q.unwrap_or(mid_eff_q);
    let leaf_attrs = fmt_user_attrs(leaf_eff_p, leaf_eff_q, leaf_val, leaf_has_attrs);
    let leaf_tag = format!("{leaf_prefix}leaf");
    let leaf_xml = format!("<{leaf_tag}{leaf_decls}{leaf_attrs}>{leaf_body}</{leaf_tag}>");

    let (flag, c14n_alg) = if use_inclusive {
        ("--c14n", TRANSFORM_INCL_C14N)
    } else {
        ("--exc-c14n", TRANSFORM_EXCL_C14N)
    };
    // `xmllint` preserves comments while XMLDSig §4.3.3.2 strips them on same-document
    // references; inject comments only into `doc` (not `oracle_xml`).
    let comment = if add_comment { "<!-- drop -->" } else { "" };

    let (doc, oracle_xml) = if is_case2 {
        let sig =
            render_sig_template_with_alg("#a1", SignatureAlgorithm::EcdsaSha256, c14n_alg, None);
        let doc = format!(
            r#"<samlp:Response xmlns:samlp="{SAML_PROTOCOL_NS}" xmlns:saml="{SAML_ASSERTION_NS}"{root_decls}{root_xml_attrs} ID="r1"><saml:Assertion{mid_decls}{mid_xml_attrs} ID="a1"{mid_attrs}>{sig}{comment}{leaf_xml}</saml:Assertion></samlp:Response>"#
        );
        // Hoist non-overridden ancestor namespace declarations (and `xml:*` attributes for
        // Inclusive C14N) onto a standalone `<saml:Assertion>` so `xmllint` canonicalizes
        // the exact same subtree context as C14N over `#a1`.
        let mut hoisted = String::new();
        if use_inclusive {
            hoisted.push_str(&format!(r#" xmlns:samlp="{SAML_PROTOCOL_NS}""#));
        }
        hoisted.push_str(&format!(r#" xmlns:saml="{SAML_ASSERTION_NS}""#));
        if mid_def.is_none()
            && let Some(u) = root_def
        {
            hoisted.push_str(&format!(r#" xmlns="{u}""#));
        }
        if mid_p.is_none() {
            hoisted.push_str(&format!(r#" xmlns:p="{root_p}""#));
        }
        if mid_q.is_none() {
            hoisted.push_str(&format!(r#" xmlns:q="{root_q}""#));
        }
        if use_inclusive {
            if mid_lang.is_none()
                && let Some(v) = root_lang
            {
                hoisted.push_str(&format!(r#" xml:lang="{v}""#));
            }
            if mid_space.is_none()
                && let Some(v) = root_space
            {
                hoisted.push_str(&format!(r#" xml:space="{v}""#));
            }
        }
        let oracle_xml = format!(
            r#"<saml:Assertion{hoisted}{mid_decls}{mid_xml_attrs} ID="a1"{mid_attrs}>{leaf_xml}</saml:Assertion>"#
        );
        (doc, oracle_xml)
    } else {
        let sig =
            render_sig_template_with_alg("#r1", SignatureAlgorithm::EcdsaSha256, c14n_alg, None);
        let root_tag = format!("{root_prefix}r");
        let mid_tag = format!("{mid_prefix}mid");
        let mid_xml =
            format!("<{mid_tag}{mid_decls}{mid_xml_attrs}{mid_attrs}>{leaf_xml}</{mid_tag}>");
        let doc = format!(
            r#"<{root_tag}{root_decls}{root_xml_attrs} ID="r1">{sig}{comment}{mid_xml}</{root_tag}>"#
        );
        let oracle_xml =
            format!(r#"<{root_tag}{root_decls}{root_xml_attrs} ID="r1">{mid_xml}</{root_tag}>"#);
        (doc, oracle_xml)
    };

    let signed = sign_xml(&doc, &ec_key, &policy)
        .unwrap_or_else(|err| panic!("sign_xml failed: {err}\n{doc}"));
    let verified = verify_and_extract_signed(&signed, std::slice::from_ref(&ec_cert), &policy)
        .unwrap_or_else(|err| panic!("verify failed: {err}\n{signed}"));
    assert_eq!(verified.root_was_signed(), !is_case2);
    let expected = xmllint_c14n(flag, &oracle_xml);
    assert_eq!(
        verified.xml(),
        expected,
        "C14N mismatch (flag={flag}, case2={is_case2})\ndoc:\n{doc}\noracle:\n{oracle_xml}"
    );
}
