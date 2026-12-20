//! Differential interoperability tests against external `xmlsec1` and `openssl` CLIs.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "rsa-1-5")]
use samael::crypto::XMLENC_RSA_1_5;
#[cfg(feature = "sha1")]
use samael::crypto::XMLENC_RSA_OAEP_MGF1P;
use samael::crypto::{
    ContentEncryptionAlgorithm, TRANSFORM_ENVELOPED, TRANSFORM_EXCL_C14N,
    TRANSFORM_EXCL_C14N_WITH_COMMENTS, TRANSFORM_INCL_C14N, TRANSFORM_INCL_C14N_WITH_COMMENTS,
    XMLENC_ELEMENT_TYPE, XMLENC_RSA_OAEP, sign_xml, verify_and_extract_signed,
};
use samael::prelude::*;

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

const ID_ATTR_ELEMENTS: &[&str] = &[
    "Document",
    "urn:oasis:names:tc:SAML:2.0:protocol:Response",
    "urn:oasis:names:tc:SAML:2.0:assertion:Assertion",
    "urn:oasis:names:tc:SAML:2.0:protocol:AuthnRequest",
];

const INNER_ASSERTION_SIG_XPATH: &str = "/*[local-name()='Response' and namespace-uri()='urn:oasis:names:tc:SAML:2.0:protocol']/*[local-name()='Assertion' and namespace-uri()='urn:oasis:names:tc:SAML:2.0:assertion']/*[local-name()='Signature' and namespace-uri()='http://www.w3.org/2000/09/xmldsig#']";
const OUTER_RESPONSE_SIG_XPATH: &str = "/*[local-name()='Response' and namespace-uri()='urn:oasis:names:tc:SAML:2.0:protocol']/*[local-name()='Signature' and namespace-uri()='http://www.w3.org/2000/09/xmldsig#']";

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("samael-xmlsec-{label}-{pid}-{nanos}-{seq}"));
        fs::create_dir_all(&path).expect("failed to create temp dir");
        Self { path }
    }

    fn write(&self, name: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path.join(name);
        fs::write(&path, contents).expect("failed to write temp file");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_key_and_cert(
    dir: &TempDir,
    prefix: &str,
    key: &PrivateKey,
    cert: &Certificate,
) -> (PathBuf, PathBuf) {
    let key_pem = key.to_pkcs8_pem().unwrap();
    let key_path = dir.write(&format!("{prefix}.key.pem"), key_pem.as_str());
    let cert_path = dir.write(&format!("{prefix}.cert.pem"), cert.to_pem().unwrap());
    (key_path, cert_path)
}

fn xmlsec1_sign(
    dir: &TempDir,
    name: &str,
    template_xml: &str,
    key_pem: &Path,
    node_xpath: Option<&str>,
) -> String {
    let input_path = dir.write(&format!("{name}.in.xml"), template_xml);
    let output_path = dir.path.join(format!("{name}.out.xml"));

    let mut cmd = Command::new("xmlsec1");
    cmd.arg("--sign")
        .arg("--lax-key-search")
        .arg("--privkey-pem")
        .arg(key_pem)
        .arg("--output")
        .arg(&output_path);
    for element in ID_ATTR_ELEMENTS {
        cmd.arg("--id-attr:ID").arg(element);
    }
    if let Some(xpath) = node_xpath {
        cmd.arg("--node-xpath").arg(xpath);
    }
    cmd.arg(&input_path);

    let output = cmd.output().expect("failed to execute xmlsec1 --sign");
    assert!(
        output.status.success(),
        "xmlsec1 --sign failed for `{name}` (status: {}).\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    fs::read_to_string(&output_path).expect("failed to read xmlsec1 signed output")
}

fn xmlsec1_verify_raw(
    dir: &TempDir,
    name: &str,
    signed_xml: &str,
    cert_pem: &Path,
    node_xpath: Option<&str>,
    store_references: bool,
) -> (String, String) {
    let input_path = dir.write(&format!("{name}.verify.xml"), signed_xml);

    let mut cmd = Command::new("xmlsec1");
    cmd.arg("--verify")
        .arg("--lax-key-search")
        .arg("--pubkey-cert-pem")
        .arg(cert_pem);
    if store_references {
        // xmlsec1 1.3+ suppresses the `--store-references` PreDigest dump without `--verbose`.
        cmd.arg("--store-references").arg("--verbose");
    }
    for element in ID_ATTR_ELEMENTS {
        cmd.arg("--id-attr:ID").arg(element);
    }
    if let Some(xpath) = node_xpath {
        cmd.arg("--node-xpath").arg(xpath);
    }
    cmd.arg(&input_path);

    let output = cmd.output().expect("failed to execute xmlsec1 --verify");
    let stdout = String::from_utf8(output.stdout).expect("xmlsec1 stdout was not UTF-8");
    let stderr = String::from_utf8(output.stderr).expect("xmlsec1 stderr was not UTF-8");
    assert!(
        output.status.success() && (stdout.contains("OK") || stderr.contains("OK")),
        "xmlsec1 --verify failed for `{name}` (status: {}).\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status,
    );
    (stdout, stderr)
}

fn extract_pre_digest(name: &str, stdout: &str, stderr: &str) -> String {
    const START_LABEL: &str = "PreDigest data - start buffer:";
    for stream in [stdout, stderr] {
        if let Some(pos) = stream.find(START_LABEL) {
            let line_start = stream[..pos].rfind('\n').map_or(0, |i| i + 1);
            let prefix = stream[line_start..pos].trim_end();
            let after_marker = &stream[pos + START_LABEL.len()..];
            let body = after_marker
                .strip_prefix("\r\n")
                .or_else(|| after_marker.strip_prefix('\n'))
                .unwrap_or_else(|| {
                    panic!("missing newline after PreDigest start marker for `{name}`")
                });
            let end_marker = format!("\n{prefix} PreDigest data - end buffer");
            let end = body.find(&end_marker).unwrap_or_else(|| {
                panic!(
                    "missing PreDigest end marker `{end_marker}` for `{name}`.\nstdout:\n{stdout}\nstderr:\n{stderr}"
                )
            });
            let raw = body[..end].strip_suffix('\r').unwrap_or(&body[..end]);
            // xmlsec1 <= 1.3.7 emits raw canonical XML; xmlsec1 1.3.12+ emits wrapped ASCII hex.
            if raw.trim_start().starts_with('<') {
                return raw.to_owned();
            }
            return decode_hex_pre_digest(name, raw);
        }
    }
    panic!(
        "xmlsec1 --store-references output for `{name}` lacked PreDigest data.\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

fn decode_hex_pre_digest(name: &str, raw: &str) -> String {
    let hex_digit = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };

    let mut bytes = Vec::with_capacity(raw.len() / 2);
    let mut high: Option<u8> = None;
    for (idx, &b) in raw.as_bytes().iter().enumerate() {
        if b.is_ascii_whitespace() {
            continue;
        }
        let nibble = hex_digit(b).unwrap_or_else(|| {
            panic!(
                "invalid hex byte 0x{b:02x} at offset {idx} in PreDigest data for `{name}`:\n{raw}"
            )
        });
        match high.take() {
            Some(hi) => bytes.push((hi << 4) | nibble),
            None => high = Some(nibble),
        }
    }
    assert!(
        high.is_none(),
        "odd number of hex digits in PreDigest data for `{name}`:\n{raw}"
    );
    String::from_utf8(bytes).unwrap_or_else(|err| {
        panic!("hex-decoded PreDigest data was not valid UTF-8 for `{name}`: {err}\n{raw}")
    })
}

struct SigTemplate<'a> {
    uri: &'a str,
    sig_alg: SignatureAlgorithm,
    digest_alg: DigestAlgorithm,
    c14n_method: Option<&'a str>,
    c14n_transform: Option<&'a str>,
    inclusive_prefixes: Option<&'a str>,
}

impl SigTemplate<'_> {
    fn render(&self) -> String {
        let c14n_method = self.c14n_method.unwrap_or(TRANSFORM_EXCL_C14N);
        let second_transform = match (self.c14n_transform, self.inclusive_prefixes) {
            (Some(alg), Some(prefixes)) => format!(
                r#"<ds:Transform Algorithm="{alg}"><ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="{prefixes}"/></ds:Transform>"#
            ),
            (Some(alg), None) => format!(r#"<ds:Transform Algorithm="{alg}"/>"#),
            (None, _) => String::new(),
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
            c14n_method,
            self.sig_alg.uri(),
            self.uri,
            TRANSFORM_ENVELOPED,
            second_transform,
            self.digest_alg.uri(),
        )
    }
}

fn rsa_3072_fixture() -> (PrivateKey, Certificate) {
    let key = PrivateKey::from_rsa_pkcs1_der(IDP_RSA_KEY_DER).unwrap();
    let cert = Certificate::from_der(IDP_RSA_CERT_DER).unwrap();
    (key, cert)
}

#[test]
#[ignore = "requires xmlsec1 CLI"]
fn samael_sign_verified_by_xmlsec1_rsa_and_ecdsa() {
    let dir = TempDir::new("samael-sign");
    let policy = SignaturePolicy::default();

    let (rsa_key, rsa_cert) = rsa_3072_fixture();
    let rsa_cert_pem = dir.write("rsa3072.cert.pem", rsa_cert.to_pem().unwrap());
    for (label, sig_alg, digest_alg) in [
        (
            "rsa-sha256",
            SignatureAlgorithm::RsaSha256,
            DigestAlgorithm::Sha256,
        ),
        (
            "rsa-sha384",
            SignatureAlgorithm::RsaSha384,
            DigestAlgorithm::Sha384,
        ),
        (
            "rsa-sha512",
            SignatureAlgorithm::RsaSha512,
            DigestAlgorithm::Sha512,
        ),
    ] {
        let sig = SigTemplate {
            uri: "#req-1",
            sig_alg,
            digest_alg,
            c14n_method: None,
            c14n_transform: Some(TRANSFORM_EXCL_C14N),
            inclusive_prefixes: None,
        }
        .render();
        let template = format!(
            r#"<saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="req-1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z">{sig}</saml2p:AuthnRequest>"#
        );
        let signed = sign_xml(&template, &rsa_key, &policy).unwrap();
        xmlsec1_verify_raw(&dir, label, &signed, &rsa_cert_pem, None, false);
    }

    let empty_uri_sig = SigTemplate {
        uri: "",
        sig_alg: SignatureAlgorithm::RsaSha256,
        digest_alg: DigestAlgorithm::Sha256,
        c14n_method: None,
        c14n_transform: Some(TRANSFORM_EXCL_C14N),
        inclusive_prefixes: None,
    }
    .render();
    let empty_uri_tmpl =
        format!(r#"<?before-pi?><Document ID="req-empty">{empty_uri_sig}</Document><?after-pi?>"#);
    let empty_uri_signed = sign_xml(&empty_uri_tmpl, &rsa_key, &policy).unwrap();
    xmlsec1_verify_raw(
        &dir,
        "rsa-empty-uri",
        &empty_uri_signed,
        &rsa_cert_pem,
        None,
        false,
    );

    let prefix_sig = SigTemplate {
        uri: "#r-prefix",
        sig_alg: SignatureAlgorithm::RsaSha256,
        digest_alg: DigestAlgorithm::Sha256,
        c14n_method: None,
        c14n_transform: Some(TRANSFORM_EXCL_C14N),
        inclusive_prefixes: Some("#default saml"),
    }
    .render();
    let prefix_tmpl = format!(
        r#"<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:p="urn:example:p" xmlns:drop="urn:example:drop" ID="r-prefix">{prefix_sig}<p:Wrap xmlns=""><Child/></p:Wrap></Response>"#
    );
    let prefix_signed = sign_xml(&prefix_tmpl, &rsa_key, &policy).unwrap();
    xmlsec1_verify_raw(
        &dir,
        "rsa-prefix-list",
        &prefix_signed,
        &rsa_cert_pem,
        None,
        false,
    );

    let incl_cm_sig = SigTemplate {
        uri: "#req-incl-cm",
        sig_alg: SignatureAlgorithm::RsaSha256,
        digest_alg: DigestAlgorithm::Sha256,
        c14n_method: Some(TRANSFORM_INCL_C14N),
        c14n_transform: Some(TRANSFORM_EXCL_C14N),
        inclusive_prefixes: None,
    }
    .render();
    let incl_cm_tmpl = format!(
        r#"<saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:unused="urn:example:unused" xml:lang="en" ID="req-incl-cm" Version="2.0" IssueInstant="2025-01-01T00:00:00Z">{incl_cm_sig}</saml2p:AuthnRequest>"#
    );
    assert!(matches!(
        sign_xml(&incl_cm_tmpl, &rsa_key, &policy),
        Err(CryptoError::TransformNotAllowed { .. })
    ));
    let incl_policy = policy
        .clone()
        .allow_canonicalization_algorithm(C14nAlgorithm::Inclusive);
    let incl_cm_signed = sign_xml(&incl_cm_tmpl, &rsa_key, &incl_policy).unwrap();
    xmlsec1_verify_raw(
        &dir,
        "rsa-incl-c14n-method",
        &incl_cm_signed,
        &rsa_cert_pem,
        None,
        false,
    );

    let excl_wc_cm_sig = SigTemplate {
        uri: "#req-excl-wc-cm",
        sig_alg: SignatureAlgorithm::RsaSha256,
        digest_alg: DigestAlgorithm::Sha256,
        c14n_method: Some(TRANSFORM_EXCL_C14N_WITH_COMMENTS),
        c14n_transform: Some(TRANSFORM_EXCL_C14N),
        inclusive_prefixes: None,
    }
    .render()
    .replace(
        "<ds:SignatureMethod",
        "<!-- keep-si-comment --><ds:SignatureMethod",
    );
    let excl_wc_cm_tmpl = format!(
        r#"<saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="req-excl-wc-cm" Version="2.0" IssueInstant="2025-01-01T00:00:00Z">{excl_wc_cm_sig}</saml2p:AuthnRequest>"#
    );
    let excl_wc_cm_signed = sign_xml(&excl_wc_cm_tmpl, &rsa_key, &policy).unwrap();
    assert!(excl_wc_cm_signed.contains("<!-- keep-si-comment -->"));
    xmlsec1_verify_raw(
        &dir,
        "rsa-excl-wc-c14n-method",
        &excl_wc_cm_signed,
        &rsa_cert_pem,
        None,
        false,
    );
    assert!(
        verify_and_extract_signed(&excl_wc_cm_signed, std::slice::from_ref(&rsa_cert), &policy)
            .unwrap()
            .root_was_signed()
    );
    let tampered_comment =
        excl_wc_cm_signed.replace("<!-- keep-si-comment -->", "<!-- altered-si-comment -->");
    assert!(matches!(
        verify_and_extract_signed(&tampered_comment, std::slice::from_ref(&rsa_cert), &policy),
        Err(CryptoError::InvalidSignature)
    ));

    let incl_tx_sig = SigTemplate {
        uri: "#req-incl-tx",
        sig_alg: SignatureAlgorithm::RsaSha256,
        digest_alg: DigestAlgorithm::Sha256,
        c14n_method: None,
        c14n_transform: Some(TRANSFORM_INCL_C14N),
        inclusive_prefixes: None,
    }
    .render();
    let incl_tx_tmpl = format!(
        r#"<saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:unused="urn:example:unused" xml:lang="en" ID="req-incl-tx" Version="2.0" IssueInstant="2025-01-01T00:00:00Z">{incl_tx_sig}</saml2p:AuthnRequest>"#
    );
    assert!(matches!(
        sign_xml(&incl_tx_tmpl, &rsa_key, &policy),
        Err(CryptoError::TransformNotAllowed { .. })
    ));
    let incl_tx_signed = sign_xml(&incl_tx_tmpl, &rsa_key, &incl_policy).unwrap();
    xmlsec1_verify_raw(
        &dir,
        "rsa-incl-c14n-transform",
        &incl_tx_signed,
        &rsa_cert_pem,
        None,
        false,
    );

    let incl_wc_sig = SigTemplate {
        uri: "#req-incl-wc",
        sig_alg: SignatureAlgorithm::RsaSha256,
        digest_alg: DigestAlgorithm::Sha256,
        c14n_method: Some(TRANSFORM_INCL_C14N_WITH_COMMENTS),
        c14n_transform: Some(TRANSFORM_INCL_C14N_WITH_COMMENTS),
        inclusive_prefixes: None,
    }
    .render()
    .replace(
        "<ds:SignatureMethod",
        "<!-- keep-incl-si-comment --><ds:SignatureMethod",
    );
    let incl_wc_tmpl = format!(
        r#"<saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:unused="urn:example:unused" xml:lang="en" ID="req-incl-wc" Version="2.0" IssueInstant="2025-01-01T00:00:00Z">{incl_wc_sig}<!-- strip-incl-ref-comment --></saml2p:AuthnRequest>"#
    );
    assert!(matches!(
        sign_xml(&incl_wc_tmpl, &rsa_key, &policy),
        Err(CryptoError::TransformNotAllowed { .. })
    ));
    let incl_wc_policy = policy
        .clone()
        .allow_canonicalization_algorithm(C14nAlgorithm::InclusiveWithComments);
    let incl_wc_signed = sign_xml(&incl_wc_tmpl, &rsa_key, &incl_wc_policy).unwrap();
    xmlsec1_verify_raw(
        &dir,
        "rsa-incl-wc-c14n",
        &incl_wc_signed,
        &rsa_cert_pem,
        None,
        false,
    );
    let incl_wc_verified = verify_and_extract_signed(
        &incl_wc_signed,
        std::slice::from_ref(&rsa_cert),
        &incl_wc_policy,
    )
    .unwrap();
    assert!(incl_wc_verified.root_was_signed());
    assert!(
        incl_wc_verified
            .xml()
            .contains(r#"xmlns:unused="urn:example:unused""#)
    );
    assert!(!incl_wc_verified.xml().contains("strip-incl-ref-comment"));
    let tampered_incl_comment = incl_wc_signed.replace(
        "<!-- keep-incl-si-comment -->",
        "<!-- altered-incl-si-comment -->",
    );
    assert!(matches!(
        verify_and_extract_signed(
            &tampered_incl_comment,
            std::slice::from_ref(&rsa_cert),
            &incl_wc_policy,
        ),
        Err(CryptoError::InvalidSignature)
    ));

    let cm_prefix_sig = SigTemplate {
        uri: "#req-cm-prefix",
        sig_alg: SignatureAlgorithm::RsaSha256,
        digest_alg: DigestAlgorithm::Sha256,
        c14n_method: Some(TRANSFORM_EXCL_C14N),
        c14n_transform: Some(TRANSFORM_EXCL_C14N),
        inclusive_prefixes: None,
    }
    .render()
    .replace(
        &format!(r#"<ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"/>"#),
        &format!(
            r#"<ds:CanonicalizationMethod Algorithm="{TRANSFORM_EXCL_C14N}"><ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="keep"/></ds:CanonicalizationMethod>"#
        ),
    );
    let cm_prefix_tmpl = format!(
        r#"<saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:keep="urn:example:keep" xmlns:drop="urn:example:drop" ID="req-cm-prefix" Version="2.0" IssueInstant="2025-01-01T00:00:00Z">{cm_prefix_sig}</saml2p:AuthnRequest>"#
    );
    let cm_prefix_signed = sign_xml(&cm_prefix_tmpl, &rsa_key, &policy).unwrap();
    xmlsec1_verify_raw(
        &dir,
        "rsa-cm-inclusive-ns",
        &cm_prefix_signed,
        &rsa_cert_pem,
        None,
        false,
    );
    assert!(
        verify_and_extract_signed(&cm_prefix_signed, std::slice::from_ref(&rsa_cert), &policy)
            .unwrap()
            .root_was_signed()
    );

    let rsa_idp = IdentityProvider::new(SigningCredentials::new(rsa_key, rsa_cert).unwrap());
    let params = AuthnResponseParams::new(
        "https://idp.example.com",
        "https://sp.example.com/metadata",
        "https://sp.example.com/saml/acs",
        "alice@example.com",
    );
    let rsa_response = rsa_idp.sign_authn_response(&params).unwrap();
    xmlsec1_verify_raw(
        &dir,
        "rsa-idp-response",
        &rsa_response,
        &rsa_cert_pem,
        None,
        false,
    );

    let cert_params = CertificateParams::new("idp.example.com", 30);
    for (label, spec, sig_alg, digest_alg) in [
        (
            "ecdsa-p256",
            KeySpec::EcP256,
            SignatureAlgorithm::EcdsaSha256,
            DigestAlgorithm::Sha256,
        ),
        (
            "ecdsa-p384",
            KeySpec::EcP384,
            SignatureAlgorithm::EcdsaSha384,
            DigestAlgorithm::Sha384,
        ),
        (
            "ecdsa-p521",
            KeySpec::EcP521,
            SignatureAlgorithm::EcdsaSha512,
            DigestAlgorithm::Sha512,
        ),
    ] {
        let key = PrivateKey::generate(spec).unwrap();
        let cert = Certificate::self_signed(&key, &cert_params).unwrap();
        let cert_pem = dir.write(&format!("{label}.cert.pem"), cert.to_pem().unwrap());

        let sig = SigTemplate {
            uri: "#req-ec",
            sig_alg,
            digest_alg,
            c14n_method: None,
            c14n_transform: Some(TRANSFORM_EXCL_C14N),
            inclusive_prefixes: None,
        }
        .render();
        let template = format!(
            r#"<saml2p:AuthnRequest xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="req-ec" Version="2.0" IssueInstant="2025-01-01T00:00:00Z">{sig}</saml2p:AuthnRequest>"#
        );
        let signed = sign_xml(&template, &key, &policy).unwrap();
        xmlsec1_verify_raw(&dir, label, &signed, &cert_pem, None, false);

        let idp = IdentityProvider::new(SigningCredentials::new(key, cert).unwrap());
        let response = idp.sign_authn_response(&params).unwrap();
        xmlsec1_verify_raw(
            &dir,
            &format!("{label}-idp-response"),
            &response,
            &cert_pem,
            None,
            false,
        );
    }
}

#[test]
#[ignore = "requires xmlsec1 CLI"]
fn xmlsec1_sign_verified_by_samael() {
    let dir = TempDir::new("xmlsec1-sign");
    let policy = SignaturePolicy::default();

    let (rsa_key, rsa_cert) = rsa_3072_fixture();
    let (rsa_key_pem, _) = write_key_and_cert(&dir, "rsa", &rsa_key, &rsa_cert);

    let ec_key = PrivateKey::from_pem(EC_KEY_PEM).unwrap();
    let ec_cert = Certificate::from_der(EC_CERT_DER).unwrap();
    let (ec_key_pem, _) = write_key_and_cert(&dir, "ec", &ec_key, &ec_cert);

    // 1. RSA-SHA256, RSA-SHA384, and RSA-SHA512 with URI="#id".
    for (label, sig_alg, digest_alg) in [
        (
            "rsa-id-sha256",
            SignatureAlgorithm::RsaSha256,
            DigestAlgorithm::Sha256,
        ),
        (
            "rsa-id-sha384",
            SignatureAlgorithm::RsaSha384,
            DigestAlgorithm::Sha384,
        ),
        (
            "rsa-id-sha512",
            SignatureAlgorithm::RsaSha512,
            DigestAlgorithm::Sha512,
        ),
    ] {
        let rsa_sig = SigTemplate {
            uri: "#r-rsa",
            sig_alg,
            digest_alg,
            c14n_method: None,
            c14n_transform: Some(TRANSFORM_EXCL_C14N),
            inclusive_prefixes: None,
        }
        .render();
        let rsa_tmpl = format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="r-rsa">{rsa_sig}<samlp:Item>{label}</samlp:Item></samlp:Response>"#
        );
        let rsa_signed = xmlsec1_sign(&dir, label, &rsa_tmpl, &rsa_key_pem, None);
        assert!(
            verify_and_extract_signed(&rsa_signed, std::slice::from_ref(&rsa_cert), &policy)
                .unwrap()
                .root_was_signed(),
            "failed to verify xmlsec1 `{label}` signature"
        );
    }

    // 2. ECDSA-SHA256 with URI="#id".
    let ec_sig = SigTemplate {
        uri: "#r-ec",
        sig_alg: SignatureAlgorithm::EcdsaSha256,
        digest_alg: DigestAlgorithm::Sha256,
        c14n_method: None,
        c14n_transform: Some(TRANSFORM_EXCL_C14N),
        inclusive_prefixes: None,
    }
    .render();
    let ec_tmpl = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="r-ec">{ec_sig}<samlp:Item>ec</samlp:Item></samlp:Response>"#
    );
    let ec_signed = xmlsec1_sign(&dir, "ec-id", &ec_tmpl, &ec_key_pem, None);
    assert!(
        verify_and_extract_signed(&ec_signed, &[ec_cert], &policy)
            .unwrap()
            .root_was_signed()
    );

    // 3. URI="" whole-document enveloped reference.
    let empty_uri_sig = SigTemplate {
        uri: "",
        sig_alg: SignatureAlgorithm::RsaSha256,
        digest_alg: DigestAlgorithm::Sha256,
        c14n_method: None,
        c14n_transform: Some(TRANSFORM_EXCL_C14N),
        inclusive_prefixes: None,
    }
    .render();
    let empty_uri_tmpl = format!(r#"<Document ID="r-empty">{empty_uri_sig}</Document>"#);
    let empty_uri_signed = xmlsec1_sign(&dir, "empty-uri", &empty_uri_tmpl, &rsa_key_pem, None);
    assert!(
        verify_and_extract_signed(&empty_uri_signed, std::slice::from_ref(&rsa_cert), &policy)
            .unwrap()
            .root_was_signed()
    );

    // 4. Single-transform [enveloped-signature] with unused namespace (implicit Inclusive C14N;
    // requires explicit Inclusive C14N opt-in under Wave 2 policy).
    let single_sig = SigTemplate {
        uri: "#r-single",
        sig_alg: SignatureAlgorithm::RsaSha256,
        digest_alg: DigestAlgorithm::Sha256,
        c14n_method: None,
        c14n_transform: None,
        inclusive_prefixes: None,
    }
    .render();
    let single_tmpl = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:unused="urn:example:unused" ID="r-single">{single_sig}</samlp:Response>"#
    );
    let single_signed = xmlsec1_sign(&dir, "single-transform", &single_tmpl, &rsa_key_pem, None);
    assert!(matches!(
        verify_and_extract_signed(&single_signed, std::slice::from_ref(&rsa_cert), &policy),
        Err(CryptoError::TransformNotAllowed { ref transform }) if transform == TRANSFORM_INCL_C14N
    ));
    let incl_policy = policy
        .clone()
        .allow_canonicalization_algorithm(C14nAlgorithm::Inclusive);
    let single_verified = verify_and_extract_signed(
        &single_signed,
        std::slice::from_ref(&rsa_cert),
        &incl_policy,
    )
    .unwrap();
    assert!(
        single_verified
            .xml()
            .contains(r#"xmlns:unused="urn:example:unused""#)
    );

    // 5. Exclusive C14N with InclusiveNamespaces PrefixList="#default saml".
    let prefix_sig = SigTemplate {
        uri: "#r-prefix",
        sig_alg: SignatureAlgorithm::RsaSha256,
        digest_alg: DigestAlgorithm::Sha256,
        c14n_method: None,
        c14n_transform: Some(TRANSFORM_EXCL_C14N),
        inclusive_prefixes: Some("#default saml"),
    }
    .render();
    let prefix_tmpl = format!(
        r#"<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:p="urn:example:p" xmlns:drop="urn:example:drop" ID="r-prefix">{prefix_sig}<p:Wrap xmlns=""><Child/></p:Wrap></Response>"#
    );
    let prefix_signed = xmlsec1_sign(&dir, "prefix-list", &prefix_tmpl, &rsa_key_pem, None);
    let prefix_verified =
        verify_and_extract_signed(&prefix_signed, std::slice::from_ref(&rsa_cert), &policy)
            .unwrap();
    assert!(
        prefix_verified
            .xml()
            .contains(r#"xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion""#)
    );
    assert!(!prefix_verified.xml().contains("xmlns:drop"));

    // 6. Explicit Inclusive C14N on CanonicalizationMethod (opt-in via policy).
    let incl_cm_sig = SigTemplate {
        uri: "#r-incl-cm",
        sig_alg: SignatureAlgorithm::RsaSha256,
        digest_alg: DigestAlgorithm::Sha256,
        c14n_method: Some(TRANSFORM_INCL_C14N),
        c14n_transform: Some(TRANSFORM_EXCL_C14N),
        inclusive_prefixes: None,
    }
    .render();
    let incl_cm_tmpl = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:unused="urn:example:unused" xml:lang="en" ID="r-incl-cm">{incl_cm_sig}</samlp:Response>"#
    );
    let incl_cm_signed = xmlsec1_sign(&dir, "incl-c14n-method", &incl_cm_tmpl, &rsa_key_pem, None);
    assert!(matches!(
        verify_and_extract_signed(&incl_cm_signed, std::slice::from_ref(&rsa_cert), &policy),
        Err(CryptoError::TransformNotAllowed { .. })
    ));
    assert!(
        verify_and_extract_signed(
            &incl_cm_signed,
            std::slice::from_ref(&rsa_cert),
            &incl_policy
        )
        .unwrap()
        .root_was_signed()
    );

    // 6b. Explicit InclusiveWithComments C14N on CanonicalizationMethod and Transform (opt-in).
    let incl_wc_sig = SigTemplate {
        uri: "#r-incl-wc",
        sig_alg: SignatureAlgorithm::RsaSha256,
        digest_alg: DigestAlgorithm::Sha256,
        c14n_method: Some(TRANSFORM_INCL_C14N_WITH_COMMENTS),
        c14n_transform: Some(TRANSFORM_INCL_C14N_WITH_COMMENTS),
        inclusive_prefixes: None,
    }
    .render()
    .replace(
        "<ds:SignatureMethod",
        "<!-- keep-incl-si-comment --><ds:SignatureMethod",
    );
    let incl_wc_tmpl = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:unused="urn:example:unused" xml:lang="en" ID="r-incl-wc">{incl_wc_sig}<!-- strip-incl-ref-comment --></samlp:Response>"#
    );
    let incl_wc_signed = xmlsec1_sign(&dir, "incl-wc-c14n", &incl_wc_tmpl, &rsa_key_pem, None);
    assert!(matches!(
        verify_and_extract_signed(&incl_wc_signed, std::slice::from_ref(&rsa_cert), &policy),
        Err(CryptoError::TransformNotAllowed { .. })
    ));
    let incl_wc_policy = policy
        .clone()
        .allow_canonicalization_algorithm(C14nAlgorithm::InclusiveWithComments);
    let incl_wc_verified = verify_and_extract_signed(
        &incl_wc_signed,
        std::slice::from_ref(&rsa_cert),
        &incl_wc_policy,
    )
    .unwrap();
    assert!(incl_wc_verified.root_was_signed());
    assert!(
        incl_wc_verified
            .xml()
            .contains(r#"xmlns:unused="urn:example:unused""#)
    );
    assert!(!incl_wc_verified.xml().contains("strip-incl-ref-comment"));
    let tampered_incl_wc = incl_wc_signed.replace(
        "<!-- keep-incl-si-comment -->",
        "<!-- altered-incl-si-comment -->",
    );
    assert!(matches!(
        verify_and_extract_signed(&tampered_incl_wc, &[rsa_cert], &incl_wc_policy),
        Err(CryptoError::InvalidSignature)
    ));

    // 7. ECDSA P-384 and P-521 signed by xmlsec1 and verified by samael.
    let cert_params = CertificateParams::new("idp.example.com", 30);
    for (label, spec, sig_alg, digest_alg) in [
        (
            "ec-p384",
            KeySpec::EcP384,
            SignatureAlgorithm::EcdsaSha384,
            DigestAlgorithm::Sha384,
        ),
        (
            "ec-p521",
            KeySpec::EcP521,
            SignatureAlgorithm::EcdsaSha512,
            DigestAlgorithm::Sha512,
        ),
    ] {
        let key = PrivateKey::generate(spec).unwrap();
        let cert = Certificate::self_signed(&key, &cert_params).unwrap();
        let (key_pem, _) = write_key_and_cert(&dir, label, &key, &cert);
        let sig = SigTemplate {
            uri: "#r-ec-gen",
            sig_alg,
            digest_alg,
            c14n_method: None,
            c14n_transform: Some(TRANSFORM_EXCL_C14N),
            inclusive_prefixes: None,
        }
        .render();
        let tmpl = format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="r-ec-gen">{sig}<samlp:Item>{label}</samlp:Item></samlp:Response>"#
        );
        let signed = xmlsec1_sign(&dir, label, &tmpl, &key_pem, None);
        assert!(
            verify_and_extract_signed(&signed, &[cert], &policy)
                .unwrap()
                .root_was_signed()
        );
    }
}

#[test]
#[ignore = "requires xmlsec1 CLI"]
fn c14n_byte_for_byte_matches_xmlsec1_store_references() {
    let dir = TempDir::new("c14n-diff");
    let policy = SignaturePolicy::default();
    let (rsa_key, rsa_cert) = rsa_3072_fixture();
    let (key_pem, cert_pem) = write_key_and_cert(&dir, "rsa", &rsa_key, &rsa_cert);

    let verify_against_xmlsec1 =
        |name: &str, signed: &str, verify_policy: &SignaturePolicy| -> String {
            let (stdout, stderr) = xmlsec1_verify_raw(&dir, name, signed, &cert_pem, None, true);
            let expected = extract_pre_digest(name, &stdout, &stderr);
            let verified =
                verify_and_extract_signed(signed, std::slice::from_ref(&rsa_cert), verify_policy)
                    .unwrap_or_else(|err| panic!("samael failed to verify `{name}`: {err}"));
            assert_eq!(
                verified.xml(),
                expected,
                "canonical pre-digest mismatch for `{name}`"
            );
            verified.into_xml()
        };
    let check_case = |name: &str, template: &str| -> String {
        let signed = xmlsec1_sign(&dir, name, template, &key_pem, None);
        verify_against_xmlsec1(name, &signed, &policy)
    };

    let excl_sig = |uri: &'static str, prefixes: Option<&'static str>| {
        SigTemplate {
            uri,
            sig_alg: SignatureAlgorithm::RsaSha256,
            digest_alg: DigestAlgorithm::Sha256,
            c14n_method: None,
            c14n_transform: Some(TRANSFORM_EXCL_C14N),
            inclusive_prefixes: prefixes,
        }
        .render()
    };

    // 1. Aliased prefixes bound to the same namespace URI.
    check_case(
        "aliased-prefixes",
        &format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:a="urn:example:same" xmlns:b="urn:example:same" ID="r-alias">{}<a:One b:attr="1" a:other="2"><b:Two>val</b:Two></a:One></samlp:Response>"#,
            excl_sig("#r-alias", None),
        ),
    );

    // 2. `xmlns=""` deferral without `#default` vs with `#default` in PrefixList.
    let without_default = check_case(
        "xmlns-empty-deferred",
        &format!(
            r#"<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:p="urn:example:p" ID="r-def">{}<p:Wrap xmlns=""><Unqualified/><p:Other/></p:Wrap></Response>"#,
            excl_sig("#r-def", None),
        ),
    );
    let with_default = check_case(
        "xmlns-empty-prefixlist-default",
        &format!(
            r#"<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:p="urn:example:p" ID="r-def">{}<p:Wrap xmlns=""><Unqualified/><p:Other/></p:Wrap></Response>"#,
            excl_sig("#r-def", Some("#default")),
        ),
    );
    assert_ne!(without_default, with_default);

    // 3. `URI=""` with outside-root PIs vs `URI="#id"`.
    let pi_template = |uri| {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<?before-pi hello?>
<Document ID="r-pi">{}<Item><?empty-pi?></Item></Document>
<?after-pi world?>"#,
            excl_sig(uri, None),
        )
    };
    let pi_empty_uri = check_case("outside-root-pi-empty-uri", &pi_template(""));
    let pi_id_uri = check_case("outside-root-pi-id-uri", &pi_template("#r-pi"));
    assert!(pi_empty_uri.starts_with("<?before-pi hello?>\n"));
    assert!(pi_empty_uri.ends_with("\n<?after-pi world?>"));
    assert!(!pi_id_uri.contains("before-pi"));
    assert_ne!(pi_empty_uri, pi_id_uri);

    // 4. Attributes sorted by `(ns_uri, local_name)` (prefix `z` has earlier URI than `a`).
    check_case(
        "attr-sort-order",
        &format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:z="urn:a:first" xmlns:a="urn:z:last" ID="r-attrs" b="1" a="2" a:x="3" z:y="4" z:a="5">{}</samlp:Response>"#,
            excl_sig("#r-attrs", None),
        ),
    );

    // 5. Comments stripped by same-document reference (both Exclusive and ExclusiveWithComments).
    let comments_excl = check_case(
        "comments-stripped-excl",
        &format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="r-comments"><!-- strip -->{}<samlp:Body>before<!-- mid -->after</samlp:Body></samlp:Response>"#,
            excl_sig("#r-comments", None),
        ),
    );
    assert!(!comments_excl.contains("<!--"));

    let comments_wc_sig = SigTemplate {
        uri: "#r-comments-wc",
        sig_alg: SignatureAlgorithm::RsaSha256,
        digest_alg: DigestAlgorithm::Sha256,
        c14n_method: None,
        c14n_transform: Some(TRANSFORM_EXCL_C14N_WITH_COMMENTS),
        inclusive_prefixes: None,
    }
    .render();
    let comments_wc = check_case(
        "comments-stripped-excl-with-comments",
        &format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="r-comments-wc"><!-- strip -->{comments_wc_sig}<samlp:Body>before<!-- mid -->after</samlp:Body></samlp:Response>"#
        ),
    );
    assert!(!comments_wc.contains("<!--"));

    // 6. Character escaping (`&#xD;`, `&#xA;`, `&#x9;`, and `>` in text vs attribute).
    check_case(
        "escaping-whitespace-and-gt",
        &format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="r-esc" attr="a&#x9;b&#xA;c&#xD;d&quot;e&amp;f&lt;g&gt;h">{}<samlp:Text>1 &lt; 2 &gt; 0 &amp; 3 > 2&#xD;line2&#xA;tab&#x9;end</samlp:Text></samlp:Response>"#,
            excl_sig("#r-esc", None),
        ),
    );

    // 7. Single-transform `[enveloped-signature]` implicit Inclusive C14N with `xml:*`
    // inheritance (`xml:lang`, `xml:space`, `xml:base`) and empty `xml:lang=""` shadowing
    // (rejected under default policy; requires Inclusive C14N opt-in).
    let incl_policy = policy
        .clone()
        .allow_canonicalization_algorithm(C14nAlgorithm::Inclusive);
    let check_implicit_inclusive_case = |name: &str, template: &str| -> String {
        let signed = xmlsec1_sign(&dir, name, template, &key_pem, None);
        assert!(matches!(
            verify_and_extract_signed(&signed, std::slice::from_ref(&rsa_cert), &policy),
            Err(CryptoError::TransformNotAllowed { ref transform })
                if transform == TRANSFORM_INCL_C14N
        ));
        verify_against_xmlsec1(name, &signed, &incl_policy)
    };
    let single_sig = SigTemplate {
        uri: "#a-inc",
        sig_alg: SignatureAlgorithm::RsaSha256,
        digest_alg: DigestAlgorithm::Sha256,
        c14n_method: None,
        c14n_transform: None,
        inclusive_prefixes: None,
    }
    .render();
    let single_xml = check_implicit_inclusive_case(
        "single-transform-xml-lang",
        &format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:unused="urn:example:unused" xml:lang="en-US" xml:space="preserve" xml:base="https://idp.example.com/base/" ID="r-inc"><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a-inc"><saml:Issuer>https://idp.example.com</saml:Issuer>{single_sig}</saml:Assertion></samlp:Response>"#
        ),
    );
    assert!(single_xml.contains(r#"xml:lang="en-US""#));
    assert!(single_xml.contains(r#"xml:base="https://idp.example.com/base/""#));
    assert!(single_xml.contains(r#"xml:space="preserve""#));
    assert!(single_xml.contains(r#"xmlns:unused="urn:example:unused""#));

    let shadowed_xml = check_implicit_inclusive_case(
        "single-transform-xml-lang-empty-shadow",
        &format!(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xml:lang="en-US" xml:space="preserve" xml:base="https://idp.example.com/base/" ID="r-inc"><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xml:lang="" ID="a-inc"><saml:Issuer>https://idp.example.com</saml:Issuer>{single_sig}</saml:Assertion></samlp:Response>"#
        ),
    );
    assert!(shadowed_xml.contains(r#"xml:lang="""#));
    assert!(!shadowed_xml.contains(r#"xml:lang="en-US""#));
    assert!(shadowed_xml.contains(r#"xml:base="https://idp.example.com/base/""#));
    assert!(shadowed_xml.contains(r#"xml:space="preserve""#));

    // 8. Dual-signed Response + Assertion (outer Response pre-digest keeps inner signature intact).
    let outer_sig = excl_sig("#r-dual", None);
    let inner_sig = excl_sig("#a-dual", None);
    let dual_tmpl = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="r-dual">{outer_sig}<saml:Assertion ID="a-dual">{inner_sig}<saml:Issuer>https://idp.example.com</saml:Issuer></saml:Assertion></samlp:Response>"#
    );
    let inner_signed = xmlsec1_sign(
        &dir,
        "dual-inner",
        &dual_tmpl,
        &key_pem,
        Some(INNER_ASSERTION_SIG_XPATH),
    );
    let dual_signed = xmlsec1_sign(
        &dir,
        "dual-outer",
        &inner_signed,
        &key_pem,
        Some(OUTER_RESPONSE_SIG_XPATH),
    );
    let (stdout, stderr) = xmlsec1_verify_raw(
        &dir,
        "dual-outer",
        &dual_signed,
        &cert_pem,
        Some(OUTER_RESPONSE_SIG_XPATH),
        true,
    );
    let expected_dual = extract_pre_digest("dual-outer", &stdout, &stderr);
    let verified_dual =
        verify_and_extract_signed(&dual_signed, std::slice::from_ref(&rsa_cert), &policy).unwrap();
    assert!(verified_dual.root_was_signed());
    assert_eq!(verified_dual.xml(), expected_dual);

    // 9. Bare `\r` before `&amp;` normalizes to `\n` per XML 1.0 §2.11 (not `&#xD;`).
    // Re-insert the raw `\r` after `xmlsec1 --sign` (which emits normalized `\n`) so both
    // parsers observe the unnormalized CR directly before the entity reference.
    let cr_lf_tmpl = format!(
        "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"r-cr\">{}<samlp:Text>a\n&amp;b</samlp:Text></samlp:Response>",
        excl_sig("#r-cr", None),
    );
    let cr_signed = xmlsec1_sign(&dir, "bare-cr-before-amp", &cr_lf_tmpl, &key_pem, None)
        .replace("a\n&amp;b", "a\r&amp;b");
    assert!(cr_signed.contains("a\r&amp;b"));
    let (stdout, stderr) = xmlsec1_verify_raw(
        &dir,
        "bare-cr-before-amp",
        &cr_signed,
        &cert_pem,
        None,
        true,
    );
    let expected_cr = extract_pre_digest("bare-cr-before-amp", &stdout, &stderr);
    let verified_cr =
        verify_and_extract_signed(&cr_signed, std::slice::from_ref(&rsa_cert), &policy)
            .expect("samael should normalize bare CR before &amp; to LF");
    assert_eq!(verified_cr.xml(), expected_cr);
    assert!(verified_cr.xml().contains("a\n&amp;b"));

    let cr_raw_tmpl = cr_lf_tmpl.replace("a\n&amp;b", "a\r&amp;b");
    let cr_samael_signed = sign_xml(&cr_raw_tmpl, &rsa_key, &policy).unwrap();
    assert!(cr_samael_signed.contains("a\r&amp;b"));
    xmlsec1_verify_raw(
        &dir,
        "bare-cr-before-amp-samael-sign",
        &cr_samael_signed,
        &cert_pem,
        None,
        false,
    );

    // Bare `\r` before `&amp;` inside an attribute value normalizes to space per XML 1.0
    // §2.11 + §3.3.3, while `sign_xml` preserves the untouched raw `\r` in its output.
    let attr_cr_space_tmpl = format!(
        "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"r-cr-attr\" val=\"a &amp;b\">{}</samlp:Response>",
        excl_sig("#r-cr-attr", None),
    );
    let attr_cr_signed = xmlsec1_sign(
        &dir,
        "bare-cr-attr-before-amp",
        &attr_cr_space_tmpl,
        &key_pem,
        None,
    )
    .replace("val=\"a &amp;b\"", "val=\"a\r&amp;b\"");
    assert!(attr_cr_signed.contains("val=\"a\r&amp;b\""));
    let (stdout, stderr) = xmlsec1_verify_raw(
        &dir,
        "bare-cr-attr-before-amp",
        &attr_cr_signed,
        &cert_pem,
        None,
        true,
    );
    let expected_attr_cr = extract_pre_digest("bare-cr-attr-before-amp", &stdout, &stderr);
    let verified_attr_cr =
        verify_and_extract_signed(&attr_cr_signed, std::slice::from_ref(&rsa_cert), &policy)
            .expect("samael should normalize bare CR before &amp; in attribute to space");
    assert_eq!(verified_attr_cr.xml(), expected_attr_cr);
    assert!(verified_attr_cr.xml().contains("val=\"a &amp;b\""));

    let attr_cr_raw_tmpl = attr_cr_space_tmpl.replace("val=\"a &amp;b\"", "val=\"a\r&amp;b\"");
    let attr_cr_samael_signed = sign_xml(&attr_cr_raw_tmpl, &rsa_key, &policy).unwrap();
    assert!(attr_cr_samael_signed.contains("val=\"a\r&amp;b\""));
    xmlsec1_verify_raw(
        &dir,
        "bare-cr-attr-before-amp-samael-sign",
        &attr_cr_samael_signed,
        &cert_pem,
        None,
        false,
    );

    // 10. Depth-3 subtree with `xmlns=""` overriding an outer default namespace (`xmlns="urn:u"`).
    // Cross-checks `c14n.rs`'s outer-to-inner ancestor replay directly against `xmlsec1`.
    let d3_tmpl = format!(
        r#"<r xmlns="urn:u"><mid xmlns=""><Assertion ID="_d3">{}x</Assertion></mid></r>"#,
        excl_sig("#_d3", None),
    );
    let d3_signed = sign_xml(&d3_tmpl, &rsa_key, &policy)
        .expect("samael should sign depth-3 Assertion under xmlns=\"\"");
    // Unsigned-root depth-3 documents are intentionally rejected by `verify_and_extract_signed`
    // (only a signed root or a direct-child `Assertion` of a SAML `Response` is permitted).
    assert!(matches!(
        verify_and_extract_signed(&d3_signed, std::slice::from_ref(&rsa_cert), &policy),
        Err(CryptoError::InvalidSignature)
    ));
    let d3_path = dir.write("depth3-xmlns-undecl.verify.xml", &d3_signed);
    let d3_output = Command::new("xmlsec1")
        .arg("--verify")
        .arg("--lax-key-search")
        .arg("--pubkey-cert-pem")
        .arg(&cert_pem)
        .arg("--store-references")
        .arg("--verbose")
        .arg("--id-attr:ID")
        .arg("Assertion")
        .arg(&d3_path)
        .output()
        .expect("failed to execute xmlsec1 --verify");
    let d3_stdout = String::from_utf8(d3_output.stdout).expect("xmlsec1 stdout was not UTF-8");
    let d3_stderr = String::from_utf8(d3_output.stderr).expect("xmlsec1 stderr was not UTF-8");
    assert!(
        d3_output.status.success() && (d3_stdout.contains("OK") || d3_stderr.contains("OK")),
        "xmlsec1 --verify failed for `depth3-xmlns-undecl` (status: {}).\nstdout:\n{d3_stdout}\nstderr:\n{d3_stderr}",
        d3_output.status,
    );
    let d3_expected = extract_pre_digest("depth3-xmlns-undecl", &d3_stdout, &d3_stderr);
    assert_eq!(d3_expected, r#"<Assertion ID="_d3">x</Assertion>"#);

    // Also wrap the signed depth-3 `<Assertion>` inside a signed root `<r>` so
    // `verify_and_extract_signed` exercises and validates the depth-3 inner digest as well.
    let d3_dual_tmpl = d3_signed.replacen(
        r#"<r xmlns="urn:u">"#,
        &format!(
            r#"<r xmlns="urn:u" ID="_d3_root">{}"#,
            excl_sig("#_d3_root", None)
        ),
        1,
    );
    let d3_dual_signed = sign_xml(&d3_dual_tmpl, &rsa_key, &policy)
        .expect("samael should sign outer root wrapping depth-3 Assertion");
    let d3_dual_verified = verify_and_extract_signed(&d3_dual_signed, &[rsa_cert], &policy)
        .expect("samael should verify dual-signed depth-3 Assertion document");
    assert!(d3_dual_verified.root_was_signed());
}

#[test]
#[ignore = "requires xmlsec1 CLI"]
fn samael_dual_signed_response_verified_by_xmlsec1() {
    let dir = TempDir::new("samael-dual");
    let policy = SignaturePolicy::default();
    let (rsa_key, rsa_cert) = rsa_3072_fixture();
    let cert_pem = dir.write("rsa.cert.pem", rsa_cert.to_pem().unwrap());

    let inner_sig = SigTemplate {
        uri: "#a-dual",
        sig_alg: SignatureAlgorithm::RsaSha256,
        digest_alg: DigestAlgorithm::Sha256,
        c14n_method: None,
        c14n_transform: Some(TRANSFORM_EXCL_C14N),
        inclusive_prefixes: None,
    }
    .render();
    let outer_sig = SigTemplate {
        uri: "#r-dual",
        sig_alg: SignatureAlgorithm::RsaSha256,
        digest_alg: DigestAlgorithm::Sha256,
        c14n_method: None,
        c14n_transform: Some(TRANSFORM_EXCL_C14N),
        inclusive_prefixes: None,
    }
    .render();

    // `sign_xml` signs the first empty `<ds:Signature>` in document order, so sign the inner
    // Assertion before inserting the outer Response `<ds:Signature>` template.
    let inner_template = format!(
        r#"<saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="r-dual" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:Issuer>https://idp.example.com</saml2:Issuer><!--outer-sig--><saml2:Assertion ID="a-dual" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:Issuer>https://idp.example.com</saml2:Issuer>{inner_sig}</saml2:Assertion></saml2p:Response>"#
    );
    let inner_signed = sign_xml(&inner_template, &rsa_key, &policy).unwrap();
    assert!(!inner_signed.contains("<ds:SignatureValue/>"));

    let outer_template = inner_signed.replace("<!--outer-sig-->", &outer_sig);
    let dual_signed = sign_xml(&outer_template, &rsa_key, &policy).unwrap();
    assert!(!dual_signed.contains("<ds:SignatureValue/>"));

    xmlsec1_verify_raw(
        &dir,
        "dual-inner-verify",
        &dual_signed,
        &cert_pem,
        Some(INNER_ASSERTION_SIG_XPATH),
        false,
    );
    xmlsec1_verify_raw(
        &dir,
        "dual-outer-verify",
        &dual_signed,
        &cert_pem,
        Some(OUTER_RESPONSE_SIG_XPATH),
        false,
    );

    let verified = verify_and_extract_signed(&dual_signed, &[rsa_cert], &policy).unwrap();
    assert!(verified.root_was_signed());
    assert_eq!(verified.root_local_name(), "Response");
    assert_eq!(verified.xml().matches("<ds:SignatureValue>").count(), 1);
}

fn xmlsec1_encrypt(
    dir: &TempDir,
    name: &str,
    template_xml: &str,
    payload_xml: &str,
    cert_pem: &Path,
    session_key: &str,
) -> String {
    let template_path = dir.write(&format!("{name}.tmpl.xml"), template_xml);
    let payload_path = dir.write(&format!("{name}.data.xml"), payload_xml);
    let output_path = dir.path.join(format!("{name}.enc.xml"));

    let output = Command::new("xmlsec1")
        .arg("--encrypt")
        .arg("--lax-key-search")
        .arg("--pubkey-cert-pem:recipient")
        .arg(cert_pem)
        .arg("--session-key")
        .arg(session_key)
        .arg("--xml-data")
        .arg(&payload_path)
        .arg("--output")
        .arg(&output_path)
        .arg(&template_path)
        .output()
        .expect("failed to execute xmlsec1 --encrypt");
    assert!(
        output.status.success(),
        "xmlsec1 --encrypt failed for `{name}` (status: {}).\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    fs::read_to_string(&output_path).expect("failed to read xmlsec1 encrypted output")
}

fn strip_xml_decl(xml: &str) -> &str {
    let trimmed = xml.trim_start();
    if let Some(rest) = trimmed.strip_prefix("<?xml")
        && let Some(end) = rest.find("?>")
    {
        return rest[end + 2..].trim_start();
    }
    trimmed
}

#[test]
#[ignore = "requires openssl CLI"]
fn self_signed_certs_verified_by_openssl() {
    let dir = TempDir::new("openssl-cert");
    let now: Timestamp = "2025-06-01T00:00:00Z".parse().unwrap();
    let attime = now.as_second().to_string();
    let params = CertificateParams::new("idp.example.com", 365);

    // `-attime` makes verification deterministic across host clocks; `-check_ss_sig` verifies
    // the self-signature under OpenSSL 3.x (as provided by `samael-xmlsec-diff`).
    for (label, spec) in [
        ("rsa-2048", KeySpec::Rsa2048),
        ("ec-p256", KeySpec::EcP256),
        ("ec-p384", KeySpec::EcP384),
        ("ec-p521", KeySpec::EcP521),
    ] {
        let key = PrivateKey::generate(spec).unwrap();
        let cert = Certificate::self_signed_at(&key, &params, now).unwrap();
        let cert_pem = dir.write(&format!("{label}.cert.pem"), cert.to_pem().unwrap());

        let verify = Command::new("openssl")
            .arg("verify")
            .arg("-attime")
            .arg(&attime)
            .arg("-check_ss_sig")
            .arg("-CAfile")
            .arg(&cert_pem)
            .arg(&cert_pem)
            .output()
            .expect("failed to execute openssl verify");
        assert!(
            verify.status.success(),
            "openssl verify failed for `{label}` (status: {}).\nstdout:\n{}\nstderr:\n{}",
            verify.status,
            String::from_utf8_lossy(&verify.stdout),
            String::from_utf8_lossy(&verify.stderr),
        );

        let inspect = Command::new("openssl")
            .arg("x509")
            .arg("-in")
            .arg(&cert_pem)
            .arg("-noout")
            .arg("-text")
            .output()
            .expect("failed to execute openssl x509");
        assert!(
            inspect.status.success(),
            "openssl x509 failed for `{label}` (status: {}).\nstdout:\n{}\nstderr:\n{}",
            inspect.status,
            String::from_utf8_lossy(&inspect.stdout),
            String::from_utf8_lossy(&inspect.stderr),
        );
    }
}

#[test]
#[ignore = "requires xmlsec1 CLI"]
fn xmlsec1_encrypt_decrypted_by_samael() {
    const PAYLOAD: &str = r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_enc-1" Version="2.0" IssueInstant="2025-06-01T00:00:00Z"><saml:Issuer>https://idp.example.com</saml:Issuer></saml:Assertion>"#;

    let dir = TempDir::new("xmlsec1-encrypt");
    // Reuse the 3072-bit RSA fixture (no restrictive KeyUsage extension) for xmlsec1 encryption.
    let (rsa_key, rsa_cert) = rsa_3072_fixture();
    let cert_pem = dir.write("recipient.cert.pem", rsa_cert.to_pem().unwrap());

    let encrypt_and_parse = |label: &str,
                             session_key: &str,
                             content_alg: &str,
                             key_transport_alg: &str,
                             kt_params: &str|
     -> EncryptedAssertion {
        let template = format!(
            concat!(
                r#"<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="{XMLENC_ELEMENT_TYPE}">"#,
                r#"<xenc:EncryptionMethod Algorithm="{content_alg}"/>"#,
                r#"<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
                r#"<xenc:EncryptedKey>"#,
                r#"<xenc:EncryptionMethod Algorithm="{key_transport_alg}">{kt_params}</xenc:EncryptionMethod>"#,
                r#"<ds:KeyInfo><ds:KeyName>recipient</ds:KeyName></ds:KeyInfo>"#,
                r#"<xenc:CipherData><xenc:CipherValue/></xenc:CipherData>"#,
                r#"</xenc:EncryptedKey>"#,
                r#"</ds:KeyInfo>"#,
                r#"<xenc:CipherData><xenc:CipherValue/></xenc:CipherData>"#,
                r#"</xenc:EncryptedData>"#,
            ),
            XMLENC_ELEMENT_TYPE = XMLENC_ELEMENT_TYPE,
            content_alg = content_alg,
            key_transport_alg = key_transport_alg,
            kt_params = kt_params,
        );
        let encrypted = xmlsec1_encrypt(&dir, label, &template, PAYLOAD, &cert_pem, session_key);
        let encrypted_data = strip_xml_decl(&encrypted);
        let wrapped = format!(
            r#"<saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r-enc" Version="2.0" IssueInstant="2025-06-01T00:00:00Z"><saml2p:Status><saml2p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></saml2p:Status><saml2:EncryptedAssertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion">{encrypted_data}</saml2:EncryptedAssertion></saml2p:Response>"#
        );
        wrapped
            .parse::<Response>()
            .unwrap_or_else(|err| panic!("failed to parse Response for `{label}`: {err}"))
            .encrypted_assertion
            .unwrap_or_else(|| panic!("missing EncryptedAssertion for `{label}`"))
    };

    let run_case = |label: &str,
                    session_key: &str,
                    content_alg: &str,
                    key_transport_alg: &str,
                    kt_params: &str| {
        let ea = encrypt_and_parse(
            label,
            session_key,
            content_alg,
            key_transport_alg,
            kt_params,
        );
        let decrypted = ea
            .decrypt_to_xml(&rsa_key)
            .unwrap_or_else(|err| panic!("samael failed to decrypt `{label}`: {err}"));
        assert_eq!(
            decrypted.as_bytes(),
            PAYLOAD.as_bytes(),
            "decrypted payload mismatch for `{label}`"
        );
    };

    let oaep_params = |digest: DigestAlgorithm, mgf: MgfAlgorithm| {
        format!(
            r#"<ds:DigestMethod Algorithm="{}"/><xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" Algorithm="{}"/>"#,
            digest.uri(),
            mgf.uri(),
        )
    };

    #[cfg(feature = "sha1")]
    {
        run_case(
            "aes256-cbc-oaep-mgf1p",
            "aes-256",
            ContentEncryptionAlgorithm::Aes256Cbc.uri(),
            XMLENC_RSA_OAEP_MGF1P,
            "",
        );
        let oaep_sha1_params = oaep_params(DigestAlgorithm::Sha1, MgfAlgorithm::Mgf1Sha1);
        run_case(
            "aes128-gcm-oaep-sha1",
            "aes-128",
            ContentEncryptionAlgorithm::Aes128Gcm.uri(),
            XMLENC_RSA_OAEP,
            &oaep_sha1_params,
        );
        let oaep_sha256_mgf1_sha1_params =
            oaep_params(DigestAlgorithm::Sha256, MgfAlgorithm::Mgf1Sha1);
        run_case(
            "aes128-gcm-oaep-sha256-mgf1sha1",
            "aes-128",
            ContentEncryptionAlgorithm::Aes128Gcm.uri(),
            XMLENC_RSA_OAEP,
            &oaep_sha256_mgf1_sha1_params,
        );
    }

    let oaep_sha256_params = oaep_params(DigestAlgorithm::Sha256, MgfAlgorithm::Mgf1Sha256);
    run_case(
        "aes128-gcm-oaep-sha256",
        "aes-128",
        ContentEncryptionAlgorithm::Aes128Gcm.uri(),
        XMLENC_RSA_OAEP,
        &oaep_sha256_params,
    );
    run_case(
        "aes256-gcm-oaep-sha256",
        "aes-256",
        ContentEncryptionAlgorithm::Aes256Gcm.uri(),
        XMLENC_RSA_OAEP,
        &oaep_sha256_params,
    );

    #[cfg(feature = "rsa-1-5")]
    {
        let label = "aes256-cbc-rsa-1_5";
        let ea = encrypt_and_parse(
            label,
            "aes-256",
            ContentEncryptionAlgorithm::Aes256Cbc.uri(),
            XMLENC_RSA_1_5,
            "",
        );
        assert!(matches!(
            ea.decrypt_to_xml(&rsa_key),
            Err(CryptoError::EncryptedAssertionKeyMethodUnsupported { .. })
        ));
        let decrypted = ea
            .decrypt_to_xml_allowing_rsa_1_5(&rsa_key)
            .unwrap_or_else(|err| panic!("samael failed to decrypt `{label}`: {err}"));
        assert_eq!(
            decrypted.as_bytes(),
            PAYLOAD.as_bytes(),
            "decrypted payload mismatch for `{label}`"
        );
    }
}
