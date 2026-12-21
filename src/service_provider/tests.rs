use std::io::Read;

use aes::{Aes128, Aes192, Aes256};
use aes_gcm::aead::consts::U12;
use aes_gcm::aead::inout::InOutBuf;
use aes_gcm::aead::{AeadInOut, KeyInit, Nonce};
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm};
use base64::{Engine as _, engine::general_purpose};
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockModeEncrypt as _, KeyIvInit as _};
use flate2::read::DeflateDecoder;
use getrandom::SysRng;
use jiff::{SignedDuration, Timestamp};
use rsa::PublicKey as RsaPublicKey;
use rsa::pkcs8::DecodePublicKey as _;
use rsa::traits::{PublicKeyParts as _, RandomizedEncryptor as _};
use samael_core::algorithms::{
    DEFAULT_ALLOWED_DIGEST_ALGORITHMS, DEFAULT_ALLOWED_SIGNATURE_ALGORITHMS,
};
use samael_core::ns::{
    DEFAULT_MAX_XML_BYTES, DEFAULT_MAX_XML_DEPTH, NAMEID_FORMAT_ENCRYPTED, NAMEID_FORMAT_ENTITY,
    SAML_ASSERTION_NS, XMLENC_AES128_CBC, XMLENC_AES128_GCM, XMLENC_AES192_CBC, XMLENC_AES192_GCM,
    XMLENC_AES256_CBC, XMLENC_AES256_GCM, XMLENC_RSA_1_5, XMLENC_RSA_OAEP, XMLENC_RSA_OAEP_MGF1P,
};
use samael_core::signature::Signature;
use samael_core::traits::{ParseError, ToXml, XmlWriteError, deserialize_xml_bounded_strict_root};
use samael_core::url::{UrlError, percent_decode_form_strict, split_uri_query_fragment};
use samael_crypto::{
    Certificate, CryptoError, KeyAlgorithm, PrivateKey, SignaturePolicy, SigningCredentials,
    SystemRng, UrlVerifier, sign_xml, verify_and_extract_signed,
};
use samael_metadata::{Binding, EncryptionMethod, EntityDescriptor, NameIdFormat};
use samael_schema::{Assertion, AuthnRequest, Response};
use sha2::Sha256;

use crate::cert_cache::ActiveCerts;
use crate::{AuthnRequestSignExt, EncryptedAssertionExt, SignXmlError};

use super::{
    AuthnRequestBindingExt, ConfigError, DecryptionConfig, Error, ExpectedRequest,
    MAX_DECRYPTION_KEYS, PostBinding, ServiceProvider, ServiceProviderBuilder,
};

type Aes192Gcm = AesGcm<Aes192, U12>;

const TEST_IDP_KEY_DER: &[u8] = include_bytes!("../../test_vectors/idp_private_key.der");
const TEST_IDP_CERT_DER: &[u8] = include_bytes!("../../test_vectors/idp_cert.der");
const TEST_LEGACY_CERT_PEM: &str = include_str!("../../test_vectors/cert.pem");
const TEST_SP_CERT_PEM: &str = include_str!("../../test_vectors/sp_cert.pem");
const TEST_SP_PRIVATE_PEM: &[u8] = include_bytes!("../../test_vectors/sp_private.pem");
const TEST_EC_PRIVATE_PEM: &[u8] = include_bytes!("../../test_vectors/ec_private.pem");
const TEST_EC_CERT_DER: &[u8] = include_bytes!("../../test_vectors/ec_cert.der");

const SP_ENTITY_ID: &str = "https://sp.example.com/metadata";
const SP_ACS_URL: &str = "https://sp.example.com/acs";
const SP_SLO_URL: &str = "https://sp.example.com/slo";
const IDP_ENTITY_ID: &str = "https://idp.example.com/metadata";

fn strip_pem_headers(pem: &str) -> String {
    pem.lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>()
}

fn ts(s: &str) -> Timestamp {
    s.parse().expect("valid test timestamp")
}

fn idp_private_key() -> PrivateKey {
    PrivateKey::from_rsa_pkcs1_der(TEST_IDP_KEY_DER).unwrap()
}

fn idp_cert() -> Certificate {
    Certificate::from_der(TEST_IDP_CERT_DER).unwrap()
}

fn idp_cert_b64() -> String {
    idp_cert().to_base64()
}

fn sp_private_key() -> PrivateKey {
    PrivateKey::from_pem(TEST_SP_PRIVATE_PEM).unwrap()
}

fn sp_cert() -> Certificate {
    Certificate::from_pem(TEST_SP_CERT_PEM.as_bytes()).unwrap()
}

fn ec_private_key() -> PrivateKey {
    PrivateKey::from_pem(TEST_EC_PRIVATE_PEM).unwrap()
}

fn ec_cert() -> Certificate {
    Certificate::from_der(TEST_EC_CERT_DER).unwrap()
}

fn rsa_pub(key: &PrivateKey) -> RsaPublicKey {
    RsaPublicKey::from_public_key_der(&key.public_key().to_spki_der().unwrap()).unwrap()
}

fn rsa_wrap_oaep_sha256(key: &PrivateKey, sym_key: &[u8]) -> Vec<u8> {
    rsa::oaep::EncryptingKey::<Sha256, Sha256>::new(rsa_pub(key))
        .encrypt_with_rng(&mut SysRng, sym_key)
        .unwrap()
}

fn rsa_wrap_pkcs1_v15(key: &PrivateKey, sym_key: &[u8]) -> Vec<u8> {
    rsa_pub(key)
        .pkcs1v15_encrypt_with_rng(&mut SysRng, sym_key)
        .unwrap()
}

fn encrypt_cbc<C>(key_len: usize, plaintext: &str) -> (Vec<u8>, Vec<u8>)
where
    C: aes::cipher::BlockCipherEncrypt,
    cbc::Encryptor<C>: cbc::cipher::KeyIvInit + cbc::cipher::BlockModeEncrypt,
{
    let sym_key = vec![0x33u8; key_len];
    let iv = [0x11u8; 16];
    let pt = plaintext.as_bytes();
    let pad_len = 16 - (pt.len() % 16);
    let mut padded = Vec::with_capacity(pt.len() + pad_len);
    padded.extend_from_slice(pt);
    for i in 0..(pad_len - 1) {
        padded.push(0xa0 + i as u8);
    }
    padded.push(pad_len as u8);

    let enc = cbc::Encryptor::<C>::new_from_slices(&sym_key, &iv).unwrap();
    let mut ct = vec![0u8; padded.len()];
    enc.encrypt_padded_b2b::<NoPadding>(&padded, &mut ct)
        .unwrap();

    let mut payload = Vec::with_capacity(iv.len() + ct.len());
    payload.extend_from_slice(&iv);
    payload.extend_from_slice(&ct);
    (sym_key, payload)
}

fn encrypt_gcm_bytes<C>(key_len: usize, pt: &[u8]) -> (Vec<u8>, Vec<u8>)
where
    C: AeadInOut + KeyInit,
    for<'a> Nonce<C>: TryFrom<&'a [u8]>,
{
    let sym_key = vec![0x44u8; key_len];
    let iv = [0x22u8; 12];
    let cipher = C::new_from_slice(&sym_key).unwrap();
    let nonce = Nonce::<C>::try_from(&iv[..]).ok().unwrap();
    let mut ct = vec![0u8; pt.len()];
    let buf = InOutBuf::new(pt, &mut ct[..]).unwrap();
    let tag = cipher.encrypt_inout_detached(&nonce, b"", buf).unwrap();

    let mut payload = Vec::with_capacity(iv.len() + ct.len() + tag.len());
    payload.extend_from_slice(&iv);
    payload.extend_from_slice(&ct);
    payload.extend_from_slice(&tag);
    (sym_key, payload)
}

fn encrypt_gcm<C>(key_len: usize, plaintext: &str) -> (Vec<u8>, Vec<u8>)
where
    C: AeadInOut + KeyInit,
    for<'a> Nonce<C>: TryFrom<&'a [u8]>,
{
    encrypt_gcm_bytes::<C>(key_len, plaintext.as_bytes())
}

fn wrap_encrypted_assertion_oaep256(
    wrapped_key: &[u8],
    value_alg: &str,
    ciphertext_payload: &[u8],
) -> String {
    let ek_b64 = general_purpose::STANDARD.encode(wrapped_key);
    let ev_b64 = general_purpose::STANDARD.encode(ciphertext_payload);
    format!(
        r##"<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:dsig="http://www.w3.org/2000/09/xmldsig#" Type="http://www.w3.org/2001/04/xmlenc#Element"><xenc:EncryptionMethod Algorithm="{value_alg}"/><dsig:KeyInfo xmlns:dsig="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="{XMLENC_RSA_OAEP}"><dsig:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" Algorithm="http://www.w3.org/2009/xmlenc11#mgf1sha256"/></xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>{ek_b64}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></dsig:KeyInfo><xenc:CipherData><xenc:CipherValue>{ev_b64}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion>"##
    )
}

fn wrap_encrypted_assertion_simple(
    key_alg: &str,
    wrapped_key: &[u8],
    value_alg: &str,
    ciphertext_payload: &[u8],
) -> String {
    let ek_b64 = general_purpose::STANDARD.encode(wrapped_key);
    let ev_b64 = general_purpose::STANDARD.encode(ciphertext_payload);
    format!(
        r##"<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" xmlns:dsig="http://www.w3.org/2000/09/xmldsig#" Type="http://www.w3.org/2001/04/xmlenc#Element"><xenc:EncryptionMethod Algorithm="{value_alg}"/><dsig:KeyInfo xmlns:dsig="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="{key_alg}"/><xenc:CipherData><xenc:CipherValue>{ek_b64}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></dsig:KeyInfo><xenc:CipherData><xenc:CipherValue>{ev_b64}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion>"##
    )
}

fn idp_metadata_with_cert(entity_id: &str, cert_b64: &str) -> EntityDescriptor {
    format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{entity_id}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data>
          <ds:X509Certificate>{cert_b64}</ds:X509Certificate>
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/slo"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#
    )
    .parse()
    .unwrap()
}

fn base_sp() -> ServiceProvider {
    ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .build_with_idp(idp_metadata_with_cert(IDP_ENTITY_ID, &idp_cert_b64()))
        .unwrap()
}

fn sp_with_decryption(dec: DecryptionConfig) -> ServiceProvider {
    ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .decryption(dec)
        .build_with_idp(idp_metadata_with_cert(IDP_ENTITY_ID, &idp_cert_b64()))
        .unwrap()
}

fn sample_assertion_xml(
    id: &str,
    issue_instant: &str,
    in_response_to: Option<&str>,
    conditions_xml: &str,
    authn_statement_xml: &str,
) -> String {
    let irt_attr = in_response_to
        .map(|v| format!(r#" InResponseTo="{v}""#))
        .unwrap_or_default();
    format!(
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ID="{id}" Version="2.0" IssueInstant="{issue_instant}">
  <saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer>
  <saml:Subject>
    <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">alice@example.com</saml:NameID>
    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
      <saml:SubjectConfirmationData NotOnOrAfter="2025-03-04T21:15:00Z" Recipient="{SP_ACS_URL}"{irt_attr}/>
    </saml:SubjectConfirmation>
  </saml:Subject>
  {conditions_xml}
  {authn_statement_xml}
</saml:Assertion>"#
    )
}

fn default_conditions_xml() -> String {
    format!(
        r#"<saml:Conditions NotBefore="2025-03-04T21:00:00Z" NotOnOrAfter="2025-03-04T21:15:00Z">
    <saml:AudienceRestriction>
      <saml:Audience>{SP_ENTITY_ID}</saml:Audience>
    </saml:AudienceRestriction>
  </saml:Conditions>"#
    )
}

fn default_authn_statement_xml() -> &'static str {
    r#"<saml:AuthnStatement AuthnInstant="2025-03-04T21:05:00Z" SessionNotOnOrAfter="2025-03-04T22:00:00Z" SessionIndex="sess-1">
    <saml:AuthnContext>
      <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef>
    </saml:AuthnContext>
  </saml:AuthnStatement>"#
}

fn sample_response_xml(
    id: &str,
    issue_instant: &str,
    destination: Option<&str>,
    in_response_to: Option<&str>,
    body_xml: &str,
) -> String {
    let dest_attr = destination
        .map(|v| format!(r#" Destination="{v}""#))
        .unwrap_or_default();
    let irt_attr = in_response_to
        .map(|v| format!(r#" InResponseTo="{v}""#))
        .unwrap_or_default();
    format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="{issue_instant}"{dest_attr}{irt_attr}>
  <saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer>
  <samlp:Status>
    <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
  </samlp:Status>
  {body_xml}
</samlp:Response>"#
    )
}

fn signature_template(reference_id: &str) -> String {
    format!(
        r##"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#{reference_id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature>"##
    )
}

fn sign_after_first_issuer_with(
    xml: &str,
    template: &str,
    key: &PrivateKey,
    policy: &SignaturePolicy,
) -> String {
    let marker = "</saml:Issuer>";
    let idx = xml.find(marker).expect("XML must contain </saml:Issuer>") + marker.len();
    let mut with_sig = String::with_capacity(xml.len() + template.len());
    with_sig.push_str(&xml[..idx]);
    with_sig.push_str(template);
    with_sig.push_str(&xml[idx..]);
    sign_xml(&with_sig, key, policy).expect("signing test XML should succeed")
}

fn sign_after_first_issuer(xml: &str, reference_id: &str) -> String {
    sign_after_first_issuer_with(
        xml,
        &signature_template(reference_id),
        &idp_private_key(),
        &SignaturePolicy::default(),
    )
}

#[cfg(feature = "sha1")]
fn sha1_opt_in_policy() -> SignaturePolicy {
    use samael_core::algorithms::{DigestAlgorithm, SignatureAlgorithm};
    SignaturePolicy::default()
        .allow_signature_algorithm(SignatureAlgorithm::RsaSha1)
        .allow_digest_algorithm(DigestAlgorithm::Sha1)
}

#[cfg(feature = "sha1")]
fn extract_first_certificate(xml: &str) -> String {
    let start = xml
        .find("<ds:X509Certificate>")
        .expect("response should contain a signing certificate");
    let start = start + "<ds:X509Certificate>".len();
    let end = xml[start..]
        .find("</ds:X509Certificate>")
        .expect("response should contain a closing certificate tag");
    xml[start..start + end].to_owned()
}

fn extract_query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then_some(v)
    })
}

fn static_assert_send_sync<T: std::error::Error + Send + Sync + 'static>() {}

#[test]
fn test_errors_are_send_sync_static() {
    static_assert_send_sync::<Error>();
    static_assert_send_sync::<ConfigError>();
    static_assert_send_sync::<SignXmlError>();
}

#[test]
fn test_builder_has_safe_defaults() {
    let cfg = ServiceProviderBuilder::new(SP_ENTITY_ID, SP_ACS_URL)
        .build_config()
        .unwrap();
    assert_eq!(cfg.entity_id(), SP_ENTITY_ID);
    assert_eq!(cfg.acs_url(), SP_ACS_URL);
    assert!(cfg.slo_url().is_none());
    assert!(cfg.signing_credentials().is_none());
    assert!(cfg.decryption().is_none());
    assert!(!cfg.force_authn());
    assert!(!cfg.authn_requests_signed());
    assert!(cfg.want_assertions_signed());
    assert_eq!(
        cfg.metadata_valid_duration(),
        SignedDuration::from_hours(48)
    );
    assert_eq!(cfg.max_issue_delay(), SignedDuration::from_secs(90));
    assert_eq!(cfg.max_clock_skew(), SignedDuration::from_secs(180));
    assert_eq!(
        cfg.signature_policy().signature_algorithms,
        DEFAULT_ALLOWED_SIGNATURE_ALGORITHMS
    );
    assert_eq!(
        cfg.signature_policy().digest_algorithms,
        DEFAULT_ALLOWED_DIGEST_ALGORITHMS
    );
    assert_eq!(*cfg.signature_policy(), SignaturePolicy::default());
}

#[test]
fn test_error_display_does_not_leak_secrets() {
    let err = Error::AssertionInResponseToInvalid {
        received: Some("received-id".to_owned()),
    };
    let rendered = err.to_string();
    assert_eq!(
        rendered,
        "SAML Assertion 'InResponseTo' does not match expected request policy or signed Response 'InResponseTo'"
    );
    assert!(!rendered.contains("received-id"));

    let resp_err = Error::ResponseInResponseToInvalid {
        received: Some("secret-pending-id".to_owned()),
    };
    assert_eq!(
        resp_err.to_string(),
        "SAML Response 'InResponseTo' does not match expected request policy"
    );
    assert!(!resp_err.to_string().contains("secret-pending-id"));
}

#[test]
fn test_builder_validation_and_config_errors() {
    let idp = idp_metadata_with_cert(IDP_ENTITY_ID, &idp_cert_b64());

    assert!(matches!(
        ServiceProvider::builder("   ", SP_ACS_URL).build_config(),
        Err(ConfigError::EmptyEntityId)
    ));
    assert!(matches!(
        ServiceProvider::builder(SP_ENTITY_ID, "javascript:alert(1)").build_config(),
        Err(ConfigError::InvalidAcsUrl(_))
    ));
    assert!(matches!(
        ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
            .slo_url("ftp://sp.example.com/slo")
            .build_config(),
        Err(ConfigError::InvalidSloUrl(_))
    ));
    assert!(matches!(
        ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
            .authn_name_id_format("  ")
            .build_config(),
        Err(ConfigError::EmptyNameIdFormat)
    ));
    assert!(matches!(
        ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
            .metadata_valid_duration(SignedDuration::from_secs(-1))
            .build_config(),
        Err(ConfigError::NegativeMetadataValidDuration)
    ));
    assert!(matches!(
        ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
            .max_issue_delay(SignedDuration::from_secs(-1))
            .build_config(),
        Err(ConfigError::InvalidTimingPolicy(_))
    ));
    assert!(matches!(
        ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
            .max_clock_skew(SignedDuration::from_secs(-5))
            .build_config(),
        Err(ConfigError::InvalidTimingPolicy(_))
    ));

    let mut idp_no_entity = idp;
    idp_no_entity.entity_id = String::new();
    assert!(matches!(
        ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL).build_with_idp(idp_no_entity),
        Err(ConfigError::MissingIdpEntityId)
    ));

    let idp_no_certs = EntityDescriptor {
        entity_id: IDP_ENTITY_ID.to_owned(),
        ..Default::default()
    };
    assert!(matches!(
        ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL).build_with_idp(idp_no_certs),
        Err(ConfigError::MissingIdpSigningCertificates)
    ));

    let idp_bad_cert = idp_metadata_with_cert(IDP_ENTITY_ID, "not-a-valid-der-cert");
    let bad_cert_err = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .build_with_idp(idp_bad_cert)
        .unwrap_err();
    assert!(matches!(
        bad_cert_err,
        ConfigError::InvalidIdpCertificate(_)
    ));
    let bad_cert_msg = bad_cert_err.to_string();
    assert!(
        bad_cert_msg.starts_with("IdP metadata certificate: Invalid X.509 certificate: "),
        "unexpected InvalidIdpCertificate display: {bad_cert_msg}"
    );
}

#[test]
fn test_decryption_config_rejects_non_rsa_and_cert_mismatch() {
    let err = DecryptionConfig::new(ec_private_key()).unwrap_err();
    assert!(matches!(
        err,
        ConfigError::UnsupportedDecryptionKeyAlgorithm(KeyAlgorithm::EcP256)
    ));
    assert_eq!(
        err.to_string(),
        "decryption private key must be an RSA key (got ECDSA P-256)"
    );

    let ec_creds = SigningCredentials::new(ec_private_key(), ec_cert()).unwrap();
    assert!(matches!(
        DecryptionConfig::from_credentials(&ec_creds),
        Err(ConfigError::UnsupportedDecryptionKeyAlgorithm(
            KeyAlgorithm::EcP256
        ))
    ));

    let mismatch = DecryptionConfig::new(sp_private_key())
        .unwrap()
        .with_certificate(idp_cert())
        .unwrap_err();
    assert!(matches!(
        mismatch,
        ConfigError::DecryptionCertificateMismatch
    ));

    let matched = DecryptionConfig::new(sp_private_key())
        .unwrap()
        .with_certificate(sp_cert())
        .unwrap();
    assert_eq!(matched.certificate(), Some(&sp_cert()));
    assert!(!matched.allows_rsa_1_5());
    assert!(!matched.allows_unsigned_cbc());
}

#[test]
fn test_sp_config_multi_tenant_with_idp() {
    let cfg = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .slo_url(SP_SLO_URL)
        .build_config()
        .unwrap();

    let idp_a = idp_metadata_with_cert("https://idp-a.example.com", &idp_cert_b64());
    let idp_b = idp_metadata_with_cert("https://idp-b.example.com", &ec_cert().to_base64());

    let sp_a = cfg.with_idp(idp_a).unwrap();
    let sp_b = cfg.with_idp(idp_b.clone()).unwrap();
    let sp_rebound = sp_a.with_idp(idp_b).unwrap();

    assert_eq!(sp_a.entity_id(), SP_ENTITY_ID);
    assert_eq!(sp_b.entity_id(), SP_ENTITY_ID);
    assert_eq!(sp_rebound.entity_id(), SP_ENTITY_ID);
    assert_eq!(sp_a.slo_url(), Some(SP_SLO_URL));
    assert_eq!(sp_a.idp_entity_id(), "https://idp-a.example.com");
    assert_eq!(sp_b.idp_entity_id(), "https://idp-b.example.com");
    assert_eq!(sp_rebound.idp_entity_id(), "https://idp-b.example.com");
    assert_eq!(sp_a.idp_signing_cert(0), Some(&idp_cert()));
    assert_eq!(sp_b.idp_signing_cert(0), Some(&ec_cert()));
    assert_eq!(sp_rebound.idp_signing_cert(0), Some(&ec_cert()));
}

#[test]
fn test_expired_idp_metadata_rejected() {
    let mut idp = idp_metadata_with_cert(IDP_ENTITY_ID, &idp_cert_b64());
    idp.valid_until = Some(ts("2025-03-04T21:05:00Z"));
    let sp = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .build_with_idp(idp)
        .unwrap();
    let err = sp
        .parse_xml_response_at(
            "<samlp:Response/>",
            ExpectedRequest::IdpInitiated,
            ts("2025-03-04T21:05:00Z"),
        )
        .expect_err("metadata at exact validUntil must be rejected");
    assert!(matches!(
        err,
        Error::MetadataExpired { valid_until } if valid_until == ts("2025-03-04T21:05:00Z")
    ));

    // HTTP-POST decoding rejects expired IdP metadata before base64 decoding/allocation.
    let post_err = sp
        .parse_post_response_at(
            "!!!not-base64!!!",
            ExpectedRequest::IdpInitiated,
            ts("2025-03-04T21:05:00Z"),
        )
        .expect_err("expired IdP metadata must fail before base64 decoding");
    assert!(matches!(
        post_err,
        Error::MetadataExpired { valid_until } if valid_until == ts("2025-03-04T21:05:00Z")
    ));

    let mut idp_role = idp_metadata_with_cert(IDP_ENTITY_ID, &idp_cert_b64());
    idp_role.idp_sso_descriptors[0].valid_until = Some(ts("2025-03-04T21:00:00Z"));
    let sp_role = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .build_with_idp(idp_role)
        .unwrap();
    let err = sp_role
        .parse_xml_response_at(
            "<samlp:Response/>",
            ExpectedRequest::IdpInitiated,
            ts("2025-03-04T21:05:00Z"),
        )
        .expect_err("expired matching IDPSSODescriptor must be rejected");
    assert!(matches!(
        err,
        Error::MetadataExpired { valid_until } if valid_until == ts("2025-03-04T21:00:00Z")
    ));
}

#[test]
fn test_active_certs_global_index_mapping_and_expired_descriptors() {
    let c0 = sp_cert().to_base64();
    let c1 = ec_cert().to_base64();
    let c2 = idp_cert_b64();
    let now = ts("2025-03-04T21:05:00Z");

    // Descriptor 0 expired -> contiguous slice with offset = 1.
    let xml_first_expired = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP_ENTITY_ID}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" validUntil="2025-03-04T21:00:00Z">
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{c0}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/slo-old"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso-old"/>
  </md:IDPSSODescriptor>
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" validUntil="2025-03-04T21:30:00Z">
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{c1}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
  </md:IDPSSODescriptor>
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" validUntil="2025-03-04T22:00:00Z">
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{c2}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/slo-new"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso-new"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#
    );
    let sp = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .build_with_idp(xml_first_expired.parse().unwrap())
        .unwrap();

    // idp_sso_url_at and idp_slo_url_at skip expired descriptor 0.
    assert_eq!(
        sp.idp_sso_url_at(Binding::HttpRedirect, now),
        Some("https://idp.example.com/sso-new")
    );
    assert_eq!(
        sp.idp_slo_url_at(Binding::HttpRedirect, now),
        Some("https://idp.example.com/slo-new")
    );
    assert_eq!(sp.idp_sso_url_at(Binding::HttpPost, now), None);

    let active = sp.active_idp_certs_at(now).unwrap();
    assert!(matches!(
        &active,
        ActiveCerts::Contiguous { slice, offset: 1 } if slice.len() == 2
    ));
    assert_eq!(active.global_index(0), 1);
    assert_eq!(active.global_index(1), 2);
    assert_eq!(
        sp.idp_signing_certs_at(now).unwrap(),
        vec![ec_cert(), idp_cert()]
    );

    let assertion_xml = sample_assertion_xml(
        "a-idx",
        "2025-03-04T21:05:00Z",
        Some("req-idx"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let signed = sign_after_first_issuer(
        &sample_response_xml(
            "r-idx",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-idx"),
            &assertion_xml,
        ),
        "r-idx",
    );
    let verified = sp
        .parse_xml_response_at(&signed, ExpectedRequest::One("req-idx"), now)
        .unwrap();
    assert_eq!(verified.signing_cert_index(), 2);
    assert_eq!(verified.signing_cert(), sp.idp_signing_cert(2).unwrap());

    let all_expired = ts("2025-03-04T22:00:00Z");
    assert!(matches!(
        sp.idp_signing_certs_at(all_expired),
        Err(Error::MetadataExpired { valid_until }) if valid_until == ts("2025-03-04T22:00:00Z")
    ));
    assert_eq!(sp.idp_sso_url_at(Binding::HttpRedirect, all_expired), None);

    // Middle descriptor expired -> Filtered { certs, indices: [0, 2] }.
    let xml_middle_expired = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP_ENTITY_ID}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" validUntil="2025-03-04T22:00:00Z">
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{c0}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
  </md:IDPSSODescriptor>
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" validUntil="2025-03-04T21:00:00Z">
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{c1}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
  </md:IDPSSODescriptor>
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" validUntil="2025-03-04T22:00:00Z">
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{c2}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#
    );
    let sp_mid = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .build_with_idp(xml_middle_expired.parse().unwrap())
        .unwrap();
    let active_mid = sp_mid.active_idp_certs_at(now).unwrap();
    assert!(matches!(
        &active_mid,
        ActiveCerts::Filtered { indices, .. } if indices.as_slice() == [0, 2]
    ));
    let verified_mid = sp_mid
        .parse_xml_response_at(&signed, ExpectedRequest::One("req-idx"), now)
        .unwrap();
    assert_eq!(verified_mid.signing_cert_index(), 2);
    assert_eq!(
        verified_mid.signing_cert(),
        sp_mid.idp_signing_cert(2).unwrap()
    );
}

#[test]
fn test_parse_post_rejects_oversized_input() {
    let sp = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .signature_policy(SignaturePolicy::default().with_max_xml_bytes(16))
        .build_with_idp(idp_metadata_with_cert(IDP_ENTITY_ID, &idp_cert_b64()))
        .unwrap();
    let huge = "A".repeat(40);
    let err = sp
        .parse_post_response_at(
            &huge,
            ExpectedRequest::IdpInitiated,
            ts("2025-03-04T21:05:00Z"),
        )
        .expect_err("oversized base64 payload must be rejected before full decode");
    assert!(matches!(
        err,
        Error::ParseSamlResponse(ParseError::InputTooLarge {
            actual: 40,
            max: 24
        })
    ));
}

#[test]
fn test_idp_signing_certs_rollover_and_protocol_and_multi_x509data() {
    let cert1 = idp_cert_b64();
    let cert2 = sp_cert().to_base64();
    let cert3 = ec_cert().to_base64();
    let xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP_ENTITY_ID}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:1.1:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{cert2}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
  </md:IDPSSODescriptor>
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{cert1}</ds:X509Certificate></ds:X509Data>
        <ds:X509Data><ds:X509Certificate>{cert3}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:KeyDescriptor>
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{cert2}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:KeyDescriptor use="">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{cert1}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:KeyDescriptor use="encryption">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{cert1}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#
    );
    let sp = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .build_with_idp(xml.parse().unwrap())
        .unwrap();

    let certs = sp.idp_signing_certs().unwrap();
    assert_eq!(certs, vec![idp_cert(), ec_cert(), sp_cert()]);
}

#[test]
fn test_sp_metadata_key_use_intermediates_and_encryption_methods() {
    let signing_creds = SigningCredentials::new(idp_private_key(), idp_cert())
        .unwrap()
        .with_intermediates(vec![ec_cert()]);
    let decryption = DecryptionConfig::new(sp_private_key())
        .unwrap()
        .with_certificate(sp_cert())
        .unwrap()
        .with_intermediates(vec![ec_cert()]);

    let cfg = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .signing_credentials(signing_creds.clone())
        .decryption(decryption)
        .authn_requests_signed(true)
        .want_assertions_signed(false)
        .metadata_valid_duration(SignedDuration::from_hours(12))
        .build_config()
        .unwrap();

    let now = ts("2025-03-04T00:00:00Z");
    let md = cfg.metadata_at(now).expect("metadata without slo succeeds");
    assert_eq!(md.entity_id, SP_ENTITY_ID);
    assert_eq!(md.valid_until, Some(ts("2025-03-04T12:00:00Z")));

    let sso = &md.sp_sso_descriptors[0];
    assert!(sso.single_logout_services.is_empty());
    assert!(sso.name_id_formats.is_empty());
    assert_eq!(sso.authn_requests_signed, Some(true));
    assert_eq!(sso.want_assertions_signed, Some(false));
    assert_eq!(sso.assertion_consumer_services[0].is_default, Some(true));

    assert_eq!(sso.key_descriptors.len(), 2);
    assert_eq!(sso.key_descriptors[0].key_use.as_deref(), Some("signing"));
    assert!(sso.key_descriptors[0].encryption_methods.is_empty());
    assert_eq!(
        sso.key_descriptors[0].key_info.x509_data[0].certificates,
        vec![idp_cert().to_base64(), ec_cert().to_base64()]
    );

    assert_eq!(
        sso.key_descriptors[1].key_use.as_deref(),
        Some("encryption")
    );
    let expected_methods = vec![
        EncryptionMethod::new(XMLENC_AES128_GCM),
        EncryptionMethod::new(XMLENC_AES192_GCM),
        EncryptionMethod::new(XMLENC_AES256_GCM),
        EncryptionMethod::rsa_oaep_sha256(),
        #[cfg(feature = "sha1")]
        EncryptionMethod::new(XMLENC_RSA_OAEP_MGF1P),
    ];
    assert_eq!(sso.key_descriptors[1].encryption_methods, expected_methods);
    let advertised: Vec<&str> = sso.key_descriptors[1]
        .encryption_methods
        .iter()
        .map(|m| m.algorithm.as_str())
        .collect();
    assert!(!advertised.contains(&XMLENC_RSA_1_5));
    assert!(!advertised.contains(&XMLENC_AES128_CBC));
    assert!(!advertised.contains(&XMLENC_AES192_CBC));
    assert!(!advertised.contains(&XMLENC_AES256_CBC));
    #[cfg(feature = "sha1")]
    assert!(advertised.contains(&XMLENC_RSA_OAEP_MGF1P));
    #[cfg(not(feature = "sha1"))]
    assert!(!advertised.contains(&XMLENC_RSA_OAEP_MGF1P));
    assert_eq!(
        sso.key_descriptors[1].key_info.x509_data[0].certificates,
        vec![sp_cert().to_base64(), ec_cert().to_base64()]
    );

    let xml = md.to_xml().unwrap();
    assert!(xml.contains(r#"isDefault="true""#));
    assert_eq!(xml.matches("<ds:X509Certificate>").count(), 4);

    // Signing credentials only -> only `use="signing"` emitted.
    let sign_only = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .signing_credentials(signing_creds)
        .build_config()
        .unwrap()
        .metadata_at(now)
        .unwrap();
    assert_eq!(sign_only.sp_sso_descriptors[0].key_descriptors.len(), 1);
    assert_eq!(
        sign_only.sp_sso_descriptors[0].key_descriptors[0]
            .key_use
            .as_deref(),
        Some("signing")
    );

    // Decryption key without certificate -> no KeyDescriptor emitted.
    let dec_no_cert = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .decryption(DecryptionConfig::new(sp_private_key()).unwrap())
        .build_config()
        .unwrap()
        .metadata_at(now)
        .unwrap();
    assert!(dec_no_cert.sp_sso_descriptors[0].key_descriptors.is_empty());
}

#[test]
fn test_make_authn_request_id_entropy_issuer_and_url_validation() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");
    let req = sp
        .make_authn_request_at("https://idp.example.com/sso", now)
        .unwrap();
    assert!(req.id.starts_with("id-"));
    let hex_part = req.id.strip_prefix("id-").unwrap();
    assert!(
        hex_part.len() >= 40 && hex_part.chars().all(|c| c.is_ascii_hexdigit()),
        "expected 160-bit request ID, got {}",
        req.id
    );
    assert_eq!(req.issue_instant, now);
    assert_eq!(req.issuer_value(), Some(SP_ENTITY_ID));

    assert!(matches!(
        sp.make_authn_request_at("javascript:alert(1)", now),
        Err(Error::InvalidDestinationUrl(_))
    ));
}

#[test]
fn test_authn_request_post_and_signed_post() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");

    let mut req = sp
        .make_authn_request_at("https://idp.example.com/sso?a=1&b=2", now)
        .unwrap();
    let html = req
        .post(r#"x" onclick="alert('1')" <&>"#)
        .unwrap()
        .to_html_form();
    assert!(html.contains(r#"action="https://idp.example.com/sso?a=1&amp;b=2""#));
    assert!(
        html.contains(r#"value="x&quot; onclick=&quot;alert(&#x27;1&#x27;)&quot; &lt;&amp;&gt;""#)
    );
    assert!(!html.contains("onclick=\"alert"));

    let html_no_relay = req.post("").unwrap().to_html_form();
    assert!(!html_no_relay.contains("RelayState"));

    // signed_post produces a valid XML-signed document verifiable under default policy.
    let creds = SigningCredentials::new(idp_private_key(), idp_cert()).unwrap();
    let signed_binding = req.signed_post("relay-1", &creds).unwrap();
    let signed_html = signed_binding.to_html_form();
    assert!(signed_html.contains(r#"name="RelayState" value="relay-1""#));
    let decoded_xml = String::from_utf8(
        general_purpose::STANDARD
            .decode(&signed_binding.saml_request)
            .unwrap(),
    )
    .unwrap();
    assert!(decoded_xml.starts_with(r#"<?xml version="1.0" encoding="UTF-8"?>"#));
    let verified =
        verify_and_extract_signed(&decoded_xml, &[idp_cert()], &SignaturePolicy::default())
            .unwrap();
    assert!(verified.root_was_signed());
    assert_eq!(verified.root_local_name(), "AuthnRequest");

    // signed_post with an empty template signs it and preserves caller-supplied KeyInfo;
    // re-signing an already-signed request fails with InvalidSignatureTemplate.
    let mut tmpl_req: AuthnRequest =
        include_str!("../../test_vectors/authn_request_sign_template.xml")
            .parse()
            .unwrap();
    tmpl_req.add_key_info(ec_cert().as_der());
    let tmpl_binding = tmpl_req.signed_post("relay-tmpl", &creds).unwrap();
    let tmpl_xml = String::from_utf8(
        general_purpose::STANDARD
            .decode(&tmpl_binding.saml_request)
            .unwrap(),
    )
    .unwrap();
    assert!(tmpl_xml.starts_with(r#"<?xml version="1.0" encoding="UTF-8"?>"#));
    assert!(
        verify_and_extract_signed(&tmpl_xml, &[idp_cert()], &SignaturePolicy::default())
            .unwrap()
            .root_was_signed()
    );
    let parsed_signed: AuthnRequest = tmpl_xml.parse().unwrap();
    let preserved_cert = Certificate::from_base64(
        &parsed_signed
            .signature
            .as_ref()
            .unwrap()
            .key_info
            .as_ref()
            .unwrap()
            .x509_data[0]
            .certificates[0],
    )
    .unwrap();
    assert_eq!(preserved_cert, ec_cert());
    assert!(matches!(
        parsed_signed.signed_post("relay-tmpl", &creds),
        Err(Error::SignXml(SignXmlError::Crypto(
            CryptoError::InvalidSignatureTemplate(_)
        )))
    ));

    // to_signed_xml without a pre-existing template signs cleanly and rejects empty ID.
    let signed_xml = req.to_signed_xml(&creds).unwrap();
    let verified_ext =
        verify_and_extract_signed(&signed_xml, &[idp_cert()], &SignaturePolicy::default()).unwrap();
    assert!(verified_ext.root_was_signed());

    let mut empty_id_req = req.clone();
    empty_id_req.id = "   ".to_owned();
    assert!(matches!(
        empty_id_req.to_signed_xml(&creds),
        Err(SignXmlError::MissingId)
    ));
    assert!(matches!(
        empty_id_req.signed_post("relay-1", &creds),
        Err(Error::SignXml(SignXmlError::MissingId))
    ));

    req.destination = Some("javascript:alert(1)".to_owned());
    assert!(matches!(
        req.post("state"),
        Err(Error::InvalidDestinationUrl(_))
    ));

    req.destination = None;
    assert!(matches!(req.post("state"), Err(Error::MissingDestination)));
    assert!(matches!(
        req.signed_post("state", &creds),
        Err(Error::MissingDestination)
    ));
}

#[test]
fn test_authn_request_redirect_validation_fragment_and_signing() {
    let mut req: AuthnRequest = include_str!("../../test_vectors/authn_request_sign_template.xml")
        .parse()
        .unwrap();
    assert!(req.signature.is_some());
    req.destination = Some("https://idp.example.com/sso?foo=bar#section".to_owned());

    let url = req.redirect("hello world/test").unwrap();
    let (_, query, fragment) = split_uri_query_fragment(&url);
    assert_eq!(fragment, Some("section"));
    let query = query.unwrap();
    assert!(query.starts_with("foo=bar&SAMLRequest="));
    assert!(query.contains("&RelayState=hello%20world%2Ftest"));
    assert!(!query.contains('+'));

    let raw_saml_request = extract_query_param(query, "SAMLRequest").unwrap();
    let saml_request = percent_decode_form_strict(raw_saml_request).unwrap();
    let compressed = general_purpose::STANDARD.decode(saml_request).unwrap();
    let mut bytes = Vec::new();
    DeflateDecoder::new(compressed.as_slice())
        .take(DEFAULT_MAX_XML_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.len() <= DEFAULT_MAX_XML_BYTES);
    let inflated = String::from_utf8(bytes).unwrap();
    assert!(inflated.contains("AuthnRequest"));
    assert!(
        !inflated.contains("Signature"),
        "embedded signature must be stripped before HTTP-Redirect encoding"
    );

    // signed_redirect preserves #fragment and verifies with UrlVerifier.
    let key = idp_private_key();
    let signed = req.signed_redirect("relay", &key).unwrap();
    assert!(signed.ends_with("#section"));
    let verifier = UrlVerifier::from_certificate(&idp_cert()).unwrap();
    verifier.verify_request_url(&signed).unwrap();

    // Reject pre-existing SAML parameters (plain and percent-encoded).
    for (bad_dest, expected_param) in [
        (
            "https://idp.example.com/sso?SAMLRequest=evil",
            "SAMLRequest",
        ),
        (
            "https://idp.example.com/sso?%53AMLRequest=evil",
            "SAMLRequest",
        ),
        (
            "https://idp.example.com/sso?SAMLResponse=evil",
            "SAMLResponse",
        ),
        ("https://idp.example.com/sso?RelayState=evil", "RelayState"),
        ("https://idp.example.com/sso?SigAlg=evil", "SigAlg"),
        ("https://idp.example.com/sso?Signature=evil", "Signature"),
        ("https://idp.example.com/sso?SAMLRequest", "SAMLRequest"),
    ] {
        req.destination = Some(bad_dest.to_owned());
        assert!(
            matches!(
                req.redirect(""),
                Err(Error::DestinationContainsReservedParams(ref p)) if p == expected_param
            ),
            "expected DestinationContainsReservedParams({expected_param}) for {bad_dest}"
        );
    }
    req.destination = Some("javascript:alert(1)".to_owned());
    let err = req.redirect("").unwrap_err();
    assert!(matches!(err, Error::InvalidDestinationUrl(_)));
    assert!(std::error::Error::source(&err).is_some());

    req.destination = None;
    assert!(matches!(req.redirect(""), Err(Error::MissingDestination)));
    assert!(matches!(
        req.signed_redirect("", &key),
        Err(Error::MissingDestination)
    ));
}

#[test]
fn test_authn_request_redirect_rejects_case_variants_and_semicolon() {
    let sp = base_sp();
    let mut req = sp
        .make_authn_request_at("https://idp.example.com/sso", ts("2025-03-04T21:05:00Z"))
        .unwrap();
    for bad_dest in [
        "https://idp.example.com/sso?samlrequest=evil",
        "https://idp.example.com/sso?SamlResponse=1",
        "https://idp.example.com/sso?%73amlrequest=1",
        "https://idp.example.com/sso?a=1;b=2",
    ] {
        req.destination = Some(bad_dest.to_owned());
        assert!(
            matches!(
                req.redirect(""),
                Err(Error::DestinationContainsReservedParams(_))
            ),
            "expected DestinationContainsReservedParams for {bad_dest}"
        );
    }
}

#[test]
fn test_authn_request_signed_redirect_allows_valueless_non_saml_param() {
    let sp = base_sp();
    let req = sp
        .make_authn_request_at(
            "https://idp.example.com/sso?flag",
            ts("2025-03-04T21:05:00Z"),
        )
        .unwrap();
    let signed = req.signed_redirect("relay", &idp_private_key()).unwrap();
    let (_, query, _) = split_uri_query_fragment(&signed);
    assert!(query.unwrap().starts_with("flag&SAMLRequest="));

    let verifier = UrlVerifier::from_certificate(&idp_cert()).unwrap();
    verifier.verify_request_url(&signed).unwrap();
}

#[test]
fn test_expected_request_truth_table() {
    let cases = [
        (ExpectedRequest::One(""), None, false),
        (ExpectedRequest::One(""), Some(""), false),
        (ExpectedRequest::One(""), Some("a"), false),
        (ExpectedRequest::One("a"), None, false),
        (ExpectedRequest::One("a"), Some(""), false),
        (ExpectedRequest::One("a"), Some("a"), true),
        (ExpectedRequest::One("a"), Some("b"), false),
        (ExpectedRequest::AnyOf(&[]), None, false),
        (ExpectedRequest::AnyOf(&[]), Some(""), false),
        (ExpectedRequest::AnyOf(&[]), Some("a"), false),
        (ExpectedRequest::AnyOf(&[""]), None, false),
        (ExpectedRequest::AnyOf(&[""]), Some(""), false),
        (ExpectedRequest::AnyOf(&["a", "b"]), None, false),
        (ExpectedRequest::AnyOf(&["a", "b"]), Some("a"), true),
        (ExpectedRequest::AnyOf(&["a", "b"]), Some("c"), false),
        (ExpectedRequest::IdpInitiated, None, true),
        (ExpectedRequest::IdpInitiated, Some(""), false),
        (ExpectedRequest::IdpInitiated, Some("a"), false),
        (
            ExpectedRequest::SpOrIdpInitiated { allowed_ids: &[] },
            None,
            true,
        ),
        (
            ExpectedRequest::SpOrIdpInitiated { allowed_ids: &[] },
            Some(""),
            false,
        ),
        (
            ExpectedRequest::SpOrIdpInitiated { allowed_ids: &[] },
            Some("a"),
            false,
        ),
        (
            ExpectedRequest::SpOrIdpInitiated {
                allowed_ids: &["a"],
            },
            None,
            true,
        ),
        (
            ExpectedRequest::SpOrIdpInitiated {
                allowed_ids: &["a"],
            },
            Some(""),
            false,
        ),
        (
            ExpectedRequest::SpOrIdpInitiated {
                allowed_ids: &["a"],
            },
            Some("a"),
            true,
        ),
        (
            ExpectedRequest::SpOrIdpInitiated {
                allowed_ids: &["a"],
            },
            Some("b"),
            false,
        ),
    ];
    for (expected, received, want) in cases {
        assert_eq!(
            expected.matches(received),
            want,
            "mismatch for expected={expected:?}, received={received:?}"
        );
    }
}

#[test]
fn test_conditions_audience_and_unknown_condition_rules() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");

    let missing_cond: Assertion = sample_assertion_xml(
        "a1",
        "2025-03-04T21:05:00Z",
        Some("req-1"),
        "",
        default_authn_statement_xml(),
    )
    .parse()
    .unwrap();
    assert!(matches!(
        sp.validate_assertion_at(&missing_cond, ExpectedRequest::One("req-1"), now),
        Err(Error::AssertionMissingConditions)
    ));

    let missing_aud: Assertion = sample_assertion_xml(
        "a2",
        "2025-03-04T21:05:00Z",
        Some("req-1"),
        r#"<saml:Conditions NotBefore="2025-03-04T21:00:00Z" NotOnOrAfter="2025-03-04T21:15:00Z"/>"#,
        default_authn_statement_xml(),
    )
    .parse()
    .unwrap();
    assert!(matches!(
        sp.validate_assertion_at(&missing_aud, ExpectedRequest::One("req-1"), now),
        Err(Error::AssertionMissingAudienceRestriction)
    ));

    let multi_aud_fail: Assertion = sample_assertion_xml(
        "a3",
        "2025-03-04T21:05:00Z",
        Some("req-1"),
        &format!(
            r#"<saml:Conditions NotBefore="2025-03-04T21:00:00Z" NotOnOrAfter="2025-03-04T21:15:00Z">
  <saml:AudienceRestriction><saml:Audience>{SP_ENTITY_ID}</saml:Audience></saml:AudienceRestriction>
  <saml:AudienceRestriction><saml:Audience>https://other.example.com</saml:Audience></saml:AudienceRestriction>
</saml:Conditions>"#
        ),
        default_authn_statement_xml(),
    )
    .parse()
    .unwrap();
    assert!(matches!(
        sp.validate_assertion_at(&multi_aud_fail, ExpectedRequest::One("req-1"), now),
        Err(Error::AssertionConditionAudienceRestrictionFailed { .. })
    ));

    let multi_aud_ok: Assertion = sample_assertion_xml(
        "a4",
        "2025-03-04T21:05:00Z",
        Some("req-1"),
        &format!(
            r#"<saml:Conditions NotBefore="2025-03-04T21:00:00Z" NotOnOrAfter="2025-03-04T21:15:00Z">
  <saml:AudienceRestriction>
    <saml:Audience>https://other.example.com</saml:Audience>
    <saml:Audience>{SP_ENTITY_ID}</saml:Audience>
  </saml:AudienceRestriction>
  <saml:AudienceRestriction>
    <saml:Audience>{SP_ENTITY_ID}</saml:Audience>
  </saml:AudienceRestriction>
</saml:Conditions>"#
        ),
        default_authn_statement_xml(),
    )
    .parse()
    .unwrap();
    assert!(
        sp.validate_assertion_at(&multi_aud_ok, ExpectedRequest::One("req-1"), now)
            .is_ok()
    );

    let unknown_cond: Assertion = sample_assertion_xml(
        "a5",
        "2025-03-04T21:05:00Z",
        Some("req-1"),
        &format!(
            r#"<saml:Conditions NotBefore="2025-03-04T21:00:00Z" NotOnOrAfter="2025-03-04T21:15:00Z">
  <saml:AudienceRestriction><saml:Audience>{SP_ENTITY_ID}</saml:Audience></saml:AudienceRestriction>
  <saml:Condition xsi:type="example:CustomCondition"/>
</saml:Conditions>"#
        ),
        default_authn_statement_xml(),
    )
    .parse()
    .unwrap();
    assert!(matches!(
        sp.validate_assertion_at(&unknown_cond, ExpectedRequest::One("req-1"), now),
        Err(Error::AssertionUnsupportedCondition)
    ));
}

#[test]
fn test_in_response_to_signed_destination_and_status_rules() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");
    let active = sp.active_idp_certs_at(now).unwrap();
    let outer = Some((0, idp_cert()));

    // IdpInitiated rejects present InResponseTo.
    let assertion_xml = sample_assertion_xml(
        "a1",
        "2025-03-04T21:05:00Z",
        Some("unsolicited-id"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let resp_bad_irt: Response = sample_response_xml(
        "r1",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("unsolicited-id"),
        &assertion_xml,
    )
    .parse()
    .unwrap();
    assert!(matches!(
        sp.validate_parsed_response_at(
            resp_bad_irt,
            outer.clone(),
            false,
            &active,
            ExpectedRequest::IdpInitiated,
            now
        ),
        Err(Error::ResponseInResponseToInvalid { .. })
    ));

    // Signed Response requires exact equality between Response.in_response_to and assertion InResponseTo.
    let assertion_req2 = sample_assertion_xml(
        "a2",
        "2025-03-04T21:05:00Z",
        Some("req-2"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let resp_mismatch: Response = sample_response_xml(
        "r2",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("req-1"),
        &assertion_req2,
    )
    .parse()
    .unwrap();
    assert!(matches!(
        sp.validate_parsed_response_at(
            resp_mismatch,
            outer.clone(),
            false,
            &active,
            ExpectedRequest::AnyOf(&["req-1", "req-2"]),
            now
        ),
        Err(Error::AssertionInResponseToInvalid { .. })
    ));

    // Asymmetric (Some, None) rejected on signed Response under SpOrIdpInitiated.
    let assertion_none = sample_assertion_xml(
        "a3",
        "2025-03-04T21:05:00Z",
        None,
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let resp_asym_1: Response = sample_response_xml(
        "r-asym-1",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("req-1"),
        &assertion_none,
    )
    .parse()
    .unwrap();
    assert!(matches!(
        sp.validate_parsed_response_at(
            resp_asym_1,
            outer.clone(),
            false,
            &active,
            ExpectedRequest::SpOrIdpInitiated {
                allowed_ids: &["req-1"],
            },
            now
        ),
        Err(Error::AssertionInResponseToInvalid { .. })
    ));

    // Asymmetric (None, Some) rejected on signed Response under SpOrIdpInitiated.
    let resp_asym_2: Response = sample_response_xml(
        "r-asym-2",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_req2,
    )
    .parse()
    .unwrap();
    assert!(matches!(
        sp.validate_parsed_response_at(
            resp_asym_2,
            outer.clone(),
            false,
            &active,
            ExpectedRequest::SpOrIdpInitiated {
                allowed_ids: &["req-2"],
            },
            now
        ),
        Err(Error::AssertionInResponseToInvalid { .. })
    ));

    // Signed Response omitting Destination -> rejected.
    let resp_no_dest: Response =
        sample_response_xml("r3", "2025-03-04T21:05:00Z", None, None, &assertion_none)
            .parse()
            .unwrap();
    assert!(matches!(
        sp.validate_parsed_response_at(
            resp_no_dest,
            outer.clone(),
            false,
            &active,
            ExpectedRequest::IdpInitiated,
            now
        ),
        Err(Error::DestinationValidationError { .. })
    ));

    // Unsolicited signed Response -> accepted and carries response_id.
    let resp_ok: Response = sample_response_xml(
        "r4",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_none,
    )
    .parse()
    .unwrap();
    let verified = sp
        .validate_parsed_response_at(
            resp_ok,
            outer.clone(),
            false,
            &active,
            ExpectedRequest::IdpInitiated,
            now,
        )
        .unwrap();
    assert_eq!(verified.response_id(), Some("r4"));
    assert!(verified.response_was_signed());
    assert!(!verified.was_encrypted());

    // Blank StatusCode value -> rejected.
    let mut resp_no_status: Response = sample_response_xml(
        "r5",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_none,
    )
    .parse()
    .unwrap();
    resp_no_status.status.status_code.value.clear();
    assert!(matches!(
        sp.validate_parsed_response_at(
            resp_no_status,
            outer.clone(),
            false,
            &active,
            ExpectedRequest::IdpInitiated,
            now
        ),
        Err(Error::ResponseMissingStatus)
    ));

    // Non-success StatusCode -> rejected.
    let mut resp_bad_status: Response = sample_response_xml(
        "r6",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_none,
    )
    .parse()
    .unwrap();
    resp_bad_status.status.status_code.value =
        "urn:oasis:names:tc:SAML:2.0:status:Requester".to_owned();
    assert!(matches!(
        sp.validate_parsed_response_at(
            resp_bad_status,
            outer.clone(),
            false,
            &active,
            ExpectedRequest::IdpInitiated,
            now
        ),
        Err(Error::ResponseBadStatusCode { .. })
    ));

    // Missing assertion -> rejected.
    let mut resp_empty: Response = sample_response_xml(
        "r7",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_none,
    )
    .parse()
    .unwrap();
    resp_empty.assertion = None;
    assert!(matches!(
        sp.validate_parsed_response_at(
            resp_empty,
            outer.clone(),
            false,
            &active,
            ExpectedRequest::IdpInitiated,
            now
        ),
        Err(Error::ResponseMissingAssertion)
    ));

    // Invalid version -> rejected.
    let mut resp_bad_ver: Response = sample_response_xml(
        "r8",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_none,
    )
    .parse()
    .unwrap();
    resp_bad_ver.version = "1.1".to_owned();
    assert!(matches!(
        sp.validate_parsed_response_at(
            resp_bad_ver,
            outer.clone(),
            false,
            &active,
            ExpectedRequest::IdpInitiated,
            now
        ),
        Err(Error::InvalidProtocolVersion { .. })
    ));

    // Whitespace-only ID -> rejected.
    let mut resp_no_id: Response = sample_response_xml(
        "r9",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_none,
    )
    .parse()
    .unwrap();
    resp_no_id.id = "   ".to_owned();
    assert!(matches!(
        sp.validate_parsed_response_at(
            resp_no_id,
            outer.clone(),
            false,
            &active,
            ExpectedRequest::IdpInitiated,
            now
        ),
        Err(Error::MissingElementId)
    ));

    // Future Response IssueInstant -> rejected.
    let mut resp_future: Response = sample_response_xml(
        "r10",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_none,
    )
    .parse()
    .unwrap();
    resp_future.issue_instant = ts("2025-03-04T21:10:00Z");
    assert!(matches!(
        sp.validate_parsed_response_at(
            resp_future,
            outer,
            false,
            &active,
            ExpectedRequest::IdpInitiated,
            now
        ),
        Err(Error::ResponseIssuedInFuture { .. })
    ));
}

#[test]
fn test_replay_until_multiple_bearer_confirmations_and_session_min() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");
    let active = sp.active_idp_certs_at(now).unwrap();

    let assertion_xml = format!(
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a-multi-sc" Version="2.0" IssueInstant="2025-03-04T21:05:00Z">
  <saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer>
  <saml:Subject>
    <saml:NameID>alice@example.com</saml:NameID>
    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:holder-of-key">
      <saml:SubjectConfirmationData NotOnOrAfter="2025-03-04T23:59:00Z" Recipient="{SP_ACS_URL}" InResponseTo="hok-id"/>
    </saml:SubjectConfirmation>
    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
      <saml:SubjectConfirmationData NotOnOrAfter="2025-03-04T21:10:00Z" Recipient="{SP_ACS_URL}" InResponseTo="req-1"/>
    </saml:SubjectConfirmation>
    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
      <saml:SubjectConfirmationData NotOnOrAfter="2025-03-04T21:25:00Z" Recipient="{SP_ACS_URL}" InResponseTo="req-2"/>
    </saml:SubjectConfirmation>
    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
      <saml:SubjectConfirmationData NotOnOrAfter="2025-03-04T23:00:00Z" Recipient="https://other.example.com/acs" InResponseTo="req-3"/>
    </saml:SubjectConfirmation>
    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
      <saml:SubjectConfirmationData NotBefore="2025-03-04T21:00:00Z" NotOnOrAfter="2025-03-04T23:30:00Z" Recipient="{SP_ACS_URL}" InResponseTo="req-4"/>
    </saml:SubjectConfirmation>
  </saml:Subject>
  <saml:Conditions NotBefore="2025-03-04T21:00:00Z" NotOnOrAfter="2025-03-04T21:40:00Z">
    <saml:AudienceRestriction><saml:Audience>{SP_ENTITY_ID}</saml:Audience></saml:AudienceRestriction>
  </saml:Conditions>
  <saml:AuthnStatement AuthnInstant="2025-03-04T21:05:00Z" SessionNotOnOrAfter="2025-03-04T22:30:00Z">
    <saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext>
  </saml:AuthnStatement>
  <saml:AuthnStatement AuthnInstant="2025-03-04T21:05:00Z" SessionNotOnOrAfter="2025-03-04T22:00:00Z">
    <saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext>
  </saml:AuthnStatement>
</saml:Assertion>"#
    );

    let resp: Response = sample_response_xml(
        "r-multi-sc",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("req-1"),
        &assertion_xml,
    )
    .parse()
    .unwrap();
    let verified = sp
        .validate_parsed_response_at(
            resp,
            Some((0, idp_cert())),
            false,
            &active,
            ExpectedRequest::One("req-1"),
            now,
        )
        .unwrap();
    assert_eq!(verified.in_response_to(), Some("req-1"));
    assert_eq!(verified.not_on_or_after(), ts("2025-03-04T21:10:00Z"));
    // max(T1=21:10, T2=21:25) = 21:25, min with Conditions (21:40) = 21:25, + 180s skew = 21:28.
    assert_eq!(verified.replay_until(), ts("2025-03-04T21:28:00Z"));
    assert_eq!(
        verified.session_not_on_or_after(),
        Some(ts("2025-03-04T22:00:00Z"))
    );

    // When Conditions/@NotOnOrAfter is earlier than T2, it clamps replay_until.
    let mut resp_clamped: Response = sample_response_xml(
        "r-multi-sc-2",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("req-1"),
        &assertion_xml,
    )
    .parse()
    .unwrap();
    resp_clamped
        .assertion
        .as_mut()
        .unwrap()
        .conditions
        .as_mut()
        .unwrap()
        .not_on_or_after = Some(ts("2025-03-04T21:20:00Z"));
    let verified_clamped = sp
        .validate_parsed_response_at(
            resp_clamped,
            Some((0, idp_cert())),
            false,
            &active,
            ExpectedRequest::One("req-1"),
            now,
        )
        .unwrap();
    assert_eq!(verified_clamped.replay_until(), ts("2025-03-04T21:23:00Z"));
}

#[test]
fn test_subject_confirmation_and_issuer_format_rules() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");
    let valid_xml = sample_assertion_xml(
        "a-sc",
        "2025-03-04T21:05:00Z",
        Some("req-1"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );

    let mut a_hok: Assertion = valid_xml.parse().unwrap();
    a_hok.subject.as_mut().unwrap().subject_confirmations[0].method =
        "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key".to_owned();
    assert!(matches!(
        sp.validate_assertion_at(&a_hok, ExpectedRequest::One("req-1"), now),
        Err(Error::AssertionBearerSubjectConfirmationMissing)
    ));

    let mut a_no_scd: Assertion = valid_xml.parse().unwrap();
    a_no_scd.subject.as_mut().unwrap().subject_confirmations[0].subject_confirmation_data = None;
    assert!(matches!(
        sp.validate_assertion_at(&a_no_scd, ExpectedRequest::One("req-1"), now),
        Err(Error::AssertionSubjectConfirmationMissing)
    ));

    let mut a_no_exp: Assertion = valid_xml.parse().unwrap();
    a_no_exp.subject.as_mut().unwrap().subject_confirmations[0]
        .subject_confirmation_data
        .as_mut()
        .unwrap()
        .not_on_or_after = None;
    assert!(matches!(
        sp.validate_assertion_at(&a_no_exp, ExpectedRequest::One("req-1"), now),
        Err(Error::AssertionSubjectConfirmationNotOnOrAfterMissing)
    ));

    let mut a_no_recip: Assertion = valid_xml.parse().unwrap();
    a_no_recip.subject.as_mut().unwrap().subject_confirmations[0]
        .subject_confirmation_data
        .as_mut()
        .unwrap()
        .recipient = None;
    assert!(matches!(
        sp.validate_assertion_at(&a_no_recip, ExpectedRequest::One("req-1"), now),
        Err(Error::AssertionRecipientMismatch { .. })
    ));

    let mut a_bad_fmt: Assertion = valid_xml.parse().unwrap();
    a_bad_fmt.issuer.format =
        Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".to_owned());
    assert!(matches!(
        sp.validate_assertion_at(&a_bad_fmt, ExpectedRequest::One("req-1"), now),
        Err(Error::InvalidIssuerFormat { .. })
    ));
}

#[test]
fn test_timestamp_boundaries_and_extremes() {
    let sp = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .max_clock_skew(SignedDuration::ZERO)
        .max_issue_delay(SignedDuration::from_secs(90))
        .build_with_idp(idp_metadata_with_cert(IDP_ENTITY_ID, &idp_cert_b64()))
        .unwrap();
    let now = ts("2025-03-04T21:05:00Z");
    let expected = ExpectedRequest::One("req-1");

    let valid_xml = sample_assertion_xml(
        "a1",
        "2025-03-04T21:05:00Z",
        Some("req-1"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );

    let mut a_eq: Assertion = valid_xml.parse().unwrap();
    a_eq.conditions.as_mut().unwrap().not_on_or_after = Some(now);
    assert!(matches!(
        sp.validate_assertion_at(&a_eq, expected, now),
        Err(Error::AssertionConditionExpired { time }) if time == now
    ));

    let mut a_not_yet: Assertion = valid_xml.parse().unwrap();
    a_not_yet.conditions.as_mut().unwrap().not_before = Some(ts("2025-03-04T21:05:01Z"));
    assert!(matches!(
        sp.validate_assertion_at(&a_not_yet, expected, now),
        Err(Error::AssertionConditionNotYetValid { time }) if time == ts("2025-03-04T21:05:01Z")
    ));

    let mut a_sc_eq: Assertion = valid_xml.parse().unwrap();
    a_sc_eq.subject.as_mut().unwrap().subject_confirmations[0]
        .subject_confirmation_data
        .as_mut()
        .unwrap()
        .not_on_or_after = Some(now);
    assert!(matches!(
        sp.validate_assertion_at(&a_sc_eq, expected, now),
        Err(Error::AssertionSubjectConfirmationExpired { time }) if time == now
    ));

    let mut a_future: Assertion = valid_xml.parse().unwrap();
    a_future.issue_instant = ts("2025-03-04T21:05:01Z");
    assert!(matches!(
        sp.validate_assertion_at(&a_future, expected, now),
        Err(Error::AssertionIssuedInFuture { .. })
    ));

    let mut a_inv: Assertion = valid_xml.parse().unwrap();
    a_inv.conditions.as_mut().unwrap().not_before = Some(ts("2025-03-04T21:10:00Z"));
    a_inv.conditions.as_mut().unwrap().not_on_or_after = Some(ts("2025-03-04T21:00:00Z"));
    assert!(matches!(
        sp.validate_assertion_at(&a_inv, expected, now),
        Err(Error::AssertionInvalidValidityWindow)
    ));

    let mut a_sc_nb: Assertion = valid_xml.parse().unwrap();
    a_sc_nb.subject.as_mut().unwrap().subject_confirmations[0]
        .subject_confirmation_data
        .as_mut()
        .unwrap()
        .not_before = Some(ts("2025-03-04T21:00:00Z"));
    assert!(matches!(
        sp.validate_assertion_at(&a_sc_nb, expected, now),
        Err(Error::AssertionSubjectConfirmationNotBeforeForbidden)
    ));

    let mut a_no_authn: Assertion = valid_xml.parse().unwrap();
    a_no_authn.authn_statements.clear();
    assert!(matches!(
        sp.validate_assertion_at(&a_no_authn, expected, now),
        Err(Error::AssertionMissingAuthnStatement)
    ));

    let mut a_sess_exp: Assertion = valid_xml.parse().unwrap();
    a_sess_exp.authn_statements[0].session_not_on_or_after = Some(now);
    assert!(matches!(
        sp.validate_assertion_at(&a_sess_exp, expected, now),
        Err(Error::AssertionSessionExpired { .. })
    ));

    let sp_skew = base_sp();
    let mut a_max_window: Assertion = valid_xml.parse().unwrap();
    a_max_window.conditions.as_mut().unwrap().not_before = Some(Timestamp::MIN);
    a_max_window.conditions.as_mut().unwrap().not_on_or_after = Some(Timestamp::MAX);
    a_max_window.subject.as_mut().unwrap().subject_confirmations[0]
        .subject_confirmation_data
        .as_mut()
        .unwrap()
        .not_on_or_after = Some(Timestamp::MAX);
    let info = sp_skew
        .validate_assertion_at(&a_max_window, expected, now)
        .unwrap();
    assert_eq!(info.replay_until, Timestamp::MAX);

    let mut a_max_issue: Assertion = valid_xml.parse().unwrap();
    a_max_issue.issue_instant = Timestamp::MAX;
    assert!(matches!(
        sp_skew.validate_assertion_at(&a_max_issue, expected, now),
        Err(Error::AssertionIssuedInFuture { .. })
    ));

    let mut a_min_issue: Assertion = valid_xml.parse().unwrap();
    a_min_issue.issue_instant = Timestamp::MIN;
    assert!(matches!(
        sp_skew.validate_assertion_at(&a_min_issue, expected, now),
        Err(Error::AssertionExpired { .. })
    ));

    // Symmetric past tolerance: max_issue_delay (90s) + max_clock_skew (180s) = 270s.
    let mut a_skew_past_ok: Assertion = valid_xml.parse().unwrap();
    a_skew_past_ok.issue_instant = ts("2025-03-04T21:00:30Z");
    assert!(
        sp_skew
            .validate_assertion_at(&a_skew_past_ok, expected, now)
            .is_ok()
    );

    let mut a_skew_past_expired: Assertion = valid_xml.parse().unwrap();
    a_skew_past_expired.issue_instant = ts("2025-03-04T21:00:29Z");
    assert!(matches!(
        sp_skew.validate_assertion_at(&a_skew_past_expired, expected, now),
        Err(Error::AssertionExpired { .. })
    ));

    let mut a_skew_future_ok: Assertion = valid_xml.parse().unwrap();
    a_skew_future_ok.issue_instant = ts("2025-03-04T21:08:00Z");
    assert!(
        sp_skew
            .validate_assertion_at(&a_skew_future_ok, expected, now)
            .is_ok()
    );

    let mut a_skew_future_bad: Assertion = valid_xml.parse().unwrap();
    a_skew_future_bad.issue_instant = ts("2025-03-04T21:08:01Z");
    assert!(matches!(
        sp_skew.validate_assertion_at(&a_skew_future_bad, expected, now),
        Err(Error::AssertionIssuedInFuture { .. })
    ));
}

#[test]
fn test_missing_decryption_key() {
    let response_xml = include_str!("../../test_vectors/response_encrypted.xml").replace(
        "<saml:EncryptedAssertion>",
        r#"<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">"#,
    );
    let sp = ServiceProvider::builder("example", "http://localhost:8080/saml/acs")
        .build_with_idp(idp_metadata_with_cert("saml-mock", &idp_cert_b64()))
        .unwrap();

    let err = sp
        .parse_xml_response_at(
            &response_xml,
            ExpectedRequest::One("example"),
            ts("2025-03-04T21:09:10Z"),
        )
        .expect_err("missing decryption key must fail decryption");
    assert!(matches!(err, Error::MissingDecryptionKey), "got {err:?}");
}

#[test]
fn test_decrypt_assertion_direct() {
    let key = sp_private_key();
    let response: Response = include_str!("../../test_vectors/response_encrypted.xml")
        .parse()
        .unwrap();
    let res = response.encrypted_assertion.unwrap().decrypt_to_xml(&key);
    #[cfg(feature = "sha1")]
    {
        let decrypted_xml = res.expect("direct decryption should succeed");
        let decrypted: Assertion = decrypted_xml.parse().unwrap();
        assert_eq!(decrypted.issuer.value.as_deref(), Some("saml-mock"));
    }
    #[cfg(not(feature = "sha1"))]
    {
        assert!(matches!(
            res,
            Err(CryptoError::EncryptedAssertionKeyMethodUnsupported { .. })
        ));
    }
}

#[test]
fn test_encrypt_then_sign_all_aes_modes() {
    let key = sp_private_key();
    let sp = sp_with_decryption(DecryptionConfig::new(key.clone()).unwrap());
    let now = ts("2025-03-04T21:05:00Z");

    let assertion_xml = sample_assertion_xml(
        "assert-enc-1",
        "2025-03-04T21:05:00Z",
        Some("req-enc"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );

    let cbc_payloads = [
        (XMLENC_AES128_CBC, encrypt_cbc::<Aes128>(16, &assertion_xml)),
        (XMLENC_AES192_CBC, encrypt_cbc::<Aes192>(24, &assertion_xml)),
        (XMLENC_AES256_CBC, encrypt_cbc::<Aes256>(32, &assertion_xml)),
    ];
    for (uri, (sym_key, payload)) in cbc_payloads {
        let wrapped = rsa_wrap_oaep_sha256(&key, &sym_key);
        let enc = wrap_encrypted_assertion_oaep256(&wrapped, uri, &payload);
        let resp = sample_response_xml(
            "resp-cbc",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-enc"),
            &enc,
        );
        let signed = sign_after_first_issuer(&resp, "resp-cbc");
        let parsed = sp
            .parse_xml_response_at(&signed, ExpectedRequest::One("req-enc"), now)
            .unwrap_or_else(|e| panic!("{uri} failed: {e}"));
        assert_eq!(parsed.assertion_id(), "assert-enc-1");
        assert!(parsed.was_encrypted());
        assert!(parsed.response_was_signed());
        assert_eq!(parsed.response_id(), Some("resp-cbc"));
    }

    let gcm_payloads = [
        (
            XMLENC_AES128_GCM,
            encrypt_gcm::<Aes128Gcm>(16, &assertion_xml),
        ),
        (
            XMLENC_AES192_GCM,
            encrypt_gcm::<Aes192Gcm>(24, &assertion_xml),
        ),
        (
            XMLENC_AES256_GCM,
            encrypt_gcm::<Aes256Gcm>(32, &assertion_xml),
        ),
    ];
    for (uri, (sym_key, payload)) in gcm_payloads {
        let wrapped = rsa_wrap_oaep_sha256(&key, &sym_key);
        let enc = wrap_encrypted_assertion_oaep256(&wrapped, uri, &payload);
        let resp = sample_response_xml(
            "resp-gcm",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-enc"),
            &enc,
        );
        let signed = sign_after_first_issuer(&resp, "resp-gcm");
        let parsed = sp
            .parse_xml_response_at(&signed, ExpectedRequest::One("req-enc"), now)
            .unwrap_or_else(|e| panic!("{uri} failed: {e}"));
        assert_eq!(parsed.assertion_id(), "assert-enc-1");
        assert!(parsed.was_encrypted());
    }
}

#[test]
fn test_sign_then_encrypt_accepted_and_unsigned_rejected() {
    let key = sp_private_key();
    let sp = sp_with_decryption(DecryptionConfig::new(key.clone()).unwrap());
    let now = ts("2025-03-04T21:05:00Z");

    let assertion_xml = sample_assertion_xml(
        "assert-ste-1",
        "2025-03-04T21:05:00Z",
        Some("req-ste"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let signed_assertion = sign_after_first_issuer(&assertion_xml, "assert-ste-1");

    let (sym_key, payload) = encrypt_gcm::<Aes128Gcm>(16, &signed_assertion);
    let wrapped = rsa_wrap_oaep_sha256(&key, &sym_key);
    let enc = wrap_encrypted_assertion_oaep256(&wrapped, XMLENC_AES128_GCM, &payload);
    let unsigned_resp = sample_response_xml(
        "resp-ste",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("req-ste"),
        &enc,
    );
    let parsed = sp
        .parse_xml_response_at(&unsigned_resp, ExpectedRequest::One("req-ste"), now)
        .expect("unsigned response wrapping signed encrypted assertion should succeed");
    assert_eq!(parsed.assertion_id(), "assert-ste-1");
    assert_eq!(parsed.response_id(), None);
    assert!(!parsed.response_was_signed());
    assert!(parsed.was_encrypted());

    // Unsigned response wrapping unsigned encrypted assertion fails opaquely regardless of allow_unsigned_cbc.
    for allow_cbc in [false, true] {
        let sp_mock = ServiceProvider::builder("example", "http://localhost:8080/saml/acs")
            .decryption(
                DecryptionConfig::new(key.clone())
                    .unwrap()
                    .allow_unsigned_cbc(allow_cbc),
            )
            .build_with_idp(idp_metadata_with_cert("saml-mock", &idp_cert_b64()))
            .unwrap();
        let enc_valid = include_str!("../../test_vectors/response_encrypted_valid.xml").replace(
            "<saml:EncryptedAssertion>",
            r#"<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">"#,
        );
        let err = sp_mock
            .parse_xml_response_at(
                &enc_valid,
                ExpectedRequest::One("example"),
                ts("2025-03-04T21:09:10Z"),
            )
            .expect_err("unsigned encrypted assertion in unsigned response must be rejected");
        assert!(
            matches!(err, Error::DecryptionFailed),
            "allow_cbc={allow_cbc} got {err:?}"
        );
    }
}

#[test]
fn test_unsigned_response_with_oaep_sha256_unsigned_assertion_rejected() {
    let key = sp_private_key();
    let sp = sp_with_decryption(DecryptionConfig::new(key.clone()).unwrap());
    let now = ts("2025-03-04T21:05:00Z");

    let unsigned_assertion = sample_assertion_xml(
        "assert-oaep256-unsigned",
        "2025-03-04T21:05:00Z",
        Some("req-oaep256"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let (sym_key, payload) = encrypt_gcm::<Aes128Gcm>(16, &unsigned_assertion);
    let wrapped = rsa_wrap_oaep_sha256(&key, &sym_key);
    let enc = wrap_encrypted_assertion_oaep256(&wrapped, XMLENC_AES128_GCM, &payload);
    let unsigned_resp = sample_response_xml(
        "resp-oaep256-unsigned",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("req-oaep256"),
        &enc,
    );

    // Sanity check: the same RSA-OAEP-SHA256 ciphertext decrypts without the `sha1` feature
    // when the enclosing `Response` is signed.
    let signed_resp = sign_after_first_issuer(&unsigned_resp, "resp-oaep256-unsigned");
    let parsed = sp
        .parse_xml_response_at(&signed_resp, ExpectedRequest::One("req-oaep256"), now)
        .expect("signed outer response with OAEP-SHA256 unsigned assertion should succeed");
    assert_eq!(parsed.assertion_id(), "assert-oaep256-unsigned");

    // Without an outer signature, the decrypted unsigned assertion must fail opaquely.
    let err = sp
        .parse_xml_response_at(&unsigned_resp, ExpectedRequest::One("req-oaep256"), now)
        .expect_err("unsigned OAEP-SHA256 assertion in unsigned response must be rejected");
    assert!(matches!(err, Error::DecryptionFailed), "got {err:?}");
}

#[test]
fn test_rsa_padding_oracle_collapsed_on_unsigned_response() {
    let key = sp_private_key();
    let sp = sp_with_decryption(DecryptionConfig::new(key.clone()).unwrap());
    let now = ts("2025-03-04T21:05:00Z");

    let unsupported_alg = "http://example.com/unsupported-cipher";
    let bogus_wrapped = vec![0xABu8; rsa_pub(&key).size()];
    let sym_key = vec![0x55u8; 16];
    let valid_wrapped = rsa_wrap_oaep_sha256(&key, &sym_key);

    let (gcm_key, mut bad_gcm) = encrypt_gcm::<Aes128Gcm>(16, "<saml:Assertion/>");
    *bad_gcm.last_mut().unwrap() ^= 0xff;
    let gcm_wrapped = rsa_wrap_oaep_sha256(&key, &gcm_key);

    let (bad_xml_key, bad_xml_ct) = encrypt_gcm::<Aes128Gcm>(16, "not xml <<<");
    let bad_xml_wrapped = rsa_wrap_oaep_sha256(&key, &bad_xml_key);

    for (label, enc) in [
        (
            "bogus RSA ciphertext",
            wrap_encrypted_assertion_oaep256(&bogus_wrapped, XMLENC_AES128_GCM, &[0u8; 32]),
        ),
        (
            "valid RSA padding + unsupported value method",
            wrap_encrypted_assertion_oaep256(&valid_wrapped, unsupported_alg, &[0u8; 32]),
        ),
        (
            "valid RSA padding + bad GCM tag",
            wrap_encrypted_assertion_oaep256(&gcm_wrapped, XMLENC_AES128_GCM, &bad_gcm),
        ),
        (
            "valid RSA padding + malformed decrypted XML",
            wrap_encrypted_assertion_oaep256(&bad_xml_wrapped, XMLENC_AES128_GCM, &bad_xml_ct),
        ),
    ] {
        let unsigned = sample_response_xml(
            "resp-oracle",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-oracle"),
            &enc,
        );
        let err = sp
            .parse_xml_response_at(&unsigned, ExpectedRequest::One("req-oracle"), now)
            .expect_err(label);
        assert!(
            matches!(err, Error::DecryptionFailed),
            "expected opaque DecryptionFailed for {label}, got {err:?}"
        );
    }

    // On a signed outer Response, distinct errors are preserved.
    let enc_unsupported =
        wrap_encrypted_assertion_oaep256(&valid_wrapped, unsupported_alg, &[0u8; 32]);
    let signed = sign_after_first_issuer(
        &sample_response_xml(
            "resp-oracle-signed",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-oracle"),
            &enc_unsupported,
        ),
        "resp-oracle-signed",
    );
    let err = sp
        .parse_xml_response_at(&signed, ExpectedRequest::One("req-oracle"), now)
        .expect_err("unsupported cipher on signed response must fail");
    assert!(matches!(
        err,
        Error::EncryptedAssertionValueMethodUnsupported { .. }
    ));
}

#[test]
fn test_unsigned_cbc_rejected_by_default_and_allowed_when_enabled() {
    let key = sp_private_key();
    let now = ts("2025-03-04T21:05:00Z");

    let assertion_xml = sample_assertion_xml(
        "assert-ucbc",
        "2025-03-04T21:05:00Z",
        Some("req-ucbc"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let signed_assertion = sign_after_first_issuer(&assertion_xml, "assert-ucbc");
    let (sym_key, payload) = encrypt_cbc::<Aes128>(16, &signed_assertion);
    let wrapped = rsa_wrap_oaep_sha256(&key, &sym_key);
    let enc = wrap_encrypted_assertion_oaep256(&wrapped, XMLENC_AES128_CBC, &payload);
    let unsigned_resp = sample_response_xml(
        "resp-ucbc",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("req-ucbc"),
        &enc,
    );

    let sp_default = sp_with_decryption(DecryptionConfig::new(key.clone()).unwrap());
    assert!(matches!(
        sp_default.parse_xml_response_at(&unsigned_resp, ExpectedRequest::One("req-ucbc"), now),
        Err(Error::DecryptionFailed)
    ));

    let sp_allow = sp_with_decryption(DecryptionConfig::new(key).unwrap().allow_unsigned_cbc(true));
    let parsed = sp_allow
        .parse_xml_response_at(&unsigned_resp, ExpectedRequest::One("req-ucbc"), now)
        .expect("unsigned AES-CBC sign-then-encrypt should succeed when explicitly enabled");
    assert_eq!(parsed.assertion_id(), "assert-ucbc");
}

#[test]
fn test_encrypt_then_sign_with_inner_signature() {
    let key = sp_private_key();
    let sp = sp_with_decryption(DecryptionConfig::new(key.clone()).unwrap());
    let now = ts("2025-03-04T21:05:00Z");

    let assertion_xml = sample_assertion_xml(
        "assert-ets-sig",
        "2025-03-04T21:05:00Z",
        Some("req-ets"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let signed_assertion = sign_after_first_issuer(&assertion_xml, "assert-ets-sig");

    let (sym_key, payload) = encrypt_gcm::<Aes128Gcm>(16, &signed_assertion);
    let wrapped = rsa_wrap_oaep_sha256(&key, &sym_key);
    let enc = wrap_encrypted_assertion_oaep256(&wrapped, XMLENC_AES128_GCM, &payload);
    let signed_outer = sign_after_first_issuer(
        &sample_response_xml(
            "resp-ets-sig",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-ets"),
            &enc,
        ),
        "resp-ets-sig",
    );
    let parsed = sp
        .parse_xml_response_at(&signed_outer, ExpectedRequest::One("req-ets"), now)
        .expect("encrypt-then-sign with valid inner signature should succeed");
    assert_eq!(parsed.assertion_id(), "assert-ets-sig");

    // Flip a character inside the inner SignatureValue while keeping the outer signature valid.
    let open = "<ds:SignatureValue>";
    let close = "</ds:SignatureValue>";
    let start = signed_assertion.find(open).unwrap() + open.len();
    let end = start + signed_assertion[start..].find(close).unwrap();
    let flip_offset = signed_assertion[start..end]
        .bytes()
        .position(|b| b.is_ascii_alphanumeric())
        .unwrap();
    let flip_idx = start + flip_offset;
    let replacement = if signed_assertion.as_bytes()[flip_idx] == b'A' {
        "B"
    } else {
        "A"
    };
    let mut tampered_assertion = signed_assertion;
    tampered_assertion.replace_range(flip_idx..flip_idx + 1, replacement);

    let (tampered_key, tampered_payload) = encrypt_gcm::<Aes128Gcm>(16, &tampered_assertion);
    let tampered_wrapped = rsa_wrap_oaep_sha256(&key, &tampered_key);
    let tampered_enc =
        wrap_encrypted_assertion_oaep256(&tampered_wrapped, XMLENC_AES128_GCM, &tampered_payload);
    let tampered_outer = sign_after_first_issuer(
        &sample_response_xml(
            "resp-ets-bad",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-ets"),
            &tampered_enc,
        ),
        "resp-ets-bad",
    );
    let err = sp
        .parse_xml_response_at(&tampered_outer, ExpectedRequest::One("req-ets"), now)
        .expect_err("tampered inner signature must be rejected");
    assert!(matches!(
        err,
        Error::SignatureValidation(CryptoError::InvalidSignature)
    ));
}

#[test]
fn test_malformed_unsigned_response_without_encrypted_assertion() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");

    for xml in [
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>"#,
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/></samlp:Response>"#,
    ] {
        let err = sp
            .parse_xml_response_at(xml, ExpectedRequest::IdpInitiated, now)
            .expect_err("malformed unsigned Response without EncryptedAssertion must fail");
        assert!(
            matches!(
                err,
                Error::SignatureValidation(CryptoError::MissingSignature)
            ),
            "expected MissingSignature, got {err:?}"
        );
    }

    let err = sp
        .parse_xml_response_at(
            r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/></samlp:Response>"#,
            ExpectedRequest::IdpInitiated,
            now,
        )
        .expect_err("malformed unsigned Response with EncryptedAssertion must fail");
    assert!(matches!(err, Error::ParseSamlResponse(_)));
}

#[test]
fn test_unsigned_response_with_signed_assertion_and_encrypted_assertion_rejected() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");
    let assertion_xml = sample_assertion_xml(
        "a-mix",
        "2025-03-04T21:05:00Z",
        Some("req-mix"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let signed_assertion = sign_after_first_issuer(&assertion_xml, "a-mix");
    let body = format!(
        r#"{signed_assertion}<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"/>"#
    );
    let unsigned_resp = sample_response_xml(
        "r-mix",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("req-mix"),
        &body,
    );
    let err = sp
        .parse_xml_response_at(&unsigned_resp, ExpectedRequest::One("req-mix"), now)
        .unwrap_err();
    assert!(matches!(err, Error::ResponseContainsMultipleAssertions));
}

#[test]
fn test_duplicate_assertion_in_signed_response_and_unsigned_sibling_in_unsigned_response() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");

    let assertion_one = sample_assertion_xml(
        "a-dup-1",
        "2025-03-04T21:05:00Z",
        Some("req-dup"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let assertion_two = sample_assertion_xml(
        "a-dup-2",
        "2025-03-04T21:05:00Z",
        Some("req-dup"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let signed_dup = sign_after_first_issuer(
        &sample_response_xml(
            "r-dup",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-dup"),
            &format!("{assertion_one}{assertion_two}"),
        ),
        "r-dup",
    );
    let dup_err = sp
        .parse_xml_response_at(&signed_dup, ExpectedRequest::One("req-dup"), now)
        .expect_err("signed Response with duplicate Assertion elements must be rejected");
    assert!(
        matches!(dup_err, Error::ParseSamlResponse(_)),
        "expected ParseSamlResponse, got {dup_err:?}"
    );

    // Unsigned Response with a prepended unsigned decoy Assertion alongside a signed Assertion:
    // Case 2 extracts strictly the signed pre-digest Assertion and ignores the unsigned decoy.
    let signed_assertion = sign_after_first_issuer(&assertion_one, "a-dup-1");
    let unsigned_decoy = assertion_two.replace("alice@example.com", "evil@example.com");
    let unsigned_with_decoy = sample_response_xml(
        "r-decoy",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("req-dup"),
        &format!("{unsigned_decoy}{signed_assertion}"),
    );
    let verified = sp
        .parse_xml_response_at(&unsigned_with_decoy, ExpectedRequest::One("req-dup"), now)
        .expect("Case 2 must return only the verified signed assertion");
    assert_eq!(verified.assertion_id(), "a-dup-1");
    assert_eq!(verified.subject_name_id(), Some("alice@example.com"));
    assert!(!verified.response_was_signed());
    assert_eq!(verified.response_id(), None);
}

#[test]
fn test_do_not_accept_unsigned_response() {
    let sp = ServiceProvider::builder(
        "http://sp.example.com/metadata",
        "http://sp.example.com/acs",
    )
    .build_with_idp(
        include_str!("../../test_vectors/idp_metadata.xml")
            .parse()
            .unwrap(),
    )
    .unwrap();
    let err = sp
        .parse_xml_response_at(
            include_str!("../../test_vectors/response.xml"),
            ExpectedRequest::IdpInitiated,
            ts("2014-07-17T01:02:00Z"),
        )
        .expect_err("unsigned response must be rejected");
    assert!(matches!(
        err,
        Error::SignatureValidation(CryptoError::MissingSignature)
    ));
}

#[cfg(feature = "sha1")]
#[test]
fn test_do_not_accept_signed_with_wrong_key() {
    let sp = ServiceProvider::builder(
        "http://sp.example.com/metadata",
        "http://sp.example.com/acs",
    )
    .signature_policy(sha1_opt_in_policy())
    .build_with_idp(
        include_str!("../../test_vectors/idp_metadata.xml")
            .parse()
            .unwrap(),
    )
    .unwrap();
    let err = sp
        .parse_xml_response_at(
            include_str!("../../test_vectors/response_signed_by_idp_2.xml"),
            ExpectedRequest::IdpInitiated,
            ts("2014-07-17T01:02:00Z"),
        )
        .expect_err("response signed with wrong key must be rejected");
    assert!(matches!(
        err,
        Error::SignatureValidation(CryptoError::InvalidSignature)
    ));
}

#[test]
fn test_tampered_and_short_ciphertext_rejected_without_panic() {
    let key = sp_private_key();
    let sp = sp_with_decryption(DecryptionConfig::new(key.clone()).unwrap());
    let now = ts("2025-03-04T21:05:00Z");

    let assertion_xml = sample_assertion_xml(
        "assert-tamper",
        "2025-03-04T21:05:00Z",
        Some("req-t"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );

    let (sym_key, mut payload) = encrypt_gcm::<Aes128Gcm>(16, &assertion_xml);
    let wrapped = rsa_wrap_oaep_sha256(&key, &sym_key);
    *payload.last_mut().unwrap() ^= 0xff;
    let enc_tampered = wrap_encrypted_assertion_oaep256(&wrapped, XMLENC_AES128_GCM, &payload);
    let resp_tampered = sign_after_first_issuer(
        &sample_response_xml(
            "resp-tamper",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-t"),
            &enc_tampered,
        ),
        "resp-tamper",
    );
    assert!(matches!(
        sp.parse_xml_response_at(&resp_tampered, ExpectedRequest::One("req-t"), now),
        Err(Error::DecryptionFailed)
    ));

    for alg in [XMLENC_AES128_CBC, XMLENC_AES128_GCM] {
        let enc_short = wrap_encrypted_assertion_oaep256(&wrapped, alg, b"short");
        let resp_short = sign_after_first_issuer(
            &sample_response_xml(
                "resp-short",
                "2025-03-04T21:05:00Z",
                Some(SP_ACS_URL),
                Some("req-t"),
                &enc_short,
            ),
            "resp-short",
        );
        assert!(matches!(
            sp.parse_xml_response_at(&resp_short, ExpectedRequest::One("req-t"), now),
            Err(Error::DecryptionFailed)
        ));
    }
}

#[test]
fn test_rsa_1_5_policy_on_signed_and_unsigned_responses() {
    let key = sp_private_key();
    let now = ts("2025-03-04T21:05:00Z");

    let assertion_xml = sample_assertion_xml(
        "assert-rsa15",
        "2025-03-04T21:05:00Z",
        Some("req-15"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let signed_assertion = sign_after_first_issuer(&assertion_xml, "assert-rsa15");
    let (sym_key, payload) = encrypt_gcm::<Aes128Gcm>(16, &signed_assertion);
    let wrapped = rsa_wrap_pkcs1_v15(&key, &sym_key);
    let enc =
        wrap_encrypted_assertion_simple(XMLENC_RSA_1_5, &wrapped, XMLENC_AES128_GCM, &payload);
    let unsigned_resp = sample_response_xml(
        "resp-rsa15",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("req-15"),
        &enc,
    );
    let signed_resp = sign_after_first_issuer(&unsigned_resp, "resp-rsa15");

    #[cfg(feature = "rsa-1-5")]
    let sp_default = sp_with_decryption(DecryptionConfig::new(key.clone()).unwrap());
    #[cfg(not(feature = "rsa-1-5"))]
    let sp_default = sp_with_decryption(DecryptionConfig::new(key).unwrap());
    assert!(matches!(
        sp_default.parse_xml_response_at(&signed_resp, ExpectedRequest::One("req-15"), now),
        Err(Error::EncryptedAssertionKeyMethodUnsupported { .. })
    ));

    #[cfg(feature = "rsa-1-5")]
    {
        let sp_allow = sp_with_decryption(DecryptionConfig::new(key).unwrap().allow_rsa_1_5(true));
        let parsed = sp_allow
            .parse_xml_response_at(&signed_resp, ExpectedRequest::One("req-15"), now)
            .expect("rsa-1_5 should succeed on signed Response when feature and flag are enabled");
        assert_eq!(parsed.assertion_id(), "assert-rsa15");

        // Unsigned outer Response MUST refuse rsa-1_5 opaquely even when allow_rsa_1_5(true).
        assert!(matches!(
            sp_allow.parse_xml_response_at(&unsigned_resp, ExpectedRequest::One("req-15"), now),
            Err(Error::DecryptionFailed)
        ));
    }
    #[cfg(not(feature = "rsa-1-5"))]
    {
        // Unsigned outer Response MUST refuse rsa-1_5 opaquely when `rsa-1-5` is disabled.
        assert!(matches!(
            sp_default.parse_xml_response_at(&unsigned_resp, ExpectedRequest::One("req-15"), now),
            Err(Error::DecryptionFailed)
        ));
    }
}

#[cfg(feature = "sha1")]
#[test]
fn test_signed_assertion_response_and_wrapper_mutation() {
    let response_xml = include_str!("../../test_vectors/response_signed_assertion.xml");
    let cert = extract_first_certificate(response_xml);
    let make_sp = |acs_url: &str| {
        ServiceProvider::builder("http://sp.example.com/demo1/metadata.php", acs_url)
            .signature_policy(sha1_opt_in_policy().with_min_rsa_bits(1024))
            .build_with_idp(idp_metadata_with_cert(
                "http://idp.example.com/metadata.php",
                &cert,
            ))
            .unwrap()
    };

    let sp = make_sp("http://sp.example.com/demo1/index.php?acs");
    let now = ts("2014-07-17T01:02:00Z");
    let req_id = "ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685";

    let verified = sp
        .parse_xml_response_at(response_xml, ExpectedRequest::One(req_id), now)
        .expect("signed assertion should parse when SHA-1 and 1024-bit RSA are opted in");
    assert_eq!(
        verified.assertion().issuer.value.as_deref(),
        Some("http://idp.example.com/metadata.php")
    );
    assert_eq!(verified.response_id(), None);
    assert!(!verified.response_was_signed());
    assert!(!verified.was_encrypted());

    let mutated = response_xml
        .replace(
            r#"Destination="http://sp.example.com/demo1/index.php?acs""#,
            r#"Destination="http://sp.example.com/demo1/index.php?wrong""#,
        )
        .replacen(
            &format!(r#"InResponseTo="{req_id}""#),
            r#"InResponseTo="WRONG_REQUEST_ID""#,
            1,
        );
    let parsed_mutated = sp
        .parse_xml_response_at(&mutated, ExpectedRequest::One(req_id), now)
        .expect("parser must trust the signed assertion, not the unsigned wrapper");
    assert_eq!(parsed_mutated.assertion_id(), verified.assertion_id());

    assert!(matches!(
        sp.parse_xml_response_at(response_xml, ExpectedRequest::One("WRONG_REQUEST_ID"), now),
        Err(Error::AssertionInResponseToInvalid { .. })
    ));

    let sp_wrong_acs = make_sp("http://sp.example.com/demo1/index.php?wrong");
    assert!(matches!(
        sp_wrong_acs.parse_xml_response_at(response_xml, ExpectedRequest::One(req_id), now),
        Err(Error::AssertionRecipientMismatch { .. })
    ));
}

#[test]
fn test_bare_signed_assertion_rejected_by_response_parser() {
    let sp = base_sp();
    let assertion_xml = sample_assertion_xml(
        "bare-1",
        "2025-03-04T21:05:00Z",
        Some("req-1"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let signed_assertion = sign_after_first_issuer(&assertion_xml, "bare-1");
    let err = sp
        .parse_xml_response_at(
            &signed_assertion,
            ExpectedRequest::One("req-1"),
            ts("2025-03-04T21:05:00Z"),
        )
        .expect_err("bare signed assertion must not be accepted as a Response");
    assert!(matches!(err, Error::ParseSamlResponse(_)));
}

#[test]
fn test_post_response_with_whitespace_accepted() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");
    let assertion_xml = sample_assertion_xml(
        "b64-a1",
        "2025-03-04T21:05:00Z",
        Some("req-b64"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let signed = sign_after_first_issuer(
        &sample_response_xml(
            "b64-r1",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-b64"),
            &assertion_xml,
        ),
        "b64-r1",
    );
    let encoded = general_purpose::STANDARD.encode(signed.as_bytes());
    let with_ws: String = encoded
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).unwrap())
        .collect::<Vec<_>>()
        .join("\r\n ");
    let parsed = sp
        .parse_post_response_at(&with_ws, ExpectedRequest::One("req-b64"), now)
        .expect("base64 response with MIME whitespace should succeed");
    assert_eq!(parsed.assertion_id(), "b64-a1");
    assert_eq!(parsed.subject_name_id(), Some("alice@example.com"));
}

#[test]
fn test_multi_signed_response_verifies_signature_and_enforces_audience() {
    let sp = ServiceProvider::builder(
        "https://sp.example.com/zoo",
        "https://api.dev.zoo.dev/auth/saml/00000000-00000000-00000000-00000000/login",
    )
    .signature_policy(SignaturePolicy::default().with_min_rsa_bits(1024))
    .build_with_idp(idp_metadata_with_cert(
        "https://some.idp.test/blah/",
        &strip_pem_headers(TEST_LEGACY_CERT_PEM),
    ))
    .unwrap();
    let response_xml = include_str!("../../test_vectors/multi_saml_response_signed_2.xml");
    let now = ts("2022-05-04T15:36:30Z");

    let err = sp
        .parse_xml_response_at(response_xml, ExpectedRequest::IdpInitiated, now)
        .expect_err("response without AudienceRestriction must be rejected");
    assert!(
        matches!(err, Error::AssertionMissingAudienceRestriction),
        "got {err:?}"
    );
}

#[test]
fn test_allowed_signature_algorithms_rejects_weak_algorithms() {
    let idp_metadata: EntityDescriptor = include_str!("../../test_vectors/idp_2_metadata.xml")
        .parse()
        .unwrap();
    let response_xml = include_str!("../../test_vectors/response_signed_by_idp_2.xml");
    let now = ts("2014-07-17T01:02:00Z");
    let req_id = "ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685";

    let sp = ServiceProvider::builder(
        "http://test_accept_signed_with_correct_key.test",
        "http://sp.example.com/demo1/index.php?acs",
    )
    .build_with_idp(idp_metadata.clone())
    .unwrap();

    let err = sp
        .parse_xml_response_at(response_xml, ExpectedRequest::One(req_id), now)
        .expect_err("RSA-SHA1 response must be rejected under default SignaturePolicy");
    assert!(matches!(
        err,
        Error::SignatureValidation(CryptoError::SignatureAlgorithmNotAllowed { .. })
    ));

    #[cfg(feature = "sha1")]
    {
        let sp_sha1 = ServiceProvider::builder(
            "http://test_accept_signed_with_correct_key.test",
            "http://sp.example.com/demo1/index.php?acs",
        )
        .signature_policy(sha1_opt_in_policy().with_min_rsa_bits(1024))
        .build_with_idp(idp_metadata)
        .unwrap();
        let parsed = sp_sha1
            .parse_xml_response_at(response_xml, ExpectedRequest::One(req_id), now)
            .expect("RSA-SHA1 response must succeed when RsaSha1 and Sha1 are explicitly allowed");
        assert_eq!(
            parsed.assertion().issuer.value.as_deref(),
            Some("https://fujifish.github.io/samling/samling.html")
        );
    }
    #[cfg(not(feature = "sha1"))]
    let _ = idp_metadata;
}

#[test]
fn test_allowed_signature_algorithms_rejects_weak_digest_methods() {
    let idp_metadata: EntityDescriptor = include_str!("../../test_vectors/idp_ecdsa_metadata.xml")
        .parse()
        .unwrap();
    let response_xml = include_str!("../../test_vectors/response_signed_by_idp_ecdsa.xml");
    let now = ts("2014-07-17T01:02:00Z");
    let req_id = "ONELOGIN_4fee3b046395c4e751011e97f8900b5273d56685";

    let sp = ServiceProvider::builder(
        "http://test_accept_signed_with_correct_key.test",
        "http://sp.example.com/demo1/index.php?acs",
    )
    .build_with_idp(idp_metadata.clone())
    .unwrap();

    let err = sp
        .parse_xml_response_at(response_xml, ExpectedRequest::One(req_id), now)
        .expect_err("ECDSA-SHA256 with SHA-1 digest must be rejected under default policy");
    assert!(matches!(
        err,
        Error::SignatureValidation(CryptoError::DigestAlgorithmNotAllowed { .. })
    ));

    #[cfg(feature = "sha1")]
    {
        use samael_core::algorithms::DigestAlgorithm;
        let sp_sha1 = ServiceProvider::builder(
            "http://test_accept_signed_with_correct_key.test",
            "http://sp.example.com/demo1/index.php?acs",
        )
        .signature_policy(SignaturePolicy::default().allow_digest_algorithm(DigestAlgorithm::Sha1))
        .build_with_idp(idp_metadata)
        .unwrap();
        sp_sha1
            .parse_xml_response_at(response_xml, ExpectedRequest::One(req_id), now)
            .expect("ECDSA-SHA256 with SHA-1 digest should succeed when Sha1 digest is allowed");
    }
    #[cfg(not(feature = "sha1"))]
    let _ = idp_metadata;
}

#[test]
fn test_xml_signature_attack_vectors_rejected() {
    let samling_cert =
        strip_pem_headers(include_str!("../../test_vectors/idp_2_metadata_public.pem"));
    let xpointer_cert =
        general_purpose::STANDARD.encode(include_bytes!("../../test_vectors/public.der"));
    let legacy_policy = SignaturePolicy::default().with_min_rsa_bits(1024);

    let sp_samling = ServiceProvider::builder(SP_ENTITY_ID, "https://sp.example.com/ancestor")
        .signature_policy(legacy_policy.clone())
        .build_with_idp(idp_metadata_with_cert(
            "https://capriza.github.io/samling/samling.html",
            &samling_cert,
        ))
        .unwrap();
    let sp_xpointer = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .signature_policy(legacy_policy)
        .build_with_idp(idp_metadata_with_cert(
            "https://idp.example.com",
            &xpointer_cert,
        ))
        .unwrap();
    let now = ts("2026-02-25T13:32:30Z");

    let object_err = sp_samling
        .parse_xml_response_at(
            include_str!("../../test_vectors/object_attack_response.xml"),
            ExpectedRequest::IdpInitiated,
            now,
        )
        .unwrap_err();
    assert!(
        matches!(
            object_err,
            Error::SignatureValidation(CryptoError::InvalidSignature)
        ),
        "expected InvalidSignature for object_attack_response.xml, got {object_err:?}"
    );

    let xpath_err = sp_samling
        .parse_xml_response_at(
            include_str!("../../test_vectors/xpath_transform.xml"),
            ExpectedRequest::IdpInitiated,
            now,
        )
        .unwrap_err();
    assert!(
        matches!(
            xpath_err,
            Error::SignatureValidation(CryptoError::TransformNotAllowed { .. })
        ),
        "expected TransformNotAllowed for xpath_transform.xml, got {xpath_err:?}"
    );

    let ancestor_err = sp_samling
        .parse_xml_response_at(
            include_str!("../../test_vectors/ancestor_attack_signed.xml"),
            ExpectedRequest::IdpInitiated,
            now,
        )
        .unwrap_err();
    assert!(
        matches!(
            ancestor_err,
            Error::SignatureValidation(CryptoError::InvalidSignature)
        ),
        "expected InvalidSignature for ancestor_attack_signed.xml, got {ancestor_err:?}"
    );

    let xpointer_err = sp_xpointer
        .parse_xml_response_at(
            include_str!("../../test_vectors/xpointer_attack_signed.xml"),
            ExpectedRequest::IdpInitiated,
            now,
        )
        .unwrap_err();
    assert!(
        matches!(
            xpointer_err,
            Error::SignatureValidation(CryptoError::InvalidIdAttribute { .. })
        ),
        "expected InvalidIdAttribute for xpointer_attack_signed.xml, got {xpointer_err:?}"
    );
}

#[test]
fn test_case3_pre_decryption_gate_and_opaque_collapse() {
    let key = sp_private_key();
    let sp = sp_with_decryption(DecryptionConfig::new(key.clone()).unwrap());
    let now = ts("2025-03-04T21:05:00Z");

    let assertion_xml = sample_assertion_xml(
        "a-c3",
        "2025-03-04T21:05:00Z",
        Some("req-c3"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let signed_assertion = sign_after_first_issuer(&assertion_xml, "a-c3");
    let encrypt_bytes = |pt: &[u8]| {
        let (sym_key, payload) = encrypt_gcm_bytes::<Aes128Gcm>(16, pt);
        let wrapped = rsa_wrap_oaep_sha256(&key, &sym_key);
        wrap_encrypted_assertion_oaep256(&wrapped, XMLENC_AES128_GCM, &payload)
    };
    let valid_enc = encrypt_bytes(signed_assertion.as_bytes());
    let base_unsigned = sample_response_xml(
        "r-c3",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("req-c3"),
        &valid_enc,
    );

    // Pre-decryption gate checks outer StatusCode, Version, Issuer, and Destination.
    let bad_status = base_unsigned.replace(
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "urn:oasis:names:tc:SAML:2.0:status:Requester",
    );
    assert!(matches!(
        sp.parse_xml_response_at(&bad_status, ExpectedRequest::One("req-c3"), now),
        Err(Error::ResponseBadStatusCode { .. })
    ));

    let bad_version = base_unsigned.replacen(r#"Version="2.0""#, r#"Version="1.1""#, 1);
    assert!(matches!(
        sp.parse_xml_response_at(&bad_version, ExpectedRequest::One("req-c3"), now),
        Err(Error::InvalidProtocolVersion { .. })
    ));

    let bad_issuer = base_unsigned.replacen(IDP_ENTITY_ID, "https://wrong-idp.example.com", 1);
    assert!(matches!(
        sp.parse_xml_response_at(&bad_issuer, ExpectedRequest::One("req-c3"), now),
        Err(Error::ResponseIssuerMismatch { .. })
    ));

    let bad_dest = base_unsigned.replace(SP_ACS_URL, "https://wrong-sp.example.com/acs");
    assert!(matches!(
        sp.parse_xml_response_at(&bad_dest, ExpectedRequest::One("req-c3"), now),
        Err(Error::DestinationValidationError { .. })
    ));

    // Omitted Destination on unsigned Case 3 Response is accepted.
    let no_dest = sample_response_xml(
        "r-c3-nodest",
        "2025-03-04T21:05:00Z",
        None,
        Some("req-c3"),
        &valid_enc,
    );
    let verified = sp
        .parse_xml_response_at(&no_dest, ExpectedRequest::One("req-c3"), now)
        .expect("unsigned Case 3 response omitting Destination should succeed");
    assert_eq!(verified.assertion_id(), "a-c3");
    assert_eq!(verified.response_id(), None);
    assert!(verified.was_encrypted());

    // Opaque collapse on tampered inner signature, wrong-key inner signature, invalid UTF-8,
    // and validly signed XML that fails Assertion deserialization.
    let mut tampered = signed_assertion;
    let sv_open = "<ds:SignatureValue>";
    let sv_start = tampered.find(sv_open).unwrap() + sv_open.len();
    let flip = if tampered.as_bytes()[sv_start] == b'A' {
        "B"
    } else {
        "A"
    };
    tampered.replace_range(sv_start..sv_start + 1, flip);

    let ec_tmpl = signature_template("a-c3").replace("rsa-sha256", "ecdsa-sha256");
    let wrong_key_signed = sign_after_first_issuer_with(
        &assertion_xml,
        &ec_tmpl,
        &ec_private_key(),
        &SignaturePolicy::default(),
    );

    let bad_ts_assertion = format!(
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a-bad-ts" Version="2.0" IssueInstant="not-a-timestamp"><saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer></saml:Assertion>"#
    );
    let signed_bad_ts = sign_after_first_issuer(&bad_ts_assertion, "a-bad-ts");

    for (label, plaintext) in [
        ("tampered inner sig", tampered.as_bytes()),
        ("wrong-key inner sig", wrong_key_signed.as_bytes()),
        ("invalid utf-8", b"<saml:Assertion>\xff\xfe".as_slice()),
        ("invalid assertion XML", signed_bad_ts.as_bytes()),
    ] {
        let enc = encrypt_bytes(plaintext);
        let resp = sample_response_xml(
            "r-c3-fail",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-c3"),
            &enc,
        );
        let err = sp
            .parse_xml_response_at(&resp, ExpectedRequest::One("req-c3"), now)
            .expect_err(label);
        assert!(
            matches!(err, Error::DecryptionFailed),
            "expected opaque DecryptionFailed for {label}, got {err:?}"
        );
    }
}

#[test]
fn test_case1_encrypted_assertion_untrusted_and_sha1_inner_sig() {
    let key = sp_private_key();
    let sp = sp_with_decryption(DecryptionConfig::new(key.clone()).unwrap());
    let now = ts("2025-03-04T21:05:00Z");

    let assertion_xml = sample_assertion_xml(
        "a-c1-inner",
        "2025-03-04T21:05:00Z",
        Some("req-c1"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let wrap_and_sign_outer = |inner_xml: &str| {
        let (sym_key, payload) = encrypt_gcm::<Aes128Gcm>(16, inner_xml);
        let wrapped = rsa_wrap_oaep_sha256(&key, &sym_key);
        let enc = wrap_encrypted_assertion_oaep256(&wrapped, XMLENC_AES128_GCM, &payload);
        let resp = sample_response_xml(
            "r-c1-inner",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-c1"),
            &enc,
        );
        sign_after_first_issuer(&resp, "r-c1-inner")
    };

    // Inner assertion signed by an untrusted key (EC key not in IdP metadata).
    let ec_tmpl = signature_template("a-c1-inner").replace("rsa-sha256", "ecdsa-sha256");
    let untrusted_inner = sign_after_first_issuer_with(
        &assertion_xml,
        &ec_tmpl,
        &ec_private_key(),
        &SignaturePolicy::default(),
    );
    let outer_untrusted = wrap_and_sign_outer(&untrusted_inner);
    assert!(matches!(
        sp.parse_xml_response_at(&outer_untrusted, ExpectedRequest::One("req-c1"), now),
        Err(Error::SignatureValidation(CryptoError::InvalidSignature))
    ));

    // Inner assertion signed with disallowed SHA-1 under default SignaturePolicy.
    #[cfg(feature = "sha1")]
    {
        let sha1_tmpl = signature_template("a-c1-inner")
            .replace(
                "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
                "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
            )
            .replace(
                "http://www.w3.org/2001/04/xmlenc#sha256",
                "http://www.w3.org/2000/09/xmldsig#sha1",
            );
        let sha1_inner = sign_after_first_issuer_with(
            &assertion_xml,
            &sha1_tmpl,
            &idp_private_key(),
            &sha1_opt_in_policy(),
        );
        let outer_sha1 = wrap_and_sign_outer(&sha1_inner);
        assert!(matches!(
            sp.parse_xml_response_at(&outer_sha1, ExpectedRequest::One("req-c1"), now),
            Err(Error::SignatureValidation(
                CryptoError::SignatureAlgorithmNotAllowed { .. }
            ))
        ));
    }
}

#[test]
fn test_empty_issuer_format_whitespace_status_and_empty_in_response_to() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");

    let assertion_xml = sample_assertion_xml(
        "a-edge",
        "2025-03-04T21:05:00Z",
        None,
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );

    // Empty Issuer/@Format="" rejected on Assertion and Response.
    let mut a_empty_fmt: Assertion = assertion_xml.parse().unwrap();
    a_empty_fmt.issuer.format = Some(String::new());
    assert!(matches!(
        sp.validate_assertion_at(&a_empty_fmt, ExpectedRequest::IdpInitiated, now),
        Err(Error::InvalidIssuerFormat { format }) if format.is_empty()
    ));

    let resp_empty_fmt = sample_response_xml(
        "r-empty-fmt",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_xml,
    )
    .replacen("<saml:Issuer>", r#"<saml:Issuer Format="">"#, 1);
    let signed_empty_fmt = sign_after_first_issuer(&resp_empty_fmt, "r-empty-fmt");
    assert!(matches!(
        sp.parse_xml_response_at(&signed_empty_fmt, ExpectedRequest::IdpInitiated, now),
        Err(Error::InvalidIssuerFormat { format }) if format.is_empty()
    ));

    // Whitespace-padded StatusCode Value is accepted; whitespace-only is rejected.
    let resp_ws_status = sample_response_xml(
        "r-ws-status",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_xml,
    )
    .replace(
        "urn:oasis:names:tc:SAML:2.0:status:Success",
        "  urn:oasis:names:tc:SAML:2.0:status:Success  ",
    );
    let signed_ws_status = sign_after_first_issuer(&resp_ws_status, "r-ws-status");
    assert!(
        sp.parse_xml_response_at(&signed_ws_status, ExpectedRequest::IdpInitiated, now)
            .is_ok()
    );

    let resp_blank_status = sample_response_xml(
        "r-blank-status",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_xml,
    )
    .replace("urn:oasis:names:tc:SAML:2.0:status:Success", "   ");
    let signed_blank_status = sign_after_first_issuer(&resp_blank_status, "r-blank-status");
    assert!(matches!(
        sp.parse_xml_response_at(&signed_blank_status, ExpectedRequest::IdpInitiated, now),
        Err(Error::ResponseMissingStatus)
    ));

    // End-to-end InResponseTo="" rejected under IdpInitiated (both Case 1 and Case 2).
    let resp_empty_irt = sample_response_xml(
        "r-empty-irt",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some(""),
        &assertion_xml,
    );
    let signed_empty_irt = sign_after_first_issuer(&resp_empty_irt, "r-empty-irt");
    assert!(matches!(
        sp.parse_xml_response_at(&signed_empty_irt, ExpectedRequest::IdpInitiated, now),
        Err(Error::ResponseInResponseToInvalid { received }) if received.as_deref() == Some("")
    ));

    let assertion_empty_irt = sample_assertion_xml(
        "a-empty-irt",
        "2025-03-04T21:05:00Z",
        Some(""),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let signed_assertion_empty_irt = sign_after_first_issuer(&assertion_empty_irt, "a-empty-irt");
    let case2_empty_irt = sample_response_xml(
        "r-c2-empty-irt",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &signed_assertion_empty_irt,
    );
    assert!(matches!(
        sp.parse_xml_response_at(&case2_empty_irt, ExpectedRequest::IdpInitiated, now),
        Err(Error::AssertionInResponseToInvalid { received }) if received.as_deref() == Some("")
    ));
}

#[test]
fn test_conditions_equal_bounds_and_second_valid_bearer_confirmation() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");

    let mut a_eq: Assertion = sample_assertion_xml(
        "a-eq-bounds",
        "2025-03-04T21:05:00Z",
        Some("req-1"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    )
    .parse()
    .unwrap();
    a_eq.conditions.as_mut().unwrap().not_before = Some(now);
    a_eq.conditions.as_mut().unwrap().not_on_or_after = Some(now);
    assert!(matches!(
        sp.validate_assertion_at(&a_eq, ExpectedRequest::One("req-1"), now),
        Err(Error::AssertionInvalidValidityWindow)
    ));

    // Confirmation 0 expired, confirmation 1 valid -> succeeds using confirmation 1.
    let expired_first: Assertion = format!(
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a-sc2-exp" Version="2.0" IssueInstant="2025-03-04T21:05:00Z">
  <saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer>
  <saml:Subject>
    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
      <saml:SubjectConfirmationData NotOnOrAfter="2025-03-04T21:00:00Z" Recipient="{SP_ACS_URL}" InResponseTo="req-old"/>
    </saml:SubjectConfirmation>
    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
      <saml:SubjectConfirmationData NotOnOrAfter="2025-03-04T21:15:00Z" Recipient="{SP_ACS_URL}" InResponseTo="req-1"/>
    </saml:SubjectConfirmation>
  </saml:Subject>
  {cond}
  {authn}
</saml:Assertion>"#,
        cond = default_conditions_xml(),
        authn = default_authn_statement_xml(),
    )
    .parse()
    .unwrap();
    let info_exp = sp
        .validate_assertion_at(&expired_first, ExpectedRequest::One("req-1"), now)
        .expect("second valid bearer confirmation should satisfy validation");
    assert_eq!(info_exp.matched_confirmation_index, 1);
    assert_eq!(info_exp.not_on_or_after, ts("2025-03-04T21:15:00Z"));
    assert_eq!(info_exp.replay_until, ts("2025-03-04T21:18:00Z"));

    // Confirmation 0 wrong recipient, confirmation 1 valid -> succeeds without inflating replay_until.
    let wrong_recip_first: Assertion = format!(
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a-sc2-rec" Version="2.0" IssueInstant="2025-03-04T21:05:00Z">
  <saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer>
  <saml:Subject>
    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
      <saml:SubjectConfirmationData NotOnOrAfter="2025-03-04T23:00:00Z" Recipient="https://other.example.com/acs" InResponseTo="req-1"/>
    </saml:SubjectConfirmation>
    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
      <saml:SubjectConfirmationData NotOnOrAfter="2025-03-04T21:15:00Z" Recipient="{SP_ACS_URL}" InResponseTo="req-1"/>
    </saml:SubjectConfirmation>
  </saml:Subject>
  {cond}
  {authn}
</saml:Assertion>"#,
        cond = default_conditions_xml(),
        authn = default_authn_statement_xml(),
    )
    .parse()
    .unwrap();
    let info_rec = sp
        .validate_assertion_at(&wrong_recip_first, ExpectedRequest::One("req-1"), now)
        .expect("second valid bearer confirmation should satisfy validation");
    assert_eq!(info_rec.matched_confirmation_index, 1);
    assert_eq!(info_rec.not_on_or_after, ts("2025-03-04T21:15:00Z"));
    assert_eq!(info_rec.replay_until, ts("2025-03-04T21:18:00Z"));
}

#[test]
fn test_post_response_active_empty_descriptor_with_expired_sibling_before_base64() {
    let cert_b64 = idp_cert_b64();
    let md: EntityDescriptor = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP_ENTITY_ID}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" validUntil="2025-03-04T21:00:00Z">
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
  </md:IDPSSODescriptor>
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" validUntil="2025-03-04T22:00:00Z">
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#
    )
    .parse()
    .unwrap();
    let sp = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .build_with_idp(md)
        .unwrap();
    let err = sp
        .parse_post_response_at(
            "!!!not-base64!!!",
            ExpectedRequest::IdpInitiated,
            ts("2025-03-04T21:05:00Z"),
        )
        .expect_err("active descriptor with zero certs must fail before base64 decoding");
    assert!(
        matches!(err, Error::MissingIdpSigningCertificates),
        "got {err:?}"
    );
}

#[test]
fn test_signed_post_with_policy_1024_bit_rsa() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");
    let req = sp
        .make_authn_request_at("https://idp.example.com/sso", now)
        .unwrap();
    let creds = SigningCredentials::new(sp_private_key(), sp_cert()).unwrap();

    assert!(matches!(
        req.signed_post("relay-1024", &creds),
        Err(Error::SignXml(SignXmlError::Crypto(
            CryptoError::KeyTooSmall {
                bits: 1024,
                min_bits: 2048,
            }
        )))
    ));

    let policy_1024 = SignaturePolicy::default().with_min_rsa_bits(1024);
    let binding = req
        .signed_post_with_policy("relay-1024", &creds, &policy_1024)
        .expect("signed_post_with_policy should accept 1024-bit RSA when policy allows it");
    let decoded_xml = String::from_utf8(
        general_purpose::STANDARD
            .decode(&binding.saml_request)
            .unwrap(),
    )
    .unwrap();
    assert!(decoded_xml.starts_with(r#"<?xml version="1.0" encoding="UTF-8"?>"#));

    let verified = verify_and_extract_signed(&decoded_xml, &[sp_cert()], &policy_1024).unwrap();
    assert!(verified.root_was_signed());
    assert_eq!(verified.root_local_name(), "AuthnRequest");
}

#[test]
fn test_verified_assertion_convenience_accessors() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");
    let attrs_xml = r#"<saml:AttributeStatement>
    <saml:Attribute Name="email"><saml:AttributeValue>alice@example.com</saml:AttributeValue></saml:Attribute>
    <saml:Attribute Name="role"><saml:AttributeValue>admin</saml:AttributeValue><saml:AttributeValue>reviewer</saml:AttributeValue></saml:Attribute>
  </saml:AttributeStatement></saml:Assertion>"#;
    let assertion_xml = sample_assertion_xml(
        "a-acc",
        "2025-03-04T21:05:00Z",
        Some("req-acc"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    )
    .replace("</saml:Assertion>", attrs_xml);
    let signed = sign_after_first_issuer(
        &sample_response_xml(
            "r-acc",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-acc"),
            &assertion_xml,
        ),
        "r-acc",
    );
    let verified = sp
        .parse_xml_response_at(&signed, ExpectedRequest::One("req-acc"), now)
        .unwrap();
    assert_eq!(verified.attribute("email"), Some("alice@example.com"));
    assert_eq!(verified.attribute("role"), Some("admin"));
    assert_eq!(verified.attribute("missing"), None);
    assert_eq!(
        verified.subject_name_id_format(),
        Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
    );
    assert_eq!(verified.session_index(), Some("sess-1"));
    assert_eq!(verified.authn_instant(), now);
    assert_eq!(
        verified.authn_context_class_ref(),
        Some("urn:oasis:names:tc:SAML:2.0:ac:classes:Password")
    );
}

#[test]
fn test_decryption_config_allows_rsa_1_5_respects_feature_gate() {
    let default_dec = DecryptionConfig::new(sp_private_key()).unwrap();
    assert!(!default_dec.allows_rsa_1_5());

    #[cfg(feature = "rsa-1-5")]
    {
        let enabled_dec = default_dec.allow_rsa_1_5(true);
        assert!(enabled_dec.allows_rsa_1_5());
        let disabled_dec = enabled_dec.allow_rsa_1_5(false);
        assert!(!disabled_dec.allows_rsa_1_5());
    }
}

#[test]
fn test_case3_encrypted_assertion_depth_and_namespace_prescan() {
    let open_127 = "<a>".repeat(DEFAULT_MAX_XML_DEPTH - 1);
    let close_127 = "</a>".repeat(DEFAULT_MAX_XML_DEPTH - 1);
    let depth_128 = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">{open_127}{close_127}<saml:EncryptedAssertion/></samlp:Response>"#
    );
    let depth_129 = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><a>{open_127}{close_127}</a><saml:EncryptedAssertion/></samlp:Response>"#
    );
    let depth_129_empty = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">{open_127}<b/>{close_127}<saml:EncryptedAssertion/></samlp:Response>"#
    );
    let default_ns = r#"<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol"><EncryptedAssertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion"/></Response>"#;
    let wrong_ns = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><EncryptedAssertion xmlns="urn:example:wrong"/></samlp:Response>"#;
    let nested = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><samlp:Extensions><saml:EncryptedAssertion/></samlp:Extensions></samlp:Response>"#;

    // Even when SignaturePolicy raises max_xml_depth above 128, a 129-deep unsigned Case 3
    // response is rejected before Case 3 deserialization.
    let sp = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .signature_policy(SignaturePolicy::default().with_max_xml_depth(DEFAULT_MAX_XML_DEPTH + 16))
        .build_with_idp(idp_metadata_with_cert(IDP_ENTITY_ID, &idp_cert_b64()))
        .unwrap();
    let now = ts("2025-03-04T21:05:00Z");

    // Accepted into Case 3 parsing (fails deserialization on missing required attributes, not MissingSignature).
    for accepted in [&depth_128, default_ns] {
        let err = sp
            .parse_xml_response_at(accepted, ExpectedRequest::IdpInitiated, now)
            .unwrap_err();
        assert!(
            matches!(err, Error::ParseSamlResponse(_)),
            "expected ParseSamlResponse for accepted Case 3 shape, got {err:?}"
        );
    }

    // Rejected before Case 3 deserialization as MissingSignature.
    for rejected in [&depth_129, &depth_129_empty, wrong_ns, nested] {
        let err = sp
            .parse_xml_response_at(rejected, ExpectedRequest::IdpInitiated, now)
            .unwrap_err();
        assert!(
            matches!(
                err,
                Error::SignatureValidation(CryptoError::MissingSignature)
            ),
            "expected MissingSignature for rejected Case 3 shape, got {err:?}"
        );
    }
}

#[test]
fn test_assertion_was_signed_and_require_assertions_signed() {
    let now = ts("2025-03-04T21:05:00Z");
    let dec_key = idp_private_key();
    let sp_default = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .decryption(DecryptionConfig::new(dec_key.clone()).unwrap())
        .build_with_idp(idp_metadata_with_cert(IDP_ENTITY_ID, &idp_cert_b64()))
        .unwrap();
    let sp_strict = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .decryption(DecryptionConfig::new(dec_key.clone()).unwrap())
        .require_assertions_signed(true)
        .build_with_idp(idp_metadata_with_cert(IDP_ENTITY_ID, &idp_cert_b64()))
        .unwrap();
    assert!(!sp_default.requires_assertions_signed());
    assert!(sp_strict.requires_assertions_signed());

    let plain_assertion = sample_assertion_xml(
        "a-1",
        "2025-03-04T21:05:00Z",
        Some("req-1"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let signed_assertion = sign_after_first_issuer(&plain_assertion, "a-1");

    // Case 1a (signed outer Response, unsigned inner Assertion).
    let c1a_unsigned = sign_after_first_issuer(
        &sample_response_xml(
            "r-1a-u",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-1"),
            &plain_assertion,
        ),
        "r-1a-u",
    );
    let v = sp_default
        .parse_xml_response_at(&c1a_unsigned, ExpectedRequest::One("req-1"), now)
        .unwrap();
    assert!(v.response_was_signed());
    assert!(!v.assertion_was_signed());
    assert!(!v.was_encrypted());
    assert!(matches!(
        sp_strict.parse_xml_response_at(&c1a_unsigned, ExpectedRequest::One("req-1"), now),
        Err(Error::AssertionNotSigned)
    ));

    // Case 1a (signed outer Response, signed inner Assertion).
    let c1a_signed = sign_after_first_issuer(
        &sample_response_xml(
            "r-1a-s",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-1"),
            &signed_assertion,
        ),
        "r-1a-s",
    );
    let v = sp_default
        .parse_xml_response_at(&c1a_signed, ExpectedRequest::One("req-1"), now)
        .unwrap();
    assert!(v.response_was_signed());
    assert!(v.assertion_was_signed());
    let v_strict = sp_strict
        .parse_xml_response_at(&c1a_signed, ExpectedRequest::One("req-1"), now)
        .unwrap();
    assert_eq!(v, v_strict);

    // Case 1b (signed outer Response, encrypted unsigned inner Assertion).
    let (cek, ct) = encrypt_gcm::<Aes256Gcm>(32, &plain_assertion);
    let enc_unsigned = wrap_encrypted_assertion_oaep256(
        &rsa_wrap_oaep_sha256(&dec_key, &cek),
        XMLENC_AES256_GCM,
        &ct,
    );
    let c1b_unsigned = sign_after_first_issuer(
        &sample_response_xml(
            "r-1b-u",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-1"),
            &enc_unsigned,
        ),
        "r-1b-u",
    );
    let v = sp_default
        .parse_xml_response_at(&c1b_unsigned, ExpectedRequest::One("req-1"), now)
        .unwrap();
    assert!(v.response_was_signed());
    assert!(!v.assertion_was_signed());
    assert!(v.was_encrypted());
    assert!(matches!(
        sp_strict.parse_xml_response_at(&c1b_unsigned, ExpectedRequest::One("req-1"), now),
        Err(Error::AssertionNotSigned)
    ));

    // Case 1b (signed outer Response, encrypted signed inner Assertion).
    let (cek, ct) = encrypt_gcm::<Aes256Gcm>(32, &signed_assertion);
    let enc_signed = wrap_encrypted_assertion_oaep256(
        &rsa_wrap_oaep_sha256(&dec_key, &cek),
        XMLENC_AES256_GCM,
        &ct,
    );
    let c1b_signed = sign_after_first_issuer(
        &sample_response_xml(
            "r-1b-s",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-1"),
            &enc_signed,
        ),
        "r-1b-s",
    );
    let v = sp_strict
        .parse_xml_response_at(&c1b_signed, ExpectedRequest::One("req-1"), now)
        .unwrap();
    assert!(v.response_was_signed());
    assert!(v.assertion_was_signed());
    assert!(v.was_encrypted());

    // Case 2 (unsigned outer Response, signed plain Assertion).
    let c2 = sample_response_xml(
        "r-2",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("req-1"),
        &signed_assertion,
    );
    let v = sp_strict
        .parse_xml_response_at(&c2, ExpectedRequest::One("req-1"), now)
        .unwrap();
    assert!(!v.response_was_signed());
    assert!(v.assertion_was_signed());
    assert!(!v.was_encrypted());

    // Case 3 (unsigned outer Response, encrypted signed inner Assertion).
    let c3 = sample_response_xml(
        "r-3",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("req-1"),
        &enc_signed,
    );
    let v = sp_strict
        .parse_xml_response_at(&c3, ExpectedRequest::One("req-1"), now)
        .unwrap();
    assert!(!v.response_was_signed());
    assert!(v.assertion_was_signed());
    assert!(v.was_encrypted());
}

#[test]
fn test_non_xmldsig_signature_does_not_spoof_assertion_was_signed() {
    let now = ts("2025-03-04T21:05:00Z");
    let sp_default = base_sp();
    let sp_strict = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .require_assertions_signed(true)
        .build_with_idp(idp_metadata_with_cert(IDP_ENTITY_ID, &idp_cert_b64()))
        .unwrap();

    let plain_assertion = sample_assertion_xml(
        "a-spoof",
        "2025-03-04T21:05:00Z",
        Some("req-1"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );

    let fake_sigs = [
        r#"<saml:Signature><saml:SignedInfo><saml:CanonicalizationMethod Algorithm="urn:x"/><saml:SignatureMethod Algorithm="urn:x"/><saml:Reference><saml:DigestMethod Algorithm="urn:x"/></saml:Reference></saml:SignedInfo><saml:SignatureValue/></saml:Signature>"#,
        r#"<Signature xmlns=""><SignedInfo><CanonicalizationMethod Algorithm="urn:x"/><SignatureMethod Algorithm="urn:x"/><Reference><DigestMethod Algorithm="urn:x"/></Reference></SignedInfo><SignatureValue/></Signature>"#,
    ];

    for (idx, fake_sig) in fake_sigs.into_iter().enumerate() {
        let marker = "</saml:Issuer>";
        let pos = plain_assertion.find(marker).unwrap() + marker.len();
        let mut spoofed_assertion = String::with_capacity(plain_assertion.len() + fake_sig.len());
        spoofed_assertion.push_str(&plain_assertion[..pos]);
        spoofed_assertion.push_str(fake_sig);
        spoofed_assertion.push_str(&plain_assertion[pos..]);

        let resp_id = format!("r-spoof-{idx}");
        let signed_resp = sign_after_first_issuer(
            &sample_response_xml(
                &resp_id,
                "2025-03-04T21:05:00Z",
                Some(SP_ACS_URL),
                Some("req-1"),
                &spoofed_assertion,
            ),
            &resp_id,
        );

        let verified = sp_default
            .parse_xml_response_at(&signed_resp, ExpectedRequest::One("req-1"), now)
            .unwrap();
        assert!(verified.response_was_signed());
        assert!(
            !verified.assertion_was_signed(),
            "non-XMLDSig Signature variant {idx} must not set assertion_was_signed"
        );
        assert!(
            matches!(
                sp_strict.parse_xml_response_at(&signed_resp, ExpectedRequest::One("req-1"), now),
                Err(Error::AssertionNotSigned)
            ),
            "non-XMLDSig Signature variant {idx} must fail require_assertions_signed"
        );
    }
}

#[test]
fn test_verified_assertion_deref_eq_and_attribute_values_lifetime() {
    let now = ts("2025-03-04T21:05:00Z");
    let sp = base_sp();
    let assertion_with_attrs = format!(
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a-attr" Version="2.0" IssueInstant="2025-03-04T21:05:00Z">
  <saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer>
  <saml:Subject>
    <saml:NameID>alice@example.com</saml:NameID>
    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
      <saml:SubjectConfirmationData NotOnOrAfter="2025-03-04T21:15:00Z" Recipient="{SP_ACS_URL}"/>
    </saml:SubjectConfirmation>
  </saml:Subject>
  {cond}
  {authn}
  <saml:AttributeStatement>
    <saml:Attribute Name="role">
      <saml:AttributeValue>admin</saml:AttributeValue>
      <saml:AttributeValue>editor</saml:AttributeValue>
    </saml:Attribute>
  </saml:AttributeStatement>
</saml:Assertion>"#,
        cond = default_conditions_xml(),
        authn = default_authn_statement_xml(),
    );
    let resp = sign_after_first_issuer(
        &sample_response_xml(
            "r-attr",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            None,
            &assertion_with_attrs,
        ),
        "r-attr",
    );
    let v1 = sp
        .parse_xml_response_at(&resp, ExpectedRequest::IdpInitiated, now)
        .unwrap();
    let v2 = v1.clone();
    assert_eq!(v1, v2);
    // Deref to Assertion.
    assert_eq!(v1.id, "a-attr");
    assert_eq!(v1.version, "2.0");
    // Collected values outlive a temporary attribute name.
    fn collect_roles(v: &super::VerifiedAssertion) -> Vec<&str> {
        let name = String::from("role");
        let mut iter = v.attribute_values(&name);
        let out: Vec<&str> = iter.by_ref().collect();
        assert_eq!(iter.next(), None);
        out
    }
    assert_eq!(collect_roles(&v1), vec!["admin", "editor"]);
    assert_eq!(v1.attributes().count(), 1);
}

#[test]
fn test_decryption_config_multi_key_rotation() {
    let now = ts("2025-03-04T21:05:00Z");
    let primary_key = idp_private_key();
    let fallback_key = sp_private_key();
    let primary_creds = SigningCredentials::new(primary_key.clone(), idp_cert()).unwrap();
    let fallback_creds = SigningCredentials::new(fallback_key.clone(), sp_cert()).unwrap();

    // Non-RSA fallback keys rejected.
    assert!(matches!(
        DecryptionConfig::new(primary_key.clone())
            .unwrap()
            .with_fallback_key(ec_private_key()),
        Err(ConfigError::UnsupportedDecryptionKeyAlgorithm(
            KeyAlgorithm::EcP256
        ))
    ));
    let ec_creds = SigningCredentials::new(ec_private_key(), ec_cert()).unwrap();
    assert!(matches!(
        DecryptionConfig::new(primary_key.clone())
            .unwrap()
            .with_fallback_credentials(&ec_creds),
        Err(ConfigError::UnsupportedDecryptionKeyAlgorithm(
            KeyAlgorithm::EcP256
        ))
    ));

    // Cap of 4 total keys (1 primary + 3 fallbacks).
    let full = DecryptionConfig::new(primary_key.clone())
        .unwrap()
        .with_fallback_key(fallback_key.clone())
        .unwrap()
        .with_fallback_key(primary_key.clone())
        .unwrap()
        .with_fallback_key(fallback_key.clone())
        .unwrap();
    assert!(matches!(
        full.clone().with_fallback_key(primary_key.clone()),
        Err(ConfigError::TooManyDecryptionKeys { max: 4 })
    ));
    assert!(matches!(
        full.with_fallback_credentials(&fallback_creds),
        Err(ConfigError::TooManyDecryptionKeys { max: 4 })
    ));

    // Metadata emits an encryption KeyDescriptor for every key carrying a certificate.
    let dec = DecryptionConfig::from_credentials(&primary_creds)
        .unwrap()
        .with_fallback_credentials(&fallback_creds)
        .unwrap()
        .with_fallback_key(primary_key)
        .unwrap();
    let sp = sp_with_decryption(dec);
    let md = sp.metadata_at(now).unwrap();
    let enc_kds: Vec<_> = md.sp_sso_descriptors[0]
        .key_descriptors
        .iter()
        .filter(|kd| kd.key_use.as_deref() == Some("encryption"))
        .collect();
    assert_eq!(enc_kds.len(), 2);
    assert_eq!(
        enc_kds[0].key_info.x509_data[0].certificates,
        vec![idp_cert().to_base64()]
    );
    assert_eq!(
        enc_kds[1].key_info.x509_data[0].certificates,
        vec![sp_cert().to_base64()]
    );

    // Decrypting with fallback key succeeds for both signed and unsigned outer responses.
    let plain_assertion = sample_assertion_xml(
        "a-rot",
        "2025-03-04T21:05:00Z",
        Some("req-rot"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let signed_assertion = sign_after_first_issuer(&plain_assertion, "a-rot");
    let (cek, ct) = encrypt_gcm::<Aes256Gcm>(32, &signed_assertion);
    let enc_for_fallback = wrap_encrypted_assertion_oaep256(
        &rsa_wrap_oaep_sha256(&fallback_key, &cek),
        XMLENC_AES256_GCM,
        &ct,
    );

    let signed_resp = sign_after_first_issuer(
        &sample_response_xml(
            "r-rot-s",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-rot"),
            &enc_for_fallback,
        ),
        "r-rot-s",
    );
    let v_signed = sp
        .parse_xml_response_at(&signed_resp, ExpectedRequest::One("req-rot"), now)
        .unwrap();
    assert_eq!(v_signed.assertion_id(), "a-rot");
    assert!(v_signed.was_encrypted());

    let unsigned_resp = sample_response_xml(
        "r-rot-u",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("req-rot"),
        &enc_for_fallback,
    );
    let v_unsigned = sp
        .parse_xml_response_at(&unsigned_resp, ExpectedRequest::One("req-rot"), now)
        .unwrap();
    assert_eq!(v_unsigned.assertion_id(), "a-rot");
    assert!(v_unsigned.was_encrypted());
    assert!(v_unsigned.assertion_was_signed());
}

#[test]
fn test_cert_cache_skips_ca_in_bundled_chain_and_enforces_validity() {
    let leaf_rsa = idp_cert(); // !is_ca, 2020-03-08..2030-03-06
    let leaf_ec = ec_cert(); // !is_ca, 2024-06-23..3023-10-25
    let ca_cert = sp_cert(); // is_ca, 2025-03-04..2026-03-04
    let ca_cert_2 = Certificate::from_pem(TEST_LEGACY_CERT_PEM.as_bytes()).unwrap(); // is_ca, 2026-04-02..2027-04-02
    assert!(!leaf_rsa.is_ca());
    assert!(!leaf_ec.is_ca());
    assert!(ca_cert.is_ca());
    assert!(ca_cert_2.is_ca());

    // Multi-cert X509Data with leaf + CA skips the CA cert.
    let bundled_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP_ENTITY_ID}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data>
          <ds:X509Certificate>{leaf}</ds:X509Certificate>
          <ds:X509Certificate>{ca}</ds:X509Certificate>
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#,
        leaf = leaf_rsa.to_base64(),
        ca = ca_cert.to_base64(),
    );
    let sp_bundled = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .build_with_idp(bundled_xml.parse().unwrap())
        .unwrap();
    assert_eq!(
        sp_bundled.idp_signing_certs().unwrap(),
        vec![leaf_rsa.clone()]
    );

    // Single self-signed CA cert in X509Data is kept.
    let single_ca = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .build_with_idp(idp_metadata_with_cert(IDP_ENTITY_ID, &ca_cert.to_base64()))
        .unwrap();
    assert_eq!(
        single_ca.idp_signing_certs().unwrap(),
        vec![ca_cert.clone()]
    );

    // Multiple non-CA leaf certs in one X509Data are all kept in order.
    let multi_leaf_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP_ENTITY_ID}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data>
          <ds:X509Certificate>{c0}</ds:X509Certificate>
          <ds:X509Certificate>{c1}</ds:X509Certificate>
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#,
        c0 = leaf_rsa.to_base64(),
        c1 = leaf_ec.to_base64(),
    );
    let sp_multi_leaf = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .build_with_idp(multi_leaf_xml.parse().unwrap())
        .unwrap();
    assert_eq!(
        sp_multi_leaf.idp_signing_certs().unwrap(),
        vec![leaf_rsa.clone(), leaf_ec.clone()]
    );

    // enforce_certificate_validity filters expired/not-yet-valid certs while keeping stable global indices.
    let multi_kd_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP_ENTITY_ID}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{c0}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{c1}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{c2}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#,
        c0 = ca_cert.to_base64(),   // expired after 2026-03-04
        c1 = leaf_rsa.to_base64(),  // valid 2020..2030
        c2 = ca_cert_2.to_base64(), // not valid until 2026-04-02
    );
    let sp_no_check = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .build_with_idp(multi_kd_xml.parse().unwrap())
        .unwrap();
    let sp_check = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .enforce_certificate_validity(true)
        .build_with_idp(multi_kd_xml.parse().unwrap())
        .unwrap();
    assert!(!sp_no_check.enforces_certificate_validity());
    assert!(sp_check.enforces_certificate_validity());

    // On 2026-03-15, c0 is expired and c2 is not yet valid; only c1 (global index 1) is active.
    let mid = ts("2026-03-15T00:00:00Z");
    assert_eq!(
        sp_no_check.idp_signing_certs_at(mid).unwrap(),
        vec![ca_cert, leaf_rsa.clone(), ca_cert_2]
    );
    let active = sp_check.active_idp_certs_at(mid).unwrap();
    assert!(matches!(active, ActiveCerts::Contiguous { offset: 1, .. }));
    assert_eq!(active.as_slice(), std::slice::from_ref(&leaf_rsa));
    assert_eq!(active.cert_with_global_index(0), (1, leaf_rsa));
    assert_eq!(sp_check.idp_signing_cert(1), Some(&idp_cert()));

    // Before any cert is valid -> MissingIdpSigningCertificates (matching parse_*_response_at).
    assert!(matches!(
        sp_check.idp_signing_certs_at(ts("2019-01-01T00:00:00Z")),
        Err(Error::MissingIdpSigningCertificates)
    ));

    // When all active certs are valid under enforce_certificate_validity(true) -> Contiguous.
    let sp_multi_leaf_check = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .enforce_certificate_validity(true)
        .build_with_idp(multi_leaf_xml.parse().unwrap())
        .unwrap();
    let active_all = sp_multi_leaf_check
        .active_idp_certs_at(ts("2025-06-01T00:00:00Z"))
        .unwrap();
    assert!(matches!(
        active_all,
        ActiveCerts::Contiguous { offset: 0, .. }
    ));
}

#[test]
fn test_post_binding_payload_and_html_escape_crlf() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");
    let req = sp
        .make_authn_request_at("https://idp.example.com/sso", now)
        .unwrap();
    let creds = SigningCredentials::new(idp_private_key(), idp_cert()).unwrap();

    let payload_empty = req.post("").unwrap();
    assert_eq!(payload_empty.action, "https://idp.example.com/sso");
    assert_eq!(payload_empty.relay_state, None);
    let decoded = String::from_utf8(
        general_purpose::STANDARD
            .decode(&payload_empty.saml_request)
            .unwrap(),
    )
    .unwrap();
    assert!(decoded.starts_with("<?xml "));

    let payload_with_relay = req.post("line1\r\nline2").unwrap();
    assert_eq!(
        payload_with_relay.relay_state.as_deref(),
        Some("line1\r\nline2")
    );
    let html = payload_with_relay.to_html_form();
    assert!(html.contains(r#"value="line1&#x0D;&#x0A;line2""#));
    assert_eq!(
        super::authn_request::html_escape("a\rb\nc&\"'<>"),
        "a&#x0D;b&#x0A;c&amp;&quot;&#x27;&lt;&gt;"
    );

    let signed_payload = req.signed_post("rs", &creds).unwrap();
    assert_eq!(signed_payload.relay_state.as_deref(), Some("rs"));
    let signed_xml = String::from_utf8(
        general_purpose::STANDARD
            .decode(&signed_payload.saml_request)
            .unwrap(),
    )
    .unwrap();
    assert!(signed_xml.starts_with("<?xml "));
    verify_and_extract_signed(&signed_xml, &[idp_cert()], &SignaturePolicy::default()).unwrap();

    // Clone of ServiceProvider shares its Arc inner state.
    let sp_clone = sp.clone();
    assert!(std::ptr::eq(sp.idp_metadata(), sp_clone.idp_metadata()));
}

#[test]
fn test_signed_redirect_default_policy_and_signed_redirect_with() {
    use samael_core::algorithms::SignatureAlgorithm;

    let sp = base_sp();
    let req = sp
        .make_authn_request_at("https://idp.example.com/sso", ts("2025-03-04T21:05:00Z"))
        .unwrap();

    // 1024-bit RSA key is rejected by signed_redirect under default policy.
    let rsa_1024 = sp_private_key();
    assert!(matches!(
        req.signed_redirect("rs", &rsa_1024),
        Err(Error::UrlSign(
            samael_crypto::UrlVerifierError::KeyTooSmall {
                bits: 1024,
                min_bits: 2048,
            }
        ))
    ));

    // signed_redirect_with_policy succeeds with explicit 1024-bit policy and RsaSha384.
    let policy_1024 = SignaturePolicy::default().with_min_rsa_bits(1024);
    let signed_1024 = req
        .signed_redirect_with_policy("rs", &rsa_1024, SignatureAlgorithm::RsaSha384, &policy_1024)
        .unwrap();
    let verifier_1024 = UrlVerifier::from_certificate(&sp_cert())
        .unwrap()
        .with_policy(policy_1024);
    let verified_q = verifier_1024.verify_request_url(&signed_1024).unwrap();
    assert_eq!(
        verified_q.signature_algorithm(),
        SignatureAlgorithm::RsaSha384
    );
    assert_eq!(verified_q.raw_relay_state(), Some("rs"));

    // 3072-bit RSA key with RsaSha384 under default policy.
    let signed_384 = req
        .signed_redirect_with_policy(
            "rs",
            &idp_private_key(),
            SignatureAlgorithm::RsaSha384,
            &SignaturePolicy::default(),
        )
        .unwrap();
    let verifier = UrlVerifier::from_certificate(&idp_cert()).unwrap();
    let verified = verifier.verify_request_url(&signed_384).unwrap();
    assert_eq!(
        verified.signature_algorithm(),
        SignatureAlgorithm::RsaSha384
    );
}

#[test]
fn test_response_bad_status_code_preserves_sub_code_and_message() {
    let now = ts("2025-03-04T21:05:00Z");
    let sp = base_sp();
    let raw = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="r-err" Version="2.0" IssueInstant="2025-03-04T21:05:00Z" Destination="{SP_ACS_URL}">
  <saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer>
  <samlp:Status>
    <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder">
      <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"/>
    </samlp:StatusCode>
    <samlp:StatusMessage>User cancelled login</samlp:StatusMessage>
  </samlp:Status>
</samlp:Response>"#
    );
    let signed = sign_after_first_issuer(&raw, "r-err");
    let err = sp
        .parse_xml_response_at(&signed, ExpectedRequest::IdpInitiated, now)
        .unwrap_err();
    match &err {
        Error::ResponseBadStatusCode {
            code,
            sub_code,
            message,
        } => {
            assert_eq!(code, "urn:oasis:names:tc:SAML:2.0:status:Responder");
            assert_eq!(
                sub_code.as_deref(),
                Some("urn:oasis:names:tc:SAML:2.0:status:AuthnFailed")
            );
            assert_eq!(message.as_deref(), Some("User cancelled login"));
        }
        other => panic!("expected ResponseBadStatusCode, got {other:?}"),
    }
    let display = err.to_string();
    assert!(display.contains("Responder"));
    assert!(display.contains("(urn:oasis:names:tc:SAML:2.0:status:AuthnFailed)"));
}

#[test]
fn test_empty_audience_restriction_whitespace_irt_and_future_authn_instant() {
    let now = ts("2025-03-04T21:05:00Z");
    let sp = base_sp();

    // Empty <saml:AudienceRestriction/> is rejected during parsing (and via AST validation).
    let empty_aud_xml = sample_assertion_xml(
        "a-empty-aud",
        "2025-03-04T21:05:00Z",
        None,
        "<saml:Conditions><saml:AudienceRestriction/></saml:Conditions>",
        default_authn_statement_xml(),
    );
    assert!(matches!(
        empty_aud_xml.parse::<Assertion>(),
        Err(samael_core::traits::ParseError::Xml(_))
    ));
    let mut empty_aud_ast: Assertion = sample_assertion_xml(
        "a-empty-aud-ast",
        "2025-03-04T21:05:00Z",
        None,
        &default_conditions_xml(),
        default_authn_statement_xml(),
    )
    .parse()
    .unwrap();
    empty_aud_ast
        .conditions
        .as_mut()
        .unwrap()
        .audience_restrictions[0]
        .audiences
        .clear();
    assert!(matches!(
        sp.validate_assertion_at(&empty_aud_ast, ExpectedRequest::IdpInitiated, now),
        Err(Error::AssertionConditionAudienceRestrictionFailed { .. })
    ));

    // Whitespace-only ExpectedRequest and InResponseTo never match.
    for ws in [" ", "\t", " \r\n "] {
        assert!(!ExpectedRequest::One(ws).matches(Some(ws)));
        assert!(!ExpectedRequest::One(ws).matches(Some("req-1")));
        assert!(!ExpectedRequest::One("req-1").matches(Some(ws)));
        assert!(!ExpectedRequest::AnyOf(&[ws]).matches(Some(ws)));
        assert!(!ExpectedRequest::SpOrIdpInitiated { allowed_ids: &[ws] }.matches(Some(ws)));
        assert!(!ExpectedRequest::IdpInitiated.matches(Some(ws)));
    }

    // Future AuthnStatement/@AuthnInstant beyond max_clock_skew (180s) is rejected.
    let future_authn: Assertion = sample_assertion_xml(
        "a-future-authn",
        "2025-03-04T21:05:00Z",
        None,
        &default_conditions_xml(),
        r#"<saml:AuthnStatement AuthnInstant="2025-03-04T21:08:01Z"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>"#,
    )
    .parse()
    .unwrap();
    assert!(matches!(
        sp.validate_assertion_at(&future_authn, ExpectedRequest::IdpInitiated, now),
        Err(Error::AssertionAuthnInstantInFuture { time }) if time == ts("2025-03-04T21:08:01Z")
    ));

    // Within max_clock_skew (exactly +180s) is accepted.
    let skew_authn: Assertion = sample_assertion_xml(
        "a-skew-authn",
        "2025-03-04T21:05:00Z",
        None,
        &default_conditions_xml(),
        r#"<saml:AuthnStatement AuthnInstant="2025-03-04T21:08:00Z"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>"#,
    )
    .parse()
    .unwrap();
    assert!(
        sp.validate_assertion_at(&skew_authn, ExpectedRequest::IdpInitiated, now)
            .is_ok()
    );
}

#[test]
fn test_cert_cache_aggregates_ca_filtering_across_sibling_x509data_and_non_contiguous_validity() {
    let leaf_rsa = idp_cert(); // !is_ca, 2020-03-08..2030-03-06
    let leaf_ec = ec_cert(); // !is_ca, 2024-06-23..3023-10-25
    let ca_cert = sp_cert(); // is_ca, 2025-03-04..2026-03-04
    let ca_cert_2 = Certificate::from_pem(TEST_LEGACY_CERT_PEM.as_bytes()).unwrap(); // is_ca, 2026-04-02..2027-04-02

    let metadata_with_sibling_x509data = |certs: &[&Certificate]| -> EntityDescriptor {
        let mut x509_blocks = String::new();
        for cert in certs {
            x509_blocks.push_str("<ds:X509Data><ds:X509Certificate>");
            x509_blocks.push_str(&cert.to_base64());
            x509_blocks.push_str("</ds:X509Certificate></ds:X509Data>");
        }
        format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP_ENTITY_ID}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{x509_blocks}</ds:KeyInfo>
    </md:KeyDescriptor>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#
        )
        .parse()
        .unwrap()
    };

    // Leaf + CA in separate sibling <ds:X509Data> elements inside one <ds:KeyInfo> drops the CA
    // regardless of order, while preserving multiple leaves in document order.
    let sp_leaf_ca = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .build_with_idp(metadata_with_sibling_x509data(&[&leaf_rsa, &ca_cert]))
        .unwrap();
    assert_eq!(
        sp_leaf_ca.idp_signing_certs().unwrap(),
        vec![leaf_rsa.clone()]
    );

    let sp_ca_leaf_leaf = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .build_with_idp(metadata_with_sibling_x509data(&[
            &ca_cert, &leaf_rsa, &ca_cert_2, &leaf_ec,
        ]))
        .unwrap();
    assert_eq!(
        sp_ca_leaf_leaf.idp_signing_certs().unwrap(),
        vec![leaf_rsa.clone(), leaf_ec.clone()]
    );

    // When ALL certs across sibling <ds:X509Data> elements are CAs, all are kept in order.
    let sp_all_ca = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .build_with_idp(metadata_with_sibling_x509data(&[&ca_cert, &ca_cert_2]))
        .unwrap();
    assert_eq!(
        sp_all_ca.idp_signing_certs().unwrap(),
        vec![ca_cert.clone(), ca_cert_2]
    );

    // Non-contiguous enforce_certificate_validity: valid at index 0, expired at index 1, valid at index 2.
    let non_contig_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP_ENTITY_ID}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{c0}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{c1}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{c2}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#,
        c0 = leaf_rsa.to_base64(), // valid 2020..2030
        c1 = ca_cert.to_base64(),  // expired after 2026-03-04
        c2 = leaf_ec.to_base64(),  // valid 2024..3023
    );
    let sp_nc = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .enforce_certificate_validity(true)
        .build_with_idp(non_contig_xml.parse().unwrap())
        .unwrap();

    let after_ca_expiry = ts("2026-06-01T00:00:00Z");
    let active_filtered = sp_nc.active_idp_certs_at(after_ca_expiry).unwrap();
    assert!(matches!(active_filtered, ActiveCerts::Filtered { .. }));
    assert_eq!(
        active_filtered.cert_with_global_index(0),
        (0, leaf_rsa.clone())
    );
    assert_eq!(
        active_filtered.cert_with_global_index(1),
        (2, leaf_ec.clone())
    );
    assert_eq!(
        active_filtered.into_vec(),
        vec![leaf_rsa.clone(), leaf_ec.clone()]
    );
    assert_eq!(
        sp_nc.idp_signing_certs_at(after_ca_expiry).unwrap(),
        vec![leaf_rsa.clone(), leaf_ec.clone()]
    );

    // Contiguous ActiveCerts::into_vec returns all three certs in order.
    let active_contig = sp_nc
        .active_idp_certs_at(ts("2025-06-01T00:00:00Z"))
        .unwrap();
    assert!(matches!(
        active_contig,
        ActiveCerts::Contiguous { offset: 0, .. }
    ));
    assert_eq!(active_contig.into_vec(), vec![leaf_rsa, ca_cert, leaf_ec]);
}

#[test]
fn test_decryption_config_helpers_and_with_fallback_key_and_certificate() {
    assert_eq!(MAX_DECRYPTION_KEYS, 4);
    assert_eq!(crate::MAX_DECRYPTION_KEYS, 4);

    let k_primary = idp_private_key();
    let k_fallback = sp_private_key();
    let now = ts("2025-03-04T21:05:00Z");

    let single = DecryptionConfig::new(k_primary.clone())
        .unwrap()
        .with_certificate(idp_cert())
        .unwrap()
        .with_intermediates([ec_cert()]);
    assert_eq!(single.key_count(), 1);
    assert_eq!(single.fallback_keys().len(), 0);
    assert_eq!(single.intermediates(), &[ec_cert()]);

    // Mismatched certificate and non-RSA key rejected on with_fallback_key_and_certificate.
    assert!(matches!(
        single
            .clone()
            .with_fallback_key_and_certificate(k_fallback.clone(), idp_cert()),
        Err(ConfigError::DecryptionCertificateMismatch)
    ));
    assert!(matches!(
        single
            .clone()
            .with_fallback_key_and_certificate(ec_private_key(), ec_cert()),
        Err(ConfigError::UnsupportedDecryptionKeyAlgorithm(
            KeyAlgorithm::EcP256
        ))
    ));

    // Valid fallback key + certificate is recorded in order and advertised in metadata.
    let multi = single
        .with_fallback_key_and_certificate(k_fallback.clone(), sp_cert())
        .unwrap()
        .with_fallback_key(k_primary.clone())
        .unwrap()
        .with_fallback_key_and_certificate(k_fallback.clone(), sp_cert())
        .unwrap();
    assert_eq!(multi.key_count(), MAX_DECRYPTION_KEYS);
    let fb_pubs: Vec<_> = multi.fallback_keys().map(PrivateKey::public_key).collect();
    assert_eq!(
        fb_pubs,
        vec![
            k_fallback.public_key(),
            k_primary.public_key(),
            k_fallback.public_key()
        ]
    );
    assert_eq!(multi.fallback_keys().len(), 3);
    assert_eq!(
        multi
            .fallback_keys()
            .next_back()
            .map(PrivateKey::public_key),
        Some(k_fallback.public_key())
    );

    assert!(matches!(
        multi
            .clone()
            .with_fallback_key_and_certificate(k_fallback, sp_cert()),
        Err(ConfigError::TooManyDecryptionKeys {
            max: MAX_DECRYPTION_KEYS
        })
    ));

    let md = sp_with_decryption(multi).metadata_at(now).unwrap();
    let enc_certs: Vec<_> = md.sp_sso_descriptors[0]
        .key_descriptors
        .iter()
        .filter(|kd| kd.key_use.as_deref() == Some("encryption"))
        .map(|kd| kd.key_info.x509_data[0].certificates[0].clone())
        .collect();
    assert_eq!(
        enc_certs,
        vec![
            idp_cert().to_base64(),
            sp_cert().to_base64(),
            sp_cert().to_base64()
        ]
    );
}

#[test]
fn test_builder_rejects_fragments_on_acs_and_slo_urls() {
    assert!(matches!(
        ServiceProvider::builder(SP_ENTITY_ID, "https://sp.example.com/acs#frag").build_config(),
        Err(ConfigError::InvalidAcsUrl(UrlError::FragmentNotAllowed))
    ));
    assert!(matches!(
        ServiceProvider::builder(SP_ENTITY_ID, "https://sp.example.com:0443/acs").build_config(),
        Err(ConfigError::InvalidAcsUrl(UrlError::InvalidPort))
    ));
    assert!(matches!(
        ServiceProvider::builder(SP_ENTITY_ID, "https://sp.example.com/acs/%ZZ").build_config(),
        Err(ConfigError::InvalidAcsUrl(UrlError::InvalidPercentEncoding))
    ));
    assert!(matches!(
        ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
            .slo_url("https://sp.example.com/slo#frag")
            .build_config(),
        Err(ConfigError::InvalidSloUrl(UrlError::FragmentNotAllowed))
    ));
    assert!(matches!(
        ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
            .slo_url("https://sp.example.com:0080/slo")
            .build_config(),
        Err(ConfigError::InvalidSloUrl(UrlError::InvalidPort))
    ));
    assert!(matches!(
        ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
            .slo_url("https://sp.example.com/slo?a=%2")
            .build_config(),
        Err(ConfigError::InvalidSloUrl(UrlError::InvalidPercentEncoding))
    ));
}

#[test]
fn test_case1b_unsigned_inner_assertion_rejects_non_xmldsig_signature_and_invalid_ncname() {
    let dec_key = sp_private_key();
    let sp_default = sp_with_decryption(DecryptionConfig::new(dec_key.clone()).unwrap());
    let sp_strict = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .decryption(DecryptionConfig::new(dec_key.clone()).unwrap())
        .require_assertions_signed(true)
        .build_with_idp(idp_metadata_with_cert(IDP_ENTITY_ID, &idp_cert_b64()))
        .unwrap();
    let now = ts("2025-03-04T21:05:00Z");

    let wrap_and_sign_outer = |resp_id: &str, inner_xml: &str| {
        let (cek, ct) = encrypt_gcm::<Aes256Gcm>(32, inner_xml);
        let enc = wrap_encrypted_assertion_oaep256(
            &rsa_wrap_oaep_sha256(&dec_key, &cek),
            XMLENC_AES256_GCM,
            &ct,
        );
        sign_after_first_issuer(
            &sample_response_xml(
                resp_id,
                "2025-03-04T21:05:00Z",
                Some(SP_ACS_URL),
                Some("req-1b"),
                &enc,
            ),
            resp_id,
        )
    };

    // Non-XMLDSig <Signature> inside unsigned decrypted assertion is treated as foreign
    // (matching Case 1a and XMLDSig verification), never spoofing `assertion_was_signed`.
    let base_assertion = sample_assertion_xml(
        "a-1b-sig",
        "2025-03-04T21:05:00Z",
        Some("req-1b"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let fake_sig = r#"<saml:Signature><saml:SignedInfo><saml:CanonicalizationMethod Algorithm="urn:x"/><saml:SignatureMethod Algorithm="urn:x"/><saml:Reference><saml:DigestMethod Algorithm="urn:x"/></saml:Reference></saml:SignedInfo><saml:SignatureValue/></saml:Signature>"#;
    let marker = "</saml:Issuer>";
    let pos = base_assertion.find(marker).unwrap() + marker.len();
    let mut spoofed = String::with_capacity(base_assertion.len() + fake_sig.len());
    spoofed.push_str(&base_assertion[..pos]);
    spoofed.push_str(fake_sig);
    spoofed.push_str(&base_assertion[pos..]);
    let outer_spoofed = wrap_and_sign_outer("r-1b-spoof", &spoofed);
    let verified = sp_default
        .parse_xml_response_at(&outer_spoofed, ExpectedRequest::One("req-1b"), now)
        .unwrap();
    assert!(verified.response_was_signed());
    assert!(!verified.assertion_was_signed());
    assert!(verified.assertion().signature.is_none());
    assert!(matches!(
        sp_strict.parse_xml_response_at(&outer_spoofed, ExpectedRequest::One("req-1b"), now),
        Err(Error::AssertionNotSigned)
    ));

    // Invalid NCName ID inside unsigned decrypted assertion.
    for bad_id in [
        "123-starts-with-digit",
        "a:colon",
        "has space",
        " a1 ",
        "\u{00A0}a1",
    ] {
        let bad_assertion = sample_assertion_xml(
            bad_id,
            "2025-03-04T21:05:00Z",
            Some("req-1b"),
            &default_conditions_xml(),
            default_authn_statement_xml(),
        );
        let outer_bad = wrap_and_sign_outer("r-1b-badid", &bad_assertion);
        assert!(
            matches!(
                sp_default.parse_xml_response_at(&outer_bad, ExpectedRequest::One("req-1b"), now),
                Err(Error::SignatureValidation(CryptoError::InvalidIdAttribute { ref id })) if id == bad_id
            ),
            "expected InvalidIdAttribute for {bad_id:?}"
        );
    }

    // Empty/whitespace-only ID inside unsigned decrypted assertion -> MissingElementId.
    let empty_id_assertion = sample_assertion_xml(
        "   ",
        "2025-03-04T21:05:00Z",
        Some("req-1b"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let outer_empty = wrap_and_sign_outer("r-1b-emptyid", &empty_id_assertion);
    assert!(matches!(
        sp_default.parse_xml_response_at(&outer_empty, ExpectedRequest::One("req-1b"), now),
        Err(Error::MissingElementId)
    ));
}

#[test]
fn test_case3_multi_key_all_fail_and_prefer_signed_selection() {
    let now = ts("2025-03-04T21:05:00Z");
    let k0 = idp_private_key();
    let k1 = sp_private_key();
    let sp = sp_with_decryption(
        DecryptionConfig::new(k0.clone())
            .unwrap()
            .with_fallback_key(k1.clone())
            .unwrap(),
    );

    let plain = sample_assertion_xml(
        "a-mk",
        "2025-03-04T21:05:00Z",
        Some("req-mk"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let signed = sign_after_first_issuer(&plain, "a-mk");

    // All keys fail in Case 3 -> opaque DecryptionFailed.
    let (_, ct_garbage) = encrypt_gcm::<Aes256Gcm>(32, &signed);
    let enc_garbage = wrap_encrypted_assertion_oaep256(
        &rsa_wrap_oaep_sha256(&k0, &[0x99u8; 32]),
        XMLENC_AES256_GCM,
        &ct_garbage,
    );
    let resp_all_fail = sample_response_xml(
        "r-mk-fail",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("req-mk"),
        &enc_garbage,
    );
    assert!(matches!(
        sp.parse_xml_response_at(&resp_all_fail, ExpectedRequest::One("req-mk"), now),
        Err(Error::DecryptionFailed)
    ));

    // First key fails, second key decrypts signed assertion -> succeeds.
    let (cek_s, ct_s) = encrypt_gcm::<Aes256Gcm>(32, &signed);
    let enc_k1_signed = wrap_encrypted_assertion_oaep256(
        &rsa_wrap_oaep_sha256(&k1, &cek_s),
        XMLENC_AES256_GCM,
        &ct_s,
    );
    let resp_k1_signed = sample_response_xml(
        "r-mk-ok",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("req-mk"),
        &enc_k1_signed,
    );
    let verified = sp
        .parse_xml_response_at(&resp_k1_signed, ExpectedRequest::One("req-mk"), now)
        .unwrap();
    assert_eq!(verified.assertion_id(), "a-mk");
    assert!(verified.assertion_was_signed());

    // First key decrypts unsigned assertion, second key fails:
    // Case 3 returns DecryptionFailed; Case 1 with require_assertions_signed returns AssertionNotSigned
    // (not masked by the second key failing decryption).
    let (cek_u, ct_u) = encrypt_gcm::<Aes256Gcm>(32, &plain);
    let enc_k0_unsigned = wrap_encrypted_assertion_oaep256(
        &rsa_wrap_oaep_sha256(&k0, &cek_u),
        XMLENC_AES256_GCM,
        &ct_u,
    );
    let resp_c3_unsigned = sample_response_xml(
        "r-mk-u",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        Some("req-mk"),
        &enc_k0_unsigned,
    );
    assert!(matches!(
        sp.parse_xml_response_at(&resp_c3_unsigned, ExpectedRequest::One("req-mk"), now),
        Err(Error::DecryptionFailed)
    ));

    let sp_strict = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .decryption(
            DecryptionConfig::new(k0)
                .unwrap()
                .with_fallback_key(k1)
                .unwrap(),
        )
        .require_assertions_signed(true)
        .build_with_idp(idp_metadata_with_cert(IDP_ENTITY_ID, &idp_cert_b64()))
        .unwrap();
    let resp_c1_unsigned = sign_after_first_issuer(&resp_c3_unsigned, "r-mk-u");
    assert!(matches!(
        sp_strict.parse_xml_response_at(&resp_c1_unsigned, ExpectedRequest::One("req-mk"), now),
        Err(Error::AssertionNotSigned)
    ));
}

#[test]
fn test_assertion_missing_authn_instant_and_reserved_param_display_and_reexports() {
    let now = ts("2025-03-04T21:05:00Z");
    let sp = base_sp();

    // Missing AuthnInstant on sole AuthnStatement is rejected.
    let mut missing_authn: Assertion = sample_assertion_xml(
        "a-no-authn-instant",
        "2025-03-04T21:05:00Z",
        None,
        &default_conditions_xml(),
        default_authn_statement_xml(),
    )
    .parse()
    .unwrap();
    missing_authn.authn_statements[0].authn_instant = None;
    assert!(matches!(
        sp.validate_assertion_at(&missing_authn, ExpectedRequest::IdpInitiated, now),
        Err(Error::AssertionMissingAuthnInstant)
    ));

    // Missing AuthnInstant on a subsequent AuthnStatement is also rejected.
    let mut second_missing: Assertion = sample_assertion_xml(
        "a-second-no-authn-instant",
        "2025-03-04T21:05:00Z",
        None,
        &default_conditions_xml(),
        default_authn_statement_xml(),
    )
    .parse()
    .unwrap();
    let mut second_stmt = second_missing.authn_statements[0].clone();
    second_stmt.authn_instant = None;
    second_missing.authn_statements.push(second_stmt);
    assert!(matches!(
        sp.validate_assertion_at(&second_missing, ExpectedRequest::IdpInitiated, now),
        Err(Error::AssertionMissingAuthnInstant)
    ));

    // DestinationContainsReservedParams Display distinguishes ';' from query parameter names.
    assert_eq!(
        Error::DestinationContainsReservedParams(";".to_owned()).to_string(),
        "Destination URL query string must not contain ';'"
    );
    assert_eq!(
        Error::DestinationContainsReservedParams("SAMLRequest".to_owned()).to_string(),
        "Destination URL must not already contain query parameter 'SAMLRequest'"
    );

    // Public re-exports smoke check.
    let _writer = crate::XmlWriter::new(Vec::<u8>::new());
    let _prelude_writer = crate::prelude::XmlWriter::new(Vec::<u8>::new());
    let _neg_err_type: fn(crate::prelude::NegativeDurationError) = |_| {};
    assert_eq!(
        crate::crypto::percent_decode_form_strict("a+b%21").unwrap(),
        "a b!"
    );
    let _ = crate::crypto::decrypt_assertion_value_bytes;
    let _ = crate::crypto::decrypt_assertion_value_bytes_with_rng::<crate::crypto::SystemRng>;
}

#[test]
fn test_on_or_after_expired_at_saturates_at_timestamp_max() {
    use super::response::on_or_after_expired_at;

    let skew = SignedDuration::from_secs(180);
    let before_max = Timestamp::MAX
        .checked_sub(SignedDuration::from_secs(1))
        .unwrap();

    // Overflowing `not_on_or_after + max_skew` saturates to `Timestamp::MAX`, so `now == MAX`
    // is expired while any earlier timestamp remains valid.
    assert_eq!(
        on_or_after_expired_at(Timestamp::MAX, skew, Timestamp::MAX),
        Some(Timestamp::MAX)
    );
    assert_eq!(
        on_or_after_expired_at(Timestamp::MAX, SignedDuration::ZERO, Timestamp::MAX),
        Some(Timestamp::MAX)
    );
    assert_eq!(
        on_or_after_expired_at(before_max, skew, Timestamp::MAX),
        Some(Timestamp::MAX)
    );
    assert_eq!(
        on_or_after_expired_at(Timestamp::MAX, skew, before_max),
        None
    );
    assert_eq!(on_or_after_expired_at(before_max, skew, before_max), None);
}

#[hegel::test]
fn prop_on_or_after_expired_at_matches_i128_oracle(tc: hegel::TestCase) {
    use super::response::on_or_after_expired_at;
    use hegel::generators as gs;

    let min_ns = Timestamp::MIN.as_nanosecond();
    let max_ns = Timestamp::MAX.as_nanosecond();
    let draw_ts = |tag: &str| {
        let ns = match tc.draw(gs::integers::<u8>().min_value(0).max_value(4)) {
            0 => min_ns,
            1 => min_ns + 1,
            2 => max_ns - 1,
            3 => max_ns,
            _ => tc.draw(gs::integers::<i128>().min_value(min_ns).max_value(max_ns)),
        };
        let ts = Timestamp::from_nanosecond(ns).expect("bounded within Timestamp::MIN..=MAX");
        tc.note(&format!("{tag}={ts} ({ns}ns)"));
        ts
    };

    let not_on_or_after = draw_ts("not_on_or_after");
    let max_skew_secs = tc.draw(gs::integers::<i64>().min_value(0).max_value(i64::MAX));
    let max_skew_subsec = tc.draw(gs::integers::<i32>().min_value(0).max_value(999_999_999));
    let max_skew = SignedDuration::new(max_skew_secs, max_skew_subsec);
    let now = if tc.draw(gs::booleans()) {
        draw_ts("now")
    } else {
        // Probe the exact +/- 1 ns boundary around the saturated expiry.
        let sum_ns = not_on_or_after
            .as_nanosecond()
            .saturating_add(max_skew.as_nanos())
            .clamp(min_ns, max_ns);
        let delta = tc.draw(gs::integers::<i128>().min_value(-1).max_value(1));
        Timestamp::from_nanosecond((sum_ns + delta).clamp(min_ns, max_ns))
            .expect("clamped within Timestamp::MIN..=MAX")
    };

    let expected_ns = not_on_or_after
        .as_nanosecond()
        .checked_add(max_skew.as_nanos())
        .expect("Timestamp + SignedDuration fits in i128")
        .min(max_ns);
    let expected_expiry = Timestamp::from_nanosecond(expected_ns)
        .expect("non-negative skew keeps expiry in Timestamp::MIN..=MAX");
    let expected = (expected_ns <= now.as_nanosecond()).then_some(expected_expiry);

    assert_eq!(
        on_or_after_expired_at(not_on_or_after, max_skew, now),
        expected
    );
}

#[test]
fn test_r13_hash_case1b_unbound_prefix_xml_ws_and_post_errors() {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    fn hash_of<T: Hash>(value: &T) -> u64 {
        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    let now = ts("2025-03-04T21:05:00Z");
    let dec_key = idp_private_key();
    let sp = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .decryption(DecryptionConfig::new(dec_key.clone()).unwrap())
        .build_with_idp(idp_metadata_with_cert(IDP_ENTITY_ID, &idp_cert_b64()))
        .unwrap();

    // Hash on ExpectedRequest and VerifiedAssertion.
    assert_eq!(
        hash_of(&ExpectedRequest::One("req-1")),
        hash_of(&ExpectedRequest::One("req-1"))
    );
    assert_eq!(
        hash_of(&ExpectedRequest::AnyOf(&["a", "b"])),
        hash_of(&ExpectedRequest::AnyOf(&["a", "b"]))
    );
    assert_eq!(
        hash_of(&ExpectedRequest::IdpInitiated),
        hash_of(&ExpectedRequest::IdpInitiated)
    );
    assert_eq!(
        hash_of(&ExpectedRequest::SpOrIdpInitiated {
            allowed_ids: &["a"],
        }),
        hash_of(&ExpectedRequest::SpOrIdpInitiated {
            allowed_ids: &["a"],
        })
    );

    let plain_assertion = sample_assertion_xml(
        "a-r13",
        "2025-03-04T21:05:00Z",
        Some("req-r13"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );
    let signed_resp = sign_after_first_issuer(
        &sample_response_xml(
            "r-r13",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-r13"),
            &plain_assertion,
        ),
        "r-r13",
    );
    let verified = sp
        .parse_xml_response_at(&signed_resp, ExpectedRequest::One("req-r13"), now)
        .unwrap();
    assert_eq!(hash_of(&verified), hash_of(&verified.clone()));

    // Case 1b unsigned inner EncryptedAssertion with an unbound namespace prefix is rejected.
    let unbound_assertion =
        plain_assertion.replace("<saml:Issuer>", r#"<saml:Issuer unbound:attr="1">"#);
    let (cek, ct) = encrypt_gcm::<Aes256Gcm>(32, &unbound_assertion);
    let enc_unbound = wrap_encrypted_assertion_oaep256(
        &rsa_wrap_oaep_sha256(&dec_key, &cek),
        XMLENC_AES256_GCM,
        &ct,
    );
    let resp_unbound = sign_after_first_issuer(
        &sample_response_xml(
            "r-r13-unbound",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-r13"),
            &enc_unbound,
        ),
        "r-r13-unbound",
    );
    // Case 1b unsigned inner EncryptedAssertion with an unbound namespace prefix is rejected
    // during strict XML Namespaces 1.0 candidate inspection (collapsing to DecryptionFailed).
    assert!(unbound_assertion.parse::<Assertion>().is_err());
    assert!(matches!(
        sp.parse_xml_response_at(&resp_unbound, ExpectedRequest::One("req-r13"), now),
        Err(Error::DecryptionFailed)
    ));

    // U+00A0 (non-XML whitespace) on Destination and Issuer is NOT trimmed.
    let nbsp_dest = format!("{SP_ACS_URL}\u{00a0}");
    let resp_nbsp_dest = sign_after_first_issuer(
        &sample_response_xml(
            "r-r13-dest",
            "2025-03-04T21:05:00Z",
            Some(&nbsp_dest),
            Some("req-r13"),
            &plain_assertion,
        ),
        "r-r13-dest",
    );
    assert!(matches!(
        sp.parse_xml_response_at(&resp_nbsp_dest, ExpectedRequest::One("req-r13"), now),
        Err(Error::DestinationValidationError { .. })
    ));

    let resp_nbsp_issuer = sign_after_first_issuer(
        &sample_response_xml(
            "r-r13-iss",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-r13"),
            &plain_assertion,
        )
        .replacen(
            &format!("<saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer>"),
            &format!("<saml:Issuer>\u{00a0}{IDP_ENTITY_ID}</saml:Issuer>"),
            1,
        ),
        "r-r13-iss",
    );
    assert!(matches!(
        sp.parse_xml_response_at(&resp_nbsp_issuer, ExpectedRequest::One("req-r13"), now),
        Err(Error::ResponseIssuerMismatch { .. })
    ));

    let mut assertion_nbsp_issuer: Assertion = plain_assertion.parse().unwrap();
    assertion_nbsp_issuer.issuer.value = Some(format!("{IDP_ENTITY_ID}\u{00a0}"));
    assert!(matches!(
        sp.validate_assertion_at(&assertion_nbsp_issuer, ExpectedRequest::One("req-r13"), now),
        Err(Error::AssertionIssuerMismatch { .. })
    ));

    // parse_post_response normalizes invalid Base64 and invalid UTF-8 to ParseSamlResponse.
    assert!(matches!(
        sp.parse_post_response_at("not!valid!base64", ExpectedRequest::IdpInitiated, now),
        Err(Error::ParseSamlResponse(ParseError::InvalidValue(_)))
    ));
    let bad_utf8_b64 = general_purpose::STANDARD.encode([0xff, 0xfe, 0xfd]);
    assert!(matches!(
        sp.parse_post_response_at(&bad_utf8_b64, ExpectedRequest::IdpInitiated, now),
        Err(Error::ParseSamlResponse(ParseError::InvalidValue(_)))
    ));
}

#[test]
fn test_idp_metadata_cert_cap_and_xml_ws_trimming() {
    assert_eq!(crate::MAX_METADATA_SIGNING_CERTS, 128);

    let cert_b64 = idp_cert_b64();
    let build_meta = |count: usize| -> EntityDescriptor {
        let certs: String = (0..count)
            .map(|_| format!("<ds:X509Certificate>{cert_b64}</ds:X509Certificate>"))
            .collect();
        format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{IDP_ENTITY_ID}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data>{certs}</ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#
        )
        .parse()
        .unwrap()
    };

    let now = ts("2025-03-04T21:05:00Z");
    let sp_128 = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .build_with_idp(build_meta(128))
        .expect("128 duplicate signing certs must be accepted");
    assert_eq!(sp_128.idp_signing_certs_at(now).unwrap().len(), 1);

    let err_129 = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .build_with_idp(build_meta(129))
        .unwrap_err();
    assert!(matches!(
        err_129,
        ConfigError::TooManyIdpSigningCertificates {
            actual: 129,
            max: 128,
        }
    ));
    assert_eq!(
        err_129.to_string(),
        "IdP metadata contains 129 signing X.509 certificates, exceeding maximum 128"
    );

    // Non-XML Unicode whitespace (U+00A0) is not stripped as blank.
    assert!(ExpectedRequest::One("\u{00A0}").matches(Some("\u{00A0}")));
    assert!(!ExpectedRequest::One(" \t\r\n").matches(Some(" \t\r\n")));

    let creds = SigningCredentials::new(ec_private_key(), ec_cert()).unwrap();
    let req_xml_ws = AuthnRequest {
        id: " \t\r\n".to_owned(),
        ..AuthnRequest::default()
    };
    assert!(matches!(
        req_xml_ws.to_signed_xml(&creds),
        Err(SignXmlError::MissingId)
    ));
    let req_nbsp = AuthnRequest {
        id: "\u{00A0}".to_owned(),
        ..AuthnRequest::default()
    };
    assert!(matches!(
        req_nbsp.to_signed_xml(&creds),
        Err(SignXmlError::XmlWrite(XmlWriteError::UnsupportedContent(_)))
    ));
}

#[test]
fn test_authn_request_blank_id_with_prepopulated_signature_returns_missing_id() {
    let creds = SigningCredentials::new(ec_private_key(), ec_cert()).unwrap();
    let sig_alg = creds.default_signature_algorithm();
    let template = Signature::template_with_encoded_cert(
        "req-1",
        creds.certificate_mime_base64().to_owned(),
        sig_alg,
        sig_alg.digest(),
    );

    for blank_id in ["", " \t\r\n"] {
        let req = AuthnRequest {
            id: blank_id.to_owned(),
            destination: Some("https://idp.example.com/sso".to_owned()),
            signature: Some(template.clone()),
            ..AuthnRequest::default()
        };
        assert!(
            matches!(req.to_signed_xml(&creds), Err(SignXmlError::MissingId)),
            "expected MissingId for to_signed_xml with pre-populated signature and id={blank_id:?}"
        );
        assert!(
            matches!(
                req.signed_post("", &creds),
                Err(Error::SignXml(SignXmlError::MissingId))
            ),
            "expected MissingId for signed_post with pre-populated signature and id={blank_id:?}"
        );
    }
}

#[test]
fn test_case_1b_max_xml_nodes_boundary() {
    let now = ts("2025-03-04T21:05:00Z");
    let dec_key = idp_private_key();
    let meta = idp_metadata_with_cert(IDP_ENTITY_ID, &idp_cert_b64());
    // Pad the inner assertion with extra elements so its element count strictly exceeds the
    // outer signed Response's DOM node count (~39 nodes).
    let extra_attrs = r#"<saml:Attribute Name="a"/>"#.repeat(64);
    let assertion_xml = sample_assertion_xml(
        "a-1b-nodes",
        "2025-03-04T21:05:00Z",
        Some("req-1b-nodes"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    )
    .replace(
        "</saml:Assertion>",
        &format!(
            "<saml:AttributeStatement>{extra_attrs}</saml:AttributeStatement></saml:Assertion>"
        ),
    );
    let (_, node_count, _) = deserialize_xml_bounded_strict_root::<Assertion>(
        &assertion_xml,
        DEFAULT_MAX_XML_BYTES,
        &["Assertion"],
        SAML_ASSERTION_NS,
    )
    .unwrap();
    let elem_count = node_count - 1;
    assert_eq!(elem_count, 77);

    let (cek, ct) = encrypt_gcm::<Aes256Gcm>(32, &assertion_xml);
    let encrypted = wrap_encrypted_assertion_oaep256(
        &rsa_wrap_oaep_sha256(&dec_key, &cek),
        XMLENC_AES256_GCM,
        &ct,
    );
    let signed_response = sign_after_first_issuer(
        &sample_response_xml(
            "r-1b-nodes",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-1b-nodes"),
            &encrypted,
        ),
        "r-1b-nodes",
    );

    let build_sp = |max_xml_nodes: u32| {
        ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
            .decryption(DecryptionConfig::new(dec_key.clone()).unwrap())
            .signature_policy(SignaturePolicy::default().with_max_xml_nodes(max_xml_nodes))
            .build_with_idp(meta.clone())
            .unwrap()
    };

    // Case 1b subtracts 1 for the synthetic document root node during candidate inspection, so
    // `elem_count + 1` succeeds and `elem_count` collapses to `Error::DecryptionFailed`.
    let verified = build_sp(elem_count + 1)
        .parse_xml_response_at(&signed_response, ExpectedRequest::One("req-1b-nodes"), now)
        .unwrap();
    assert_eq!(verified.assertion_id(), "a-1b-nodes");
    assert!(matches!(
        build_sp(elem_count).parse_xml_response_at(
            &signed_response,
            ExpectedRequest::One("req-1b-nodes"),
            now
        ),
        Err(Error::DecryptionFailed)
    ));
}

#[test]
fn test_response_issuer_required_on_signed_and_encrypted_but_optional_on_case2() {
    let key = sp_private_key();
    let sp = sp_with_decryption(DecryptionConfig::new(key.clone()).unwrap());
    let now = ts("2025-03-04T21:05:00Z");

    let assertion_xml = sample_assertion_xml(
        "a-miss-iss",
        "2025-03-04T21:05:00Z",
        Some("req-iss"),
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );

    // Case 1: signed outer Response without <Issuer> -> MissingResponseIssuer.
    let signed_no_issuer_unsigned = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="r-no-iss" Version="2.0" IssueInstant="2025-03-04T21:05:00Z" Destination="{SP_ACS_URL}" InResponseTo="req-iss">
  {sig_tmpl}
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  {assertion_xml}
</samlp:Response>"#,
        sig_tmpl = signature_template("r-no-iss"),
    );
    let signed_no_issuer = sign_xml(
        &signed_no_issuer_unsigned,
        &idp_private_key(),
        &SignaturePolicy::default(),
    )
    .unwrap();
    assert!(matches!(
        sp.parse_xml_response_at(&signed_no_issuer, ExpectedRequest::One("req-iss"), now),
        Err(Error::MissingResponseIssuer)
    ));

    // Case 3: unsigned outer Response with <EncryptedAssertion> and no <Issuer> -> MissingResponseIssuer.
    let signed_assertion = sign_after_first_issuer(&assertion_xml, "a-miss-iss");
    let (sym_key, payload) = encrypt_gcm::<Aes128Gcm>(16, &signed_assertion);
    let wrapped = rsa_wrap_oaep_sha256(&key, &sym_key);
    let enc_assertion = wrap_encrypted_assertion_oaep256(&wrapped, XMLENC_AES128_GCM, &payload);
    let case3_no_issuer = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="r-c3-no-iss" Version="2.0" IssueInstant="2025-03-04T21:05:00Z" Destination="{SP_ACS_URL}" InResponseTo="req-iss">
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  {enc_assertion}
</samlp:Response>"#
    );
    assert!(matches!(
        sp.parse_xml_response_at(&case3_no_issuer, ExpectedRequest::One("req-iss"), now),
        Err(Error::MissingResponseIssuer)
    ));

    // Case 2: unsigned plaintext Response wrapping a signed Assertion with omitted <Response>/<Issuer> -> accepted.
    let case2_no_issuer = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="r-c2-no-iss" Version="2.0" IssueInstant="2025-03-04T21:05:00Z" Destination="{SP_ACS_URL}" InResponseTo="req-iss">
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  {signed_assertion}
</samlp:Response>"#
    );
    let verified = sp
        .parse_xml_response_at(&case2_no_issuer, ExpectedRequest::One("req-iss"), now)
        .expect("Case 2 unsigned plaintext Response without Issuer must still be accepted");
    assert_eq!(verified.response_id(), None);
    assert!(!verified.response_was_signed());
    assert!(verified.assertion_was_signed());
}

#[test]
fn test_assertion_missing_authn_context_rejected() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");

    // Sole AuthnStatement missing <AuthnContext> is rejected.
    let missing_ctx: Assertion = sample_assertion_xml(
        "a-no-ctx",
        "2025-03-04T21:05:00Z",
        Some("req-ctx"),
        &default_conditions_xml(),
        r#"<saml:AuthnStatement AuthnInstant="2025-03-04T21:05:00Z"/>"#,
    )
    .parse()
    .unwrap();
    assert!(matches!(
        sp.validate_assertion_at(&missing_ctx, ExpectedRequest::One("req-ctx"), now),
        Err(Error::AssertionMissingAuthnContext)
    ));

    // Second AuthnStatement missing <AuthnContext> is also rejected.
    let two_stmts = format!(
        "{}\n  <saml:AuthnStatement AuthnInstant=\"2025-03-04T21:05:00Z\"/>",
        default_authn_statement_xml()
    );
    let second_missing_ctx: Assertion = sample_assertion_xml(
        "a-no-ctx-2",
        "2025-03-04T21:05:00Z",
        Some("req-ctx"),
        &default_conditions_xml(),
        &two_stmts,
    )
    .parse()
    .unwrap();
    assert!(matches!(
        sp.validate_assertion_at(&second_missing_ctx, ExpectedRequest::One("req-ctx"), now),
        Err(Error::AssertionMissingAuthnContext)
    ));
}

#[test]
fn test_verified_assertion_subject_confirmation_data_and_trimmed_accessors() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");

    let assertion_xml = format!(
        r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="a-trim" Version="2.0" IssueInstant="2025-03-04T21:05:00Z">
  <saml:Issuer>{IDP_ENTITY_ID}</saml:Issuer>
  <saml:Subject>
    <saml:NameID Format="  urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress  ">alice@example.com</saml:NameID>
    <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
      <saml:SubjectConfirmationData NotOnOrAfter="2025-03-04T21:15:00Z" Recipient="{SP_ACS_URL}" InResponseTo="req-trim" Address="198.51.100.7"/>
    </saml:SubjectConfirmation>
  </saml:Subject>
  {cond}
  <saml:AuthnStatement AuthnInstant="2025-03-04T21:05:00Z">
    <saml:AuthnContext>
      <saml:AuthnContextClassRef>
        urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport
      </saml:AuthnContextClassRef>
    </saml:AuthnContext>
  </saml:AuthnStatement>
</saml:Assertion>"#,
        cond = default_conditions_xml()
    );
    let signed = sign_after_first_issuer(
        &sample_response_xml(
            "r-trim",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-trim"),
            &assertion_xml,
        ),
        "r-trim",
    );
    let verified = sp
        .parse_xml_response_at(&signed, ExpectedRequest::One("req-trim"), now)
        .unwrap();
    assert!(verified.response_was_signed());
    assert_eq!(verified.response_id(), Some("r-trim"));
    assert_eq!(
        verified.subject_name_id_format(),
        Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress")
    );
    assert_eq!(
        verified.authn_context_class_ref(),
        Some("urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport")
    );
    let scd = verified.subject_confirmation_data();
    assert_eq!(scd.recipient.as_deref(), Some(SP_ACS_URL));
    assert_eq!(scd.in_response_to.as_deref(), Some("req-trim"));
    assert_eq!(scd.address.as_deref(), Some("198.51.100.7"));
    assert_eq!(scd.not_on_or_after, Some(ts("2025-03-04T21:15:00Z")));

    // Whitespace-only NameID/@Format and AuthnContextClassRef normalize to None.
    let blank_xml = assertion_xml
        .replace(
            "  urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress  ",
            "   ",
        )
        .replace(
            "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
            "  \t\n ",
        );
    let signed_blank = sign_after_first_issuer(
        &sample_response_xml(
            "r-blank",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            Some("req-trim"),
            &blank_xml,
        ),
        "r-blank",
    );
    let verified_blank = sp
        .parse_xml_response_at(&signed_blank, ExpectedRequest::One("req-trim"), now)
        .unwrap();
    assert_eq!(verified_blank.subject_name_id_format(), None);
    assert_eq!(verified_blank.authn_context_class_ref(), None);
}

#[test]
fn test_builder_signing_policy_and_entity_id_length_validation() {
    let creds = SigningCredentials::new(idp_private_key(), idp_cert()).unwrap();

    // authn_requests_signed(true) without signing_credentials -> MissingSigningCredentials.
    assert!(matches!(
        ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
            .authn_requests_signed(true)
            .build_config(),
        Err(ConfigError::MissingSigningCredentials)
    ));
    assert!(
        ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
            .signing_credentials(creds)
            .authn_requests_signed(true)
            .build_config()
            .is_ok()
    );

    // require_assertions_signed(true) with want_assertions_signed(false) -> ConflictingAssertionSigningPolicy.
    assert!(matches!(
        ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
            .want_assertions_signed(false)
            .require_assertions_signed(true)
            .build_config(),
        Err(ConfigError::ConflictingAssertionSigningPolicy)
    ));
    assert!(
        ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
            .require_assertions_signed(true)
            .build_config()
            .is_ok()
    );

    // SAML 2.0 1,024-character entityID limit (counted in Unicode scalar values, after trimming).
    let max_sp_entity_id = format!("  {}  ", "é".repeat(1024));
    let cfg = ServiceProvider::builder(max_sp_entity_id, SP_ACS_URL)
        .build_config()
        .expect("1024 Unicode chars must be accepted for SP entityID");
    assert_eq!(cfg.entity_id().chars().count(), 1024);

    let too_long_sp = "é".repeat(1025);
    assert!(matches!(
        ServiceProvider::builder(too_long_sp, SP_ACS_URL).build_config(),
        Err(ConfigError::EntityIdTooLong {
            actual: 1025,
            max: 1024,
        })
    ));

    let max_idp_entity_id = "é".repeat(1024);
    let ok_idp = idp_metadata_with_cert(&max_idp_entity_id, &idp_cert_b64());
    assert!(
        ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
            .build_with_idp(ok_idp)
            .is_ok()
    );

    let too_long_idp = idp_metadata_with_cert(&"é".repeat(1025), &idp_cert_b64());
    assert!(matches!(
        ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL).build_with_idp(too_long_idp),
        Err(ConfigError::IdpEntityIdTooLong {
            actual: 1025,
            max: 1024,
        })
    ));
}

#[test]
fn test_metadata_cbc_opt_in_name_id_format_and_encryption_cert_chains() {
    let now = ts("2025-03-04T00:00:00Z");

    // Dedicated encryption keys (no SigningCredentials) with primary and fallback intermediate chains.
    let dec = DecryptionConfig::new(sp_private_key())
        .unwrap()
        .with_certificate(sp_cert())
        .unwrap()
        .with_intermediates([ec_cert()])
        .with_fallback_key_and_certificate_chain(idp_private_key(), idp_cert(), [ec_cert()])
        .unwrap()
        .allow_unsigned_cbc(true);

    let cfg = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .decryption(dec)
        .authn_name_id_format(NameIdFormat::Persistent)
        .build_config()
        .unwrap();

    let md = cfg.metadata_at(now).unwrap();
    let sso = &md.sp_sso_descriptors[0];
    assert_eq!(
        sso.name_id_formats,
        vec![NameIdFormat::Persistent.uri().to_owned()]
    );
    assert_eq!(sso.key_descriptors.len(), 2);
    assert_eq!(
        sso.key_descriptors[0].key_use.as_deref(),
        Some("encryption")
    );
    assert_eq!(
        sso.key_descriptors[0].key_info.x509_data[0].certificates,
        vec![sp_cert().to_base64(), ec_cert().to_base64()]
    );
    assert_eq!(
        sso.key_descriptors[1].key_use.as_deref(),
        Some("encryption")
    );
    assert_eq!(
        sso.key_descriptors[1].key_info.x509_data[0].certificates,
        vec![idp_cert().to_base64(), ec_cert().to_base64()]
    );

    let expected_methods = vec![
        EncryptionMethod::new(XMLENC_AES128_GCM),
        EncryptionMethod::new(XMLENC_AES192_GCM),
        EncryptionMethod::new(XMLENC_AES256_GCM),
        EncryptionMethod::new(XMLENC_AES128_CBC),
        EncryptionMethod::new(XMLENC_AES192_CBC),
        EncryptionMethod::new(XMLENC_AES256_CBC),
        EncryptionMethod::rsa_oaep_sha256(),
        #[cfg(feature = "sha1")]
        EncryptionMethod::new(XMLENC_RSA_OAEP_MGF1P),
    ];
    assert_eq!(sso.key_descriptors[0].encryption_methods, expected_methods);
    assert_eq!(sso.key_descriptors[1].encryption_methods, expected_methods);

    // Metadata XML round-trips <md:NameIDFormat> and structured rsa_oaep_sha256() parameters.
    let xml = md.to_xml().unwrap();
    let parsed: EntityDescriptor = xml.parse().unwrap();
    let parsed_sso = &parsed.sp_sso_descriptors[0];
    assert_eq!(parsed_sso.name_id_formats, sso.name_id_formats);
    assert_eq!(
        parsed_sso.key_descriptors[0].encryption_methods,
        expected_methods
    );
}

#[test]
fn test_sp_config_make_authn_request_transient_allow_create_and_force_authn() {
    let now = ts("2025-03-04T21:05:00Z");

    // Default ForceAuthn(false) omits ForceAuthn; Transient omits AllowCreate (Core Errata E14).
    let cfg_transient = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .authn_name_id_format(NameIdFormat::Transient)
        .build_config()
        .unwrap();
    let req_transient = cfg_transient
        .make_authn_request_at("https://idp.example.com/sso", now)
        .unwrap();
    assert_eq!(req_transient.force_authn, None);
    let policy = req_transient.name_id_policy.as_ref().unwrap();
    assert_eq!(
        policy.format.as_deref(),
        Some(NameIdFormat::Transient.uri())
    );
    assert_eq!(policy.allow_create, None);
    let xml_transient = req_transient.to_xml().unwrap();
    assert!(!xml_transient.contains("ForceAuthn="));
    assert!(!xml_transient.contains("AllowCreate="));

    // ForceAuthn(true) emits ForceAuthn="true"; non-Transient format emits AllowCreate="true".
    let cfg_email = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .force_authn(true)
        .authn_name_id_format(NameIdFormat::EmailAddress)
        .build_config()
        .unwrap();
    let req_email = cfg_email
        .make_authn_request_at("https://idp.example.com/sso", now)
        .unwrap();
    assert_eq!(req_email.force_authn, Some(true));
    let email_policy = req_email.name_id_policy.as_ref().unwrap();
    assert_eq!(
        email_policy.format.as_deref(),
        Some(NameIdFormat::EmailAddress.uri())
    );
    assert_eq!(email_policy.allow_create, Some(true));
    let xml_email = req_email.to_xml().unwrap();
    assert!(xml_email.contains(r#"ForceAuthn="true""#));
    assert!(xml_email.contains(r#"AllowCreate="true""#));
}

#[test]
fn test_idp_slo_endpoint_as_ref_bindings_and_sp_binding_helpers() {
    let now = ts("2025-03-04T21:05:00Z");
    let expiry = ts("2025-03-05T00:00:00Z");
    let custom_binding = "urn:example:custom-binding";
    let idp_xml = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{IDP_ENTITY_ID}" validUntil="2025-03-05T00:00:00Z">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/slo/req" ResponseLocation="https://idp.example.com/slo/resp"/>
    <md:SingleLogoutService Binding="{custom_binding}" Location="https://idp.example.com/slo/custom"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso/redirect"/>
    <md:SingleSignOnService Binding="{custom_binding}" Location="https://idp.example.com/sso/custom"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#,
        cert = idp_cert_b64()
    );
    let idp: EntityDescriptor = idp_xml.parse().unwrap();

    // Test impl AsRef<str> on idp_sso_url*, idp_slo_url*, and idp_slo_endpoint* (preserving ResponseLocation).
    let creds_1024 = SigningCredentials::new(sp_private_key(), sp_cert()).unwrap();
    let policy_1024 = SignaturePolicy::default().with_min_rsa_bits(1024);

    let sp_unsigned = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .signing_credentials(creds_1024.clone())
        .signature_policy(policy_1024.clone())
        .build_with_idp(idp.clone())
        .unwrap();

    assert_eq!(
        sp_unsigned.idp_sso_url_at(Binding::HttpRedirect, now),
        Some("https://idp.example.com/sso/redirect")
    );
    assert_eq!(
        sp_unsigned.idp_sso_url_at(custom_binding, now),
        Some("https://idp.example.com/sso/custom")
    );
    assert_eq!(
        sp_unsigned.idp_slo_url_at(Binding::HttpRedirect, now),
        Some("https://idp.example.com/slo/req")
    );
    assert_eq!(
        sp_unsigned.idp_slo_url_at(custom_binding, now),
        Some("https://idp.example.com/slo/custom")
    );
    let slo_ep = sp_unsigned
        .idp_slo_endpoint_at(Binding::HttpRedirect, now)
        .unwrap();
    assert_eq!(slo_ep.location, "https://idp.example.com/slo/req");
    assert_eq!(
        slo_ep.response_location.as_deref(),
        Some("https://idp.example.com/slo/resp")
    );
    assert_eq!(
        sp_unsigned
            .idp_slo_endpoint_at(Binding::HttpRedirect.uri(), now)
            .unwrap(),
        slo_ep
    );
    assert!(
        sp_unsigned
            .idp_slo_endpoint_at(Binding::HttpRedirect, expiry)
            .is_none()
    );
    assert!(
        sp_unsigned
            .idp_slo_url_at(Binding::HttpRedirect, expiry)
            .is_none()
    );

    // SP binding helpers when authn_requests_signed(false): unsigned even if signing_credentials exist.
    let req = sp_unsigned
        .make_authn_request_at("https://idp.example.com/sso/redirect", now)
        .unwrap();
    let post_unsigned = sp_unsigned.post_authn_request(&req, "rs").unwrap();
    let post_unsigned_xml = String::from_utf8(
        general_purpose::STANDARD
            .decode(&post_unsigned.saml_request)
            .unwrap(),
    )
    .unwrap();
    assert!(!post_unsigned_xml.contains("<ds:Signature"));
    let redir_unsigned = sp_unsigned.redirect_authn_request(&req, "rs").unwrap();
    assert!(!redir_unsigned.contains("SigAlg="));
    assert!(!redir_unsigned.contains("Signature="));

    // SP binding helpers when authn_requests_signed(true): reuse signing_credentials + signature_policy.
    let sp_signed = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .signing_credentials(creds_1024)
        .authn_requests_signed(true)
        .signature_policy(policy_1024.clone())
        .build_with_idp(idp)
        .unwrap();
    assert!(sp_signed.authn_requests_signed());

    let post_signed = sp_signed.post_authn_request(&req, "rs").unwrap();
    let post_signed_xml = String::from_utf8(
        general_purpose::STANDARD
            .decode(&post_signed.saml_request)
            .unwrap(),
    )
    .unwrap();
    let verified_post =
        verify_and_extract_signed(&post_signed_xml, &[sp_cert()], &policy_1024).unwrap();
    assert!(verified_post.root_was_signed());
    assert_eq!(verified_post.root_local_name(), "AuthnRequest");

    let redir_signed = sp_signed.redirect_authn_request(&req, "rs").unwrap();
    let verifier_1024 = UrlVerifier::from_certificate(&sp_cert())
        .unwrap()
        .with_policy(policy_1024);
    let verified_redir = verifier_1024.verify_request_url(&redir_signed).unwrap();
    assert_eq!(verified_redir.raw_relay_state(), Some("rs"));
}

#[test]
fn test_relay_state_80_byte_limit_saml_encoding_and_post_html_escaping() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");
    let creds = SigningCredentials::new(idp_private_key(), idp_cert()).unwrap();
    let key = idp_private_key();

    let mut req = sp
        .make_authn_request_at("https://idp.example.com/sso", now)
        .unwrap();

    // 80 ASCII bytes and 40 2-byte UTF-8 chars (80 bytes) are accepted.
    for ok_rs in ["a".repeat(80), "é".repeat(40)] {
        assert_eq!(ok_rs.len(), 80);
        assert!(req.post(&ok_rs).is_ok());
        assert!(req.signed_post(&ok_rs, &creds).is_ok());
        assert!(req.redirect(&ok_rs).is_ok());
        let signed_url = req.signed_redirect(&ok_rs, &key).unwrap();
        let verifier = UrlVerifier::from_certificate(&idp_cert()).unwrap();
        verifier.verify_request_url(&signed_url).unwrap();
    }

    // 81 ASCII bytes and 41 2-byte UTF-8 chars (82 bytes) are rejected on POST and Redirect.
    for (bad_rs, expected_len) in [("a".repeat(81), 81usize), ("é".repeat(41), 82usize)] {
        assert!(matches!(
            req.post(&bad_rs),
            Err(Error::RelayStateTooLong { actual }) if actual == expected_len
        ));
        assert!(matches!(
            req.signed_post(&bad_rs, &creds),
            Err(Error::RelayStateTooLong { actual }) if actual == expected_len
        ));
        assert!(matches!(
            req.redirect(&bad_rs),
            Err(Error::RelayStateTooLong { actual }) if actual == expected_len
        ));
        assert!(matches!(
            req.signed_redirect(&bad_rs, &key),
            Err(Error::RelayStateTooLong { actual }) if actual == expected_len
        ));
    }

    // SAMLEncoding (exact, case-variant, and percent-encoded) rejected on redirect & signed_redirect.
    for bad_dest in [
        "https://idp.example.com/sso?SAMLEncoding=urn:example",
        "https://idp.example.com/sso?samlencoding=urn:example",
        "https://idp.example.com/sso?%53AMLEncoding=urn:example",
    ] {
        req.destination = Some(bad_dest.to_owned());
        assert!(matches!(
            req.redirect(""),
            Err(Error::DestinationContainsReservedParams(_))
        ));
        assert!(matches!(
            req.signed_redirect("", &key),
            Err(Error::DestinationContainsReservedParams(_))
        ));
    }

    // PostBinding::to_html_form escapes action, saml_request, and relay_state.
    let binding = PostBinding {
        action: r#"https://idp.example.com/sso?a=1&b="2"'<3>"#.to_owned(),
        saml_request: r#"bad"'><&value"#.to_owned(),
        relay_state: Some("r&<>\"'\r\n".to_owned()),
    };
    let html = binding.to_html_form();
    assert!(html.contains(
        r#"action="https://idp.example.com/sso?a=1&amp;b=&quot;2&quot;&#x27;&lt;3&gt;""#
    ));
    assert!(html.contains(r#"name="SAMLRequest" value="bad&quot;&#x27;&gt;&lt;&amp;value""#));
    assert!(html.contains(r#"name="RelayState" value="r&amp;&lt;&gt;&quot;&#x27;&#x0D;&#x0A;""#));

    // Empty or None relay_state omits the RelayState form control.
    let no_rs = PostBinding {
        action: "https://idp.example.com/sso".to_owned(),
        saml_request: "AAAA".to_owned(),
        relay_state: None,
    };
    assert!(!no_rs.to_html_form().contains("RelayState"));
    let empty_rs = PostBinding {
        relay_state: Some(String::new()),
        ..no_rs
    };
    assert!(!empty_rs.to_html_form().contains("RelayState"));

    // signed_redirect_with_policy enforces total URL length limit.
    let huge_dest = format!("https://idp.example.com/sso/{}", "x".repeat(25_000));
    req.destination = Some(huge_dest);
    let tight_policy = SignaturePolicy::default().with_max_xml_bytes(1024);
    assert!(matches!(
        req.signed_redirect_with_policy(
            "rs",
            &key,
            samael_core::algorithms::SignatureAlgorithm::RsaSha256,
            &tight_policy,
        ),
        Err(Error::UrlSign(
            samael_crypto::UrlVerifierError::InvalidRedirectUrl(_)
        ))
    ));
}

#[test]
fn test_post_relay_state_rejects_unpaired_cr_or_lf_and_allows_paired_crlf() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");
    let creds = SigningCredentials::new(idp_private_key(), idp_cert()).unwrap();
    let sp_signed = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .signing_credentials(creds.clone())
        .authn_requests_signed(true)
        .build_with_idp(idp_metadata_with_cert(IDP_ENTITY_ID, &idp_cert_b64()))
        .unwrap();
    let key = idp_private_key();
    let verifier = UrlVerifier::from_certificate(&idp_cert()).unwrap();

    let req = sp
        .make_authn_request_at("https://idp.example.com/sso", now)
        .unwrap();

    let seventy_nine_plus_lf = format!("{}\n", "a".repeat(79));
    assert_eq!(seventy_nine_plus_lf.len(), 80);
    let seventy_eight_plus_nul = format!("{}\0", "a".repeat(78));
    assert_eq!(seventy_eight_plus_nul.len(), 79);

    assert_eq!(
        Error::InvalidPostRelayState.to_string(),
        "HTTP-POST RelayState must not contain NUL or unpaired CR or LF characters"
    );

    // NUL (\0) and unpaired \r or \n must be rejected on POST (unsigned, signed, and via
    // post_authn_request), but remain valid on HTTP-Redirect where bytes are percent-encoded.
    let invalid_post_cases = [
        seventy_nine_plus_lf.as_str(),
        seventy_eight_plus_nul.as_str(),
        "\0",
        "a\0b",
        "\r\n\0",
        "\0\r\n",
        "\r",
        "\n",
        "trailing\r",
        "pair\r\ntrailing\r",
        "mid\rcr",
        "mid\nlf",
        "double\r\r\n",
        "double\r\n\n",
        "\n\r",
    ];
    for bad in invalid_post_cases {
        assert!(
            matches!(req.post(bad), Err(Error::InvalidPostRelayState)),
            "expected InvalidPostRelayState for post({bad:?})"
        );
        assert!(
            matches!(
                req.signed_post(bad, &creds),
                Err(Error::InvalidPostRelayState)
            ),
            "expected InvalidPostRelayState for signed_post({bad:?})"
        );
        assert!(
            matches!(
                sp.post_authn_request(&req, bad),
                Err(Error::InvalidPostRelayState)
            ),
            "expected InvalidPostRelayState for unsigned post_authn_request({bad:?})"
        );
        assert!(
            matches!(
                sp_signed.post_authn_request(&req, bad),
                Err(Error::InvalidPostRelayState)
            ),
            "expected InvalidPostRelayState for signed post_authn_request({bad:?})"
        );
        assert!(
            req.redirect(bad).is_ok(),
            "HTTP-Redirect must still accept {bad:?}"
        );
        let signed_url = req
            .signed_redirect(bad, &key)
            .expect("signed HTTP-Redirect must still accept NUL and unpaired CR/LF");
        let verified = verifier.verify_request_url(&signed_url).unwrap();
        let decoded = percent_decode_form_strict(verified.raw_relay_state().unwrap()).unwrap();
        assert_eq!(decoded, bad);
    }

    // HTTP-Redirect encodes NUL losslessly as %00.
    let redir_nul = req.redirect("a\0b").unwrap();
    assert!(
        redir_nul.contains("&RelayState=a%00b"),
        "expected percent-encoded NUL in redirect URL: {redir_nul}"
    );

    // Over-80-byte values with an unpaired newline or NUL still report RelayStateTooLong first.
    let eighty_plus_lf = format!("{}\n", "a".repeat(80));
    assert!(matches!(
        req.post(&eighty_plus_lf),
        Err(Error::RelayStateTooLong { actual: 81 })
    ));
    let eighty_plus_nul = format!("{}\0", "a".repeat(80));
    assert!(matches!(
        req.post(&eighty_plus_nul),
        Err(Error::RelayStateTooLong { actual: 81 })
    ));

    // Paired \r\n within 80 bytes is accepted on POST and round-trips safely via HTML form.
    let seventy_eight_plus_crlf = format!("{}\r\n", "a".repeat(78));
    assert_eq!(seventy_eight_plus_crlf.len(), 80);
    for valid_crlf in [
        "line1\r\nline2",
        "\r\n",
        "\r\n\r\n",
        &seventy_eight_plus_crlf,
    ] {
        let post_unsigned = req.post(valid_crlf).unwrap();
        assert_eq!(post_unsigned.relay_state.as_deref(), Some(valid_crlf));
        let html = post_unsigned.to_html_form();
        let expected_escaped = valid_crlf.replace("\r\n", "&#x0D;&#x0A;");
        let expected_attr = format!(r#"name="RelayState" value="{expected_escaped}""#);
        assert!(
            html.contains(&expected_attr),
            "expected {expected_attr:?} in HTML form"
        );
        // Simulate HTML attribute decoding: entity references decode back to paired \r\n, which
        // HTML form submission preserves without mutating length or bytes.
        let round_tripped = expected_escaped
            .replace("&#x0D;", "\r")
            .replace("&#x0A;", "\n");
        assert_eq!(round_tripped, valid_crlf);
        assert!(round_tripped.len() <= 80);

        let post_signed = req.signed_post(valid_crlf, &creds).unwrap();
        assert_eq!(post_signed.relay_state.as_deref(), Some(valid_crlf));
    }
}

#[test]
fn test_issuer_qualifier_attributes_rejected_on_response_and_assertion() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");

    let assertion_xml = sample_assertion_xml(
        "a-qual",
        "2025-03-04T21:05:00Z",
        None,
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );

    // Baseline clean Response & Assertion (both omitted Format and explicit entity Format) pass.
    let clean_resp = sample_response_xml(
        "r-qual-ok",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &assertion_xml,
    )
    .replace(
        "<saml:Issuer>",
        &format!(r#"<saml:Issuer Format="{NAMEID_FORMAT_ENTITY}">"#),
    );
    let signed_clean = sign_after_first_issuer(&clean_resp, "r-qual-ok");
    assert!(
        sp.parse_xml_response_at(&signed_clean, ExpectedRequest::IdpInitiated, now)
            .is_ok()
    );

    let qualifier_attrs = [
        r#"NameQualifier="https://qual.example.com""#,
        r#"NameQualifier="""#,
        r#"SPNameQualifier="https://sp.example.com""#,
        r#"SPProvidedID="alt-id""#,
        &format!(r#"Format="{NAMEID_FORMAT_ENTITY}" NameQualifier="https://qual.example.com""#),
        &format!(r#"Format="{NAMEID_FORMAT_ENTITY}" SPNameQualifier="https://sp.example.com""#),
        &format!(r#"Format="{NAMEID_FORMAT_ENTITY}" SPProvidedID="alt-id""#),
    ];

    for attr in qualifier_attrs {
        // Response <Issuer> with disallowed qualifier attribute.
        let resp_xml = sample_response_xml(
            "r-qual-bad",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            None,
            &assertion_xml,
        )
        .replacen("<saml:Issuer>", &format!("<saml:Issuer {attr}>"), 1);
        let signed_resp = sign_after_first_issuer(&resp_xml, "r-qual-bad");
        assert!(
            matches!(
                sp.parse_xml_response_at(&signed_resp, ExpectedRequest::IdpInitiated, now),
                Err(Error::InvalidIssuerQualifier)
            ),
            "expected InvalidIssuerQualifier on Response <Issuer {attr}>"
        );

        // Assertion <Issuer> with disallowed qualifier attribute (inside a clean Response).
        let bad_assertion_xml =
            assertion_xml.replacen("<saml:Issuer>", &format!("<saml:Issuer {attr}>"), 1);
        let assertion: Assertion = bad_assertion_xml.parse().unwrap();
        assert!(
            matches!(
                sp.validate_assertion_at(&assertion, ExpectedRequest::IdpInitiated, now),
                Err(Error::InvalidIssuerQualifier)
            ),
            "expected InvalidIssuerQualifier on validate_assertion_at(<Issuer {attr}>)"
        );

        let resp_with_bad_assertion = sample_response_xml(
            "r-qual-assert-bad",
            "2025-03-04T21:05:00Z",
            Some(SP_ACS_URL),
            None,
            &bad_assertion_xml,
        );
        let signed_resp_bad_assert =
            sign_after_first_issuer(&resp_with_bad_assertion, "r-qual-assert-bad");
        assert!(
            matches!(
                sp.parse_xml_response_at(
                    &signed_resp_bad_assert,
                    ExpectedRequest::IdpInitiated,
                    now
                ),
                Err(Error::InvalidIssuerQualifier)
            ),
            "expected InvalidIssuerQualifier on Response->Assertion <Issuer {attr}>"
        );
    }
}

#[test]
fn test_builder_rejects_encrypted_name_id_format() {
    let idp = idp_metadata_with_cert(IDP_ENTITY_ID, &idp_cert_b64());

    for raw in [
        NAMEID_FORMAT_ENCRYPTED.to_owned(),
        format!(" \t\n{NAMEID_FORMAT_ENCRYPTED}\r\n "),
    ] {
        assert!(matches!(
            ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
                .authn_name_id_format(raw.clone())
                .build_config(),
            Err(ConfigError::UnsupportedNameIdFormat { format }) if format == NAMEID_FORMAT_ENCRYPTED
        ));
        assert!(matches!(
            ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
                .authn_name_id_format(raw)
                .build_with_idp(idp.clone()),
            Err(ConfigError::UnsupportedNameIdFormat { format }) if format == NAMEID_FORMAT_ENCRYPTED
        ));
    }

    // Supported formats continue to build cleanly.
    let cfg = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .authn_name_id_format(NameIdFormat::Persistent)
        .build_config()
        .unwrap();
    assert_eq!(
        cfg.authn_name_id_format(),
        Some(NameIdFormat::Persistent.uri())
    );
}

#[test]
fn test_builder_requires_uri_scheme_on_authn_name_id_format() {
    let idp = idp_metadata_with_cert(IDP_ENTITY_ID, &idp_cert_b64());

    for (raw, expected) in [
        ("persistent", "persistent"),
        (" \tpersistent\r\n ", "persistent"),
        ("/relative/format", "/relative/format"),
        (":missing-scheme", ":missing-scheme"),
        ("1bad:scheme", "1bad:scheme"),
        ("urn:example:%ZZ", "urn:example:%ZZ"),
        ("urn:example:%2", "urn:example:%2"),
        ("urn:", "urn:"),
        ("urn:example:a b", "urn:example:a b"),
        (" \turn:example:%ZZ\r\n ", "urn:example:%ZZ"),
    ] {
        let cfg_err = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
            .authn_name_id_format(raw)
            .build_config()
            .unwrap_err();
        assert!(
            matches!(&cfg_err, ConfigError::InvalidNameIdFormat { format } if format == expected),
            "expected InvalidNameIdFormat({expected:?}), got {cfg_err:?}"
        );
        assert_eq!(
            cfg_err.to_string(),
            format!("AuthnRequest NameIDFormat must be an absolute URI: {expected}")
        );

        let sp_err = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
            .authn_name_id_format(raw)
            .build_with_idp(idp.clone())
            .unwrap_err();
        assert!(matches!(
            sp_err,
            ConfigError::InvalidNameIdFormat { format } if format == expected
        ));
    }

    for (raw, expected) in [
        ("urn:example:custom", "urn:example:custom"),
        (" \turn:example:custom\r\n ", "urn:example:custom"),
        ("https://example.com/nameid", "https://example.com/nameid"),
    ] {
        let cfg = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
            .authn_name_id_format(raw)
            .build_config()
            .unwrap();
        assert_eq!(cfg.authn_name_id_format(), Some(expected));
    }
}

#[test]
fn test_signed_redirect_enforces_max_xml_bytes_on_compressible_request() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");
    let key = idp_private_key();
    let verifier = UrlVerifier::from_certificate(&idp_cert()).unwrap();

    let mut req = sp
        .make_authn_request_at("https://idp.example.com/sso", now)
        .unwrap();
    // Highly compressible attribute: uncompressed XML > 4 KiB, deflated URL < 500 bytes.
    req.provider_name = Some("A".repeat(4096));

    let uncompressed_xml = req.to_xml_with_signature(None, false).unwrap();
    assert!(uncompressed_xml.len() > 4096);
    let unsigned_url = req.redirect("rs").unwrap();
    assert!(
        unsigned_url.len() < 1024,
        "expected compressible request URL to be < 1024 bytes, got {}",
        unsigned_url.len()
    );

    // Tight policy below uncompressed XML size (even though compressed URL fits easily).
    let tight_policy = SignaturePolicy::default().with_max_xml_bytes(1024);
    assert!(matches!(
        req.signed_redirect_with_policy(
            "rs",
            &key,
            samael_core::algorithms::SignatureAlgorithm::RsaSha256,
            &tight_policy,
        ),
        Err(Error::Crypto(CryptoError::InputTooLarge { actual, max: 1024 })) if actual > 1024
    ));

    // Zero byte limit rejects immediately.
    let zero_policy = SignaturePolicy::default().with_max_xml_bytes(0);
    assert!(matches!(
        req.signed_redirect_with_policy(
            "rs",
            &key,
            samael_core::algorithms::SignatureAlgorithm::RsaSha256,
            &zero_policy,
        ),
        Err(Error::Crypto(CryptoError::InputTooLarge { actual, max: 0 })) if actual > 0
    ));

    // Exact uncompressed length boundary: xml.len() - 1 fails, xml.len() succeeds.
    let just_under = SignaturePolicy::default().with_max_xml_bytes(uncompressed_xml.len() - 1);
    assert!(matches!(
        req.signed_redirect_with_policy(
            "rs",
            &key,
            samael_core::algorithms::SignatureAlgorithm::RsaSha256,
            &just_under,
        ),
        Err(Error::Crypto(CryptoError::InputTooLarge { actual, max }))
            if max == uncompressed_xml.len() - 1 && actual > max
    ));

    let exact_policy = SignaturePolicy::default().with_max_xml_bytes(uncompressed_xml.len());
    let signed_url = req
        .signed_redirect_with_policy(
            "rs",
            &key,
            samael_core::algorithms::SignatureAlgorithm::RsaSha256,
            &exact_policy,
        )
        .unwrap();
    verifier
        .with_policy(exact_policy)
        .verify_request_url(&signed_url)
        .unwrap();

    // SpConfig::redirect_authn_request also enforces the configured policy.
    let creds = SigningCredentials::new(idp_private_key(), idp_cert()).unwrap();
    let cfg = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .signing_credentials(creds)
        .authn_requests_signed(true)
        .signature_policy(tight_policy)
        .build_config()
        .unwrap();
    assert!(matches!(
        cfg.redirect_authn_request(&req, "rs"),
        Err(Error::Crypto(CryptoError::InputTooLarge { actual, max: 1024 })) if actual > 1024
    ));
}

#[test]
fn test_sp_config_post_and_redirect_authn_request() {
    let now = ts("2025-03-04T21:05:00Z");
    let creds_1024 = SigningCredentials::new(sp_private_key(), sp_cert()).unwrap();
    let policy_1024 = SignaturePolicy::default().with_min_rsa_bits(1024);

    // Unsigned SpConfig: emits unsigned POST and Redirect even when signing_credentials are set.
    let cfg_unsigned = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .signing_credentials(creds_1024.clone())
        .build_config()
        .unwrap();
    let req = cfg_unsigned
        .make_authn_request_at("https://idp.example.com/sso", now)
        .unwrap();

    let post_unsigned = cfg_unsigned.post_authn_request(&req, "rs").unwrap();
    let post_unsigned_rng = cfg_unsigned
        .post_authn_request_with_rng(&req, "rs", &mut SystemRng)
        .unwrap();
    assert_eq!(post_unsigned, post_unsigned_rng);
    let post_unsigned_xml = String::from_utf8(
        general_purpose::STANDARD
            .decode(&post_unsigned.saml_request)
            .unwrap(),
    )
    .unwrap();
    assert!(!post_unsigned_xml.contains("<ds:Signature"));

    let redir_unsigned = cfg_unsigned.redirect_authn_request(&req, "rs").unwrap();
    let redir_unsigned_rng = cfg_unsigned
        .redirect_authn_request_with_rng(&req, "rs", &mut SystemRng)
        .unwrap();
    assert_eq!(redir_unsigned, redir_unsigned_rng);
    assert!(!redir_unsigned.contains("SigAlg="));
    assert!(!redir_unsigned.contains("Signature="));

    // Signed SpConfig: signs POST and Redirect using signing_credentials and signature_policy.
    let cfg_signed = ServiceProvider::builder(SP_ENTITY_ID, SP_ACS_URL)
        .signing_credentials(creds_1024)
        .authn_requests_signed(true)
        .signature_policy(policy_1024.clone())
        .build_config()
        .unwrap();

    for post_signed in [
        cfg_signed.post_authn_request(&req, "rs").unwrap(),
        cfg_signed
            .post_authn_request_with_rng(&req, "rs", &mut SystemRng)
            .unwrap(),
    ] {
        let xml = String::from_utf8(
            general_purpose::STANDARD
                .decode(&post_signed.saml_request)
                .unwrap(),
        )
        .unwrap();
        let verified = verify_and_extract_signed(&xml, &[sp_cert()], &policy_1024).unwrap();
        assert!(verified.root_was_signed());
        assert_eq!(verified.root_local_name(), "AuthnRequest");
    }

    let verifier_1024 = UrlVerifier::from_certificate(&sp_cert())
        .unwrap()
        .with_policy(policy_1024);
    for redir_signed in [
        cfg_signed.redirect_authn_request(&req, "rs").unwrap(),
        cfg_signed
            .redirect_authn_request_with_rng(&req, "rs", &mut SystemRng)
            .unwrap(),
    ] {
        let verified = verifier_1024.verify_request_url(&redir_signed).unwrap();
        assert_eq!(verified.raw_relay_state(), Some("rs"));
    }

    // SpConfig::post_authn_request also enforces POST RelayState NUL / CR / LF rules.
    assert!(matches!(
        cfg_signed.post_authn_request(&req, "bad\nlf"),
        Err(Error::InvalidPostRelayState)
    ));
    assert!(matches!(
        cfg_signed.post_authn_request(&req, "a\0b"),
        Err(Error::InvalidPostRelayState)
    ));
}

#[test]
fn test_padded_protocol_version_rejected() {
    let sp = base_sp();
    let now = ts("2025-03-04T21:05:00Z");
    let active = sp.active_idp_certs_at(now).unwrap();
    let outer = Some((0, idp_cert()));

    let valid_assertion = sample_assertion_xml(
        "a-ver",
        "2025-03-04T21:05:00Z",
        None,
        &default_conditions_xml(),
        default_authn_statement_xml(),
    );

    // Padded Response Version=" 2.0 " -> rejected (Core §§1.3.1, 4.1.3.2).
    let padded_resp_xml = sample_response_xml(
        "r-ver",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &valid_assertion,
    )
    .replacen(r#"Version="2.0""#, r#"Version=" 2.0 ""#, 1);
    let padded_resp: Response = padded_resp_xml.parse().unwrap();
    assert_eq!(padded_resp.version, " 2.0 ");
    assert!(matches!(
        sp.validate_parsed_response_at(
            padded_resp,
            outer.clone(),
            false,
            &active,
            ExpectedRequest::IdpInitiated,
            now
        ),
        Err(Error::InvalidProtocolVersion { ref version }) if version == " 2.0 "
    ));

    // Padded Assertion Version=" 2.0 " -> rejected (Core §§1.3.1, 4.1.2).
    let padded_assertion_xml =
        valid_assertion.replacen(r#"Version="2.0""#, r#"Version=" 2.0 ""#, 1);
    let padded_assertion: Assertion = padded_assertion_xml.parse().unwrap();
    assert_eq!(padded_assertion.version, " 2.0 ");
    assert!(matches!(
        sp.validate_assertion_at(&padded_assertion, ExpectedRequest::IdpInitiated, now),
        Err(Error::InvalidProtocolVersion { ref version }) if version == " 2.0 "
    ));

    let resp_with_padded_assertion: Response = sample_response_xml(
        "r-ver-inner",
        "2025-03-04T21:05:00Z",
        Some(SP_ACS_URL),
        None,
        &padded_assertion_xml,
    )
    .parse()
    .unwrap();
    assert!(matches!(
        sp.validate_parsed_response_at(
            resp_with_padded_assertion,
            outer,
            false,
            &active,
            ExpectedRequest::IdpInitiated,
            now
        ),
        Err(Error::InvalidProtocolVersion { ref version }) if version == " 2.0 "
    ));
}
