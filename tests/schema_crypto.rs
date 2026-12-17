//! Integration tests covering schema parsing, signing, encryption, and SP/IdP flows.

use std::io::Read as _;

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
use rsa::pkcs8::DecodePublicKey as _;
use rsa::traits::RandomizedEncryptor as _;
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};

use samael::crypto::{
    AlgorithmUri, ContentEncryptionAlgorithm, MgfAlgorithm, XMLENC_ELEMENT_TYPE, XMLENC_RSA_1_5,
    XMLENC_RSA_OAEP, XMLENC_RSA_OAEP_MGF1P, sign_url_with,
};
use samael::prelude::*;
use samael::schema::{
    CipherData, CipherValue, EncryptedData, EncryptedKey, EncryptedKeyInfo, EncryptionMethod,
    MAX_ENCRYPTED_KEYS, Mgf, Response, RetrievalMethod,
};
use samael::signature::{DigestMethod, Signature};

type Aes192Gcm = AesGcm<Aes192, U12>;

const IDP_RSA_KEY_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test_vectors/idp_private_key.der",
));
const IDP_RSA_CERT_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test_vectors/idp_cert.der",
));
const SMALL_RSA_KEY_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test_vectors/private.der",
));
const SMALL_RSA_CERT_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test_vectors/public.der",
));
const SMALL_RSA_PUB_PEM: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test_vectors/public_key.pem",
));
const SMALL_RSA_PUB_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test_vectors/public_key.der",
));
const IDP_2_CERT_PEM: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test_vectors/idp_2_metadata_public.pem",
));
const EC_KEY_PEM: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test_vectors/ec_private.pem",
));
const EC_CERT_DER: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test_vectors/ec_cert.der",
));
const SP_RSA_KEY_PEM: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test_vectors/sp_private.pem",
));
const AUTHN_REQUEST_TEMPLATE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test_vectors/authn_request_sign_template.xml",
));
const RESPONSE_ENCRYPTED_XML: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/test_vectors/response_encrypted.xml",
));

const LEGACY_SHA1_AUTHN_TEMPLATE: &str = r##"<?xml version="1.0"?>
<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="pfxe33e94d1-ae1f-a607-5c5d-f0fd9d1bd963" Version="2.0" ProviderName="SP test" IssueInstant="2014-07-16T23:52:45Z" Destination="http://idp.example.com/SSOService.php" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="http://sp.example.com/demo1/index.php?acs">
  <saml:Issuer>http://sp.example.com/demo1/metadata.php</saml:Issuer>
  <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    <ds:SignedInfo>
      <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
      <ds:Reference URI="#pfxe33e94d1-ae1f-a607-5c5d-f0fd9d1bd963">
        <ds:Transforms>
          <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
          <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        </ds:Transforms>
        <ds:DigestMethod Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/>
        <ds:DigestValue/>
      </ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue/>
  </ds:Signature>
</samlp:AuthnRequest>"##;

const VALID_ASSERTION_PAYLOAD: &[u8] = br#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml:Issuer>idp</saml:Issuer></saml:Assertion>"#;

fn load_idp_rsa() -> (PrivateKey, Certificate, SigningCredentials) {
    let key = PrivateKey::from_rsa_pkcs1_der(IDP_RSA_KEY_DER).unwrap();
    let cert = Certificate::from_der(IDP_RSA_CERT_DER).unwrap();
    let creds = SigningCredentials::new(key.clone(), cert.clone()).unwrap();
    (key, cert, creds)
}

fn load_small_rsa() -> (PrivateKey, Certificate, SigningCredentials) {
    let key = PrivateKey::from_rsa_pkcs1_der(SMALL_RSA_KEY_DER).unwrap();
    let cert = Certificate::from_der(SMALL_RSA_CERT_DER).unwrap();
    let creds = SigningCredentials::new(key.clone(), cert.clone()).unwrap();
    (key, cert, creds)
}

fn load_ec() -> (PrivateKey, Certificate, SigningCredentials) {
    let key = PrivateKey::from_pem(EC_KEY_PEM).unwrap();
    let cert = Certificate::from_der(EC_CERT_DER).unwrap();
    let creds = SigningCredentials::new(key.clone(), cert.clone()).unwrap();
    (key, cert, creds)
}

fn load_sp_rsa() -> PrivateKey {
    PrivateKey::from_pem(SP_RSA_KEY_PEM).unwrap()
}

fn rsa_pub_from_private(key: &PrivateKey) -> rsa::PublicKey {
    let spki = key.public_key().to_spki_der().unwrap();
    rsa::PublicKey::from_public_key_der(&spki).unwrap()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = (bytes[i + 1] as char).to_digit(16).unwrap() as u8;
            let lo = (bytes[i + 2] as char).to_digit(16).unwrap() as u8;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

fn extract_hidden_input<'a>(html: &'a str, name: &str) -> Option<&'a str> {
    let marker = format!(r#"name="{name}" value=""#);
    let start = html.find(&marker)? + marker.len();
    let end = html[start..].find('"')?;
    Some(&html[start..start + end])
}

fn pad_iso10126(plaintext: &[u8]) -> Vec<u8> {
    const BLOCK_SIZE: usize = 16;
    let pad_len = BLOCK_SIZE - (plaintext.len() % BLOCK_SIZE);
    let mut padded = Vec::with_capacity(plaintext.len() + pad_len);
    padded.extend_from_slice(plaintext);
    // Non-PKCS#7 pad bytes exercise XML-Enc §5.2 ISO 10126 unpadding.
    for i in 0..(pad_len - 1) {
        padded.push(0xa0u8.wrapping_add(i as u8));
    }
    padded.push(pad_len as u8);
    padded
}

fn encrypt_gcm<C>(key: &[u8], iv: &[u8; 12], plaintext: &[u8]) -> Vec<u8>
where
    C: AeadInOut + KeyInit,
    for<'a> Nonce<C>: TryFrom<&'a [u8]>,
{
    let cipher = C::new_from_slice(key).unwrap();
    let nonce = Nonce::<C>::try_from(iv.as_slice()).ok().unwrap();
    let mut ct = vec![0u8; plaintext.len()];
    let buf = InOutBuf::new(plaintext, &mut ct[..]).unwrap();
    let tag = cipher.encrypt_inout_detached(&nonce, b"", buf).unwrap();
    let mut out = Vec::with_capacity(iv.len() + ct.len() + tag.len());
    out.extend_from_slice(iv);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    out
}

fn encrypt_cbc<C>(key: &[u8], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8>
where
    C: aes::cipher::BlockCipherEncrypt,
    cbc::Encryptor<C>: cbc::cipher::KeyIvInit + cbc::cipher::BlockModeEncrypt,
{
    let padded = pad_iso10126(plaintext);
    let encryptor = cbc::Encryptor::<C>::new_from_slices(key, iv).unwrap();
    let mut ct = vec![0u8; padded.len()];
    encryptor
        .encrypt_padded_b2b::<NoPadding>(&padded, &mut ct)
        .unwrap();
    let mut out = Vec::with_capacity(iv.len() + ct.len());
    out.extend_from_slice(iv);
    out.extend_from_slice(&ct);
    out
}

fn encrypt_content(alg: ContentEncryptionAlgorithm, cek: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let gcm_iv = [0x22u8; 12];
    let cbc_iv = [0x11u8; 16];
    match alg {
        ContentEncryptionAlgorithm::Aes128Gcm => encrypt_gcm::<Aes128Gcm>(cek, &gcm_iv, plaintext),
        ContentEncryptionAlgorithm::Aes192Gcm => encrypt_gcm::<Aes192Gcm>(cek, &gcm_iv, plaintext),
        ContentEncryptionAlgorithm::Aes256Gcm => encrypt_gcm::<Aes256Gcm>(cek, &gcm_iv, plaintext),
        ContentEncryptionAlgorithm::Aes128Cbc => encrypt_cbc::<Aes128>(cek, &cbc_iv, plaintext),
        ContentEncryptionAlgorithm::Aes192Cbc => encrypt_cbc::<Aes192>(cek, &cbc_iv, plaintext),
        ContentEncryptionAlgorithm::Aes256Cbc => encrypt_cbc::<Aes256>(cek, &cbc_iv, plaintext),
        other => panic!("unexpected content encryption algorithm: {other}"),
    }
}

#[derive(Clone, Copy)]
enum KeyWrapSpec {
    OaepMgf1pDefaultSha1,
    OaepMgf1pSha1,
    OaepMgf1pSha256,
    OaepMgf1pSha512,
    Oaep11DefaultSha1,
    Oaep11Sha256Mgf256,
    Oaep11Sha384Mgf384,
    Oaep11Sha512Mgf512,
    Oaep11Sha256Mgf1,
    Oaep11Sha512Mgf256,
    Pkcs1v15,
}

fn build_encrypted_key(rsa_pub: &rsa::PublicKey, spec: KeyWrapSpec, cek: &[u8]) -> EncryptedKey {
    let (wrapped, method, digest, mgf) = match spec {
        KeyWrapSpec::OaepMgf1pDefaultSha1 => (
            rsa::oaep::EncryptingKey::<Sha1, Sha1>::new(rsa_pub.clone())
                .encrypt_with_rng(&mut SysRng, cek)
                .unwrap(),
            XMLENC_RSA_OAEP_MGF1P,
            None,
            None,
        ),
        KeyWrapSpec::OaepMgf1pSha1 => (
            rsa::oaep::EncryptingKey::<Sha1, Sha1>::new(rsa_pub.clone())
                .encrypt_with_rng(&mut SysRng, cek)
                .unwrap(),
            XMLENC_RSA_OAEP_MGF1P,
            Some(DigestAlgorithm::Sha1),
            None,
        ),
        KeyWrapSpec::OaepMgf1pSha256 => (
            rsa::oaep::EncryptingKey::<Sha256, Sha1>::new(rsa_pub.clone())
                .encrypt_with_rng(&mut SysRng, cek)
                .unwrap(),
            XMLENC_RSA_OAEP_MGF1P,
            Some(DigestAlgorithm::Sha256),
            None,
        ),
        KeyWrapSpec::OaepMgf1pSha512 => (
            rsa::oaep::EncryptingKey::<Sha512, Sha1>::new(rsa_pub.clone())
                .encrypt_with_rng(&mut SysRng, cek)
                .unwrap(),
            XMLENC_RSA_OAEP_MGF1P,
            Some(DigestAlgorithm::Sha512),
            None,
        ),
        KeyWrapSpec::Oaep11DefaultSha1 => (
            rsa::oaep::EncryptingKey::<Sha1, Sha1>::new(rsa_pub.clone())
                .encrypt_with_rng(&mut SysRng, cek)
                .unwrap(),
            XMLENC_RSA_OAEP,
            None,
            None,
        ),
        KeyWrapSpec::Oaep11Sha256Mgf256 => (
            rsa::oaep::EncryptingKey::<Sha256, Sha256>::new(rsa_pub.clone())
                .encrypt_with_rng(&mut SysRng, cek)
                .unwrap(),
            XMLENC_RSA_OAEP,
            Some(DigestAlgorithm::Sha256),
            Some(MgfAlgorithm::Mgf1Sha256),
        ),
        KeyWrapSpec::Oaep11Sha384Mgf384 => (
            rsa::oaep::EncryptingKey::<Sha384, Sha384>::new(rsa_pub.clone())
                .encrypt_with_rng(&mut SysRng, cek)
                .unwrap(),
            XMLENC_RSA_OAEP,
            Some(DigestAlgorithm::Sha384),
            Some(MgfAlgorithm::Mgf1Sha384),
        ),
        KeyWrapSpec::Oaep11Sha512Mgf512 => (
            rsa::oaep::EncryptingKey::<Sha512, Sha512>::new(rsa_pub.clone())
                .encrypt_with_rng(&mut SysRng, cek)
                .unwrap(),
            XMLENC_RSA_OAEP,
            Some(DigestAlgorithm::Sha512),
            Some(MgfAlgorithm::Mgf1Sha512),
        ),
        KeyWrapSpec::Oaep11Sha256Mgf1 => (
            rsa::oaep::EncryptingKey::<Sha256, Sha1>::new(rsa_pub.clone())
                .encrypt_with_rng(&mut SysRng, cek)
                .unwrap(),
            XMLENC_RSA_OAEP,
            Some(DigestAlgorithm::Sha256),
            Some(MgfAlgorithm::Mgf1Sha1),
        ),
        KeyWrapSpec::Oaep11Sha512Mgf256 => (
            rsa::oaep::EncryptingKey::<Sha512, Sha256>::new(rsa_pub.clone())
                .encrypt_with_rng(&mut SysRng, cek)
                .unwrap(),
            XMLENC_RSA_OAEP,
            Some(DigestAlgorithm::Sha512),
            Some(MgfAlgorithm::Mgf1Sha256),
        ),
        KeyWrapSpec::Pkcs1v15 => (
            rsa_pub.pkcs1v15_encrypt_with_rng(&mut SysRng, cek).unwrap(),
            XMLENC_RSA_1_5,
            None,
            None,
        ),
    };

    EncryptedKey {
        id: None,
        recipient: None,
        encryption_method: Some(EncryptionMethod {
            algorithm: Some(method.to_owned()),
            digest_method: digest.map(|alg| DigestMethod {
                algorithm: AlgorithmUri::Known(alg),
            }),
            oaep_params: None,
            mgf: mgf.map(|alg| Mgf {
                algorithm: alg.uri().to_owned(),
            }),
        }),
        key_info: None,
        cipher_data: Some(CipherData {
            cipher_value: Some(CipherValue {
                value: general_purpose::STANDARD.encode(&wrapped),
            }),
        }),
    }
}

fn build_encrypted_assertion(
    key: &PrivateKey,
    key_spec: KeyWrapSpec,
    content_alg: ContentEncryptionAlgorithm,
    plaintext: &[u8],
) -> EncryptedAssertion {
    let cek = vec![0x42u8; content_alg.key_len()];
    let rsa_pub = rsa_pub_from_private(key);
    let encrypted_key = build_encrypted_key(&rsa_pub, key_spec, &cek);
    let combined = encrypt_content(content_alg, &cek, plaintext);

    EncryptedAssertion {
        data: Some(EncryptedData {
            id: None,
            ty: Some(XMLENC_ELEMENT_TYPE.to_owned()),
            encryption_method: Some(EncryptionMethod {
                algorithm: Some(content_alg.uri().to_owned()),
                digest_method: None,
                oaep_params: None,
                mgf: None,
            }),
            key_info: Some(EncryptedKeyInfo {
                id: None,
                encrypted_key: vec![encrypted_key],
                retrieval_methods: Vec::new(),
            }),
            cipher_data: Some(CipherData {
                cipher_value: Some(CipherValue {
                    value: general_purpose::STANDARD.encode(&combined),
                }),
            }),
        }),
        encrypted_key: Vec::new(),
    }
}

#[test]
fn signed_authn_template_default_sha256_policy() -> Result<(), Box<dyn std::error::Error>> {
    let (_, cert, creds) = load_idp_rsa();
    let req: AuthnRequest = AUTHN_REQUEST_TEMPLATE.parse()?;
    let signed = req.to_signed_xml(&creds)?;

    let verified = verify_and_extract_signed(&signed, &[cert], &SignaturePolicy::default())?;
    assert!(verified.root_was_signed());
    assert_eq!(verified.root_local_name(), "AuthnRequest");
    Ok(())
}

#[test]
fn signed_authn_legacy_1024_rsa_key_requires_policy_opt_down()
-> Result<(), Box<dyn std::error::Error>> {
    let (_, cert, creds) = load_small_rsa();
    let req: AuthnRequest = AUTHN_REQUEST_TEMPLATE.parse()?;

    assert!(matches!(
        req.to_signed_xml(&creds),
        Err(SignXmlError::Crypto(CryptoError::KeyTooSmall {
            bits: 1024,
            min_bits: 2048,
        }))
    ));

    let policy_1024 = SignaturePolicy::default().with_min_rsa_bits(1024);
    let signed = req.to_signed_xml_with_policy(&creds, &policy_1024)?;

    assert!(matches!(
        verify_and_extract_signed(
            &signed,
            std::slice::from_ref(&cert),
            &SignaturePolicy::default()
        ),
        Err(CryptoError::KeyTooSmall {
            bits: 1024,
            min_bits: 2048,
        })
    ));

    let verified = verify_and_extract_signed(&signed, &[cert], &policy_1024)?;
    assert!(verified.root_was_signed());
    Ok(())
}

#[test]
fn signed_authn_without_existing_signature_template() -> Result<(), Box<dyn std::error::Error>> {
    let mut req: AuthnRequest = AUTHN_REQUEST_TEMPLATE.parse()?;
    req.signature = None;

    for (_, cert, creds) in [load_idp_rsa(), load_ec()] {
        let signed = req.to_signed_xml(&creds)?;
        let verified = verify_and_extract_signed(&signed, &[cert], &SignaturePolicy::default())?;
        assert!(verified.root_was_signed());
        assert!(verified.xml().contains(&req.id));
    }
    Ok(())
}

#[test]
fn signed_authn_inline_sha1_template_requires_opt_in() -> Result<(), Box<dyn std::error::Error>> {
    let (_, cert, creds) = load_idp_rsa();
    let req: AuthnRequest = LEGACY_SHA1_AUTHN_TEMPLATE.parse()?;

    assert!(matches!(
        req.to_signed_xml(&creds),
        Err(SignXmlError::Crypto(
            CryptoError::DigestAlgorithmNotAllowed { .. }
        ))
    ));

    let sha1_policy = SignaturePolicy::default().allow_digest_algorithm(DigestAlgorithm::Sha1);
    let signed = req.to_signed_xml_with_policy(&creds, &sha1_policy)?;

    assert!(matches!(
        verify_and_extract_signed(
            &signed,
            std::slice::from_ref(&cert),
            &SignaturePolicy::default()
        ),
        Err(CryptoError::DigestAlgorithmNotAllowed { .. })
    ));

    let verified = verify_and_extract_signed(&signed, &[cert], &sha1_policy)?;
    assert!(verified.root_was_signed());

    let (_, small_cert, small_creds) = load_small_rsa();
    let small_policy = sha1_policy.with_min_rsa_bits(1024);
    let small_signed = req.to_signed_xml_with_policy(&small_creds, &small_policy)?;
    assert!(
        verify_and_extract_signed(&small_signed, &[small_cert], &small_policy)?.root_was_signed()
    );
    Ok(())
}

#[test]
fn redirect_and_signed_redirect_bindings() -> Result<(), Box<dyn std::error::Error>> {
    let req: AuthnRequest = AUTHN_REQUEST_TEMPLATE.parse()?;

    // Unsigned HTTP-Redirect strips any enveloped <ds:Signature> before DEFLATE+Base64.
    let unsigned_url = req.redirect("state/with spaces")?;
    let (_, query) = unsigned_url
        .split_once('?')
        .expect("redirect URL must have query string");
    let raw_saml_req = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("SAMLRequest="))
        .expect("missing SAMLRequest query parameter");
    assert!(query.contains("RelayState=state%2Fwith%20spaces"));
    let compressed = general_purpose::STANDARD.decode(percent_decode(raw_saml_req))?;
    let mut inflated = String::new();
    DeflateDecoder::new(&compressed[..]).read_to_string(&mut inflated)?;
    let parsed_redirect: AuthnRequest = inflated.parse()?;
    assert!(parsed_redirect.signature.is_none());
    assert_eq!(parsed_redirect.id, req.id);

    // Migrated 1024-bit RSA redirect signature tests (empty and non-empty RelayState).
    let (small_key, _, _) = load_small_rsa();
    let policy_1024 = SignaturePolicy::default().with_min_rsa_bits(1024);

    assert!(matches!(
        req.signed_redirect("", &small_key),
        Err(SpError::UrlSign(UrlVerifierError::KeyTooSmall {
            bits: 1024,
            min_bits: 2048,
        }))
    ));
    let signed_no_relay = sign_url_with(
        &req.redirect("")?,
        &small_key,
        SignatureAlgorithm::RsaSha256,
        &policy_1024,
    )?;
    assert!(!signed_no_relay.contains("RelayState="));
    let pem_verifier = UrlVerifier::new(PublicKey::from_rsa_pem(SMALL_RSA_PUB_PEM)?);
    assert!(matches!(
        pem_verifier.verify_request_url(&signed_no_relay),
        Err(UrlVerifierError::KeyTooSmall {
            bits: 1024,
            min_bits: 2048,
        })
    ));
    let verified_no_relay = pem_verifier
        .with_policy(policy_1024.clone())
        .verify_request_url(&signed_no_relay)?;
    assert_eq!(verified_no_relay.relay_state(), None);

    let signed_with_relay = sign_url_with(
        &req.redirect("some_relay_state_here")?,
        &small_key,
        SignatureAlgorithm::RsaSha256,
        &policy_1024,
    )?;
    let verified_with_relay = UrlVerifier::new(PublicKey::from_rsa_der(SMALL_RSA_PUB_DER)?)
        .with_policy(policy_1024.clone())
        .verify_request_url(&signed_with_relay)?;
    assert_eq!(
        verified_with_relay.relay_state(),
        Some("some_relay_state_here")
    );

    let idp_2_cert = Certificate::from_pem(IDP_2_CERT_PEM)?;
    let _ = UrlVerifier::from_certificate(&idp_2_cert)?
        .with_policy(policy_1024.clone())
        .verify_request_url(&signed_with_relay)?;

    let _ = UrlVerifier::new(small_key.public_key())
        .with_policy(policy_1024)
        .verify_request_url(&signed_with_relay)?;

    // 3072-bit RSA verifies under SignaturePolicy::default().
    let (rsa_key, _, _) = load_idp_rsa();
    let signed_strong = req.signed_redirect("relay", &rsa_key)?;
    let verified_strong =
        UrlVerifier::new(rsa_key.public_key()).verify_request_url(&signed_strong)?;
    assert_eq!(verified_strong.relay_state(), Some("relay"));

    // Missing or disallowed destination schemes are rejected.
    let mut missing_dest = req.clone();
    missing_dest.destination = None;
    assert!(matches!(
        missing_dest.redirect(""),
        Err(SpError::MissingDestination)
    ));
    assert!(matches!(
        missing_dest.signed_redirect("", &rsa_key),
        Err(SpError::MissingDestination)
    ));

    let mut bad_scheme = req;
    bad_scheme.destination = Some("javascript:alert(1)".to_owned());
    assert!(matches!(
        bad_scheme.redirect(""),
        Err(SpError::InvalidDestinationUrl(_))
    ));
    Ok(())
}

#[test]
fn post_and_signed_post_bindings() -> Result<(), Box<dyn std::error::Error>> {
    let mut req: AuthnRequest = AUTHN_REQUEST_TEMPLATE.parse()?;
    req.signature = None;

    let form_html = req.post("state&1<2>")?;
    assert!(form_html.contains(r#"action="http://idp.example.com/SSOService.php""#));
    assert!(form_html.contains("state&amp;1&lt;2&gt;"));
    let encoded_req =
        extract_hidden_input(&form_html, "SAMLRequest").expect("missing SAMLRequest input");
    let decoded_xml = String::from_utf8(general_purpose::STANDARD.decode(encoded_req)?)?;
    assert_eq!(decoded_xml.parse::<AuthnRequest>()?.id, req.id);

    for (relay, (_, cert, creds)) in [("relay-post", load_idp_rsa()), ("", load_ec())] {
        let signed_html = req.signed_post(relay, &creds)?;
        if relay.is_empty() {
            assert!(extract_hidden_input(&signed_html, "RelayState").is_none());
        } else {
            assert_eq!(
                extract_hidden_input(&signed_html, "RelayState"),
                Some(relay)
            );
        }
        let encoded =
            extract_hidden_input(&signed_html, "SAMLRequest").expect("missing SAMLRequest input");
        let xml = String::from_utf8(general_purpose::STANDARD.decode(encoded)?)?;
        let verified = verify_and_extract_signed(&xml, &[cert], &SignaturePolicy::default())?;
        assert!(verified.root_was_signed());
    }

    let (_, _, creds) = load_idp_rsa();
    req.destination = None;
    assert!(matches!(req.post(""), Err(SpError::MissingDestination)));
    assert!(matches!(
        req.signed_post("", &creds),
        Err(SpError::MissingDestination)
    ));
    Ok(())
}

#[test]
fn decrypt_response_encrypted_fixture() {
    let key = load_sp_rsa();
    let response: Response = RESPONSE_ENCRYPTED_XML.parse().unwrap();
    let ea = response.encrypted_assertion.unwrap();
    let xml = ea.decrypt_to_xml(&key, false).unwrap();
    let assertion: Assertion = xml.parse().unwrap();
    assert_eq!(assertion.id, "_bb0e31bd93b04d8da9c675bd58c22757");
    assert_eq!(assertion.issuer.value.as_deref(), Some("saml-mock"));
}

#[test]
fn decrypt_all_aes_gcm_and_cbc_modes() {
    let (key, _, _) = load_idp_rsa();
    for &alg in ContentEncryptionAlgorithm::ALL {
        let ea = build_encrypted_assertion(
            &key,
            KeyWrapSpec::OaepMgf1pDefaultSha1,
            alg,
            VALID_ASSERTION_PAYLOAD,
        );
        let xml = ea.decrypt_to_xml(&key, false).unwrap();
        assert_eq!(xml.as_bytes(), VALID_ASSERTION_PAYLOAD, "failed for {alg}");

        if alg.is_aead() {
            let mut tampered = ea;
            let cv = tampered
                .data
                .as_mut()
                .unwrap()
                .cipher_data
                .as_mut()
                .unwrap()
                .cipher_value
                .as_mut()
                .unwrap();
            let mut raw = general_purpose::STANDARD.decode(&cv.value).unwrap();
            *raw.last_mut().unwrap() ^= 0x01;
            cv.value = general_purpose::STANDARD.encode(&raw);
            assert!(matches!(
                tampered.decrypt_to_xml(&key, false),
                Err(CryptoError::DecryptionFailed)
            ));
        }
    }
}

#[test]
fn decrypt_rsa_oaep_mgf1p_and_oaep_1_1_variants() {
    // Use the 3072-bit RSA key because 1024-bit RSA cannot fit OAEP-SHA512 overhead.
    let (key, _, _) = load_idp_rsa();
    let specs = [
        KeyWrapSpec::OaepMgf1pDefaultSha1,
        KeyWrapSpec::OaepMgf1pSha1,
        KeyWrapSpec::OaepMgf1pSha256,
        KeyWrapSpec::OaepMgf1pSha512,
        KeyWrapSpec::Oaep11DefaultSha1,
        KeyWrapSpec::Oaep11Sha256Mgf256,
        KeyWrapSpec::Oaep11Sha384Mgf384,
        KeyWrapSpec::Oaep11Sha512Mgf512,
        KeyWrapSpec::Oaep11Sha256Mgf1,
        KeyWrapSpec::Oaep11Sha512Mgf256,
    ];
    for spec in specs {
        let ea = build_encrypted_assertion(
            &key,
            spec,
            ContentEncryptionAlgorithm::Aes256Gcm,
            VALID_ASSERTION_PAYLOAD,
        );
        assert_eq!(
            ea.decrypt_to_xml(&key, false).unwrap().as_bytes(),
            VALID_ASSERTION_PAYLOAD
        );
    }

    // `rsa-oaep-mgf1p` rejects any explicit `<xenc11:MGF>`; specifying MGF1-SHA256 must fail.
    let mut bad_mgf = build_encrypted_assertion(
        &key,
        KeyWrapSpec::OaepMgf1pSha256,
        ContentEncryptionAlgorithm::Aes256Gcm,
        VALID_ASSERTION_PAYLOAD,
    );
    bad_mgf
        .data
        .as_mut()
        .unwrap()
        .key_info
        .as_mut()
        .unwrap()
        .encrypted_key[0]
        .encryption_method
        .as_mut()
        .unwrap()
        .mgf = Some(Mgf {
        algorithm: MgfAlgorithm::Mgf1Sha256.uri().to_owned(),
    });
    assert!(matches!(
        bad_mgf.decrypt_to_xml(&key, false),
        Err(CryptoError::DecryptionFailed)
    ));
}

#[cfg(feature = "sha1")]
#[test]
fn decrypt_rsa_oaep_mgf1p_rejects_explicit_mgf1sha1() {
    let (key, _, _) = load_idp_rsa();
    let mut ea = build_encrypted_assertion(
        &key,
        KeyWrapSpec::OaepMgf1pSha256,
        ContentEncryptionAlgorithm::Aes256Gcm,
        VALID_ASSERTION_PAYLOAD,
    );
    ea.data
        .as_mut()
        .unwrap()
        .key_info
        .as_mut()
        .unwrap()
        .encrypted_key[0]
        .encryption_method
        .as_mut()
        .unwrap()
        .mgf = Some(Mgf {
        algorithm: MgfAlgorithm::Mgf1Sha1.uri().to_owned(),
    });
    assert!(matches!(
        ea.decrypt_to_xml(&key, false),
        Err(CryptoError::DecryptionFailed)
    ));
}

#[test]
fn decrypt_rejects_malformed_utf8_reversed_brackets_and_invalid_structure() {
    let key = load_sp_rsa();

    for bad_payload in [b"<saml:Assertion>\xff\xfe".as_slice(), b"><".as_slice()] {
        let ea = build_encrypted_assertion(
            &key,
            KeyWrapSpec::OaepMgf1pDefaultSha1,
            ContentEncryptionAlgorithm::Aes128Cbc,
            bad_payload,
        );
        assert!(matches!(
            ea.decrypt_to_xml(&key, false),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    let missing_data = EncryptedAssertion {
        data: None,
        encrypted_key: Vec::new(),
    };
    assert!(matches!(
        missing_data.decrypt_to_xml(&key, false),
        Err(CryptoError::DecryptionFailed)
    ));

    let non_element = EncryptedAssertion {
        data: Some(EncryptedData {
            id: None,
            ty: Some("http://www.w3.org/2001/04/xmlenc#Content".to_owned()),
            encryption_method: None,
            key_info: None,
            cipher_data: None,
        }),
        encrypted_key: Vec::new(),
    };
    assert!(matches!(
        non_element.decrypt_to_xml(&key, false),
        Err(CryptoError::DecryptionFailed)
    ));
}

#[test]
fn decrypt_checks_value_method_before_rsa_unwrap() {
    let key = load_sp_rsa();
    let ea = EncryptedAssertion {
        data: Some(EncryptedData {
            id: None,
            ty: Some(XMLENC_ELEMENT_TYPE.to_owned()),
            encryption_method: Some(EncryptionMethod {
                algorithm: Some("urn:probe".to_owned()),
                digest_method: None,
                oaep_params: None,
                mgf: None,
            }),
            key_info: Some(EncryptedKeyInfo {
                id: None,
                encrypted_key: vec![EncryptedKey {
                    id: None,
                    recipient: None,
                    encryption_method: Some(EncryptionMethod {
                        algorithm: Some(XMLENC_RSA_OAEP_MGF1P.to_owned()),
                        digest_method: None,
                        oaep_params: None,
                        mgf: None,
                    }),
                    key_info: None,
                    cipher_data: Some(CipherData {
                        cipher_value: Some(CipherValue {
                            value: "AAAA".to_owned(),
                        }),
                    }),
                }],
                retrieval_methods: Vec::new(),
            }),
            cipher_data: Some(CipherData {
                cipher_value: Some(CipherValue {
                    value: "AAAA".to_owned(),
                }),
            }),
        }),
        encrypted_key: Vec::new(),
    };
    assert_eq!(ea.value_encryption_method(), Some("urn:probe"));
    assert!(matches!(
        ea.decrypt_to_xml(&key, false),
        Err(CryptoError::EncryptedAssertionValueMethodUnsupported { ref method })
            if method == "urn:probe"
    ));
}

#[test]
fn decrypt_enforces_max_encrypted_keys_cap() {
    assert_eq!(MAX_ENCRYPTED_KEYS, 8);
    let key = load_sp_rsa();
    let mut ea = build_encrypted_assertion(
        &key,
        KeyWrapSpec::OaepMgf1pDefaultSha1,
        ContentEncryptionAlgorithm::Aes128Cbc,
        VALID_ASSERTION_PAYLOAD,
    );
    let valid_key = ea
        .data
        .as_mut()
        .unwrap()
        .key_info
        .as_mut()
        .unwrap()
        .encrypted_key
        .pop()
        .unwrap();
    let mut bogus_key = valid_key.clone();
    bogus_key
        .cipher_data
        .as_mut()
        .unwrap()
        .cipher_value
        .as_mut()
        .unwrap()
        .value = "AAAA".to_owned();

    // 1 nested bogus + 6 sibling bogus + 1 valid = 8 (allowed).
    ea.data
        .as_mut()
        .unwrap()
        .key_info
        .as_mut()
        .unwrap()
        .encrypted_key = vec![bogus_key.clone()];
    ea.encrypted_key = vec![bogus_key.clone(); MAX_ENCRYPTED_KEYS - 2];
    ea.encrypted_key.push(valid_key);
    assert_eq!(
        ea.decrypt_to_xml(&key, false).unwrap().as_bytes(),
        VALID_ASSERTION_PAYLOAD
    );

    // Adding one more exceeds MAX_ENCRYPTED_KEYS = 8 (rejected).
    ea.encrypted_key.insert(0, bogus_key);
    assert!(matches!(
        ea.decrypt_to_xml(&key, false),
        Err(CryptoError::DecryptionFailed)
    ));
}

#[test]
fn decrypt_handles_empty_whitespace_and_non_empty_oaep_params() {
    let key = load_sp_rsa();
    let mut ea = build_encrypted_assertion(
        &key,
        KeyWrapSpec::OaepMgf1pDefaultSha1,
        ContentEncryptionAlgorithm::Aes128Cbc,
        VALID_ASSERTION_PAYLOAD,
    );

    for blank in ["", "  \t\n "] {
        ea.data
            .as_mut()
            .unwrap()
            .key_info
            .as_mut()
            .unwrap()
            .encrypted_key[0]
            .encryption_method
            .as_mut()
            .unwrap()
            .oaep_params = Some(blank.to_owned());
        assert_eq!(
            ea.decrypt_to_xml(&key, false).unwrap().as_bytes(),
            VALID_ASSERTION_PAYLOAD
        );
    }

    let xml = ea.to_xml().unwrap().replace(
        "<xenc:OAEPparams>  \t\n </xenc:OAEPparams>",
        "<xenc:OAEPparams/>",
    );
    assert!(xml.contains("<xenc:OAEPparams/>"));
    let wrapped = format!(
        r#"<saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="id1" Version="2.0" IssueInstant="2025-01-01T00:00:00Z">{xml}</saml2p:Response>"#
    );
    let reparsed = wrapped
        .parse::<Response>()
        .unwrap()
        .encrypted_assertion
        .unwrap();
    assert_eq!(
        reparsed.decrypt_to_xml(&key, false).unwrap().as_bytes(),
        VALID_ASSERTION_PAYLOAD
    );

    // Non-empty base64 and non-XML-1.0 Unicode whitespace (e.g. NBSP) must be rejected.
    for non_empty in ["AA==", "\u{00A0}"] {
        ea.data
            .as_mut()
            .unwrap()
            .key_info
            .as_mut()
            .unwrap()
            .encrypted_key[0]
            .encryption_method
            .as_mut()
            .unwrap()
            .oaep_params = Some(non_empty.to_owned());
        assert!(matches!(
            ea.decrypt_to_xml(&key, false),
            Err(CryptoError::DecryptionFailed)
        ));
    }
}

#[test]
fn decrypt_rejects_rsa_1_5_by_default() {
    let key = load_sp_rsa();
    let ea = build_encrypted_assertion(
        &key,
        KeyWrapSpec::Pkcs1v15,
        ContentEncryptionAlgorithm::Aes128Cbc,
        VALID_ASSERTION_PAYLOAD,
    );
    assert!(matches!(
        ea.decrypt_to_xml(&key, false),
        Err(CryptoError::EncryptedAssertionKeyMethodUnsupported { .. })
    ));

    #[cfg(not(feature = "rsa-1-5"))]
    assert!(matches!(
        ea.decrypt_to_xml(&key, true),
        Err(CryptoError::EncryptedAssertionKeyMethodUnsupported { .. })
    ));
}

#[cfg(feature = "rsa-1-5")]
#[test]
fn decrypt_rsa_1_5_opt_in_and_multi_key_implicit_rejection() {
    let recipient_key = load_sp_rsa();
    let (wrong_key, _, _) = load_small_rsa();
    // Both keys are 1024-bit RSA so the wrong-recipient ciphertext matches the modulus size
    // and triggers `rsa 0.10.0` PKCS#1 v1.5 implicit rejection (`Ok(synthetic_bytes)`).
    assert_eq!(recipient_key.rsa_bits(), Some(1024));
    assert_eq!(wrong_key.rsa_bits(), Some(1024));
    assert_ne!(recipient_key.public_key(), wrong_key.public_key());

    let mut single = build_encrypted_assertion(
        &recipient_key,
        KeyWrapSpec::Pkcs1v15,
        ContentEncryptionAlgorithm::Aes128Cbc,
        VALID_ASSERTION_PAYLOAD,
    );
    assert_eq!(
        single
            .decrypt_to_xml(&recipient_key, true)
            .unwrap()
            .as_bytes(),
        VALID_ASSERTION_PAYLOAD
    );

    // Even empty or whitespace-only `<xenc:OAEPparams>` is rejected on `rsa-1_5`.
    for oaep in ["", "  \t\n ", "AA=="] {
        single
            .data
            .as_mut()
            .unwrap()
            .key_info
            .as_mut()
            .unwrap()
            .encrypted_key[0]
            .encryption_method
            .as_mut()
            .unwrap()
            .oaep_params = Some(oaep.to_owned());
        assert!(matches!(
            single.decrypt_to_xml(&recipient_key, true),
            Err(CryptoError::DecryptionFailed)
        ));
    }

    let recipient_pub = rsa_pub_from_private(&recipient_key);
    let wrong_pub = rsa_pub_from_private(&wrong_key);
    let cek = [0x42u8; 16];

    for (content_alg, second_spec) in [
        (ContentEncryptionAlgorithm::Aes128Gcm, KeyWrapSpec::Pkcs1v15),
        (
            ContentEncryptionAlgorithm::Aes128Gcm,
            KeyWrapSpec::OaepMgf1pDefaultSha1,
        ),
        (ContentEncryptionAlgorithm::Aes128Cbc, KeyWrapSpec::Pkcs1v15),
        (
            ContentEncryptionAlgorithm::Aes128Cbc,
            KeyWrapSpec::OaepMgf1pDefaultSha1,
        ),
    ] {
        let wrong_candidate = build_encrypted_key(&wrong_pub, KeyWrapSpec::Pkcs1v15, &cek);
        let valid_candidate = build_encrypted_key(&recipient_pub, second_spec, &cek);
        let combined = encrypt_content(content_alg, &cek, VALID_ASSERTION_PAYLOAD);

        let ea = EncryptedAssertion {
            data: Some(EncryptedData {
                id: None,
                ty: Some(XMLENC_ELEMENT_TYPE.to_owned()),
                encryption_method: Some(EncryptionMethod {
                    algorithm: Some(content_alg.uri().to_owned()),
                    digest_method: None,
                    oaep_params: None,
                    mgf: None,
                }),
                key_info: Some(EncryptedKeyInfo {
                    id: None,
                    encrypted_key: vec![wrong_candidate],
                    retrieval_methods: Vec::new(),
                }),
                cipher_data: Some(CipherData {
                    cipher_value: Some(CipherValue {
                        value: general_purpose::STANDARD.encode(&combined),
                    }),
                }),
            }),
            encrypted_key: vec![valid_candidate],
        };

        assert_eq!(
            ea.decrypt_to_xml(&recipient_key, true).unwrap().as_bytes(),
            VALID_ASSERTION_PAYLOAD,
            "paired key+value decryption must continue past implicit rejection for {content_alg}"
        );
    }
}

#[test]
fn decrypt_multiple_encrypted_keys_in_key_info() {
    let (recipient_key, _, _) = load_idp_rsa();
    let (wrong_key, _, _) = load_small_rsa();
    let cek = [0x42u8; 16];
    let wrong_ek = build_encrypted_key(
        &rsa_pub_from_private(&wrong_key),
        KeyWrapSpec::Oaep11Sha256Mgf256,
        &cek,
    );
    let valid_ek = build_encrypted_key(
        &rsa_pub_from_private(&recipient_key),
        KeyWrapSpec::Oaep11Sha256Mgf256,
        &cek,
    );
    let combined = encrypt_content(
        ContentEncryptionAlgorithm::Aes128Gcm,
        &cek,
        VALID_ASSERTION_PAYLOAD,
    );

    let ea = EncryptedAssertion {
        data: Some(EncryptedData {
            id: None,
            ty: Some(XMLENC_ELEMENT_TYPE.to_owned()),
            encryption_method: Some(EncryptionMethod {
                algorithm: Some(ContentEncryptionAlgorithm::Aes128Gcm.uri().to_owned()),
                digest_method: None,
                oaep_params: None,
                mgf: None,
            }),
            key_info: Some(EncryptedKeyInfo {
                id: None,
                encrypted_key: vec![wrong_ek.clone(), valid_ek.clone()],
                retrieval_methods: Vec::new(),
            }),
            cipher_data: Some(CipherData {
                cipher_value: Some(CipherValue {
                    value: general_purpose::STANDARD.encode(&combined),
                }),
            }),
        }),
        encrypted_key: Vec::new(),
    };
    assert_eq!(
        ea.decrypt_to_xml(&recipient_key, false).unwrap().as_bytes(),
        VALID_ASSERTION_PAYLOAD
    );

    // Round-trip through XML and verify both nested EncryptedKeys survive.
    let wrapped = format!(
        r#"<saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="r-mk" Version="2.0" IssueInstant="2025-01-01T00:00:00Z">{}</saml2p:Response>"#,
        ea.to_xml().unwrap()
    );
    let reparsed = wrapped
        .parse::<Response>()
        .unwrap()
        .encrypted_assertion
        .unwrap();
    assert_eq!(
        reparsed
            .data
            .as_ref()
            .unwrap()
            .key_info
            .as_ref()
            .unwrap()
            .encrypted_key
            .len(),
        2
    );
    assert_eq!(
        reparsed
            .decrypt_to_xml(&recipient_key, false)
            .unwrap()
            .as_bytes(),
        VALID_ASSERTION_PAYLOAD
    );

    // MAX_ENCRYPTED_KEYS also bounds multiple EncryptedKeys nested inside <ds:KeyInfo>.
    let mut at_cap = ea;
    let nested = &mut at_cap
        .data
        .as_mut()
        .unwrap()
        .key_info
        .as_mut()
        .unwrap()
        .encrypted_key;
    *nested = vec![wrong_ek.clone(); MAX_ENCRYPTED_KEYS - 1];
    nested.push(valid_ek);
    assert_eq!(
        at_cap
            .decrypt_to_xml(&recipient_key, false)
            .unwrap()
            .as_bytes(),
        VALID_ASSERTION_PAYLOAD
    );
    at_cap
        .data
        .as_mut()
        .unwrap()
        .key_info
        .as_mut()
        .unwrap()
        .encrypted_key
        .insert(0, wrong_ek);
    assert!(matches!(
        at_cap.decrypt_to_xml(&recipient_key, false),
        Err(CryptoError::DecryptionFailed)
    ));
}

#[test]
fn decrypt_constant_candidate_count_via_case3_response() {
    let (dec_key, _, _) = load_idp_rsa();
    let (idp_key, idp_cert, _) = load_ec();
    let now: Timestamp = "2025-01-01T00:00:00Z".parse().unwrap();

    let sig_tmpl = Signature::template(
        "_a-cc",
        idp_cert.as_der(),
        SignatureAlgorithm::EcdsaSha256,
        DigestAlgorithm::Sha256,
    )
    .to_xml()
    .unwrap();
    let assertion_tmpl = format!(
        r#"<saml2:Assertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a-cc" Version="2.0" IssueInstant="2025-01-01T00:00:00Z"><saml2:Issuer>https://idp.example.com</saml2:Issuer>{sig_tmpl}<saml2:Subject><saml2:NameID>alice@example.com</saml2:NameID><saml2:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml2:SubjectConfirmationData NotOnOrAfter="2025-01-01T00:10:00Z" Recipient="https://sp.example.com/acs"/></saml2:SubjectConfirmation></saml2:Subject><saml2:Conditions NotBefore="2024-12-31T23:55:00Z" NotOnOrAfter="2025-01-01T00:10:00Z"><saml2:AudienceRestriction><saml2:Audience>https://sp.example.com</saml2:Audience></saml2:AudienceRestriction></saml2:Conditions><saml2:AuthnStatement AuthnInstant="2025-01-01T00:00:00Z"/></saml2:Assertion>"#
    );
    let signed_assertion =
        sign_xml(&assertion_tmpl, &idp_key, &SignaturePolicy::default()).unwrap();

    let cek = [0x55u8; 32];
    let combined = encrypt_content(
        ContentEncryptionAlgorithm::Aes256Gcm,
        &cek,
        signed_assertion.as_bytes(),
    );
    let dec_pub = rsa_pub_from_private(&dec_key);
    let valid_1 = build_encrypted_key(&dec_pub, KeyWrapSpec::Oaep11Sha256Mgf256, &cek);
    let valid_2 = build_encrypted_key(&dec_pub, KeyWrapSpec::Oaep11Sha384Mgf384, &cek);
    let mut unsupported = valid_1.clone();
    unsupported.encryption_method.as_mut().unwrap().algorithm =
        Some("urn:example:unsupported-kt".to_owned());

    let idp_md: EntityDescriptor = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com"><md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor></md:IDPSSODescriptor></md:EntityDescriptor>"#,
        idp_cert.to_base64()
    )
    .parse()
    .unwrap();
    let sp = ServiceProvider::builder("https://sp.example.com", "https://sp.example.com/acs")
        .decryption(DecryptionConfig::new(dec_key.clone()).unwrap())
        .build_with_idp(idp_md)
        .unwrap();

    for (label, nested, sibling) in [
        ("two valid keys", vec![valid_1.clone()], vec![valid_2]),
        (
            "valid then unsupported",
            vec![valid_1.clone()],
            vec![unsupported.clone()],
        ),
        ("unsupported then valid", vec![unsupported], vec![valid_1]),
    ] {
        let ea = EncryptedAssertion {
            data: Some(EncryptedData {
                id: None,
                ty: Some(XMLENC_ELEMENT_TYPE.to_owned()),
                encryption_method: Some(EncryptionMethod {
                    algorithm: Some(ContentEncryptionAlgorithm::Aes256Gcm.uri().to_owned()),
                    digest_method: None,
                    oaep_params: None,
                    mgf: None,
                }),
                key_info: Some(EncryptedKeyInfo {
                    id: None,
                    encrypted_key: nested,
                    retrieval_methods: Vec::new(),
                }),
                cipher_data: Some(CipherData {
                    cipher_value: Some(CipherValue {
                        value: general_purpose::STANDARD.encode(&combined),
                    }),
                }),
            }),
            encrypted_key: sibling,
        };
        assert_eq!(
            ea.decrypt_to_xml(&dec_key, false).unwrap().as_bytes(),
            signed_assertion.as_bytes(),
            "direct decrypt failed for {label}"
        );

        let resp_xml = format!(
            r#"<saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r-cc" Version="2.0" IssueInstant="2025-01-01T00:00:00Z" Destination="https://sp.example.com/acs"><saml2:Issuer>https://idp.example.com</saml2:Issuer><saml2p:Status><saml2p:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></saml2p:Status>{}</saml2p:Response>"#,
            ea.to_xml().unwrap()
        );
        let verified = sp
            .parse_xml_response_at(&resp_xml, ExpectedRequest::IdpInitiated, now)
            .unwrap_or_else(|err| panic!("Case 3 failed for {label}: {err}"));
        assert_eq!(verified.assertion_id(), "_a-cc");
        assert!(verified.was_encrypted());
        assert!(!verified.response_was_signed());
    }
}

#[test]
fn decrypt_encrypted_assertion_with_multiple_retrieval_methods() {
    let (recipient_key, _, _) = load_idp_rsa();
    let cek = [0x42u8; 16];
    let valid_ek = build_encrypted_key(
        &rsa_pub_from_private(&recipient_key),
        KeyWrapSpec::Oaep11Sha256Mgf256,
        &cek,
    );
    let combined = encrypt_content(
        ContentEncryptionAlgorithm::Aes128Gcm,
        &cek,
        VALID_ASSERTION_PAYLOAD,
    );
    let ea = EncryptedAssertion {
        data: Some(EncryptedData {
            id: None,
            ty: Some(XMLENC_ELEMENT_TYPE.to_owned()),
            encryption_method: Some(EncryptionMethod {
                algorithm: Some(ContentEncryptionAlgorithm::Aes128Gcm.uri().to_owned()),
                digest_method: None,
                oaep_params: None,
                mgf: None,
            }),
            key_info: Some(EncryptedKeyInfo {
                id: None,
                encrypted_key: Vec::new(),
                retrieval_methods: vec![
                    RetrievalMethod {
                        uri: "#ek-1".to_owned(),
                    },
                    RetrievalMethod {
                        uri: "#ek-2".to_owned(),
                    },
                ],
            }),
            cipher_data: Some(CipherData {
                cipher_value: Some(CipherValue {
                    value: general_purpose::STANDARD.encode(&combined),
                }),
            }),
        }),
        encrypted_key: vec![valid_ek],
    };

    let wrapped = format!(
        r#"<saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="r-rm" Version="2.0" IssueInstant="2025-01-01T00:00:00Z">{}</saml2p:Response>"#,
        ea.to_xml().unwrap()
    );
    let reparsed = wrapped
        .parse::<Response>()
        .unwrap()
        .encrypted_assertion
        .unwrap();
    let uris: Vec<&str> = reparsed
        .data
        .as_ref()
        .unwrap()
        .key_info
        .as_ref()
        .unwrap()
        .retrieval_methods
        .iter()
        .map(|rm| rm.uri.as_str())
        .collect();
    assert_eq!(uris, vec!["#ek-1", "#ek-2"]);
    assert_eq!(
        reparsed
            .decrypt_to_xml(&recipient_key, false)
            .unwrap()
            .as_bytes(),
        VALID_ASSERTION_PAYLOAD
    );
}
