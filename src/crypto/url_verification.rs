use crate::crypto::{AllowedSignatureAlgorithm, CertificateDer};
use crate::signature::SignatureAlgorithm;
use base64::{engine::general_purpose, Engine as _};
use openssl::bn::BigNum;
use openssl::ecdsa::EcdsaSig;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private, Public};
use std::str::FromStr;
use thiserror::Error;
use url::Url;

const P256_COORD_LEN: usize = 32;
const P384_COORD_LEN: usize = 48;
const P521_COORD_LEN: usize = 66;
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

#[non_exhaustive]
#[derive(Debug, Error)]
pub enum UrlVerifierError {
    #[error("The key type is not supported for URL signing")]
    UnsupportedKey,
    #[error("No SAMLRequest or SAMLResponse query parameter to sign")]
    NoQueryToSign,
    #[error("Missing required query parameter: {0}")]
    MissingParameter(&'static str),
    #[error("Duplicate query parameter: {0}")]
    DuplicateParameter(&'static str),
    #[error("Invalid or unsupported signature algorithm: {0}")]
    InvalidSignatureAlgorithm(String),
    #[error("Public key type does not match signature algorithm")]
    KeyAlgorithmMismatch,
    #[error("Invalid base64 in signature: {0}")]
    InvalidBase64(#[from] base64::DecodeError),
    #[error("Invalid URL: {0}")]
    InvalidUrl(String),
    #[error("OpenSSL error: {0}")]
    OpenSsl(#[from] ErrorStack),
}

pub struct UrlVerifier {
    public_key: PKey<Public>,
}

impl UrlVerifier {
    pub fn from_rsa_pem(public_key_pem: &[u8]) -> Result<Self, UrlVerifierError> {
        let public = openssl::rsa::Rsa::public_key_from_pem(public_key_pem)?;
        let public_key = PKey::from_rsa(public)?;
        Ok(Self { public_key })
    }

    pub fn from_rsa_der(public_key_der: &[u8]) -> Result<Self, UrlVerifierError> {
        let public = openssl::rsa::Rsa::public_key_from_der(public_key_der)?;
        let public_key = PKey::from_rsa(public)?;
        Ok(Self { public_key })
    }

    pub fn from_ec_pem(public_key_pem: &[u8]) -> Result<Self, UrlVerifierError> {
        let public = openssl::ec::EcKey::public_key_from_pem(public_key_pem)?;
        let public_key = PKey::from_ec_key(public)?;
        Ok(Self { public_key })
    }

    pub fn from_ec_der(public_key_der: &[u8]) -> Result<Self, UrlVerifierError> {
        let public = openssl::ec::EcKey::public_key_from_der(public_key_der)?;
        let public_key = PKey::from_ec_key(public)?;
        Ok(Self { public_key })
    }

    pub fn from_x509_cert_pem(public_cert_pem: &str) -> Result<Self, UrlVerifierError> {
        let x509 = openssl::x509::X509::from_pem(public_cert_pem.as_bytes())?;
        let public_key = x509.public_key()?;
        Ok(Self { public_key })
    }

    pub fn from_x509(public_cert: &CertificateDer) -> Result<Self, UrlVerifierError> {
        let public_cert = openssl::x509::X509::from_der(public_cert.der_data())?;
        let public_key = public_cert.public_key()?;
        Ok(Self { public_key })
    }

    /// Verifies an HTTP-Redirect signed `SAMLRequest` URL per SAML Bindings 2.0 §3.4.4.1.
    pub fn verify_signed_request_url(
        &self,
        signed_request_url: &Url,
    ) -> Result<bool, UrlVerifierError> {
        self.verify_signed_url(signed_request_url, "SAMLRequest")
    }

    /// Verifies an HTTP-Redirect signed `SAMLResponse` URL per SAML Bindings 2.0 §3.4.4.1.
    pub fn verify_signed_response_url(
        &self,
        signed_response_url: &Url,
    ) -> Result<bool, UrlVerifierError> {
        self.verify_signed_url(signed_response_url, "SAMLResponse")
    }

    /// Verifies a percent-encoded request URI reference (for example `/saml?SAMLRequest=...`).
    pub fn verify_percent_encoded_request_uri_string(
        &self,
        percent_encoded_uri_string: &str,
    ) -> Result<bool, UrlVerifierError> {
        let raw_query = extract_raw_query_from_uri(percent_encoded_uri_string)?
            .ok_or(UrlVerifierError::MissingParameter("SAMLRequest"))?;
        self.verify_signed_query(raw_query, "SAMLRequest")
    }

    /// Verifies a percent-encoded response URI reference (for example `/saml?SAMLResponse=...`).
    pub fn verify_percent_encoded_response_uri_string(
        &self,
        percent_encoded_uri_string: &str,
    ) -> Result<bool, UrlVerifierError> {
        let raw_query = extract_raw_query_from_uri(percent_encoded_uri_string)?
            .ok_or(UrlVerifierError::MissingParameter("SAMLResponse"))?;
        self.verify_signed_query(raw_query, "SAMLResponse")
    }

    fn verify_signed_url(
        &self,
        signed_url: &Url,
        payload_key: &'static str,
    ) -> Result<bool, UrlVerifierError> {
        let raw_query = signed_url
            .query()
            .ok_or(UrlVerifierError::MissingParameter(payload_key))?;
        self.verify_signed_query(raw_query, payload_key)
    }

    fn verify_signed_query(
        &self,
        raw_query: &str,
        payload_key: &'static str,
    ) -> Result<bool, UrlVerifierError> {
        reject_ascii_tab_or_newline(raw_query)?;
        let params = extract_raw_saml_params(raw_query)?;

        if params.saml_request.is_some() && params.saml_response.is_some() {
            return Err(UrlVerifierError::InvalidUrl(
                "URL must not contain both SAMLRequest and SAMLResponse".to_string(),
            ));
        }

        let raw_payload = match payload_key {
            "SAMLRequest" => params.saml_request,
            "SAMLResponse" => params.saml_response,
            _ => unreachable!("unsupported payload key"),
        }
        .ok_or(UrlVerifierError::MissingParameter(payload_key))?;
        let raw_sig_alg = params
            .sig_alg
            .ok_or(UrlVerifierError::MissingParameter("SigAlg"))?;
        let raw_signature = params
            .signature
            .ok_or(UrlVerifierError::MissingParameter("Signature"))?;

        // Reconstruct the exact signed query string in canonical §3.4.4.1 order using
        // raw percent-encoded values (without decoding and re-encoding).
        let signed_string =
            build_canonical_signed_query(payload_key, raw_payload, params.relay_state, raw_sig_alg);

        let decoded_sig_alg = percent_decode_form_value(raw_sig_alg);
        let sig_alg =
            SignatureAlgorithm::from_str(&decoded_sig_alg).unwrap_or_else(|never| match never {});

        let decoded_sig_b64 = percent_decode_form_value(raw_signature);
        let signature = general_purpose::STANDARD.decode(&decoded_sig_b64)?;

        self.verify_signature(
            signed_string.as_bytes(),
            sig_alg,
            &decoded_sig_alg,
            &signature,
        )
    }

    fn require_rsa(&self) -> Result<(), UrlVerifierError> {
        if self.public_key.id() != Id::RSA {
            return Err(UrlVerifierError::KeyAlgorithmMismatch);
        }
        Ok(())
    }

    fn require_ec_curve(&self, expected_curve: Nid) -> Result<(), UrlVerifierError> {
        if self.public_key.id() != Id::EC {
            return Err(UrlVerifierError::KeyAlgorithmMismatch);
        }
        let ec_key = self
            .public_key
            .ec_key()
            .map_err(|_| UrlVerifierError::KeyAlgorithmMismatch)?;
        if ec_key.group().curve_name() != Some(expected_curve) {
            return Err(UrlVerifierError::KeyAlgorithmMismatch);
        }
        Ok(())
    }

    fn verify_signature(
        &self,
        data: &[u8],
        sig_alg: SignatureAlgorithm,
        sig_alg_str: &str,
        signature: &[u8],
    ) -> Result<bool, UrlVerifierError> {
        let (digest, ecdsa_coord_len) = match sig_alg {
            SignatureAlgorithm::RsaSha256 => {
                self.require_rsa()?;
                (MessageDigest::sha256(), None)
            }
            SignatureAlgorithm::RsaSha384 => {
                self.require_rsa()?;
                (MessageDigest::sha384(), None)
            }
            SignatureAlgorithm::RsaSha512 => {
                self.require_rsa()?;
                (MessageDigest::sha512(), None)
            }
            SignatureAlgorithm::EcdsaSha256 => {
                self.require_ec_curve(Nid::X9_62_PRIME256V1)?;
                (MessageDigest::sha256(), Some(P256_COORD_LEN))
            }
            SignatureAlgorithm::EcdsaSha384 => {
                self.require_ec_curve(Nid::SECP384R1)?;
                (MessageDigest::sha384(), Some(P384_COORD_LEN))
            }
            SignatureAlgorithm::EcdsaSha512 => {
                self.require_ec_curve(Nid::SECP521R1)?;
                (MessageDigest::sha512(), Some(P521_COORD_LEN))
            }
            _ => {
                return Err(UrlVerifierError::InvalidSignatureAlgorithm(
                    sig_alg_str.to_string(),
                ));
            }
        };

        let mut verifier = openssl::sign::Verifier::new(digest, &self.public_key)?;
        verifier.update(data)?;

        if let Some(coord_len) = ecdsa_coord_len {
            // XMLDSig 1.1 §6.4.2 / RFC 4051 §2.3.6: fixed-width IEEE P1363 `r || s`.
            if signature.len() != coord_len * 2 {
                return Ok(false);
            }
            let r = BigNum::from_slice(&signature[..coord_len])?;
            let s = BigNum::from_slice(&signature[coord_len..])?;
            let der = EcdsaSig::from_private_components(r, s)?.to_der()?;
            Ok(verifier.verify(&der)?)
        } else {
            Ok(verifier.verify(signature)?)
        }
    }
}

/// Signs an HTTP-Redirect SAML URL per SAML Bindings 2.0 §3.4.4.1 without altering
/// unrelated query parameters.
pub fn sign_url(
    mut unsigned_url: Url,
    private_key: &PKey<Private>,
) -> Result<Url, UrlVerifierError> {
    let (sig_alg_uri, digest, ecdsa_coord_len) = if private_key.id() == Id::EC {
        let ec_key = private_key
            .ec_key()
            .map_err(|_| UrlVerifierError::UnsupportedKey)?;
        match ec_key.group().curve_name() {
            Some(Nid::X9_62_PRIME256V1) => (
                AllowedSignatureAlgorithm::EcdsaSha256.uri(),
                MessageDigest::sha256(),
                Some(P256_COORD_LEN),
            ),
            Some(Nid::SECP384R1) => (
                AllowedSignatureAlgorithm::EcdsaSha384.uri(),
                MessageDigest::sha384(),
                Some(P384_COORD_LEN),
            ),
            Some(Nid::SECP521R1) => (
                AllowedSignatureAlgorithm::EcdsaSha512.uri(),
                MessageDigest::sha512(),
                Some(P521_COORD_LEN),
            ),
            _ => return Err(UrlVerifierError::UnsupportedKey),
        }
    } else if private_key.id() == Id::RSA {
        (
            AllowedSignatureAlgorithm::RsaSha256.uri(),
            MessageDigest::sha256(),
            None,
        )
    } else {
        return Err(UrlVerifierError::UnsupportedKey);
    };

    let raw_query = unsigned_url
        .query()
        .ok_or(UrlVerifierError::NoQueryToSign)?;
    let params = extract_raw_saml_params(raw_query)?;

    if params.sig_alg.is_some() {
        return Err(UrlVerifierError::DuplicateParameter("SigAlg"));
    }
    if params.signature.is_some() {
        return Err(UrlVerifierError::DuplicateParameter("Signature"));
    }

    let (payload_key, raw_payload) = match (params.saml_request, params.saml_response) {
        (Some(req), None) => ("SAMLRequest", req),
        (None, Some(resp)) => ("SAMLResponse", resp),
        (Some(_), Some(_)) => {
            return Err(UrlVerifierError::InvalidUrl(
                "URL must not contain both SAMLRequest and SAMLResponse".to_string(),
            ));
        }
        (None, None) => return Err(UrlVerifierError::NoQueryToSign),
    };

    let encoded_sig_alg = rfc3986_percent_encode(sig_alg_uri);
    let string_to_sign = build_canonical_signed_query(
        payload_key,
        raw_payload,
        params.relay_state,
        &encoded_sig_alg,
    );

    let mut signer = openssl::sign::Signer::new(digest, private_key)?;
    signer.update(string_to_sign.as_bytes())?;
    let mut signature = signer.sign_to_vec()?;
    if let Some(coord_len) = ecdsa_coord_len {
        signature = ecdsa_der_to_p1363(&signature, coord_len)?;
    }

    let encoded_signature = rfc3986_percent_encode(&general_purpose::STANDARD.encode(&signature));
    let separator = if raw_query.ends_with('&') { "" } else { "&" };
    let new_query =
        format!("{raw_query}{separator}SigAlg={encoded_sig_alg}&Signature={encoded_signature}");
    unsigned_url.set_query(Some(&new_query));

    Ok(unsigned_url)
}

#[derive(Default)]
struct RawSamlParams<'a> {
    saml_request: Option<&'a str>,
    saml_response: Option<&'a str>,
    relay_state: Option<&'a str>,
    sig_alg: Option<&'a str>,
    signature: Option<&'a str>,
}

fn set_unique_param<'a>(
    slot: &mut Option<&'a str>,
    value: &'a str,
    name: &'static str,
) -> Result<(), UrlVerifierError> {
    if slot.replace(value).is_some() {
        return Err(UrlVerifierError::DuplicateParameter(name));
    }
    Ok(())
}

fn extract_raw_saml_params(query: &str) -> Result<RawSamlParams<'_>, UrlVerifierError> {
    let mut params = RawSamlParams::default();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((key, value)) = pair.split_once('=') else {
            return Err(UrlVerifierError::InvalidUrl(
                "query parameter is missing '='".to_string(),
            ));
        };
        let decoded_key_owned;
        let key_name = if key.bytes().any(|b| b == b'%' || b == b'+') {
            decoded_key_owned = percent_decode_form_value(key);
            decoded_key_owned.as_str()
        } else {
            key
        };
        match key_name {
            "SAMLRequest" => set_unique_param(&mut params.saml_request, value, "SAMLRequest")?,
            "SAMLResponse" => set_unique_param(&mut params.saml_response, value, "SAMLResponse")?,
            "RelayState" => set_unique_param(&mut params.relay_state, value, "RelayState")?,
            "SigAlg" => set_unique_param(&mut params.sig_alg, value, "SigAlg")?,
            "Signature" => set_unique_param(&mut params.signature, value, "Signature")?,
            _ => {}
        }
    }
    Ok(params)
}

fn build_canonical_signed_query(
    payload_key: &str,
    raw_payload: &str,
    raw_relay_state: Option<&str>,
    raw_sig_alg: &str,
) -> String {
    match raw_relay_state {
        Some(relay_state) => {
            format!("{payload_key}={raw_payload}&RelayState={relay_state}&SigAlg={raw_sig_alg}")
        }
        None => format!("{payload_key}={raw_payload}&SigAlg={raw_sig_alg}"),
    }
}

fn reject_ascii_tab_or_newline(input: &str) -> Result<(), UrlVerifierError> {
    if input.bytes().any(|b| matches!(b, b'\t' | b'\r' | b'\n')) {
        return Err(UrlVerifierError::InvalidUrl(
            "URI contains forbidden ASCII tab or newline characters".to_string(),
        ));
    }
    Ok(())
}

fn extract_raw_query_from_uri(uri: &str) -> Result<Option<&str>, UrlVerifierError> {
    reject_ascii_tab_or_newline(uri)?;
    let without_fragment = uri.split_once('#').map_or(uri, |(before, _)| before);
    Ok(without_fragment.split_once('?').map(|(_, query)| query))
}

fn percent_decode_form_value(raw: &str) -> String {
    let pair = format!("a={raw}");
    url::form_urlencoded::parse(pair.as_bytes())
        .next()
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

pub(crate) fn rfc3986_percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX_UPPER[(byte >> 4) as usize] as char);
            out.push(HEX_UPPER[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

fn ecdsa_der_to_p1363(der: &[u8], coord_len: usize) -> Result<Vec<u8>, UrlVerifierError> {
    let sig = EcdsaSig::from_der(der)?;
    let r = sig.r().to_vec_padded(coord_len as i32)?;
    let s = sig.s().to_vec_padded(coord_len as i32)?;
    let mut out = Vec::with_capacity(coord_len * 2);
    out.extend_from_slice(&r);
    out.extend_from_slice(&s);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rsa_pair() -> (PKey<Private>, UrlVerifier) {
        let key_der = include_bytes!("../../test_vectors/idp_private_key.der");
        let cert_der = include_bytes!("../../test_vectors/idp_cert.der");
        let rsa = openssl::rsa::Rsa::private_key_from_der(key_der).unwrap();
        let priv_key = PKey::from_rsa(rsa).unwrap();
        let verifier = UrlVerifier::from_x509(&CertificateDer::from(cert_der.to_vec())).unwrap();
        (priv_key, verifier)
    }

    fn ec_pair() -> (PKey<Private>, UrlVerifier) {
        let key_pem = include_bytes!("../../test_vectors/ec_private.pem");
        let cert_der = include_bytes!("../../test_vectors/ec_cert.der");
        let ec = openssl::ec::EcKey::private_key_from_pem(key_pem).unwrap();
        let priv_key = PKey::from_ec_key(ec).unwrap();
        let verifier = UrlVerifier::from_x509(&CertificateDer::from(cert_der.to_vec())).unwrap();
        (priv_key, verifier)
    }

    fn generate_ec_pair(curve: Nid) -> (PKey<Private>, UrlVerifier) {
        let group = openssl::ec::EcGroup::from_curve_name(curve).unwrap();
        let ec = openssl::ec::EcKey::generate(&group).unwrap();
        let pub_der = ec.public_key_to_der().unwrap();
        let priv_key = PKey::from_ec_key(ec).unwrap();
        let verifier = UrlVerifier::from_ec_der(&pub_der).unwrap();
        (priv_key, verifier)
    }

    fn assert_send_sync<T: Send + Sync + 'static>() {}

    #[test]
    fn error_is_send_and_sync() {
        assert_send_sync::<UrlVerifierError>();
    }

    #[test]
    fn rsa_and_ecdsa_round_trip_request_and_response() {
        let (rsa_key, rsa_verifier) = rsa_pair();
        let req_url = Url::parse("https://idp.example.com/sso?SAMLRequest=abc%2Bdef").unwrap();
        let signed_req = sign_url(req_url, &rsa_key).unwrap();
        assert!(rsa_verifier.verify_signed_request_url(&signed_req).unwrap());
        let uri_ref = &signed_req[url::Position::BeforePath..];
        assert!(rsa_verifier
            .verify_percent_encoded_request_uri_string(uri_ref)
            .unwrap());

        let (ec_key, ec_verifier) = ec_pair();
        let resp_url =
            Url::parse("https://sp.example.com/slo?SAMLResponse=xyz%3D&RelayState=home%20page")
                .unwrap();
        let signed_resp = sign_url(resp_url, &ec_key).unwrap();
        assert!(ec_verifier
            .verify_signed_response_url(&signed_resp)
            .unwrap());
        let resp_uri_ref = &signed_resp[url::Position::BeforePath..];
        assert!(ec_verifier
            .verify_percent_encoded_response_uri_string(resp_uri_ref)
            .unwrap());

        // ECDSA signature must be IEEE P1363 fixed-width 64 bytes (`r || s`).
        let raw_sig = extract_raw_saml_params(signed_resp.query().unwrap())
            .unwrap()
            .signature
            .unwrap();
        let sig_bytes = general_purpose::STANDARD
            .decode(percent_decode_form_value(raw_sig))
            .unwrap();
        assert_eq!(sig_bytes.len(), P256_COORD_LEN * 2);
    }

    #[test]
    fn ecdsa_p384_and_p521_round_trip_and_length_check() {
        for (curve, expected_alg, expected_len) in [
            (
                Nid::SECP384R1,
                AllowedSignatureAlgorithm::EcdsaSha384.uri(),
                P384_COORD_LEN * 2,
            ),
            (
                Nid::SECP521R1,
                AllowedSignatureAlgorithm::EcdsaSha512.uri(),
                P521_COORD_LEN * 2,
            ),
        ] {
            let (priv_key, verifier) = generate_ec_pair(curve);
            let url =
                Url::parse("https://idp.example.com/sso?SAMLRequest=abc&RelayState=state").unwrap();
            let signed = sign_url(url, &priv_key).unwrap();
            let params = extract_raw_saml_params(signed.query().unwrap()).unwrap();
            assert_eq!(
                percent_decode_form_value(params.sig_alg.unwrap()),
                expected_alg
            );
            let sig_bytes = general_purpose::STANDARD
                .decode(percent_decode_form_value(params.signature.unwrap()))
                .unwrap();
            assert_eq!(sig_bytes.len(), expected_len);
            assert!(verifier.verify_signed_request_url(&signed).unwrap());
        }
    }

    #[test]
    fn rsa_sha384_and_sha512_verify() {
        let (rsa_key, rsa_verifier) = rsa_pair();
        for (alg, digest) in [
            (
                AllowedSignatureAlgorithm::RsaSha384.uri(),
                MessageDigest::sha384(),
            ),
            (
                AllowedSignatureAlgorithm::RsaSha512.uri(),
                MessageDigest::sha512(),
            ),
        ] {
            let encoded_alg = rfc3986_percent_encode(alg);
            let to_sign = format!("SAMLRequest=payload&SigAlg={encoded_alg}");
            let mut signer = openssl::sign::Signer::new(digest, &rsa_key).unwrap();
            signer.update(to_sign.as_bytes()).unwrap();
            let sig = signer.sign_to_vec().unwrap();
            let url = Url::parse(&format!(
                "https://idp.example.com/sso?{to_sign}&Signature={}",
                rfc3986_percent_encode(&general_purpose::STANDARD.encode(&sig))
            ))
            .unwrap();
            assert!(rsa_verifier.verify_signed_request_url(&url).unwrap());
        }
    }

    #[test]
    fn ecdsa_rejects_der_and_wrong_length_signatures() {
        let (ec_key, ec_verifier) = ec_pair();
        let encoded_sig_alg = rfc3986_percent_encode(AllowedSignatureAlgorithm::EcdsaSha256.uri());
        let to_sign = format!("SAMLRequest=payload&SigAlg={encoded_sig_alg}");
        let mut signer = openssl::sign::Signer::new(MessageDigest::sha256(), &ec_key).unwrap();
        signer.update(to_sign.as_bytes()).unwrap();
        let der_sig = signer.sign_to_vec().unwrap();
        assert_ne!(der_sig.len(), P256_COORD_LEN * 2);

        let der_url = Url::parse(&format!(
            "https://idp.example.com/sso?{to_sign}&Signature={}",
            rfc3986_percent_encode(&general_purpose::STANDARD.encode(&der_sig))
        ))
        .unwrap();
        assert!(!ec_verifier.verify_signed_request_url(&der_url).unwrap());

        let short_url = Url::parse(&format!(
            "https://idp.example.com/sso?{to_sign}&Signature={}",
            rfc3986_percent_encode(&general_purpose::STANDARD.encode([0u8; 63]))
        ))
        .unwrap();
        assert!(!ec_verifier.verify_signed_request_url(&short_url).unwrap());
    }

    #[test]
    fn preserves_unrelated_query_params_and_raw_lowercase_encoding() {
        let (rsa_key, rsa_verifier) = rsa_pair();
        let url = Url::parse(
            "https://idp.example.com/sso?tenant=1&RelayState=foo%20bar&SAMLRequest=abc%2bdef%3d",
        )
        .unwrap();
        let signed = sign_url(url, &rsa_key).unwrap();
        let query = signed.query().unwrap();
        assert!(query.starts_with("tenant=1&RelayState=foo%20bar&SAMLRequest=abc%2bdef%3d&"));
        assert!(rsa_verifier.verify_signed_request_url(&signed).unwrap());

        // Removing `tenant=1` does not invalidate the signature.
        let without_tenant = Url::parse(&format!(
            "https://idp.example.com/sso?{}",
            query.strip_prefix("tenant=1&").unwrap()
        ))
        .unwrap();
        assert!(rsa_verifier
            .verify_signed_request_url(&without_tenant)
            .unwrap());

        // Changing `%2b` to `%2B` alters the exact received encoding and must fail.
        let uppercased = Url::parse(&format!(
            "https://idp.example.com/sso?{}",
            query.replace("%2b", "%2B")
        ))
        .unwrap();
        assert!(!rsa_verifier.verify_signed_request_url(&uppercased).unwrap());
    }

    #[test]
    fn uri_string_preserves_apostrophe_and_rejects_tabs_and_newlines() {
        let (rsa_key, rsa_verifier) = rsa_pair();
        let encoded_alg = rfc3986_percent_encode(AllowedSignatureAlgorithm::RsaSha256.uri());
        let to_sign = format!("SAMLRequest=abc&RelayState=a'b&SigAlg={encoded_alg}");
        let mut signer = openssl::sign::Signer::new(MessageDigest::sha256(), &rsa_key).unwrap();
        signer.update(to_sign.as_bytes()).unwrap();
        let sig = rfc3986_percent_encode(
            &general_purpose::STANDARD.encode(signer.sign_to_vec().unwrap()),
        );

        let uri = format!("/sso?{to_sign}&Signature={sig}#ignored?SAMLResponse=evil");
        assert!(rsa_verifier
            .verify_percent_encoded_request_uri_string(&uri)
            .unwrap());

        for bad_char in ['\t', '\r', '\n'] {
            let bad_uri =
                format!("/sso?SAMLRequest=ab{bad_char}c&SigAlg={encoded_alg}&Signature={sig}");
            assert!(matches!(
                rsa_verifier.verify_percent_encoded_request_uri_string(&bad_uri),
                Err(UrlVerifierError::InvalidUrl(_))
            ));
        }

        assert!(matches!(
            rsa_verifier.verify_percent_encoded_request_uri_string("/sso#frag?SAMLRequest=abc"),
            Err(UrlVerifierError::MissingParameter("SAMLRequest"))
        ));
    }

    #[test]
    fn hostless_url_does_not_panic() {
        let (rsa_key, rsa_verifier) = rsa_pair();
        let url = Url::parse("urn:example:saml?SAMLRequest=abc").unwrap();
        assert!(url.host_str().is_none());
        let signed = sign_url(url, &rsa_key).unwrap();
        assert!(rsa_verifier.verify_signed_request_url(&signed).unwrap());
    }

    #[test]
    fn missing_parameters_return_typed_errors() {
        let (_, verifier) = rsa_pair();

        let no_query = Url::parse("https://idp.example.com/sso").unwrap();
        assert!(matches!(
            verifier.verify_signed_request_url(&no_query),
            Err(UrlVerifierError::MissingParameter("SAMLRequest"))
        ));

        let no_sig_alg = Url::parse("https://idp.example.com/sso?SAMLRequest=abc").unwrap();
        assert!(matches!(
            verifier.verify_signed_request_url(&no_sig_alg),
            Err(UrlVerifierError::MissingParameter("SigAlg"))
        ));

        let no_sig = Url::parse("https://idp.example.com/sso?SAMLRequest=abc&SigAlg=foo").unwrap();
        assert!(matches!(
            verifier.verify_signed_request_url(&no_sig),
            Err(UrlVerifierError::MissingParameter("Signature"))
        ));

        assert!(matches!(
            verifier.verify_signed_response_url(&no_sig),
            Err(UrlVerifierError::MissingParameter("SAMLResponse"))
        ));
    }

    #[test]
    fn duplicate_simultaneous_and_bare_parameters_are_rejected() {
        let (rsa_key, verifier) = rsa_pair();
        for (query, expected) in [
            (
                "SAMLRequest=a&SAMLRequest=b&SigAlg=x&Signature=AA==",
                "SAMLRequest",
            ),
            (
                "SAMLRequest=a&%53AMLRequest=b&SigAlg=x&Signature=AA==",
                "SAMLRequest",
            ),
            (
                "%53AMLRequest=a&SAMLRequest=b&SigAlg=x&Signature=AA==",
                "SAMLRequest",
            ),
            (
                "SAMLResponse=a&SAMLResponse=b&SigAlg=x&Signature=AA==",
                "SAMLResponse",
            ),
            (
                "SAMLRequest=a&RelayState=1&RelayState=2&SigAlg=x&Signature=AA==",
                "RelayState",
            ),
            ("SAMLRequest=a&SigAlg=x&SigAlg=y&Signature=AA==", "SigAlg"),
            (
                "SAMLRequest=a&SigAlg=x&Signature=AA==&Signature=BB==",
                "Signature",
            ),
        ] {
            let url = Url::parse(&format!("https://idp.example.com/sso?{query}")).unwrap();
            assert!(
                matches!(
                    verifier.verify_signed_request_url(&url),
                    Err(UrlVerifierError::DuplicateParameter(p)) if p == expected
                ),
                "expected duplicate parameter {expected} for {query}"
            );
        }

        // Simultaneous SAMLRequest and SAMLResponse (including percent-encoded key name).
        for query in [
            "SAMLRequest=a&SAMLResponse=b&SigAlg=x&Signature=AA==",
            "SAMLRequest=a&%53AMLResponse=b&SigAlg=x&Signature=AA==",
        ] {
            let url = Url::parse(&format!("https://idp.example.com/sso?{query}")).unwrap();
            assert!(matches!(
                verifier.verify_signed_request_url(&url),
                Err(UrlVerifierError::InvalidUrl(_))
            ));
            assert!(matches!(
                verifier.verify_signed_response_url(&url),
                Err(UrlVerifierError::InvalidUrl(_))
            ));
        }

        // Bare valueless query parameters are rejected in both verify and sign.
        for query in [
            "SAMLRequest&RelayState=1&SigAlg=x&Signature=AA==",
            "SAMLRequest=a&bareflag&SigAlg=x&Signature=AA==",
        ] {
            let url = Url::parse(&format!("https://idp.example.com/sso?{query}")).unwrap();
            assert!(matches!(
                verifier.verify_signed_request_url(&url),
                Err(UrlVerifierError::InvalidUrl(_))
            ));
            assert!(matches!(
                sign_url(url, &rsa_key),
                Err(UrlVerifierError::InvalidUrl(_))
            ));
        }
    }

    #[test]
    fn key_algorithm_mismatch_and_unsupported_curve_rejected() {
        let (rsa_key, rsa_verifier) = rsa_pair();
        let (ec_key, ec_verifier) = ec_pair();

        let rsa_signed = sign_url(
            Url::parse("https://idp.example.com/sso?SAMLRequest=abc").unwrap(),
            &rsa_key,
        )
        .unwrap();
        assert!(matches!(
            ec_verifier.verify_signed_request_url(&rsa_signed),
            Err(UrlVerifierError::KeyAlgorithmMismatch)
        ));

        let ec_signed = sign_url(
            Url::parse("https://idp.example.com/sso?SAMLRequest=abc").unwrap(),
            &ec_key,
        )
        .unwrap();
        assert!(matches!(
            rsa_verifier.verify_signed_request_url(&ec_signed),
            Err(UrlVerifierError::KeyAlgorithmMismatch)
        ));

        let (_, p384_verifier) = generate_ec_pair(Nid::SECP384R1);
        assert!(matches!(
            p384_verifier.verify_signed_request_url(&ec_signed),
            Err(UrlVerifierError::KeyAlgorithmMismatch)
        ));

        let (p224_priv, _) = generate_ec_pair(Nid::SECP224R1);
        assert!(matches!(
            sign_url(
                Url::parse("https://idp.example.com/sso?SAMLRequest=abc").unwrap(),
                &p224_priv,
            ),
            Err(UrlVerifierError::UnsupportedKey)
        ));

        let ed_priv = PKey::generate_ed25519().unwrap();
        assert!(matches!(
            sign_url(
                Url::parse("https://idp.example.com/sso?SAMLRequest=abc").unwrap(),
                &ed_priv,
            ),
            Err(UrlVerifierError::UnsupportedKey)
        ));

        let bad_alg = Url::parse(
            "https://idp.example.com/sso?SAMLRequest=abc&SigAlg=http%3A%2F%2Fwww.w3.org%2F2000%2F09%2Fxmldsig%23rsa-sha1&Signature=AAAA",
        )
        .unwrap();
        assert!(matches!(
            rsa_verifier.verify_signed_request_url(&bad_alg),
            Err(UrlVerifierError::InvalidSignatureAlgorithm(_))
        ));
    }

    #[test]
    fn sign_url_requires_payload_and_rejects_existing_sig_params() {
        let (rsa_key, _) = rsa_pair();

        for raw in [
            "https://idp.example.com/sso",
            "https://idp.example.com/sso?tenant=1&RelayState=abc",
        ] {
            assert!(matches!(
                sign_url(Url::parse(raw).unwrap(), &rsa_key),
                Err(UrlVerifierError::NoQueryToSign)
            ));
        }

        assert!(matches!(
            sign_url(
                Url::parse("https://idp.example.com/sso?SAMLRequest=a&SigAlg=x").unwrap(),
                &rsa_key,
            ),
            Err(UrlVerifierError::DuplicateParameter("SigAlg"))
        ));
        assert!(matches!(
            sign_url(
                Url::parse("https://idp.example.com/sso?SAMLRequest=a&Signature=x").unwrap(),
                &rsa_key,
            ),
            Err(UrlVerifierError::DuplicateParameter("Signature"))
        ));
        assert!(matches!(
            sign_url(
                Url::parse("https://idp.example.com/sso?SAMLRequest=a&SAMLResponse=b").unwrap(),
                &rsa_key,
            ),
            Err(UrlVerifierError::InvalidUrl(_))
        ));
    }

    #[test]
    fn plus_in_signature_is_decoded_as_space_and_rejected_by_base64() {
        let (_, verifier) = rsa_pair();
        let url = Url::parse(&format!(
            "https://idp.example.com/sso?SAMLRequest=abc&SigAlg={}&Signature=AA+A",
            rfc3986_percent_encode(AllowedSignatureAlgorithm::RsaSha256.uri())
        ))
        .unwrap();
        assert!(matches!(
            verifier.verify_signed_request_url(&url),
            Err(UrlVerifierError::InvalidBase64(_))
        ));
    }
}
