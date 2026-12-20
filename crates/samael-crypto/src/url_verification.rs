//! SAML 2.0 HTTP-Redirect binding (§3.4.4.1) URL signing and verification.

use base64::{Engine as _, engine::general_purpose};

use samael_core::algorithms::SignatureAlgorithm;
use samael_core::cert_encoding::encode_base64_compact;
use samael_core::url::{
    QueryParamError, UrlError, append_query_params_with, for_each_decoded_query_param,
    is_reserved_saml_param, is_reserved_saml_param_ignore_ascii_case, percent_decode_form_strict,
    rfc3986_encoded_len, rfc3986_percent_encode, rfc3986_percent_encode_into,
    split_uri_query_fragment,
};

use crate::error::{CryptoError, UrlVerifierError};
use crate::keys::{PrivateKey, PublicKey};
use crate::rng::{EntropySource, SystemRng};
use crate::signing::{self, DigestBytes, Hasher};
use crate::x509::Certificate;
use crate::{SignaturePolicy, default_policy};

/// Maximum accepted raw percent-encoded `Signature` query parameter length in bytes (16 KiB).
const MAX_RAW_SIGNATURE_BYTES: usize = 16 * 1024;

/// Maximum accepted raw percent-encoded `SigAlg` query parameter length in bytes.
const MAX_RAW_SIG_ALG_BYTES: usize = 512;

/// Overhead allowance beyond `max_bytes` covering `Signature`, `SigAlg`, and the
/// surrounding URL/query framing (scheme, authority, path, parameter names, and separators).
const MAX_URL_OVERHEAD_BYTES: usize = MAX_RAW_SIGNATURE_BYTES + MAX_RAW_SIG_ALG_BYTES + 4096;

/// Zero-allocation fast-path lookup for canonical uppercase RFC 3986-encoded `SigAlg` values.
fn sig_alg_from_encoded(raw_sig_alg: &str) -> Option<SignatureAlgorithm> {
    SignatureAlgorithm::ALL
        .iter()
        .copied()
        .find(|&alg| alg.encoded_uri() == raw_sig_alg)
}

fn check_url_len(len: usize, max_bytes: usize) -> Result<(), UrlVerifierError> {
    let max_len = max_bytes.saturating_add(MAX_URL_OVERHEAD_BYTES);
    if len > max_len {
        return Err(UrlVerifierError::InvalidRedirectUrl(
            "HTTP-Redirect URL or query exceeds maximum allowed length".to_owned(),
        ));
    }
    Ok(())
}

/// Exact deterministic lower bound on the RFC 3986 percent-encoded standard-base64 signature
/// length (accounts for fixed raw signature length and trailing `=` -> `%3D` padding, excluding
/// data-dependent `+` / `/` expansions).
fn min_encoded_signature_len(private_key: &PrivateKey, alg: SignatureAlgorithm) -> usize {
    let raw_len = match alg {
        SignatureAlgorithm::EcdsaSha256 => 64,
        SignatureAlgorithm::EcdsaSha384 => 96,
        SignatureAlgorithm::EcdsaSha512 => 132,
        _ => private_key.rsa_bits().unwrap_or(0).div_ceil(8),
    };
    let b64_len = raw_len.div_ceil(3).saturating_mul(4);
    let pad_bytes = (3 - (raw_len % 3)) % 3;
    b64_len.saturating_add(pad_bytes.saturating_mul(2))
}

fn check_payload_bounds(
    payload_key: &'static str,
    raw_payload: &str,
    relay_state: Option<&str>,
    max_bytes: usize,
) -> Result<(), UrlVerifierError> {
    if raw_payload.is_empty() {
        return Err(UrlVerifierError::InvalidRedirectUrl(format!(
            "{payload_key} query parameter must not be empty"
        )));
    }
    let combined_len = raw_payload
        .len()
        .saturating_add(relay_state.map_or(0, str::len));
    if combined_len > max_bytes {
        return Err(UrlVerifierError::InvalidRedirectUrl(
            "SAML query payload and RelayState exceed maximum allowed length".to_owned(),
        ));
    }
    Ok(())
}

fn check_no_forbidden_chars(s: &str) -> Result<(), UrlVerifierError> {
    for b in s.bytes() {
        if b <= 0x20 || b == 0x7f {
            return Err(UrlVerifierError::InvalidUrl(UrlError::ControlOrWhitespace));
        }
        if b >= 0x80 {
            if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(UrlVerifierError::InvalidUrl(UrlError::ControlOrWhitespace));
            }
            return Err(UrlVerifierError::InvalidUrl(UrlError::InvalidCharacter));
        }
    }
    Ok(())
}

fn reject_conflicting_or_encoded_params(
    params: &RawSamlParams<'_>,
) -> Result<(), UrlVerifierError> {
    if params.saml_request.is_some() && params.saml_response.is_some() {
        return Err(UrlVerifierError::InvalidRedirectUrl(
            "URL must not contain both SAMLRequest and SAMLResponse".to_owned(),
        ));
    }
    if params.saw_encoded_saml_name {
        return Err(UrlVerifierError::InvalidRedirectUrl(
            "SAML query parameter name must not be percent-encoded".to_owned(),
        ));
    }
    if params.saw_case_variant_saml_name {
        return Err(UrlVerifierError::InvalidRedirectUrl(
            "SAML query parameter name must match canonical casing".to_owned(),
        ));
    }
    Ok(())
}

fn extract_checked_url_query<'a>(
    url: &'a str,
    max_bytes: usize,
    missing_key: &'static str,
) -> Result<&'a str, UrlVerifierError> {
    check_url_len(url.len(), max_bytes)?;
    check_no_forbidden_chars(url)?;
    let (_, query, _) = split_uri_query_fragment(url);
    query.ok_or(UrlVerifierError::MissingParameter(missing_key))
}

fn validate_raw_query(raw_query: &str, max_bytes: usize) -> Result<(), UrlVerifierError> {
    check_url_len(raw_query.len(), max_bytes)?;
    check_no_forbidden_chars(raw_query)?;
    if raw_query.starts_with('?') {
        return Err(UrlVerifierError::InvalidRedirectUrl(
            "query string must not start with '?'".to_owned(),
        ));
    }
    if raw_query.contains('#') {
        return Err(UrlVerifierError::InvalidRedirectUrl(
            "query string must not contain '#' fragment delimiter".to_owned(),
        ));
    }
    Ok(())
}

fn extract_validated_params<'a>(
    raw_query: &'a str,
    payload: PayloadParam,
) -> Result<(RawSamlParams<'a>, &'a str), UrlVerifierError> {
    let params = extract_raw_saml_params(raw_query)?;
    reject_conflicting_or_encoded_params(&params)?;
    let raw_payload = match payload {
        PayloadParam::Request => params.saml_request,
        PayloadParam::Response => params.saml_response,
    }
    .ok_or(UrlVerifierError::MissingParameter(payload.as_str()))?;
    Ok((params, raw_payload))
}

/// Extracted raw percent-encoded HTTP-Redirect `SAMLRequest` query components.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedirectRequestParts<'a> {
    /// The raw query string (without URL prefix, leading delimiter `?`, or `#fragment`).
    pub raw_query: &'a str,
    /// Raw percent-encoded `SAMLRequest` parameter value.
    pub payload: &'a str,
    /// Optional raw percent-encoded `RelayState` parameter value.
    pub relay_state: Option<&'a str>,
    /// Optional raw `SAMLEncoding` value. It is not covered by the Redirect signature.
    pub saml_encoding: Option<&'a str>,
    /// Optional raw percent-encoded `SigAlg` parameter value.
    pub sig_alg: Option<&'a str>,
    /// Optional raw percent-encoded `Signature` parameter value.
    pub signature: Option<&'a str>,
}

fn extract_redirect_request_parts(
    raw_query: &str,
    max_bytes: usize,
) -> Result<RedirectRequestParts<'_>, UrlVerifierError> {
    let (params, payload) = extract_validated_params(raw_query, PayloadParam::Request)?;
    check_payload_bounds("SAMLRequest", payload, params.relay_state, max_bytes)?;
    Ok(RedirectRequestParts {
        raw_query,
        payload,
        relay_state: params.relay_state,
        saml_encoding: params.saml_encoding,
        sig_alg: params.sig_alg,
        signature: params.signature,
    })
}

/// Extracts and validates the raw percent-encoded `SAMLRequest` query components from a raw
/// HTTP-Redirect query string (without leading `?` or `#`), without requiring `SigAlg` or
/// `Signature`.
#[doc(hidden)]
pub fn extract_redirect_request_query(
    raw_query: &str,
    max_bytes: usize,
) -> Result<RedirectRequestParts<'_>, UrlVerifierError> {
    validate_raw_query(raw_query, max_bytes)?;
    extract_redirect_request_parts(raw_query, max_bytes)
}

/// Extracts and validates the raw percent-encoded `SAMLRequest` query components from an
/// HTTP-Redirect URL or URI reference, without requiring `SigAlg` or `Signature`.
#[doc(hidden)]
pub fn extract_redirect_request_url(
    url: &str,
    max_bytes: usize,
) -> Result<RedirectRequestParts<'_>, UrlVerifierError> {
    let raw_query = extract_checked_url_query(url, max_bytes, "SAMLRequest")?;
    extract_redirect_request_parts(raw_query, max_bytes)
}

fn map_crypto_key_err(err: CryptoError) -> UrlVerifierError {
    match err {
        CryptoError::KeyAlgorithmMismatch => UrlVerifierError::KeyAlgorithmMismatch,
        CryptoError::KeyTooSmall { bits, min_bits } => {
            UrlVerifierError::KeyTooSmall { bits, min_bits }
        }
        other => UrlVerifierError::Crypto(other),
    }
}

/// Verified raw percent-encoded HTTP-Redirect query parameters borrowed directly from the
/// verified input URL or query string.
///
/// Callers should decode [`Self::raw_payload`] and [`Self::raw_relay_state`] directly instead of
/// re-parsing the original URL so they consume the exact values covered by the signature.
///
/// # Decompression safety
/// Identity Provider callers in the root `samael` crate (with the `idp` feature) can use
/// `UnverifiedAuthnRequest::from_redirect_url` or `from_redirect_query` for bounded
/// raw-DEFLATE decompression, strict root-namespace parsing, and typestate signature
/// verification. Callers decoding [`Self::raw_payload`] manually for an HTTP-Redirect `SAMLRequest`
/// **MUST** bound raw-DEFLATE decompression (for example with `DeflateDecoder::take(max_bytes as u64 + 1)`
/// and rejecting inputs exceeding `max_bytes` bytes) before passing the decompressed XML to
/// `UnverifiedAuthnRequest::from_xml_with_max_bytes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedRedirectQuery<'a> {
    raw_payload: &'a str,
    raw_relay_state: Option<&'a str>,
    signature_algorithm: SignatureAlgorithm,
    matched_key_index: usize,
}

impl<'a> VerifiedRedirectQuery<'a> {
    /// Returns the raw percent-encoded `SAMLRequest` or `SAMLResponse` parameter value.
    #[must_use]
    pub const fn raw_payload(&self) -> &'a str {
        self.raw_payload
    }

    /// Returns the raw percent-encoded `RelayState` parameter value, if present.
    #[must_use]
    pub const fn raw_relay_state(&self) -> Option<&'a str> {
        self.raw_relay_state
    }

    /// Returns the verified signature algorithm from `SigAlg`.
    #[must_use]
    pub const fn signature_algorithm(&self) -> SignatureAlgorithm {
        self.signature_algorithm
    }

    /// Returns the index in the supplied certificate or public-key list that verified the
    /// signature (preserving the original index when [`UrlVerifier::from_certificates`] skips
    /// certificates with unsupported or invalid public keys).
    #[must_use]
    pub const fn matched_key_index(&self) -> usize {
        self.matched_key_index
    }
}

#[derive(Clone, Copy)]
enum PayloadParam {
    Request,
    Response,
}

impl PayloadParam {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Request => "SAMLRequest",
            Self::Response => "SAMLResponse",
        }
    }
}

/// Verifies SAML 2.0 HTTP-Redirect binding signatures per SAML Bindings 2.0 §3.4.4.1.
///
/// Empty `SAMLRequest=` / `SAMLResponse=` values, `;` anywhere in the raw query string,
/// percent-encoded reserved SAML parameter names, and ASCII case variants of reserved SAML
/// parameter names are rejected.
///
/// Accepts IEEE P1363 `r || s` and strict ASN.1 DER ECDSA signatures, including both
/// low-S and high-S values. Inbound `RelayState` remains subject to the payload limit,
/// not the 80-byte outbound limit.
#[derive(Clone, Debug)]
pub struct UrlVerifier {
    public_keys: Vec<(usize, PublicKey)>,
    policy: SignaturePolicy,
}

impl UrlVerifier {
    /// Creates a verifier backed by `public_key` using [`SignaturePolicy::default`].
    #[must_use]
    pub fn new(public_key: PublicKey) -> Self {
        Self {
            public_keys: vec![(0, public_key)],
            policy: SignaturePolicy::default(),
        }
    }

    /// Creates a verifier backed by `certificate`'s public key using [`SignaturePolicy::default`].
    pub fn from_certificate(certificate: &Certificate) -> Result<Self, UrlVerifierError> {
        Ok(Self::new(certificate.public_key()?.clone()))
    }

    /// Creates a verifier backed by one or more certificates' public keys using
    /// [`SignaturePolicy::default`].
    ///
    /// Keys are tried in the order supplied; [`VerifiedRedirectQuery::matched_key_index`] reports
    /// the original index in `certificates` of the first matching key, even when earlier
    /// certificates are skipped.
    ///
    /// Certificates with unsupported or invalid public keys (such as an Ed25519 rollover
    /// certificate alongside a supported RSA or EC certificate) are skipped as long as at least
    /// one certificate yields a valid supported public key. Returns
    /// [`UrlVerifierError::Crypto`] wrapping [`CryptoError::EmptyCertificates`] when
    /// `certificates` is empty, or the last key-extraction error if every certificate fails.
    pub fn from_certificates(certificates: &[Certificate]) -> Result<Self, UrlVerifierError> {
        let mut public_keys = Vec::with_capacity(certificates.len());
        let mut last_err = None;
        for (idx, cert) in certificates.iter().enumerate() {
            match cert.public_key() {
                Ok(key) => public_keys.push((idx, key.clone())),
                Err(err) => last_err = Some(err),
            }
        }
        if public_keys.is_empty() {
            return Err(UrlVerifierError::Crypto(
                last_err.unwrap_or(CryptoError::EmptyCertificates),
            ));
        }
        Ok(Self {
            public_keys,
            policy: SignaturePolicy::default(),
        })
    }

    /// Creates a verifier backed by one or more public keys using [`SignaturePolicy::default`].
    ///
    /// Keys are tried in the order supplied; [`VerifiedRedirectQuery::matched_key_index`] reports
    /// the index of the first matching key. Returns [`UrlVerifierError::Crypto`] wrapping
    /// [`CryptoError::EmptyCertificates`] when `public_keys` is empty.
    pub fn from_public_keys(
        public_keys: impl Into<Vec<PublicKey>>,
    ) -> Result<Self, UrlVerifierError> {
        let public_keys = public_keys.into();
        if public_keys.is_empty() {
            return Err(UrlVerifierError::Crypto(CryptoError::EmptyCertificates));
        }
        Ok(Self {
            public_keys: public_keys.into_iter().enumerate().collect(),
            policy: SignaturePolicy::default(),
        })
    }

    /// Replaces the algorithm allowlist, minimum RSA key size, and verification size limits.
    /// Inbound `RelayState` and the payload share the [`SignaturePolicy::max_xml_bytes`]
    /// limit on their encoded bytes. The URL or query is capped at that limit plus framing
    /// overhead. Only outbound `RelayState` is limited to 80 decoded octets.
    #[must_use]
    pub fn with_policy(mut self, policy: SignaturePolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Verifies an HTTP-Redirect signed `SAMLRequest` URL or URI reference.
    pub fn verify_request_url<'a>(
        &self,
        signed_url: &'a str,
    ) -> Result<VerifiedRedirectQuery<'a>, UrlVerifierError> {
        self.verify_url(signed_url, PayloadParam::Request)
    }

    /// Verifies an HTTP-Redirect signed `SAMLResponse` URL or URI reference.
    pub fn verify_response_url<'a>(
        &self,
        signed_url: &'a str,
    ) -> Result<VerifiedRedirectQuery<'a>, UrlVerifierError> {
        self.verify_url(signed_url, PayloadParam::Response)
    }

    /// Verifies a raw percent-encoded `SAMLRequest` query string (without leading `?` or `#`).
    pub fn verify_request_query<'a>(
        &self,
        raw_query: &'a str,
    ) -> Result<VerifiedRedirectQuery<'a>, UrlVerifierError> {
        self.verify_query(raw_query, PayloadParam::Request)
    }

    /// Verifies a raw percent-encoded `SAMLResponse` query string (without leading `?` or `#`).
    pub fn verify_response_query<'a>(
        &self,
        raw_query: &'a str,
    ) -> Result<VerifiedRedirectQuery<'a>, UrlVerifierError> {
        self.verify_query(raw_query, PayloadParam::Response)
    }

    fn verify_url<'a>(
        &self,
        signed_url: &'a str,
        payload: PayloadParam,
    ) -> Result<VerifiedRedirectQuery<'a>, UrlVerifierError> {
        let raw_query =
            extract_checked_url_query(signed_url, self.policy.max_xml_bytes, payload.as_str())?;
        self.verify_query_checked(raw_query, payload)
    }

    fn verify_query<'a>(
        &self,
        raw_query: &'a str,
        payload: PayloadParam,
    ) -> Result<VerifiedRedirectQuery<'a>, UrlVerifierError> {
        validate_raw_query(raw_query, self.policy.max_xml_bytes)?;
        self.verify_query_checked(raw_query, payload)
    }

    fn verify_query_checked<'a>(
        &self,
        raw_query: &'a str,
        payload: PayloadParam,
    ) -> Result<VerifiedRedirectQuery<'a>, UrlVerifierError> {
        let payload_key = payload.as_str();
        let (params, raw_payload) = extract_validated_params(raw_query, payload)?;
        let raw_sig_alg = params
            .sig_alg
            .ok_or(UrlVerifierError::MissingParameter("SigAlg"))?;
        let raw_signature = params
            .signature
            .ok_or(UrlVerifierError::MissingParameter("Signature"))?;

        let (signature_algorithm, matched_key_index) = verify_params_with_keys(
            payload_key,
            raw_payload,
            params.relay_state,
            raw_sig_alg,
            raw_signature,
            self.public_keys.iter().map(|(idx, key)| Ok((*idx, key))),
            &self.policy,
        )?;
        Ok(VerifiedRedirectQuery {
            raw_payload,
            raw_relay_state: params.relay_state,
            signature_algorithm,
            matched_key_index,
        })
    }
}

fn verify_params_with_keys<'a>(
    payload_key: &'static str,
    raw_payload: &str,
    raw_relay_state: Option<&str>,
    raw_sig_alg: &str,
    raw_signature: &str,
    keys: impl Iterator<Item = Result<(usize, &'a PublicKey), CryptoError>>,
    policy: &SignaturePolicy,
) -> Result<(SignatureAlgorithm, usize), UrlVerifierError> {
    check_payload_bounds(
        payload_key,
        raw_payload,
        raw_relay_state,
        policy.max_xml_bytes,
    )?;
    if raw_signature.len() > MAX_RAW_SIGNATURE_BYTES {
        return Err(UrlVerifierError::InvalidRedirectUrl(
            "Signature query parameter exceeds maximum allowed length".to_owned(),
        ));
    }
    if raw_sig_alg.len() > MAX_RAW_SIG_ALG_BYTES {
        return Err(UrlVerifierError::InvalidRedirectUrl(
            "SigAlg query parameter exceeds maximum allowed length".to_owned(),
        ));
    }

    let sig_alg = match sig_alg_from_encoded(raw_sig_alg) {
        Some(alg) if policy.allows_signature(alg) => alg,
        Some(alg) => {
            return Err(UrlVerifierError::InvalidSignatureAlgorithm(
                alg.uri().to_owned(),
            ));
        }
        None => {
            let decoded_sig_alg = percent_decode_form_strict(raw_sig_alg)?;
            let Some(alg) = SignatureAlgorithm::from_uri(&decoded_sig_alg)
                .filter(|&alg| policy.allows_signature(alg))
            else {
                return Err(UrlVerifierError::InvalidSignatureAlgorithm(decoded_sig_alg));
            };
            alg
        }
    };

    let mut last_extract_err = CryptoError::EmptyCertificates;
    let mut too_small = None;
    let mut saw_alg_mismatch = false;
    let mut prepared = None;
    for entry in keys {
        let (idx, key) = match entry {
            Ok(pair) => pair,
            Err(err) => {
                last_extract_err = err;
                continue;
            }
        };
        if signing::check_key_algorithm_matches(key.key_algorithm(), sig_alg).is_err() {
            saw_alg_mismatch = true;
            continue;
        }
        if let Err(err) = policy.check_rsa_bits(key.rsa_bits()) {
            too_small.get_or_insert(err);
            continue;
        }
        // Decode and hash once, only after finding an eligible key. Key errors take
        // precedence over malformed signatures when no key can verify this algorithm.
        let (signature, digest) = if let Some(ref pair) = prepared {
            pair
        } else {
            let signature = general_purpose::STANDARD
                .decode(percent_decode_form_strict(raw_signature)?)
                .map_err(|err| UrlVerifierError::InvalidBase64(err.to_string()))?;
            let digest = hash_canonical_signed_query(
                sig_alg,
                payload_key,
                raw_payload,
                raw_relay_state,
                raw_sig_alg,
            )?;
            prepared.insert((signature, digest))
        };
        if signing::verify_redirect_prehash(key, sig_alg, digest.as_slice(), signature)? {
            return Ok((sig_alg, idx));
        }
    }
    if prepared.is_some() {
        Err(UrlVerifierError::InvalidSignature)
    } else if let Some(err) = too_small {
        Err(map_crypto_key_err(err))
    } else if saw_alg_mismatch {
        Err(UrlVerifierError::KeyAlgorithmMismatch)
    } else {
        Err(UrlVerifierError::Crypto(last_extract_err))
    }
}

fn is_raw_query_value(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b'&' | b';' | b'#'))
}

/// Verifies already-extracted HTTP-Redirect `SAMLRequest` query parts against `certs` and
/// `policy` without re-scanning the query string or re-applying the leading-`?` guard.
///
/// # Preconditions
/// All slices (`raw_payload`, `raw_relay_state`, `raw_sig_alg`, and `raw_signature`) must come
/// from [`extract_redirect_request_url`] or [`extract_redirect_request_query`]: they must contain
/// no `&`, `;`, `#`, ASCII control characters, whitespace, or other forbidden query characters,
/// or this function panics.
#[doc(hidden)]
pub fn verify_redirect_request_parts(
    input_len: usize,
    raw_payload: &str,
    raw_relay_state: Option<&str>,
    raw_sig_alg: &str,
    raw_signature: &str,
    certs: &[Certificate],
    policy: &SignaturePolicy,
) -> Result<usize, UrlVerifierError> {
    assert!(
        is_raw_query_value(raw_payload),
        "raw_payload must come from extract_redirect_request_{{url,query}}"
    );
    assert!(
        raw_relay_state.is_none_or(is_raw_query_value),
        "raw_relay_state must come from extract_redirect_request_{{url,query}}"
    );
    assert!(
        is_raw_query_value(raw_sig_alg),
        "raw_sig_alg must come from extract_redirect_request_{{url,query}}"
    );
    assert!(
        is_raw_query_value(raw_signature),
        "raw_signature must come from extract_redirect_request_{{url,query}}"
    );
    check_url_len(input_len, policy.max_xml_bytes)?;
    verify_params_with_keys(
        "SAMLRequest",
        raw_payload,
        raw_relay_state,
        raw_sig_alg,
        raw_signature,
        certs
            .iter()
            .enumerate()
            .map(|(idx, cert)| cert.public_key().map(|key| (idx, key))),
        policy,
    )
    .map(|(_, idx)| idx)
}

/// Signs an HTTP-Redirect SAML URL or URI reference per SAML Bindings 2.0 §3.4.4.1 without
/// altering existing percent-encoding, unrelated query parameters, hostless URIs, or `#fragment`.
///
/// Delegates to [`sign_url_with`] using [`PrivateKey::default_signature_algorithm`] and
/// [`SignaturePolicy::default`] (which enforces [`crate::DEFAULT_MIN_RSA_BITS`]). Use
/// [`sign_url_with`] to select a different signature algorithm or policy.
///
/// ECDSA signatures use IEEE P1363 raw `r || s` encoding (RFC 9231 §2.3.6). Some SAML
/// ecosystems (for example OpenSAML/Shibboleth, Keycloak, and SimpleSAMLphp) use ASN.1 DER
/// encoding in the HTTP-Redirect `Signature` parameter instead.
pub fn sign_url(unsigned_url: &str, private_key: &PrivateKey) -> Result<String, UrlVerifierError> {
    sign_url_with(
        unsigned_url,
        private_key,
        private_key.default_signature_algorithm(),
        default_policy(),
    )
}

/// Signs an HTTP-Redirect SAML URL or URI reference per SAML Bindings 2.0 §3.4.4.1 using
/// `alg` and enforcing `policy` (allowed signature algorithm, key-algorithm match, minimum
/// RSA key size, maximum combined payload + `RelayState` byte length via
/// [`SignaturePolicy::max_xml_bytes`], and total URL/query byte length capped at
/// `max_xml_bytes` plus framing overhead). `RelayState` must not exceed 80 decoded octets.
pub fn sign_url_with(
    unsigned_url: &str,
    private_key: &PrivateKey,
    alg: SignatureAlgorithm,
    policy: &SignaturePolicy,
) -> Result<String, UrlVerifierError> {
    sign_url_inner(unsigned_url, private_key, alg, policy, &mut SystemRng)
}

/// Like [`sign_url_with`], supplying `rng` for RSA signature blinding.
///
/// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
pub fn sign_url_with_alg_policy_and_rng<R: EntropySource + ?Sized>(
    unsigned_url: &str,
    private_key: &PrivateKey,
    alg: SignatureAlgorithm,
    policy: &SignaturePolicy,
    mut rng: &mut R,
) -> Result<String, UrlVerifierError> {
    sign_url_inner(unsigned_url, private_key, alg, policy, &mut rng)
}

fn sign_url_inner(
    unsigned_url: &str,
    private_key: &PrivateKey,
    alg: SignatureAlgorithm,
    policy: &SignaturePolicy,
    rng: &mut dyn EntropySource,
) -> Result<String, UrlVerifierError> {
    check_url_len(unsigned_url.len(), policy.max_xml_bytes)?;
    check_no_forbidden_chars(unsigned_url)?;

    let (_, query, _) = split_uri_query_fragment(unsigned_url);
    let raw_query = query.ok_or(UrlVerifierError::NoQueryToSign)?;
    let params = extract_raw_saml_params(raw_query)?;

    if params.sig_alg.is_some() {
        return Err(UrlVerifierError::DuplicateParameter("SigAlg"));
    }
    if params.signature.is_some() {
        return Err(UrlVerifierError::DuplicateParameter("Signature"));
    }
    reject_conflicting_or_encoded_params(&params)?;

    let (payload_key, raw_payload) = match (params.saml_request, params.saml_response) {
        (Some(req), _) => ("SAMLRequest", req),
        (_, Some(resp)) => ("SAMLResponse", resp),
        (None, None) => return Err(UrlVerifierError::NoQueryToSign),
    };
    let encoded_sig_alg = alg.encoded_uri();
    let sep_len = usize::from(!raw_query.ends_with('&'));
    let prefix_len = "SigAlg=".len() + "&Signature=".len() + encoded_sig_alg.len();
    let base_len = unsigned_url
        .len()
        .saturating_add(sep_len)
        .saturating_add(prefix_len);
    check_url_len(
        base_len.saturating_add(min_encoded_signature_len(private_key, alg)),
        policy.max_xml_bytes,
    )?;

    let signature_b64 = sign_redirect_params(
        payload_key,
        raw_payload,
        params.relay_state,
        private_key,
        alg,
        policy,
        rng,
    )?;
    let encoded_sig_len = rfc3986_encoded_len(&signature_b64);
    check_url_len(
        base_len.saturating_add(encoded_sig_len),
        policy.max_xml_bytes,
    )?;
    let params_cap = prefix_len.saturating_add(encoded_sig_len);
    Ok(append_query_params_with(unsigned_url, params_cap, |out| {
        out.push_str("SigAlg=");
        out.push_str(encoded_sig_alg);
        out.push_str("&Signature=");
        rfc3986_percent_encode_into(&signature_b64, out);
    }))
}

/// Signs already percent-encoded request values, returning encoded `(SigAlg, Signature)`
/// values. The caller builds the URL and enforces its total length limit.
#[doc(hidden)]
pub fn sign_redirect_request_params_with_alg_policy_and_rng<R: EntropySource + ?Sized>(
    raw_payload: &str,
    raw_relay_state: Option<&str>,
    private_key: &PrivateKey,
    alg: SignatureAlgorithm,
    policy: &SignaturePolicy,
    mut rng: &mut R,
) -> Result<(&'static str, String), UrlVerifierError> {
    if !is_raw_query_value(raw_payload) || !raw_relay_state.is_none_or(is_raw_query_value) {
        return Err(UrlVerifierError::InvalidRedirectUrl(
            "invalid raw query value".to_owned(),
        ));
    }
    let signature = sign_redirect_params(
        "SAMLRequest",
        raw_payload,
        raw_relay_state,
        private_key,
        alg,
        policy,
        &mut rng,
    )?;
    Ok((alg.encoded_uri(), rfc3986_percent_encode(&signature)))
}

fn sign_redirect_params(
    payload_key: &'static str,
    raw_payload: &str,
    raw_relay_state: Option<&str>,
    private_key: &PrivateKey,
    alg: SignatureAlgorithm,
    policy: &SignaturePolicy,
    rng: &mut dyn EntropySource,
) -> Result<String, UrlVerifierError> {
    check_payload_bounds(
        payload_key,
        raw_payload,
        raw_relay_state,
        policy.max_xml_bytes,
    )?;

    if !policy.allows_signature(alg) {
        return Err(UrlVerifierError::InvalidSignatureAlgorithm(
            alg.uri().to_owned(),
        ));
    }
    signing::check_key_algorithm_matches(private_key.key_algorithm(), alg)
        .map_err(map_crypto_key_err)?;
    policy
        .check_rsa_bits(private_key.rsa_bits())
        .map_err(map_crypto_key_err)?;

    if let Some(relay) = raw_relay_state {
        // Bindings §3.4.3 counts octets, not characters or the escaped query length.
        let mut bytes = relay.bytes();
        let mut actual = 0;
        while let Some(b) = bytes.next() {
            if b == b'%'
                && !(bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                    && bytes.next().is_some_and(|b| b.is_ascii_hexdigit()))
            {
                return Err(UrlVerifierError::InvalidUrl(
                    UrlError::InvalidPercentEncoding,
                ));
            }
            actual += 1;
        }
        if actual > 80 {
            return Err(UrlVerifierError::RelayStateTooLong { actual });
        }
    }
    let digest = hash_canonical_signed_query(
        alg,
        payload_key,
        raw_payload,
        raw_relay_state,
        alg.encoded_uri(),
    )?;
    let signature = signing::sign_prehash(private_key, alg, digest.as_slice(), rng)?;
    Ok(encode_base64_compact(&signature))
}

#[derive(Default)]
struct RawSamlParams<'a> {
    saml_request: Option<&'a str>,
    saml_response: Option<&'a str>,
    relay_state: Option<&'a str>,
    saml_encoding: Option<&'a str>,
    sig_alg: Option<&'a str>,
    signature: Option<&'a str>,
    saw_encoded_saml_name: bool,
    saw_case_variant_saml_name: bool,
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
    for_each_decoded_query_param(query, |raw_key, key_name, value| {
        let Some(value) = value else {
            if is_reserved_saml_param(key_name) {
                return Err(UrlVerifierError::InvalidRedirectUrl(
                    "SAML query parameter is missing '='".to_owned(),
                ));
            }
            if is_reserved_saml_param_ignore_ascii_case(key_name) {
                params.saw_case_variant_saml_name = true;
            }
            return Ok(());
        };
        let (slot, canonical_name) = match key_name {
            "SAMLRequest" => (&mut params.saml_request, "SAMLRequest"),
            "SAMLResponse" => (&mut params.saml_response, "SAMLResponse"),
            "RelayState" => (&mut params.relay_state, "RelayState"),
            "SAMLEncoding" => (&mut params.saml_encoding, "SAMLEncoding"),
            "SigAlg" => (&mut params.sig_alg, "SigAlg"),
            "Signature" => (&mut params.signature, "Signature"),
            other => {
                if is_reserved_saml_param_ignore_ascii_case(other) {
                    params.saw_case_variant_saml_name = true;
                }
                return Ok(());
            }
        };
        set_unique_param(slot, value, canonical_name)?;
        if raw_key != key_name {
            params.saw_encoded_saml_name = true;
        }
        Ok(())
    })
    .map_err(|err| match err {
        QueryParamError::Semicolon => {
            UrlVerifierError::InvalidRedirectUrl("query string must not contain ';'".to_owned())
        }
        QueryParamError::Decode(err) => UrlVerifierError::InvalidUrl(err),
        QueryParamError::Callback(err) => err,
    })?;
    Ok(params)
}

fn hash_canonical_signed_query(
    alg: SignatureAlgorithm,
    payload_key: &str,
    raw_payload: &str,
    raw_relay_state: Option<&str>,
    raw_sig_alg: &str,
) -> Result<DigestBytes, CryptoError> {
    let mut hasher = Hasher::new(alg.digest())?;
    hasher.update(payload_key.as_bytes());
    hasher.update(b"=");
    hasher.update(raw_payload.as_bytes());
    if let Some(relay_state) = raw_relay_state {
        hasher.update(b"&RelayState=");
        hasher.update(relay_state.as_bytes());
    }
    hasher.update(b"&SigAlg=");
    hasher.update(raw_sig_alg.as_bytes());
    Ok(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::keys::KeySpec;

    const IDP_KEY_DER: &[u8] = include_bytes!("../../../test_vectors/idp_private_key.der");
    const IDP_CERT_DER: &[u8] = include_bytes!("../../../test_vectors/idp_cert.der");
    const SMALL_KEY_DER: &[u8] = include_bytes!("../../../test_vectors/private.der");
    const SMALL_CERT_DER: &[u8] = include_bytes!("../../../test_vectors/public.der");
    const EC_KEY_PEM: &[u8] = include_bytes!("../../../test_vectors/ec_private.pem");
    const EC_CERT_DER: &[u8] = include_bytes!("../../../test_vectors/ec_cert.der");

    fn rsa_pair() -> (PrivateKey, UrlVerifier) {
        let key = PrivateKey::from_rsa_pkcs1_der(IDP_KEY_DER).unwrap();
        let cert = Certificate::from_der(IDP_CERT_DER).unwrap();
        (key, UrlVerifier::from_certificate(&cert).unwrap())
    }

    fn ec_pair() -> (PrivateKey, UrlVerifier) {
        let key = PrivateKey::from_pem(EC_KEY_PEM).unwrap();
        let cert = Certificate::from_der(EC_CERT_DER).unwrap();
        (key, UrlVerifier::from_certificate(&cert).unwrap())
    }

    #[test]
    fn rsa_and_ecdsa_round_trip_request_response_and_query() {
        let (rsa_key, rsa_verifier) = rsa_pair();
        let signed_req = sign_url(
            "https://idp.example.com/sso?SAMLRequest=abc%2Bdef#frag",
            &rsa_key,
        )
        .unwrap();
        assert!(signed_req.ends_with("#frag"));
        let verified_req = rsa_verifier.verify_request_url(&signed_req).unwrap();
        assert_eq!(verified_req.raw_payload(), "abc%2Bdef");
        assert_eq!(verified_req.raw_relay_state(), None);
        assert_eq!(
            verified_req.signature_algorithm(),
            SignatureAlgorithm::RsaSha256
        );
        let (_, query, _) = split_uri_query_fragment(&signed_req);
        assert_eq!(
            rsa_verifier.verify_request_query(query.unwrap()).unwrap(),
            verified_req
        );
        let uri_ref = signed_req.strip_prefix("https://idp.example.com").unwrap();
        assert_eq!(
            rsa_verifier.verify_request_url(uri_ref).unwrap(),
            verified_req
        );

        let (ec_key, ec_verifier) = ec_pair();
        let signed_resp = sign_url(
            "https://sp.example.com/slo?SAMLResponse=xyz%3D&RelayState=home%20page",
            &ec_key,
        )
        .unwrap();
        let verified_resp = ec_verifier.verify_response_url(&signed_resp).unwrap();
        assert_eq!(verified_resp.raw_payload(), "xyz%3D");
        assert_eq!(verified_resp.raw_relay_state(), Some("home%20page"));
        assert_eq!(
            verified_resp.signature_algorithm(),
            SignatureAlgorithm::EcdsaSha256
        );

        let (_, resp_query, _) = split_uri_query_fragment(&signed_resp);
        let raw_sig = extract_raw_saml_params(resp_query.unwrap())
            .unwrap()
            .signature
            .unwrap();
        let sig_bytes = general_purpose::STANDARD
            .decode(percent_decode_form_strict(raw_sig).unwrap())
            .unwrap();
        assert_eq!(sig_bytes.len(), 64);
    }

    #[test]
    fn ecdsa_p384_and_p521_round_trip_and_rsa_sha384_512() {
        for (spec, expected_alg, expected_len) in [
            (KeySpec::EcP384, SignatureAlgorithm::EcdsaSha384.uri(), 96),
            (KeySpec::EcP521, SignatureAlgorithm::EcdsaSha512.uri(), 132),
        ] {
            let key = PrivateKey::generate(spec).unwrap();
            let verifier = UrlVerifier::new(key.public_key());
            let signed = sign_url(
                "https://idp.example.com/sso?SAMLRequest=abc&RelayState=st",
                &key,
            )
            .unwrap();
            let (_, query, _) = split_uri_query_fragment(&signed);
            let params = extract_raw_saml_params(query.unwrap()).unwrap();
            assert_eq!(
                percent_decode_form_strict(params.sig_alg.unwrap()).unwrap(),
                expected_alg
            );
            let sig_bytes = general_purpose::STANDARD
                .decode(percent_decode_form_strict(params.signature.unwrap()).unwrap())
                .unwrap();
            assert_eq!(sig_bytes.len(), expected_len);
            verifier.verify_request_url(&signed).unwrap();
        }

        let (rsa_key, rsa_verifier) = rsa_pair();
        for alg in [SignatureAlgorithm::RsaSha384, SignatureAlgorithm::RsaSha512] {
            let encoded_alg = rfc3986_percent_encode(alg.uri());
            let to_sign = format!("SAMLRequest=payload&SigAlg={encoded_alg}");
            let sig = signing::sign(&rsa_key, alg, to_sign.as_bytes()).unwrap();
            let url = format!(
                "https://idp.example.com/sso?{to_sign}&Signature={}",
                rfc3986_percent_encode(&encode_base64_compact(&sig))
            );
            rsa_verifier.verify_request_url(&url).unwrap();
        }
    }

    #[test]
    fn preserves_raw_encoding_apostrophe_and_hostless_uri() {
        let (rsa_key, rsa_verifier) = rsa_pair();
        let url =
            "https://idp.example.com/sso?tenant=1&RelayState=foo%20bar&SAMLRequest=abc%2bdef%3d";
        let signed = sign_url(url, &rsa_key).unwrap();
        let (_, query, _) = split_uri_query_fragment(&signed);
        let query = query.unwrap();
        assert!(query.starts_with("tenant=1&RelayState=foo%20bar&SAMLRequest=abc%2bdef%3d&"));
        rsa_verifier.verify_request_url(&signed).unwrap();

        let uppercased = format!(
            "https://idp.example.com/sso?{}",
            query.replace("%2b", "%2B")
        );
        assert!(matches!(
            rsa_verifier.verify_request_url(&uppercased),
            Err(UrlVerifierError::InvalidSignature)
        ));

        let encoded_alg = rfc3986_percent_encode(SignatureAlgorithm::RsaSha256.uri());
        let to_sign = format!("SAMLRequest=abc&RelayState=a'b&SigAlg={encoded_alg}");
        let sig = rfc3986_percent_encode(&encode_base64_compact(
            &signing::sign(&rsa_key, SignatureAlgorithm::RsaSha256, to_sign.as_bytes()).unwrap(),
        ));
        let uri = format!("/sso?{to_sign}&Signature={sig}#ignored?SAMLResponse=evil");
        rsa_verifier.verify_request_url(&uri).unwrap();

        let urn_signed = sign_url("urn:example:saml?SAMLRequest=abc", &rsa_key).unwrap();
        rsa_verifier.verify_request_url(&urn_signed).unwrap();
    }

    #[test]
    fn rejects_controls_fragments_oversize_sig_duplicates_and_small_keys() {
        let (rsa_key, verifier) = rsa_pair();
        let encoded_alg = rfc3986_percent_encode(SignatureAlgorithm::RsaSha256.uri());

        for bad_char in [' ', '\t', '\r', '\n', '\x00', '\x7f'] {
            let bad = format!("/sso?SAMLRequest=ab{bad_char}c&SigAlg={encoded_alg}&Signature=AA==");
            assert!(matches!(
                verifier.verify_request_url(&bad),
                Err(UrlVerifierError::InvalidUrl(_))
            ));
            assert!(matches!(
                sign_url(&bad, &rsa_key),
                Err(UrlVerifierError::InvalidUrl(_))
            ));
        }

        // `verify_*_query` rejects `#` and oversized `Signature`.
        assert!(matches!(
            verifier.verify_request_query(&format!(
                "SAMLRequest=a&SigAlg={encoded_alg}&Signature=AA==#frag"
            )),
            Err(UrlVerifierError::InvalidRedirectUrl(_))
        ));
        let huge_sig = "A".repeat(MAX_RAW_SIGNATURE_BYTES + 1);
        assert!(matches!(
            verifier.verify_request_query(&format!(
                "SAMLRequest=a&SigAlg={encoded_alg}&Signature={huge_sig}"
            )),
            Err(UrlVerifierError::InvalidRedirectUrl(_))
        ));

        let huge_alg = "a".repeat(MAX_RAW_SIG_ALG_BYTES + 1);
        assert!(matches!(
            verifier
                .verify_request_query(&format!("SAMLRequest=a&SigAlg={huge_alg}&Signature=AA==")),
            Err(UrlVerifierError::InvalidRedirectUrl(_))
        ));

        for (query, expected) in [
            (
                "SAMLRequest=a&%53AMLRequest=b&SigAlg=x&Signature=AA==",
                "SAMLRequest",
            ),
            (
                "%53AMLRequest=a&SAMLRequest=b&SigAlg=x&Signature=AA==",
                "SAMLRequest",
            ),
            ("SAMLRequest=a&SigAlg=x&SigAlg=y&Signature=AA==", "SigAlg"),
            (
                "SAMLRequest=a&SigAlg=x&Signature=AA==&Signature=BB==",
                "Signature",
            ),
        ] {
            assert!(matches!(
                verifier.verify_request_query(query),
                Err(UrlVerifierError::DuplicateParameter(p)) if p == expected
            ));
        }

        assert!(matches!(
            verifier.verify_request_query("SAMLRequest=a&SAMLResponse=b&SigAlg=x&Signature=AA=="),
            Err(UrlVerifierError::InvalidRedirectUrl(_))
        ));
        // Bare reserved SAML parameters (plain or percent-encoded) are rejected.
        for bare in ["SAMLRequest", "%53AMLRequest", "SAMLRequest=a&RelayState"] {
            assert!(matches!(
                verifier.verify_request_query(&format!("{bare}&SigAlg=x&Signature=AA==")),
                Err(UrlVerifierError::InvalidRedirectUrl(_))
            ));
            assert!(matches!(
                sign_url(&format!("/sso?{bare}"), &rsa_key),
                Err(UrlVerifierError::InvalidRedirectUrl(_))
            ));
        }

        // Lone percent-encoded SAML parameter name is rejected (while duplicates keep precedence).
        assert!(matches!(
            verifier.verify_request_query(&format!(
                "%53AMLRequest=abc&SigAlg={encoded_alg}&Signature=AA=="
            )),
            Err(UrlVerifierError::InvalidRedirectUrl(_))
        ));
        assert!(matches!(
            sign_url("/sso?%53AMLRequest=abc", &rsa_key),
            Err(UrlVerifierError::InvalidRedirectUrl(_))
        ));

        // Valueless non-SAML query parameters are preserved and accepted.
        let with_bare_flag = sign_url(
            "https://idp.example.com/sso?bareflag&SAMLRequest=abc&other",
            &rsa_key,
        )
        .unwrap();
        assert!(with_bare_flag.contains("?bareflag&SAMLRequest=abc&other&SigAlg="));
        verifier.verify_request_url(&with_bare_flag).unwrap();
        assert!(matches!(
            verifier.verify_request_query(&format!(
                "SAMLRequest=abc&SigAlg={encoded_alg}&Signature=AA+A"
            )),
            Err(UrlVerifierError::InvalidBase64(_))
        ));

        // 1024-bit RSA key is rejected by default `sign_url`, allowed via `sign_url_with`,
        // rejected by default verifier policy, and accepted with `min_rsa_bits(1024)`.
        let small_key = PrivateKey::from_rsa_pkcs1_der(SMALL_KEY_DER).unwrap();
        let small_cert = Certificate::from_der(SMALL_CERT_DER).unwrap();
        assert!(matches!(
            sign_url("https://idp.example.com/sso?SAMLRequest=abc", &small_key),
            Err(UrlVerifierError::KeyTooSmall {
                bits: 1024,
                min_bits: 2048
            })
        ));
        let legacy_policy = SignaturePolicy::default().with_min_rsa_bits(1024);
        let small_signed = sign_url_with(
            "https://idp.example.com/sso?SAMLRequest=abc",
            &small_key,
            SignatureAlgorithm::RsaSha256,
            &legacy_policy,
        )
        .unwrap();
        let small_verifier = UrlVerifier::from_certificate(&small_cert).unwrap();
        assert!(matches!(
            small_verifier.verify_request_url(&small_signed),
            Err(UrlVerifierError::KeyTooSmall {
                bits: 1024,
                min_bits: 2048
            })
        ));
        small_verifier
            .with_policy(legacy_policy)
            .verify_request_url(&small_signed)
            .unwrap();

        // Algorithm mismatch is reported before minimum RSA key size.
        let encoded_ec_alg = rfc3986_percent_encode(SignatureAlgorithm::EcdsaSha256.uri());
        assert!(matches!(
            UrlVerifier::new(small_key.public_key()).verify_request_query(&format!(
                "SAMLRequest=abc&SigAlg={encoded_ec_alg}&Signature=AA=="
            )),
            Err(UrlVerifierError::KeyAlgorithmMismatch)
        ));
    }

    #[test]
    fn accepts_high_s_ecdsa_and_strict_der_only_on_redirect() {
        use p256::elliptic_curve::scalar::IsHigh as _;

        macro_rules! check_high_s {
            ($spec:expr, $alg:expr, $sig_ty:ty) => {{
                let key = PrivateKey::generate($spec).unwrap();
                let verifier = UrlVerifier::new(key.public_key());
                let encoded_alg = rfc3986_percent_encode($alg.uri());
                let to_sign = format!("SAMLRequest=abc&SigAlg={encoded_alg}");
                let raw = signing::sign(&key, $alg, to_sign.as_bytes()).unwrap();
                let sig = <$sig_ty>::from_slice(&raw).unwrap();
                let (r, s) = sig.split_scalars();
                let high_s = if bool::from(s.is_high()) { s } else { -s };
                assert!(bool::from(high_s.is_high()));
                let high_sig = <$sig_ty>::from_scalars(r, high_s).unwrap();
                let encoded_sig =
                    rfc3986_percent_encode(&encode_base64_compact(&high_sig.to_bytes()));
                let url = format!("https://idp.example.com/sso?{to_sign}&Signature={encoded_sig}");
                verifier.verify_request_url(&url).unwrap();

                let der = high_sig.to_der();
                let check_der = |bytes: &[u8]| {
                    let encoded = rfc3986_percent_encode(&encode_base64_compact(bytes));
                    verifier
                        .verify_request_query(&format!("{to_sign}&Signature={encoded}"))
                        .map(|_| ())
                };
                check_der(der.as_bytes()).unwrap();
                assert!(
                    !signing::verify(&key.public_key(), $alg, to_sign.as_bytes(), der.as_bytes())
                        .unwrap()
                );
                let mut trailing = der.as_bytes().to_vec();
                trailing.push(0);
                assert!(matches!(
                    check_der(&trailing),
                    Err(UrlVerifierError::InvalidSignature)
                ));
            }};
        }

        check_high_s!(
            KeySpec::EcP256,
            SignatureAlgorithm::EcdsaSha256,
            p256::ecdsa::Signature
        );
        check_high_s!(
            KeySpec::EcP384,
            SignatureAlgorithm::EcdsaSha384,
            p384::ecdsa::Signature
        );
        check_high_s!(
            KeySpec::EcP521,
            SignatureAlgorithm::EcdsaSha512,
            p521::ecdsa::Signature
        );
    }

    #[test]
    fn saml_encoding_is_reserved_but_not_signed() {
        let (key, verifier) = ec_pair();
        let unsigned =
            "https://example.org/?SAMLEncoding=urn%3Aencoding&SAMLRequest=a%2Bb&RelayState=%23";
        let signed = sign_url(unsigned, &key).unwrap();
        let parts = extract_redirect_request_url(&signed, 128).unwrap();
        assert_eq!(parts.saml_encoding, Some("urn%3Aencoding"));
        verifier
            .verify_request_url(&signed.replace("urn%3Aencoding", "other"))
            .unwrap();
        let (alg, signature) = sign_redirect_request_params_with_alg_policy_and_rng(
            parts.payload,
            parts.relay_state,
            &key,
            key.default_signature_algorithm(),
            &verifier.policy,
            &mut SystemRng,
        )
        .unwrap();
        assert_eq!(parts.sig_alg, Some(alg));
        assert_eq!(parts.signature, Some(signature.as_str()));
        verifier
            .verify_request_query(&format!(
                "SAMLRequest=a%2Bb&RelayState=%23&SigAlg={alg}&Signature={signature}"
            ))
            .unwrap();
        for bad in [
            "SAMLEncoding",
            "SAMLEncoding=a&SAMLEncoding=b",
            "samlencoding=x",
            "%53AMLEncoding=x",
        ] {
            let query = format!("SAMLRequest=a&{bad}");
            assert!(extract_redirect_request_query(&query, 128).is_err());
            assert!(sign_url(&format!("?{query}"), &key).is_err());
        }
    }

    #[test]
    fn relay_state_limits_decoded_outbound_octets_only() {
        let (key, verifier) = ec_pair();
        let alg = key.default_signature_algorithm();
        let encoded_alg = alg.encoded_uri();
        for relay in ["a".repeat(80), "%C3%A9".repeat(40), "%FF".repeat(80)] {
            let url = format!("?SAMLRequest=req&RelayState={relay}");
            verifier
                .verify_request_url(&sign_url(&url, &key).unwrap())
                .unwrap();
            let long = format!("{relay}+");
            let query = format!("SAMLRequest=req&RelayState={long}");
            assert!(matches!(
                sign_url(&format!("?{query}"), &key),
                Err(UrlVerifierError::RelayStateTooLong { actual: 81 })
            ));
            assert!(matches!(
                sign_redirect_request_params_with_alg_policy_and_rng(
                    "req",
                    Some(&long),
                    &key,
                    alg,
                    &verifier.policy,
                    &mut SystemRng
                ),
                Err(UrlVerifierError::RelayStateTooLong { actual: 81 })
            ));
            let input = format!("{query}&SigAlg={encoded_alg}");
            let signature = signing::sign(&key, alg, input.as_bytes()).unwrap();
            let encoded = rfc3986_percent_encode(&encode_base64_compact(&signature));
            let inbound = format!("{input}&Signature={encoded}");
            assert_eq!(
                verifier
                    .verify_request_query(&inbound)
                    .unwrap()
                    .raw_relay_state(),
                Some(long.as_str())
            );
        }
        assert!(matches!(
            sign_url("?SAMLResponse=x&RelayState=%0", &key),
            Err(UrlVerifierError::InvalidUrl(
                UrlError::InvalidPercentEncoding
            ))
        ));
    }

    #[test]
    fn redirect_key_errors_precede_lazy_base64_decoding() {
        let (rsa, _) = rsa_pair();
        let (ec, _) = ec_pair();
        let alg = SignatureAlgorithm::RsaSha256.encoded_uri();
        let query = format!("SAMLRequest=abc&SigAlg={alg}&Signature=!");
        assert!(matches!(
            UrlVerifier::new(ec.public_key()).verify_request_query(&query),
            Err(UrlVerifierError::KeyAlgorithmMismatch)
        ));
        let verifier = UrlVerifier::from_public_keys([ec.public_key(), rsa.public_key()]).unwrap();
        assert!(matches!(
            verifier.verify_request_query(&query),
            Err(UrlVerifierError::InvalidBase64(_))
        ));
    }

    #[test]
    #[should_panic(expected = "raw_payload must come from")]
    fn extracted_parts_assert_raw_value_preconditions() {
        let _ = verify_redirect_request_parts(
            16,
            "a&b",
            None,
            "alg",
            "sig",
            &[],
            &SignaturePolicy::default(),
        );
    }

    #[test]
    fn edge_cases_empty_values_malformed_keys_algorithms_and_c1_controls() {
        let (rsa_key, rsa_verifier) = rsa_pair();
        let (ec_key, ec_verifier) = ec_pair();
        let encoded_rsa_alg = rfc3986_percent_encode(SignatureAlgorithm::RsaSha256.uri());

        // Empty SAMLRequest= / SAMLResponse= are rejected on both sign and verify.
        assert!(matches!(
            sign_url("https://idp.example.com/sso?SAMLRequest=", &rsa_key),
            Err(UrlVerifierError::InvalidRedirectUrl(_))
        ));
        assert!(matches!(
            sign_url("https://idp.example.com/sso?SAMLResponse=", &rsa_key),
            Err(UrlVerifierError::InvalidRedirectUrl(_))
        ));
        let empty_to_sign = format!("SAMLRequest=&SigAlg={encoded_rsa_alg}");
        let empty_sig = rfc3986_percent_encode(&encode_base64_compact(
            &signing::sign(
                &rsa_key,
                SignatureAlgorithm::RsaSha256,
                empty_to_sign.as_bytes(),
            )
            .unwrap(),
        ));
        assert!(matches!(
            rsa_verifier.verify_request_query(&format!("{empty_to_sign}&Signature={empty_sig}")),
            Err(UrlVerifierError::InvalidRedirectUrl(_))
        ));

        // Empty SigAlg= and Signature= are rejected.
        assert!(matches!(
            rsa_verifier.verify_request_query("SAMLRequest=abc&SigAlg=&Signature=AA=="),
            Err(UrlVerifierError::InvalidSignatureAlgorithm(alg)) if alg.is_empty()
        ));
        assert!(matches!(
            rsa_verifier.verify_request_query(&format!(
                "SAMLRequest=abc&SigAlg={encoded_rsa_alg}&Signature="
            )),
            Err(UrlVerifierError::InvalidSignature)
        ));

        // RelayState= (empty) vs absent produce distinct signatures and are not interchangeable.
        let without_rs = sign_url("https://idp.example.com/sso?SAMLRequest=abc", &ec_key).unwrap();
        let with_empty_rs = sign_url(
            "https://idp.example.com/sso?SAMLRequest=abc&RelayState=",
            &ec_key,
        )
        .unwrap();
        let sig_without = extract_raw_saml_params(split_uri_query_fragment(&without_rs).1.unwrap())
            .unwrap()
            .signature
            .unwrap();
        let sig_with_empty =
            extract_raw_saml_params(split_uri_query_fragment(&with_empty_rs).1.unwrap())
                .unwrap()
                .signature
                .unwrap();
        assert_ne!(sig_without, sig_with_empty);
        ec_verifier.verify_request_url(&without_rs).unwrap();
        ec_verifier.verify_request_url(&with_empty_rs).unwrap();
        assert!(matches!(
            ec_verifier.verify_request_url(&with_empty_rs.replace("&RelayState=", "")),
            Err(UrlVerifierError::InvalidSignature)
        ));

        // Empty segments (`&&`) are ignored without corrupting signing or verification.
        let empty_segs =
            sign_url("https://idp.example.com/sso?&&SAMLRequest=abc&&", &rsa_key).unwrap();
        rsa_verifier.verify_request_url(&empty_segs).unwrap();

        // Malformed percent-encoding in non-SAML keys is rejected.
        for bad_key in ["foo%ZZ=1", "foo%ZZ"] {
            assert!(matches!(
                rsa_verifier.verify_request_query(&format!(
                    "{bad_key}&SAMLRequest=abc&SigAlg={encoded_rsa_alg}&Signature=AA=="
                )),
                Err(UrlVerifierError::InvalidUrl(_))
            ));
            assert!(matches!(
                sign_url(&format!("/sso?{bad_key}&SAMLRequest=abc"), &rsa_key),
                Err(UrlVerifierError::InvalidUrl(_))
            ));
        }

        // Trailing `&` does not double separators; pre-existing SigAlg/Signature are rejected.
        let trailing_amp =
            sign_url("https://idp.example.com/sso?SAMLRequest=abc&", &rsa_key).unwrap();
        assert!(trailing_amp.contains("?SAMLRequest=abc&SigAlg="));
        rsa_verifier.verify_request_url(&trailing_amp).unwrap();
        assert!(matches!(
            sign_url("/sso?SAMLRequest=abc&%53igAlg=x", &rsa_key),
            Err(UrlVerifierError::DuplicateParameter("SigAlg"))
        ));
        assert!(matches!(
            sign_url("/sso?SAMLRequest=abc&Signature=x", &rsa_key),
            Err(UrlVerifierError::DuplicateParameter("Signature"))
        ));

        // Leading `?` in query is rejected as InvalidRedirectUrl; `#?SAMLRequest=...` fragment is ignored.
        assert!(matches!(
            rsa_verifier.verify_request_query(&format!(
                "?SAMLRequest=abc&SigAlg={encoded_rsa_alg}&Signature=AA=="
            )),
            Err(UrlVerifierError::InvalidRedirectUrl(_))
        ));
        assert!(matches!(
            rsa_verifier.verify_request_query(&format!(
                "?SAMLRequest=evil&SAMLRequest=good&SigAlg={encoded_rsa_alg}&Signature=AA=="
            )),
            Err(UrlVerifierError::InvalidRedirectUrl(_))
        ));
        assert!(matches!(
            rsa_verifier.verify_request_url(&format!(
                "https://idp.example.com/sso#?SAMLRequest=abc&SigAlg={encoded_rsa_alg}&Signature=AA=="
            )),
            Err(UrlVerifierError::MissingParameter("SAMLRequest"))
        ));

        // KeyAlgorithmMismatch and disallowed RsaSha224 / RsaSha1.
        let rsa_signed = sign_url("https://idp.example.com/sso?SAMLRequest=abc", &rsa_key).unwrap();
        assert!(matches!(
            ec_verifier.verify_request_url(&rsa_signed),
            Err(UrlVerifierError::KeyAlgorithmMismatch)
        ));
        assert!(matches!(
            rsa_verifier.verify_request_url(&without_rs),
            Err(UrlVerifierError::KeyAlgorithmMismatch)
        ));
        for disallowed in [SignatureAlgorithm::RsaSha224, SignatureAlgorithm::RsaSha1] {
            let enc = rfc3986_percent_encode(disallowed.uri());
            assert!(matches!(
                rsa_verifier.verify_request_query(&format!(
                    "SAMLRequest=abc&SigAlg={enc}&Signature=AA=="
                )),
                Err(UrlVerifierError::InvalidSignatureAlgorithm(alg)) if alg == disallowed.uri()
            ));
        }

        // C1 control characters, non-ASCII whitespace, and printable non-ASCII are rejected.
        for bad_char in ['\u{0080}', '\u{0085}', '\u{009f}', '\u{00a0}'] {
            let bad_query =
                format!("SAMLRequest=ab{bad_char}c&SigAlg={encoded_rsa_alg}&Signature=AA==");
            let bad_url = format!("/sso?{bad_query}");
            assert!(matches!(
                rsa_verifier.verify_request_url(&bad_url),
                Err(UrlVerifierError::InvalidUrl(_))
            ));
            assert!(matches!(
                rsa_verifier.verify_request_query(&bad_query),
                Err(UrlVerifierError::InvalidUrl(_))
            ));
            assert!(matches!(
                sign_url(&bad_url, &rsa_key),
                Err(UrlVerifierError::InvalidUrl(_))
            ));
        }

        let non_ascii_query =
            format!("SAMLRequest=abc&RelayState=café&SigAlg={encoded_rsa_alg}&Signature=AA==");
        let non_ascii_url = format!("/sso?{non_ascii_query}");
        assert!(matches!(
            rsa_verifier.verify_request_url(&non_ascii_url),
            Err(UrlVerifierError::InvalidUrl(_))
        ));
        assert!(matches!(
            rsa_verifier.verify_request_query(&non_ascii_query),
            Err(UrlVerifierError::InvalidUrl(_))
        ));
        assert!(matches!(
            sign_url(&non_ascii_url, &rsa_key),
            Err(UrlVerifierError::InvalidUrl(UrlError::InvalidCharacter))
        ));
    }

    #[test]
    fn multi_key_semicolon_case_variant_oversize_and_sign_url_with() {
        let (rsa_key, rsa_verifier) = rsa_pair();
        let (ec_key, _) = ec_pair();
        let rsa_cert = Certificate::from_der(IDP_CERT_DER).unwrap();
        let ec_cert = Certificate::from_der(EC_CERT_DER).unwrap();
        let encoded_rsa_alg = rfc3986_percent_encode(SignatureAlgorithm::RsaSha256.uri());

        // `from_certificates` and `from_public_keys` verify against any matching key and reject empty.
        assert!(matches!(
            UrlVerifier::from_certificates(&[]),
            Err(UrlVerifierError::Crypto(CryptoError::EmptyCertificates))
        ));
        assert!(matches!(
            UrlVerifier::from_public_keys(Vec::new()),
            Err(UrlVerifierError::Crypto(CryptoError::EmptyCertificates))
        ));
        let multi = UrlVerifier::from_certificates(&[rsa_cert, ec_cert]).unwrap();
        let signed_ec = sign_url(
            "https://idp.example.com/sso?SAMLRequest=abc&RelayState=rs",
            &ec_key,
        )
        .unwrap();
        let signed_rsa384 = sign_url_with(
            "https://idp.example.com/sso?SAMLRequest=def",
            &rsa_key,
            SignatureAlgorithm::RsaSha384,
            default_policy(),
        )
        .unwrap();
        assert_eq!(
            multi
                .verify_request_url(&signed_ec)
                .unwrap()
                .signature_algorithm(),
            SignatureAlgorithm::EcdsaSha256
        );
        assert_eq!(
            multi
                .verify_request_url(&signed_rsa384)
                .unwrap()
                .signature_algorithm(),
            SignatureAlgorithm::RsaSha384
        );

        // `sign_url_with` rejects disallowed algorithm and mismatched key algorithm.
        assert!(matches!(
            sign_url_with(
                "https://idp.example.com/sso?SAMLRequest=def",
                &rsa_key,
                SignatureAlgorithm::RsaSha224,
                default_policy(),
            ),
            Err(UrlVerifierError::InvalidSignatureAlgorithm(_))
        ));
        assert!(matches!(
            sign_url_with(
                "https://idp.example.com/sso?SAMLRequest=def",
                &ec_key,
                SignatureAlgorithm::RsaSha256,
                default_policy(),
            ),
            Err(UrlVerifierError::KeyAlgorithmMismatch)
        ));

        // `;` anywhere in raw query string is rejected (including in values).
        for bad_q in [
            format!("SAMLRequest=abc;evil=1&SigAlg={encoded_rsa_alg}&Signature=AA=="),
            format!("foo=1;SAMLRequest=abc&SigAlg={encoded_rsa_alg}&Signature=AA=="),
        ] {
            assert!(matches!(
                rsa_verifier.verify_request_query(&bad_q),
                Err(UrlVerifierError::InvalidRedirectUrl(_))
            ));
            assert!(matches!(
                sign_url(&format!("/sso?{bad_q}"), &rsa_key),
                Err(UrlVerifierError::InvalidRedirectUrl(_))
            ));
        }

        // Case-variant reserved SAML parameter names are rejected (with or without `=`).
        for variant in [
            "samlrequest=abc",
            "SamlResponse=abc",
            "SAMLRequest=abc&relaystate=1",
            "SAMLRequest=abc&sigalg=x",
            "SAMLRequest=abc&signature=x",
            "SAMLRequest=abc&samlrequest",
            "SAMLRequest=abc&%73amlrequest=1",
        ] {
            assert!(matches!(
                rsa_verifier.verify_request_query(&format!(
                    "{variant}&SigAlg={encoded_rsa_alg}&Signature=AA=="
                )),
                Err(UrlVerifierError::InvalidRedirectUrl(_))
            ));
            assert!(matches!(
                sign_url(&format!("/sso?{variant}"), &rsa_key),
                Err(UrlVerifierError::InvalidRedirectUrl(_))
            ));
        }

        // Combined payload + RelayState length is bounded by `policy.max_xml_bytes`.
        let small_limit = SignaturePolicy::default().with_max_xml_bytes(10);
        assert!(matches!(
            sign_url_with(
                "https://idp.example.com/sso?SAMLRequest=123456&RelayState=78901",
                &rsa_key,
                SignatureAlgorithm::RsaSha256,
                &small_limit,
            ),
            Err(UrlVerifierError::InvalidRedirectUrl(_))
        ));
        let ok_signed = sign_url(
            "https://idp.example.com/sso?SAMLRequest=123456&RelayState=78901",
            &rsa_key,
        )
        .unwrap();
        assert!(matches!(
            rsa_verifier
                .clone()
                .with_policy(small_limit)
                .verify_request_url(&ok_signed),
            Err(UrlVerifierError::InvalidRedirectUrl(_))
        ));
        assert_eq!(
            UrlVerifierError::KeyAlgorithmMismatch.to_string(),
            "Key type does not match signature algorithm"
        );
    }

    fn ed25519_cert() -> Certificate {
        use der::Encode as _;
        use der::asn1::BitStringRef;
        use spki::{AlgorithmIdentifierRef, SubjectPublicKeyInfoRef};

        let ed_spki = SubjectPublicKeyInfoRef {
            algorithm: AlgorithmIdentifierRef {
                oid: der::oid::ObjectIdentifier::new_unwrap("1.3.101.112"),
                parameters: None,
            },
            subject_public_key: BitStringRef::from_bytes(&[0x42u8; 32]).unwrap(),
        }
        .to_der()
        .unwrap();

        let cert_der =
            crate::x509::tests::build_test_cert(IDP_CERT_DER, None, Some(&ed_spki), None);
        let cert = Certificate::from_der(cert_der).unwrap();
        assert!(matches!(
            cert.public_key(),
            Err(CryptoError::UnsupportedKeyAlgorithm { ref oid }) if oid == "1.3.101.112"
        ));
        cert
    }

    #[test]
    fn from_certificates_skips_unsupported_key_and_preserves_matched_key_index() {
        let (rsa_key, _) = rsa_pair();
        let (ec_key, _) = ec_pair();
        let rsa_cert = Certificate::from_der(IDP_CERT_DER).unwrap();
        let ec_cert = Certificate::from_der(EC_CERT_DER).unwrap();
        let ed_cert = ed25519_cert();

        assert!(matches!(
            UrlVerifier::from_certificates(std::slice::from_ref(&ed_cert)),
            Err(UrlVerifierError::Crypto(
                CryptoError::UnsupportedKeyAlgorithm { ref oid }
            )) if oid == "1.3.101.112"
        ));

        let verifier = UrlVerifier::from_certificates(&[ed_cert, rsa_cert, ec_cert]).unwrap();
        let signed_rsa = sign_url("https://idp.example.com/sso?SAMLRequest=abc", &rsa_key).unwrap();
        let signed_ec = sign_url("https://idp.example.com/sso?SAMLRequest=abc", &ec_key).unwrap();
        assert_eq!(
            verifier
                .verify_request_url(&signed_rsa)
                .unwrap()
                .matched_key_index(),
            1
        );
        assert_eq!(
            verifier
                .verify_request_url(&signed_ec)
                .unwrap()
                .matched_key_index(),
            2
        );

        let via_array =
            UrlVerifier::from_public_keys([rsa_key.public_key(), ec_key.public_key()]).unwrap();
        assert_eq!(
            via_array
                .verify_request_url(&signed_rsa)
                .unwrap()
                .matched_key_index(),
            0
        );
        assert_eq!(
            via_array
                .verify_request_url(&signed_ec)
                .unwrap()
                .matched_key_index(),
            1
        );
    }

    #[test]
    fn extracts_and_verifies_redirect_request_parts() {
        let (rsa_key, _) = rsa_pair();
        let (ec_key, _) = ec_pair();
        let rsa_cert = Certificate::from_der(IDP_CERT_DER).unwrap();
        let ec_cert = Certificate::from_der(EC_CERT_DER).unwrap();
        let ed_cert = ed25519_cert();
        let policy = SignaturePolicy::default();

        // Unsigned query with empty RelayState=.
        let parts =
            extract_redirect_request_query("SAMLRequest=abc%2Bdef&RelayState=", 128).unwrap();
        assert_eq!(
            parts,
            RedirectRequestParts {
                raw_query: "SAMLRequest=abc%2Bdef&RelayState=",
                payload: "abc%2Bdef",
                relay_state: Some(""),
                saml_encoding: None,
                sig_alg: None,
                signature: None,
            }
        );

        // Query helper rejects leading '?', '#', missing SAMLRequest, and duplicate SAMLRequest.
        assert!(matches!(
            extract_redirect_request_query("?SAMLRequest=abc", 128),
            Err(UrlVerifierError::InvalidRedirectUrl(_))
        ));
        assert!(matches!(
            extract_redirect_request_query("SAMLRequest=abc#frag", 128),
            Err(UrlVerifierError::InvalidRedirectUrl(_))
        ));
        assert!(matches!(
            extract_redirect_request_query("RelayState=rs", 128),
            Err(UrlVerifierError::MissingParameter("SAMLRequest"))
        ));
        assert!(matches!(
            extract_redirect_request_query("SAMLRequest=a&SAMLRequest=b", 128),
            Err(UrlVerifierError::DuplicateParameter("SAMLRequest"))
        ));

        // URL helper strips prefix, leading '?' delimiter, and trailing '#fragment'.
        let url_parts = extract_redirect_request_url(
            "https://idp.example.com/sso?SAMLRequest=abc&RelayState=#frag",
            128,
        )
        .unwrap();
        assert_eq!(
            url_parts,
            RedirectRequestParts {
                raw_query: "SAMLRequest=abc&RelayState=",
                payload: "abc",
                relay_state: Some(""),
                saml_encoding: None,
                sig_alg: None,
                signature: None,
            }
        );
        assert!(matches!(
            extract_redirect_request_url("https://idp.example.com/sso", 128),
            Err(UrlVerifierError::MissingParameter("SAMLRequest"))
        ));
        assert!(matches!(
            extract_redirect_request_url("https://idp.example.com/sso?foo=bar", 128),
            Err(UrlVerifierError::MissingParameter("SAMLRequest"))
        ));
        assert!(matches!(
            extract_redirect_request_url(
                "https://idp.example.com/sso?SAMLRequest=a&SAMLRequest=b",
                128,
            ),
            Err(UrlVerifierError::DuplicateParameter("SAMLRequest"))
        ));

        // Double-'?' URL signed by `sign_url` verifies without re-applying the leading-'?' guard.
        let signed_double_q = sign_url(
            "https://idp.example.com/sso??foo=1&SAMLRequest=abc%2Bdef&RelayState=#frag",
            &ec_key,
        )
        .unwrap();
        let signed_parts =
            extract_redirect_request_url(&signed_double_q, policy.max_xml_bytes).unwrap();
        assert!(signed_parts.raw_query.starts_with("?foo=1&"));
        assert!(!signed_parts.raw_query.contains('#'));
        assert_eq!(signed_parts.payload, "abc%2Bdef");
        assert_eq!(signed_parts.relay_state, Some(""));
        let sig_alg = signed_parts.sig_alg.unwrap();
        let signature = signed_parts.signature.unwrap();

        assert!(matches!(
            extract_redirect_request_query(signed_parts.raw_query, policy.max_xml_bytes),
            Err(UrlVerifierError::InvalidRedirectUrl(_))
        ));
        let certs = [ed_cert, rsa_cert, ec_cert];
        assert_eq!(
            verify_redirect_request_parts(
                signed_double_q.len(),
                signed_parts.payload,
                signed_parts.relay_state,
                sig_alg,
                signature,
                &certs,
                &policy,
            )
            .unwrap(),
            2
        );

        // Signed raw query round-trip.
        let signed_rsa = sign_url("https://idp.example.com/sso?SAMLRequest=xyz", &rsa_key).unwrap();
        let (_, rsa_query, _) = split_uri_query_fragment(&signed_rsa);
        let rsa_parts =
            extract_redirect_request_query(rsa_query.unwrap(), policy.max_xml_bytes).unwrap();
        assert_eq!(
            verify_redirect_request_parts(
                signed_rsa.len(),
                rsa_parts.payload,
                rsa_parts.relay_state,
                rsa_parts.sig_alg.unwrap(),
                rsa_parts.signature.unwrap(),
                &certs,
                &policy,
            )
            .unwrap(),
            1
        );

        // `input_len` enforces `max_xml_bytes + MAX_URL_OVERHEAD_BYTES`.
        let max_len = policy.max_xml_bytes + MAX_URL_OVERHEAD_BYTES;
        assert_eq!(
            verify_redirect_request_parts(
                max_len,
                signed_parts.payload,
                signed_parts.relay_state,
                sig_alg,
                signature,
                &certs,
                &policy,
            )
            .unwrap(),
            2
        );
        assert!(matches!(
            verify_redirect_request_parts(
                max_len + 1,
                signed_parts.payload,
                signed_parts.relay_state,
                sig_alg,
                signature,
                &certs,
                &policy,
            ),
            Err(UrlVerifierError::InvalidRedirectUrl(msg))
                if msg.contains("maximum allowed length")
        ));

        // Certificate error precedence: empty, all unsupported, algorithm mismatch, too small.
        assert!(matches!(
            verify_redirect_request_parts(
                signed_double_q.len(),
                signed_parts.payload,
                signed_parts.relay_state,
                sig_alg,
                signature,
                &[],
                &policy,
            ),
            Err(UrlVerifierError::Crypto(CryptoError::EmptyCertificates))
        ));
        assert!(matches!(
            verify_redirect_request_parts(
                signed_double_q.len(),
                signed_parts.payload,
                signed_parts.relay_state,
                sig_alg,
                signature,
                &certs[..1],
                &policy,
            ),
            Err(UrlVerifierError::Crypto(
                CryptoError::UnsupportedKeyAlgorithm { ref oid }
            )) if oid == "1.3.101.112"
        ));
        assert!(matches!(
            verify_redirect_request_parts(
                signed_double_q.len(),
                signed_parts.payload,
                signed_parts.relay_state,
                sig_alg,
                signature,
                &certs[1..2],
                &policy,
            ),
            Err(UrlVerifierError::KeyAlgorithmMismatch)
        ));
        let strict_policy = policy.with_min_rsa_bits(4096);
        assert!(matches!(
            verify_redirect_request_parts(
                signed_rsa.len(),
                rsa_parts.payload,
                rsa_parts.relay_state,
                rsa_parts.sig_alg.unwrap(),
                rsa_parts.signature.unwrap(),
                &certs[1..2],
                &strict_policy,
            ),
            Err(UrlVerifierError::KeyTooSmall {
                bits: 3072,
                min_bits: 4096,
            })
        ));
    }

    #[test]
    fn enforces_total_url_and_query_length_cap() {
        let (rsa_key, verifier) = rsa_pair();
        let policy = SignaturePolicy::default().with_max_xml_bytes(64);
        let bounded = verifier.with_policy(policy.clone());
        let max_len = policy.max_xml_bytes.saturating_add(MAX_URL_OVERHEAD_BYTES);

        // A valid URL with maximum payload + RelayState still fits comfortably under the cap.
        let payload = "a".repeat(32);
        let relay = "b".repeat(32);
        let unsigned_max =
            format!("https://idp.example.com/sso?SAMLResponse={payload}&RelayState={relay}");
        let signed_max = sign_url_with(
            &unsigned_max,
            &rsa_key,
            SignatureAlgorithm::RsaSha256,
            &policy,
        )
        .unwrap();
        assert!(signed_max.len() <= max_len);
        assert_eq!(
            bounded
                .verify_response_url(&signed_max)
                .unwrap()
                .raw_payload(),
            payload
        );

        // Max-size SAMLResponse + RelayState + SigAlg + Signature fits within the total cap.
        let max_sig_alg = "c".repeat(MAX_RAW_SIG_ALG_BYTES);
        let max_sig = "A".repeat(MAX_RAW_SIGNATURE_BYTES);
        let maxed_query = format!(
            "SAMLResponse={payload}&RelayState={relay}&SigAlg={max_sig_alg}&Signature={max_sig}"
        );
        assert!(maxed_query.len() <= max_len);
        assert!(matches!(
            bounded.verify_response_query(&maxed_query),
            Err(UrlVerifierError::InvalidSignatureAlgorithm(_))
        ));

        // Exact max_len bypasses the total length cap; max_len + 1 is rejected even when
        // SAMLRequest itself is tiny and extra padding sits in another parameter.
        let prefix_query = "SAMLRequest=a&pad=";
        let exact_query = format!("{prefix_query}{}", "x".repeat(max_len - prefix_query.len()));
        assert_eq!(exact_query.len(), max_len);
        assert!(matches!(
            bounded.verify_request_query(&exact_query),
            Err(UrlVerifierError::MissingParameter("SigAlg"))
        ));
        let over_query = format!("{exact_query}x");
        assert!(matches!(
            bounded.verify_request_query(&over_query),
            Err(UrlVerifierError::InvalidRedirectUrl(msg))
                if msg.contains("maximum allowed length")
        ));

        let prefix_url = "https://idp.example.com/sso?SAMLRequest=a&pad=";
        let over_url = format!("{prefix_url}{}", "x".repeat(max_len + 1 - prefix_url.len()));
        assert!(matches!(
            bounded.verify_request_url(&over_url),
            Err(UrlVerifierError::InvalidRedirectUrl(msg))
                if msg.contains("maximum allowed length")
        ));
        assert!(matches!(
            sign_url_with(&over_url, &rsa_key, SignatureAlgorithm::RsaSha256, &policy),
            Err(UrlVerifierError::InvalidRedirectUrl(msg))
                if msg.contains("maximum allowed length")
        ));

        // An unsigned URL at exact max_len would overflow once SigAlg and Signature are
        // appended, so sign_url_with rejects it instead of emitting an unverifiable URL.
        let exact_url = format!("{prefix_url}{}", "x".repeat(max_len - prefix_url.len()));
        assert_eq!(exact_url.len(), max_len);
        assert!(matches!(
            sign_url_with(&exact_url, &rsa_key, SignatureAlgorithm::RsaSha256, &policy),
            Err(UrlVerifierError::InvalidRedirectUrl(msg))
                if msg.contains("maximum allowed length")
        ));
    }

    #[test]
    fn min_encoded_signature_len_lower_bound_and_precheck() {
        let (rsa_key, _) = rsa_pair();
        let (p256_key, _) = ec_pair();
        let p384_key = PrivateKey::generate(KeySpec::EcP384).unwrap();
        let p521_key = PrivateKey::generate(KeySpec::EcP521).unwrap();

        let small_rsa_key = PrivateKey::from_rsa_pkcs1_der(SMALL_KEY_DER).unwrap();
        let rsa_2048_key = PrivateKey::generate(KeySpec::Rsa2048).unwrap();
        let policy = SignaturePolicy::default().with_max_xml_bytes(64);
        let max_len = policy.max_xml_bytes.saturating_add(MAX_URL_OVERHEAD_BYTES);
        let prefix = "https://idp.example.com/sso?SAMLRequest=a&pad=";

        // Cover all three `raw_len % 3` padding classes (RSA-1024: 128 % 3 == 2 -> 174;
        // RSA-2048: 256 % 3 == 1 -> 348; RSA-3072 / P-384 / P-521: 0; P-256: 64 % 3 == 1 -> 92).
        assert_eq!(
            min_encoded_signature_len(&small_rsa_key, SignatureAlgorithm::RsaSha256),
            174
        );
        assert_eq!(
            min_encoded_signature_len(&rsa_2048_key, SignatureAlgorithm::RsaSha256),
            348
        );

        for (key, alg, expected_min_len) in [
            (&rsa_key, SignatureAlgorithm::RsaSha256, 512),
            (&p256_key, SignatureAlgorithm::EcdsaSha256, 92),
            (&p384_key, SignatureAlgorithm::EcdsaSha384, 128),
            (&p521_key, SignatureAlgorithm::EcdsaSha512, 176),
        ] {
            let signed_probe = sign_url_with(
                "https://idp.example.com/sso?SAMLRequest=a",
                key,
                alg,
                &policy,
            )
            .unwrap();
            let (_, query, _) = split_uri_query_fragment(&signed_probe);
            let actual_encoded_sig = extract_raw_saml_params(query.unwrap())
                .unwrap()
                .signature
                .unwrap();
            let min_sig_len = min_encoded_signature_len(key, alg);
            assert_eq!(min_sig_len, expected_min_len, "{alg:?}");
            assert!(
                min_sig_len <= actual_encoded_sig.len(),
                "{alg:?}: min_encoded_signature_len {min_sig_len} > actual {}",
                actual_encoded_sig.len()
            );

            let encoded_sig_alg = rfc3986_percent_encode(alg.uri());
            let fixed_overhead = 1 + "SigAlg=".len() + "&Signature=".len() + encoded_sig_alg.len();
            let min_overhead = fixed_overhead + min_sig_len;

            // 1 byte past `max_len - min_overhead` fails the pre-signing length check.
            let over_min_len = max_len - min_overhead + 1;
            let unsigned_over = format!("{prefix}{}", "x".repeat(over_min_len - prefix.len()));
            assert_eq!(unsigned_over.len(), over_min_len);
            assert!(matches!(
                sign_url_with(&unsigned_over, key, alg, &policy),
                Err(UrlVerifierError::InvalidRedirectUrl(msg))
                    if msg.contains("maximum allowed length")
            ));

            // Both RSA PKCS#1 v1.5 and RFC 6979 ECDSA signatures are deterministic and
            // independent of `pad`, so exact `max_len` succeeds and `max_len + 1` is rejected
            // post-sign for every algorithm.
            let verifier = UrlVerifier::new(key.public_key()).with_policy(policy.clone());
            let exact_overhead = fixed_overhead + actual_encoded_sig.len();
            let ok_len = max_len - exact_overhead;
            let over_actual = format!("{prefix}{}", "x".repeat(ok_len + 1 - prefix.len()));
            assert!(matches!(
                sign_url_with(&over_actual, key, alg, &policy),
                Err(UrlVerifierError::InvalidRedirectUrl(msg))
                    if msg.contains("maximum allowed length")
            ));
            let unsigned_ok = format!("{prefix}{}", "x".repeat(ok_len - prefix.len()));
            let signed_ok = sign_url_with(&unsigned_ok, key, alg, &policy).unwrap();
            assert_eq!(signed_ok.len(), max_len);
            assert_eq!(
                verifier
                    .verify_request_url(&signed_ok)
                    .unwrap()
                    .raw_payload(),
                "a"
            );
        }

        // Trailing `&` (no extra separator byte) and `#fragment` (preserved after appended
        // signature) hit exact `max_len` and reject `max_len + 1`.
        let alg = SignatureAlgorithm::EcdsaSha256;
        let probe = sign_url_with(
            "https://idp.example.com/sso?SAMLRequest=a",
            &p256_key,
            alg,
            &policy,
        )
        .unwrap();
        let actual_sig_len = extract_raw_saml_params(split_uri_query_fragment(&probe).1.unwrap())
            .unwrap()
            .signature
            .unwrap()
            .len();
        let sig_params_len = "SigAlg=".len()
            + rfc3986_percent_encode(alg.uri()).len()
            + "&Signature=".len()
            + actual_sig_len;
        let p256_verifier = UrlVerifier::new(p256_key.public_key()).with_policy(policy.clone());
        for (sep_len, suffix) in [(0, "&"), (1, "#frag"), (0, "&#frag")] {
            let pad_len = max_len - (prefix.len() + suffix.len() + sep_len + sig_params_len);
            let exact = format!("{prefix}{}{suffix}", "x".repeat(pad_len));
            let signed = sign_url_with(&exact, &p256_key, alg, &policy).unwrap();
            assert_eq!(signed.len(), max_len);
            assert_eq!(
                p256_verifier
                    .verify_request_url(&signed)
                    .unwrap()
                    .raw_payload(),
                "a"
            );
            let over = format!("{prefix}{}{suffix}", "x".repeat(pad_len + 1));
            assert!(matches!(
                sign_url_with(&over, &p256_key, alg, &policy),
                Err(UrlVerifierError::InvalidRedirectUrl(msg))
                    if msg.contains("maximum allowed length")
            ));
        }
    }

    mod prop_tests {
        use std::sync::OnceLock;

        use hegel::TestCase;
        use hegel::generators as gs;

        use super::*;

        fn shared_ec_pair() -> &'static (PrivateKey, UrlVerifier) {
            static PAIR: OnceLock<(PrivateKey, UrlVerifier)> = OnceLock::new();
            PAIR.get_or_init(|| {
                let (key, verifier) = ec_pair();
                // 128 tokens of up to 3 bytes (`%3D`) each for `payload` + `relay_state` = 768 bytes.
                let policy = SignaturePolicy::default().with_max_xml_bytes(1024);
                (key, verifier.with_policy(policy))
            })
        }

        fn draw_url_like(tc: &TestCase) -> String {
            const TOKENS: &[&str] = &[
                "https://idp.example.com/sso",
                "/sso",
                "?",
                "&",
                "=",
                "#",
                ";",
                "%",
                "%20",
                "%2B",
                "%3D",
                "%73",
                "%GG",
                "+",
                "SAMLRequest",
                "SAMLResponse",
                "RelayState",
                "SigAlg",
                "Signature",
                "http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha256",
                "samlrequest",
                "foo",
                "AA==",
                "\r",
                "\n",
                "\0",
            ];
            tc.draw(gs::vecs(gs::sampled_from(TOKENS)).max_size(32))
                .concat()
        }

        fn draw_rfc3986_value(tc: &TestCase, min_len: usize, max_len: usize) -> String {
            const TOKENS: &[&str] = &[
                "a", "z", "A", "Z", "0", "9", "-", ".", "_", "~", "%20", "%2B", "%2b", "%2F", "%3D",
            ];
            tc.draw(
                gs::vecs(gs::sampled_from(TOKENS))
                    .min_size(min_len)
                    .max_size(max_len),
            )
            .concat()
        }

        fn draw_extra_param_name(tc: &TestCase) -> String {
            let mut name = tc.draw(
                gs::text()
                    .alphabet("aelmnopqrstxy01-_.")
                    .min_size(1)
                    .max_size(16),
            );
            if is_reserved_saml_param_ignore_ascii_case(&name) {
                name.push('x');
            }
            name
        }

        #[hegel::test]
        fn verify_never_panics(tc: TestCase) {
            let input = if tc.draw(gs::booleans()) {
                tc.draw(gs::text().max_size(256))
            } else {
                draw_url_like(&tc)
            };
            let (_, verifier) = shared_ec_pair();
            let _ = verifier.verify_request_url(&input);
            let _ = verifier.verify_response_url(&input);
            let _ = verifier.verify_request_query(&input);
            let _ = verifier.verify_response_query(&input);
        }

        #[hegel::test]
        fn sign_and_verify_request_round_trip(tc: TestCase) {
            let payload = draw_rfc3986_value(&tc, 1, 128);
            let relay_state = tc
                .draw(gs::booleans())
                .then(|| draw_rfc3986_value(&tc, 0, 128));
            let extra = tc
                .draw(gs::booleans())
                .then(|| (draw_extra_param_name(&tc), draw_rfc3986_value(&tc, 0, 32)));
            let extra_first = tc.draw(gs::booleans());

            let (key, verifier) = shared_ec_pair();
            let mut parts = Vec::with_capacity(3);
            if extra_first && let Some((ref k, ref v)) = extra {
                parts.push(format!("{k}={v}"));
            }
            parts.push(format!("SAMLRequest={payload}"));
            if let Some(ref rs) = relay_state {
                parts.push(format!("RelayState={rs}"));
            }
            if !extra_first && let Some((ref k, ref v)) = extra {
                parts.push(format!("{k}={v}"));
            }
            let unsigned = format!("https://idp.example.com/sso?{}", parts.join("&"));
            let signed = sign_url_with(
                &unsigned,
                key,
                SignatureAlgorithm::EcdsaSha256,
                &verifier.policy,
            );
            if let Some(rs) = &relay_state {
                let len = percent_decode_form_strict(rs).unwrap().len();
                if len > 80 {
                    assert!(
                        matches!(signed, Err(UrlVerifierError::RelayStateTooLong { actual }) if actual == len)
                    );
                    return;
                }
            }
            let signed = signed.expect("valid redirect URL must sign");
            assert!(signed.len() <= verifier.policy.max_xml_bytes + MAX_URL_OVERHEAD_BYTES);
            let verified = verifier
                .verify_request_url(&signed)
                .expect("signed redirect URL must verify");
            assert_eq!(verified.raw_payload(), payload.as_str());
            assert_eq!(verified.raw_relay_state(), relay_state.as_deref());
            assert_eq!(
                verified.signature_algorithm(),
                SignatureAlgorithm::EcdsaSha256
            );
        }

        #[hegel::test]
        fn sig_alg_from_encoded_matches_exhaustive_search(tc: TestCase) {
            let candidate = if tc.draw(gs::booleans()) {
                tc.draw(gs::text().max_size(128))
            } else {
                let alg = tc.draw(gs::sampled_from(SignatureAlgorithm::ALL));
                let mut s = alg.encoded_uri().to_owned();
                match tc.draw_silent(gs::integers::<u8>().min_value(0).max_value(3)) {
                    0 => {}
                    1 => s.make_ascii_lowercase(),
                    2 => {
                        let idx =
                            tc.draw(gs::integers::<usize>().min_value(0).max_value(s.len() - 1));
                        let replacement =
                            tc.draw(gs::sampled_from(&["a", "Z", "%", "%2f", " "][..]));
                        s.replace_range(idx..=idx, replacement);
                    }
                    _ => {
                        let suffix = tc.draw(gs::text().max_size(8));
                        s.push_str(&suffix);
                    }
                }
                s
            };

            let expected = SignatureAlgorithm::ALL
                .iter()
                .copied()
                .find(|&alg| rfc3986_percent_encode(alg.uri()) == candidate);
            assert_eq!(sig_alg_from_encoded(&candidate), expected);
        }
    }

    #[test]
    fn encoded_sig_alg_matches_rfc3986_and_fast_path_preserves_fallback() {
        for &alg in SignatureAlgorithm::ALL {
            let expected = rfc3986_percent_encode(alg.uri());
            let encoded = alg.encoded_uri();
            assert_eq!(encoded, expected, "{alg:?}");
            assert_eq!(sig_alg_from_encoded(encoded), Some(alg), "{alg:?}");
            assert_eq!(sig_alg_from_encoded(&encoded.to_ascii_lowercase()), None);
        }

        // Disallowed canonical SigAlg still returns InvalidSignatureAlgorithm with the decoded URI.
        let (_, verifier) = rsa_pair();
        let disallowed_enc = SignatureAlgorithm::RsaSha224.encoded_uri();
        assert!(matches!(
            verifier.verify_request_query(&format!(
                "SAMLRequest=abc&SigAlg={disallowed_enc}&Signature=AAAA"
            )),
            Err(UrlVerifierError::InvalidSignatureAlgorithm(uri))
                if uri == SignatureAlgorithm::RsaSha224.uri()
        ));

        // Lowercase percent-encoding still falls back to decoding and is accepted when allowed.
        let (rsa_key, rsa_verifier) = rsa_pair();
        let lower_alg = SignatureAlgorithm::RsaSha256
            .encoded_uri()
            .to_ascii_lowercase();
        let to_sign = format!("SAMLRequest=abc&SigAlg={lower_alg}");
        let sig = rfc3986_percent_encode(&encode_base64_compact(
            &signing::sign(&rsa_key, SignatureAlgorithm::RsaSha256, to_sign.as_bytes()).unwrap(),
        ));
        let query = format!("{to_sign}&Signature={sig}");
        let verified = rsa_verifier.verify_request_query(&query).unwrap();
        assert_eq!(
            verified.signature_algorithm(),
            SignatureAlgorithm::RsaSha256
        );
    }
}
