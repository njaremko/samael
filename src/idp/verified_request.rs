use std::borrow::Cow;
use std::io::{ErrorKind, Read, Write};
use std::ops::{Deref, Range};

use flate2::bufread::DeflateDecoder;
use jiff::Timestamp;
use samael_core::cert_encoding::{Base64DecodeError, decode_base64_xml_bounded};
use samael_core::ns::{
    DEFAULT_MAX_SIGNATURES, DEFAULT_MAX_XML_BYTES, NAMEID_FORMAT_ENTITY, SAML_PROTOCOL_NS,
};
use samael_core::timing::{IssueInstantStatus, TimingPolicy};
use samael_core::traits::{
    ParseError, ToXml, ToXmlDocument, XmlWriteError, XmlWriter, deserialize_xml_bounded,
    deserialize_xml_bounded_strict_root, is_valid_ncname, non_empty_trimmed, reserve_capped,
    trim_xml_ws,
};
use samael_core::url::percent_decode_form_strict;
use samael_crypto::{
    Certificate, CryptoError, RedirectRequestParts, SignaturePolicy, UrlVerifierError, VerifiedXml,
    default_policy, extract_redirect_request_query, extract_redirect_request_url,
    verify_and_extract_self_signed, verify_and_extract_signed, verify_redirect_request_parts,
};
use samael_schema::{AuthnRequest, NameIdPolicy, RequestedAuthnContext};

use super::error::Error;
use super::sp_metadata::SpMetadata;

/// Upper bound on embedded `<ds:X509Certificate>` entries examined during
/// self-signed verification, matching [`DEFAULT_MAX_SIGNATURES`] to bound work
/// against untrusted `KeyInfo` payloads.
const MAX_SELF_SIGNED_CERTIFICATES: usize = DEFAULT_MAX_SIGNATURES;

#[derive(Clone, Debug)]
struct RedirectQuerySource<'a> {
    raw_query: Cow<'a, str>,
    input_len: usize,
    payload_range: Range<usize>,
    relay_state_range: Option<Range<usize>>,
    sig_alg_range: Option<Range<usize>>,
    signature_range: Option<Range<usize>>,
    xml_len: usize,
    xml_nodes: u32,
    xml_depth: usize,
}

#[derive(Clone, Debug)]
enum RequestSource<'a> {
    Xml(Cow<'a, str>),
    RedirectQuery(Box<RedirectQuerySource<'a>>),
}

/// A parsed `AuthnRequest` whose digital signature (enveloped XML or HTTP-Redirect query)
/// has NOT yet been verified.
///
/// The parsed struct is only intended for routing (for example, looking up SP
/// metadata by `Issuer` to obtain trusted verification certificates). Never make
/// authentication or authorization decisions on [`Self::unverified_request`].
#[derive(Clone, Debug)]
pub struct UnverifiedAuthnRequest<'a> {
    request: AuthnRequest,
    source: RequestSource<'a>,
}

/// An `AuthnRequest` whose signature verified against a certificate carried inside
/// its own `<ds:KeyInfo>`.
///
/// Because the signing certificate is untrusted (supplied in the XML), this type is
/// intentionally distinct from [`VerifiedAuthnRequest`]. Callers must independently
/// establish trust in [`Self::signing_cert`] via [`Self::trust_with`] before acting on
/// [`Self::request`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SelfSignedAuthnRequest {
    request: AuthnRequest,
    signing_cert: Certificate,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct RequestData {
    request: AuthnRequest,
    raw_relay_state: Option<String>,
    is_redirect: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct VerifiedSignature {
    cert: Certificate,
    metadata_index: Option<usize>,
}

/// A cryptographically verified `AuthnRequest`, deserialized strictly from either the
/// verified pre-digest XML bytes of a root-signed document or an HTTP-Redirect query whose
/// detached signature verified.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedAuthnRequest {
    data: RequestData,
    signature: VerifiedSignature,
    verified_sp_entity_id: Option<String>,
}

/// An `AuthnRequest` that passed SAML 2.0 semantic validation against SP metadata.
///
/// [`Self::is_signed`] distinguishes verified signatures from requests accepted explicitly
/// via [`UnverifiedAuthnRequest::validate_unsigned`]. Unsigned requests do not authenticate
/// the issuer or protect the integrity of `RelayState`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ValidatedAuthnRequest {
    data: RequestData,
    signature: Option<VerifiedSignature>,
    acs_url: String,
    acs_binding: String,
    pub(super) wants_assertions_signed: bool,
}

fn deserialize_verified_authn_request(
    verified: &VerifiedXml,
    policy: &SignaturePolicy,
) -> Result<AuthnRequest, Error> {
    // The verifier only permits a non-root signature on a Response, never an AuthnRequest.
    if !verified.root_was_signed()
        || verified.root_namespace() != Some(SAML_PROTOCOL_NS)
        || verified.root_local_name() != "AuthnRequest"
    {
        return Err(Error::UnexpectedRootElement);
    }
    deserialize_xml_bounded(verified.xml(), policy.max_canonical_bytes)
        .map_err(Error::ParseAuthnRequest)
}

fn verify_authn_request_xml(
    xml: &str,
    certs: &[Certificate],
    policy: &SignaturePolicy,
) -> Result<(AuthnRequest, usize), Error> {
    let verified = verify_and_extract_signed(xml, certs, policy).map_err(|err| match err {
        CryptoError::MissingSignature => Error::NoSignature,
        CryptoError::InvalidIdAttribute { .. } => Error::InvalidRequestId,
        CryptoError::EmptyCertificates => Error::NoCertificate,
        other => Error::Crypto(other),
    })?;
    let request = deserialize_verified_authn_request(&verified, policy)?;
    Ok((request, verified.matched_cert_index()))
}

fn decode_saml_request_b64(b64: &str, max_bytes: usize) -> Result<Vec<u8>, Error> {
    decode_base64_xml_bounded(b64, max_bytes).map_err(|err| match err {
        Base64DecodeError::TooLarge { actual, max } => {
            Error::ParseAuthnRequest(ParseError::InputTooLarge { actual, max })
        }
        other => {
            Error::ParseAuthnRequest(ParseError::InvalidValue(format!("SAMLRequest: {other}")))
        }
    })
}

fn utf8_saml_request(bytes: Vec<u8>) -> Result<String, Error> {
    String::from_utf8(bytes).map_err(|err| {
        Error::ParseAuthnRequest(ParseError::InvalidValue(format!(
            "invalid UTF-8 in SAMLRequest: {err}"
        )))
    })
}

fn subslice_range(parent: &str, child: &str) -> Range<usize> {
    let parent_start = parent.as_ptr() as usize;
    let child_start = child.as_ptr() as usize;
    let start = child_start
        .checked_sub(parent_start)
        .expect("query component starts within query");
    let end = start
        .checked_add(child.len())
        .expect("query component fits address space");
    assert!(end <= parent.len());
    start..end
}

fn map_redirect_verifier_error(err: UrlVerifierError) -> Error {
    match err {
        UrlVerifierError::Crypto(CryptoError::EmptyCertificates) => Error::NoCertificate,
        other => Error::RedirectVerification(other),
    }
}

fn verify_authn_request_source(
    source: &RequestSource<'_>,
    parsed: AuthnRequest,
    certs: &[Certificate],
    policy: &SignaturePolicy,
) -> Result<(RequestData, usize), Error> {
    match source {
        RequestSource::Xml(xml) => {
            drop(parsed);
            let (request, idx) = verify_authn_request_xml(xml, certs, policy)?;
            Ok((
                RequestData {
                    request,
                    raw_relay_state: None,
                    is_redirect: false,
                },
                idx,
            ))
        }
        RequestSource::RedirectQuery(query) => {
            let xml_len = query.xml_len;
            if xml_len > policy.max_xml_bytes {
                return Err(Error::Crypto(CryptoError::InputTooLarge {
                    actual: xml_len,
                    max: policy.max_xml_bytes,
                }));
            }
            if certs.is_empty() {
                return Err(Error::NoCertificate);
            }
            if query.xml_nodes > policy.max_xml_nodes {
                return Err(Error::Crypto(CryptoError::TooManyXmlNodes {
                    max: policy.max_xml_nodes,
                }));
            }
            if query.xml_depth > policy.max_xml_depth {
                return Err(Error::Crypto(CryptoError::XmlDepthExceeded {
                    max: policy.max_xml_depth,
                }));
            }
            let (sa_range, sig_range) = match (&query.sig_alg_range, &query.signature_range) {
                (None, None) => return Err(Error::NoSignature),
                (Some(_), None) => {
                    return Err(Error::RedirectVerification(
                        UrlVerifierError::MissingParameter("Signature"),
                    ));
                }
                (None, Some(_)) => {
                    return Err(Error::RedirectVerification(
                        UrlVerifierError::MissingParameter("SigAlg"),
                    ));
                }
                (Some(sa), Some(sig)) => (sa, sig),
            };
            if !is_valid_ncname(&parsed.id) {
                return Err(Error::InvalidRequestId);
            }
            let raw_query = &query.raw_query;
            let raw_relay_state = query
                .relay_state_range
                .as_ref()
                .map(|r| &raw_query[r.clone()]);
            let matched_idx = verify_redirect_request_parts(
                query.input_len,
                &raw_query[query.payload_range.clone()],
                raw_relay_state,
                &raw_query[sa_range.clone()],
                &raw_query[sig_range.clone()],
                certs,
                policy,
            )
            .map_err(map_redirect_verifier_error)?;
            Ok((
                RequestData {
                    request: parsed,
                    raw_relay_state: raw_relay_state.map(str::to_owned),
                    is_redirect: true,
                },
                matched_idx,
            ))
        }
    }
}

impl UnverifiedAuthnRequest<'static> {
    /// Decodes a Base64-encoded HTTP-POST `SAMLRequest` (allowing XML 1.0 / MIME
    /// whitespace) bounded by [`DEFAULT_MAX_XML_BYTES`] and parses it as an unverified
    /// `AuthnRequest`.
    ///
    /// The returned value owns the decoded XML and does not borrow `saml_request_b64`.
    pub fn from_post(saml_request_b64: &str) -> Result<Self, Error> {
        Self::from_post_with_max_bytes(saml_request_b64, DEFAULT_MAX_XML_BYTES)
    }

    /// Decodes a Base64-encoded HTTP-POST `SAMLRequest` (allowing XML 1.0 / MIME
    /// whitespace), rejecting payloads exceeding `max_bytes` decoded bytes (or excessive
    /// raw whitespace) with [`Error::ParseAuthnRequest`], and parses it as an unverified
    /// `AuthnRequest`.
    ///
    /// The returned value owns the decoded XML and does not borrow `saml_request_b64`.
    pub fn from_post_with_max_bytes(
        saml_request_b64: &str,
        max_bytes: usize,
    ) -> Result<Self, Error> {
        let bytes = decode_saml_request_b64(saml_request_b64, max_bytes)?;
        let xml = utf8_saml_request(bytes)?;
        Self::from_xml_cow(Cow::Owned(xml), max_bytes)
    }
}

impl<'a> UnverifiedAuthnRequest<'a> {
    fn from_xml_cow(xml: Cow<'a, str>, max_bytes: usize) -> Result<Self, Error> {
        let request = AuthnRequest::from_xml_with_max_bytes(&xml, max_bytes)
            .map_err(Error::ParseAuthnRequest)?;
        Ok(Self {
            request,
            source: RequestSource::Xml(xml),
        })
    }

    fn from_redirect_parts(
        parts: RedirectRequestParts<'a>,
        input_len: usize,
        max_bytes: usize,
    ) -> Result<Self, Error> {
        if let Some(raw) = parts.saml_encoding {
            let encoding = percent_decode_form_strict(raw).map_err(UrlVerifierError::InvalidUrl)?;
            if encoding != "urn:oasis:names:tc:SAML:2.0:bindings:URL-Encoding:DEFLATE" {
                return Err(UrlVerifierError::InvalidRedirectUrl(
                    "SAMLEncoding must specify the SAML 2.0 DEFLATE encoding".to_owned(),
                )
                .into());
            }
        }
        let decoded_b64 =
            percent_decode_form_strict(parts.payload).map_err(UrlVerifierError::InvalidUrl)?;
        if decoded_b64.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(Error::ParseAuthnRequest(ParseError::InvalidValue(
                "SAMLRequest: unexpected whitespace or unencoded '+' in Base64 payload".to_owned(),
            )));
        }
        let compressed = decode_saml_request_b64(&decoded_b64, max_bytes)?;
        drop(decoded_b64);
        let cap = max_bytes.saturating_add(1);
        let mut inflated = Vec::with_capacity(compressed.len().saturating_mul(2).min(cap));
        let mut decoder = DeflateDecoder::new(compressed.as_slice());
        let mut buf = [0u8; 8192];
        loop {
            let remaining = cap - inflated.len();
            if remaining == 0 {
                break;
            }
            let to_read = buf.len().min(remaining);
            let n = match decoder.read(&mut buf[..to_read]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err(Error::ParseAuthnRequest(ParseError::InvalidValue(format!(
                        "failed to decompress SAMLRequest: {err}"
                    ))));
                }
            };
            reserve_capped(&mut inflated, n, 256, cap);
            inflated.extend_from_slice(&buf[..n]);
        }
        if inflated.len() > max_bytes {
            return Err(Error::ParseAuthnRequest(ParseError::InputTooLarge {
                actual: inflated.len(),
                max: max_bytes,
            }));
        }
        if !decoder.into_inner().is_empty() {
            return Err(Error::ParseAuthnRequest(ParseError::InvalidValue(
                "SAMLRequest contains trailing data after DEFLATE stream".to_owned(),
            )));
        }
        drop(compressed);
        let xml = utf8_saml_request(inflated)?;
        let xml_len = xml.len();
        let (request, xml_nodes, xml_depth) = deserialize_xml_bounded_strict_root::<AuthnRequest>(
            &xml,
            max_bytes,
            &["AuthnRequest"],
            SAML_PROTOCOL_NS,
        )
        .map_err(Error::ParseAuthnRequest)?;
        if request.signature.is_some() {
            return Err(Error::ParseAuthnRequest(ParseError::InvalidValue(
                "HTTP-Redirect AuthnRequest must not contain an embedded Signature element"
                    .to_owned(),
            )));
        }
        let raw_query = parts.raw_query;
        Ok(Self {
            request,
            source: RequestSource::RedirectQuery(Box::new(RedirectQuerySource {
                raw_query: Cow::Borrowed(raw_query),
                input_len,
                payload_range: subslice_range(raw_query, parts.payload),
                relay_state_range: parts.relay_state.map(|rs| subslice_range(raw_query, rs)),
                sig_alg_range: parts.sig_alg.map(|sa| subslice_range(raw_query, sa)),
                signature_range: parts.signature.map(|sig| subslice_range(raw_query, sig)),
                xml_len,
                xml_nodes,
                xml_depth,
            })),
        })
    }

    /// Parses an HTTP-Redirect `AuthnRequest` from a full URL or URI reference (for example,
    /// `https://idp.example.com/sso?SAMLRequest=...&SigAlg=...&Signature=...`, ignoring any
    /// trailing `#fragment`), bounding both the query payload and raw-DEFLATE decompression by
    /// [`DEFAULT_MAX_XML_BYTES`].
    ///
    /// Applies the same strict query validation as [`samael_crypto::UrlVerifier`] (rejecting
    /// control/whitespace characters, `;`, duplicate or conflicting `SAMLRequest`/`SAMLResponse`
    /// parameters, and percent-encoded or non-canonical-case reserved SAML parameter names),
    /// accepts only DEFLATE for `SAMLEncoding` when present, rejects raw `+` or whitespace
    /// inside `SAMLRequest`, rejects trailing bytes after the
    /// DEFLATE stream, requires the inflated root element to be explicitly bound to
    /// [`SAML_PROTOCOL_NS`], rejects unbound namespace prefixes on elements and attributes, and
    /// rejects embedded `<ds:Signature>` elements per SAML 2.0 Bindings §3.4.4.1.
    ///
    /// `SigAlg` and `Signature` are not required or verified here; call [`Self::verify_with_sp`]
    /// (or [`Self::verify_with_cert`] / [`Self::verify_with_certs`]) to verify the query
    /// signature. Verification also enforces `policy.max_xml_bytes`, `policy.max_xml_nodes`, and
    /// `policy.max_xml_depth`, and validates `ID` as an XML `NCName`.
    pub fn from_redirect_url(url: &'a str) -> Result<Self, Error> {
        Self::from_redirect_url_with_max_bytes(url, DEFAULT_MAX_XML_BYTES)
    }

    /// Like [`Self::from_redirect_url`], enforcing `max_bytes` on the combined raw
    /// `SAMLRequest` + `RelayState` length and on the inflated UTF-8 XML size (returning
    /// [`Error::ParseAuthnRequest`] with [`ParseError::InputTooLarge`] if decompression exceeds
    /// `max_bytes`). Rejects trailing bytes after the DEFLATE stream and unbound namespace
    /// prefixes on elements and attributes; XML nesting depth and element count are additionally
    /// bounded by `DEFAULT_MAX_XML_DEPTH` and `DEFAULT_MAX_XML_NODES` here, and `verify_with_*`
    /// also enforces `policy.max_xml_bytes`, `policy.max_xml_nodes`, and `policy.max_xml_depth`
    /// (and validates `ID` as an XML `NCName`).
    pub fn from_redirect_url_with_max_bytes(url: &'a str, max_bytes: usize) -> Result<Self, Error> {
        let parts = extract_redirect_request_url(url, max_bytes)?;
        Self::from_redirect_parts(parts, url.len(), max_bytes)
    }

    /// Parses an HTTP-Redirect `AuthnRequest` from a raw percent-encoded query string (without a
    /// leading `?` or any `#fragment`), bounding both the query payload and raw-DEFLATE
    /// decompression by [`DEFAULT_MAX_XML_BYTES`].
    ///
    /// See [`Self::from_redirect_url`] for validation details.
    pub fn from_redirect_query(raw_query: &'a str) -> Result<Self, Error> {
        Self::from_redirect_query_with_max_bytes(raw_query, DEFAULT_MAX_XML_BYTES)
    }

    /// Like [`Self::from_redirect_query`], enforcing `max_bytes` on the combined raw
    /// `SAMLRequest` + `RelayState` length and on the inflated UTF-8 XML size.
    pub fn from_redirect_query_with_max_bytes(
        raw_query: &'a str,
        max_bytes: usize,
    ) -> Result<Self, Error> {
        let parts = extract_redirect_request_query(raw_query, max_bytes)?;
        Self::from_redirect_parts(parts, raw_query.len(), max_bytes)
    }

    /// Parses an unverified `AuthnRequest` XML document bounded by [`DEFAULT_MAX_XML_BYTES`],
    /// requiring the root `AuthnRequest` to be bound to [`SAML_PROTOCOL_NS`].
    ///
    /// For HTTP-Redirect `SAMLRequest` inputs, prefer [`Self::from_redirect_url`] or
    /// [`Self::from_redirect_query`]. Callers inflating HTTP-Redirect `SAMLRequest` payloads
    /// manually **must** bound raw-DEFLATE decompression (for example via
    /// `DeflateDecoder::take(DEFAULT_MAX_XML_BYTES as u64 + 1)`) before calling this method.
    pub fn from_xml(xml: &'a str) -> Result<Self, Error> {
        Self::from_xml_with_max_bytes(xml, DEFAULT_MAX_XML_BYTES)
    }

    /// Parses an unverified `AuthnRequest` XML document, rejecting inputs larger than
    /// `max_bytes` bytes or documents whose root element is not a SAML 2.0 `AuthnRequest` with
    /// [`Error::ParseAuthnRequest`].
    ///
    /// For HTTP-Redirect `SAMLRequest` inputs, prefer [`Self::from_redirect_url_with_max_bytes`]
    /// or [`Self::from_redirect_query_with_max_bytes`]. Callers inflating HTTP-Redirect
    /// `SAMLRequest` payloads manually **must** bound raw-DEFLATE decompression (for example via
    /// `DeflateDecoder::take(max_bytes as u64 + 1)`) before calling this method.
    pub fn from_xml_with_max_bytes(xml: &'a str, max_bytes: usize) -> Result<Self, Error> {
        Self::from_xml_cow(Cow::Borrowed(xml), max_bytes)
    }

    /// Converts this unverified request into an owned value that does not borrow from its
    /// input string, avoiding copying already-owned string buffers (such as from
    /// [`UnverifiedAuthnRequest::from_post`]).
    ///
    /// For HTTP-Redirect requests, the boxed query metadata is still moved into a fresh `Box`
    /// when changing lifetime from `'a` to `'static`, even though an already-owned query string
    /// is not copied.
    #[must_use]
    pub fn into_owned(self) -> UnverifiedAuthnRequest<'static> {
        let source = match self.source {
            RequestSource::Xml(xml) => RequestSource::Xml(Cow::Owned(xml.into_owned())),
            RequestSource::RedirectQuery(query) => {
                let RedirectQuerySource {
                    raw_query,
                    input_len,
                    payload_range,
                    relay_state_range,
                    sig_alg_range,
                    signature_range,
                    xml_len,
                    xml_nodes,
                    xml_depth,
                } = *query;
                RequestSource::RedirectQuery(Box::new(RedirectQuerySource {
                    raw_query: Cow::Owned(raw_query.into_owned()),
                    input_len,
                    payload_range,
                    relay_state_range,
                    sig_alg_range,
                    signature_range,
                    xml_len,
                    xml_nodes,
                    xml_depth,
                }))
            }
        };
        UnverifiedAuthnRequest {
            request: self.request,
            source,
        }
    }

    /// Returns a reference to the unverified parsed request (for routing lookups only).
    #[must_use]
    pub fn unverified_request(&self) -> &AuthnRequest {
        &self.request
    }

    /// Consumes this wrapper and returns the underlying unverified [`AuthnRequest`].
    ///
    /// The returned request has **not** had its signature verified; use it only for routing
    /// or when your application explicitly accepts unsigned `AuthnRequest`s.
    #[must_use]
    pub fn into_unverified_request(self) -> AuthnRequest {
        self.request
    }

    /// Returns `true` if this request carries a signature (an embedded `<ds:Signature>` for
    /// XML/HTTP-POST requests, or either `SigAlg` or `Signature` for HTTP-Redirect requests).
    ///
    /// Half-signed HTTP-Redirect requests containing only `SigAlg` or only `Signature` return
    /// `true` so callers do not treat them as unsigned; verifying them reports the missing
    /// query parameter.
    ///
    /// This method only checks for the presence of signature fields and does **not** verify
    /// the signature.
    #[must_use]
    pub fn has_signature(&self) -> bool {
        match &self.source {
            RequestSource::Xml(_) => self.request.signature.is_some(),
            RequestSource::RedirectQuery(q) => {
                q.sig_alg_range.is_some() || q.signature_range.is_some()
            }
        }
    }

    /// Returns the trimmed, non-empty unverified `Issuer` value (for routing lookups only).
    #[must_use]
    pub fn unverified_issuer(&self) -> Option<&str> {
        non_empty_trimmed(self.request.issuer_value())
    }

    /// Returns `true` if this request was parsed from an HTTP-Redirect URL or query string.
    #[must_use]
    pub const fn is_redirect(&self) -> bool {
        matches!(self.source, RequestSource::RedirectQuery(_))
    }

    /// Returns the raw percent-encoded `RelayState` query parameter if this request was parsed
    /// from an HTTP-Redirect URL or query string and included `RelayState`, or `None` otherwise.
    ///
    /// The returned slice is raw and percent-encoded without validating its escapes (for example,
    /// `RelayState=%ZZ` yields `Some("%ZZ")`). An empty `RelayState=` parameter yields `Some("")`,
    /// distinct from `None` when absent, matching
    /// [`samael_crypto::VerifiedRedirectQuery::raw_relay_state`]. Callers needing a decoded string
    /// should use [`percent_decode_form_strict`] (also re-exported as
    /// `samael::crypto::percent_decode_form_strict`).
    ///
    /// For signed requests, this value is **not** yet verified; read
    /// [`VerifiedAuthnRequest::raw_relay_state`] or [`ValidatedAuthnRequest::raw_relay_state`]
    /// after verification.
    #[must_use]
    pub fn unverified_raw_relay_state(&self) -> Option<&str> {
        match &self.source {
            RequestSource::Xml(_) => None,
            RequestSource::RedirectQuery(query) => query
                .relay_state_range
                .as_ref()
                .map(|r| &query.raw_query[r.clone()]),
        }
    }

    /// Validates an explicitly unsigned request with the default timing policy.
    /// See [`Self::validate_unsigned_at`] for the signing and destination requirements.
    pub fn validate_unsigned(
        self,
        sp: &SpMetadata,
        expected_destination: &str,
    ) -> Result<ValidatedAuthnRequest, Error> {
        self.validate_unsigned_at(sp, expected_destination, Timestamp::now())
    }

    /// Validates an unsigned request at `now`. Rejects even partial signatures and SPs
    /// declaring `AuthnRequestsSigned="true"`. An unsigned request may omit `Destination`;
    /// a supplied destination must match (Bindings §3.4.5.2 and §3.5.5.2).
    ///
    /// Use only when local policy permits unauthenticated requests. Never use this as a
    /// fallback after failed signature verification.
    pub fn validate_unsigned_at(
        self,
        sp: &SpMetadata,
        expected_destination: &str,
        now: Timestamp,
    ) -> Result<ValidatedAuthnRequest, Error> {
        self.validate_unsigned_with_timing_at(
            sp,
            expected_destination,
            TimingPolicy::default(),
            now,
        )
    }

    /// Like [`Self::validate_unsigned_at`], using `timing` to check the request's `IssueInstant`.
    pub fn validate_unsigned_with_timing_at(
        self,
        sp: &SpMetadata,
        expected_destination: &str,
        timing: TimingPolicy,
        now: Timestamp,
    ) -> Result<ValidatedAuthnRequest, Error> {
        if self.has_signature() {
            return Err(Error::SignatureVerificationRequired);
        }
        if sp.authn_requests_signed_at(now)? {
            return Err(Error::UnsignedRequestNotAllowed);
        }
        RequestData {
            raw_relay_state: self.unverified_raw_relay_state().map(str::to_owned),
            is_redirect: self.is_redirect(),
            request: self.request,
        }
        .validate(None, sp, expected_destination, timing, now)
    }

    /// Verifies the signature against `sp` and validates the request with default policies.
    pub fn verify_and_validate(
        self,
        sp: &SpMetadata,
        expected_destination: &str,
    ) -> Result<ValidatedAuthnRequest, Error> {
        self.verify_and_validate_at(sp, expected_destination, Timestamp::now())
    }

    /// Like [`Self::verify_and_validate`], using one timestamp for verification and validation.
    pub fn verify_and_validate_at(
        self,
        sp: &SpMetadata,
        expected_destination: &str,
        now: Timestamp,
    ) -> Result<ValidatedAuthnRequest, Error> {
        self.verify_and_validate_with_policy_at(sp, expected_destination, default_policy(), now)
    }

    /// Verifies with `policy` at `now` and validates with the default timing policy.
    /// For custom timing, use [`Self::verify_with_sp_at`] and [`VerifiedAuthnRequest::validate_at`].
    pub fn verify_and_validate_with_policy_at(
        self,
        sp: &SpMetadata,
        expected_destination: &str,
        policy: &SignaturePolicy,
        now: Timestamp,
    ) -> Result<ValidatedAuthnRequest, Error> {
        self.verify_with_sp_at(sp, policy, now)?.validate_at(
            sp,
            expected_destination,
            TimingPolicy::default(),
            now,
        )
    }

    /// Verifies the request against the active signing certificates of `sp` at the
    /// current system timestamp.
    pub fn verify_with_sp(
        self,
        sp: &SpMetadata,
        policy: &SignaturePolicy,
    ) -> Result<VerifiedAuthnRequest, Error> {
        self.verify_with_sp_at(sp, policy, Timestamp::now())
    }

    /// Verifies the request against the active signing certificates of `sp` at `now`,
    /// recording the matched certificate's index in this metadata snapshot via
    /// [`VerifiedAuthnRequest::signing_cert_index`].
    pub fn verify_with_sp_at(
        self,
        sp: &SpMetadata,
        policy: &SignaturePolicy,
        now: Timestamp,
    ) -> Result<VerifiedAuthnRequest, Error> {
        let active = sp.active_signing_certs_at(now)?;
        let (data, local_index) =
            verify_authn_request_source(&self.source, self.request, active.as_slice(), policy)?;
        let (global_index, cert) = active.cert_with_global_index(local_index);
        Ok(VerifiedAuthnRequest {
            data,
            signature: VerifiedSignature {
                cert,
                metadata_index: Some(global_index),
            },
            verified_sp_entity_id: Some(sp.entity_id().to_owned()),
        })
    }

    /// Verifies the request against a single trusted X.509 certificate.
    ///
    /// Unlike [`Self::verify_with_sp`], this method does not associate `cert` with any
    /// [`SpMetadata`]; callers must bind `cert` (the resulting
    /// [`VerifiedAuthnRequest::signing_cert`]) to `sp.entity_id()` themselves before calling
    /// [`VerifiedAuthnRequest::validate`].
    pub fn verify_with_cert(
        self,
        cert: &Certificate,
        policy: &SignaturePolicy,
    ) -> Result<VerifiedAuthnRequest, Error> {
        self.verify_with_certs(std::slice::from_ref(cert), policy)
    }

    /// Verifies the request against one or more trusted X.509 certificates.
    ///
    /// For XML / HTTP-POST inputs, requires a root-enveloped signature over a SAML 2.0
    /// `AuthnRequest` and deserializes the returned request strictly from the verified pre-digest
    /// XML. For HTTP-Redirect inputs, verifies the detached query signature via
    /// [`samael_crypto::UrlVerifier`] semantics and enforces `policy.max_xml_bytes`,
    /// `policy.max_xml_nodes`, and `policy.max_xml_depth` (and validates `ID` as an XML
    /// `NCName`). Inflated XML exceeding `policy.max_xml_bytes` returns
    /// [`Error::Crypto`]`(`[`CryptoError::InputTooLarge`]` { .. })` (matching XML/POST), while
    /// raw `SAMLRequest` + `RelayState` exceeding `policy.max_xml_bytes` returns
    /// [`Error::RedirectVerification`]`(`[`UrlVerifierError::InvalidRedirectUrl`]`(..))`.
    ///
    /// Unlike [`Self::verify_with_sp`], this method does not associate `certs` with any
    /// [`SpMetadata`]; callers must bind [`VerifiedAuthnRequest::signing_cert`] to
    /// `sp.entity_id()` themselves before calling [`VerifiedAuthnRequest::validate`].
    pub fn verify_with_certs(
        self,
        certs: &[Certificate],
        policy: &SignaturePolicy,
    ) -> Result<VerifiedAuthnRequest, Error> {
        let (data, index) = verify_authn_request_source(&self.source, self.request, certs, policy)?;
        Ok(VerifiedAuthnRequest {
            data,
            signature: VerifiedSignature {
                cert: certs[index].clone(),
                metadata_index: None,
            },
            verified_sp_entity_id: None,
        })
    }

    /// Verifies the request against the embedded `<ds:X509Certificate>` entries in the
    /// root signature's `<ds:KeyInfo>` in a single XML signature verification pass,
    /// returning the matching certificate.
    ///
    /// Returns [`SelfSignedAuthnRequest`] rather than [`VerifiedAuthnRequest`] because
    /// the certificate is extracted from the untrusted XML itself. Signed HTTP-Redirect
    /// requests lack embedded `KeyInfo` and return [`Error::SelfSignedVerificationRequiresXml`].
    pub fn verify_self_signed(
        self,
        policy: &SignaturePolicy,
    ) -> Result<SelfSignedAuthnRequest, Error> {
        let has_sig = self.has_signature();
        let Self { request, source } = self;
        drop(request);
        let RequestSource::Xml(xml) = source else {
            return Err(if has_sig {
                Error::SelfSignedVerificationRequiresXml
            } else {
                Error::NoSignature
            });
        };
        let (verified, signing_cert) = verify_and_extract_self_signed(
            &xml,
            MAX_SELF_SIGNED_CERTIFICATES,
            policy,
        )
        .map_err(|err| match err {
            CryptoError::MissingSignature => Error::NoSignature,
            CryptoError::InvalidIdAttribute { .. } => Error::InvalidRequestId,
            CryptoError::EmptyCertificates => Error::NoCertificate,
            CryptoError::TooManyCertificates { actual, max } => {
                Error::TooManyCertificates { actual, max }
            }
            CryptoError::InvalidCertificate { .. } => Error::InvalidCertificateEncoding(err),
            other => Error::Crypto(other),
        })?;
        let request = deserialize_verified_authn_request(&verified, policy)?;
        Ok(SelfSignedAuthnRequest {
            request,
            signing_cert,
        })
    }
}

impl SelfSignedAuthnRequest {
    /// Returns the `AuthnRequest` whose signature was verified against the embedded,
    /// **untrusted** certificate ([`Self::signing_cert`]).
    #[must_use]
    pub fn request(&self) -> &AuthnRequest {
        &self.request
    }

    /// Returns the embedded certificate that verified the request's signature.
    #[must_use]
    pub fn signing_cert(&self) -> &Certificate {
        &self.signing_cert
    }

    /// Consumes this wrapper and returns `(request, signing_cert)`.
    #[must_use]
    pub fn into_parts(self) -> (AuthnRequest, Certificate) {
        (self.request, self.signing_cert)
    }

    /// Promotes this request to a [`VerifiedAuthnRequest`] (preserving
    /// [`Self::signing_cert`] with `signing_cert_index() == None`) after `check` confirms
    /// that the embedded certificate is trusted for this request and its issuer.
    ///
    /// Callers must ensure `check` binds [`Self::signing_cert`] to the expected
    /// `sp.entity_id()` (unlike [`UnverifiedAuthnRequest::verify_with_sp`],
    /// [`VerifiedAuthnRequest::validate`] does not re-check that `signing_cert` belongs to `sp`).
    pub fn trust_with<E>(
        self,
        check: impl FnOnce(&AuthnRequest, &Certificate) -> Result<(), E>,
    ) -> Result<VerifiedAuthnRequest, E> {
        check(&self.request, &self.signing_cert)?;
        Ok(VerifiedAuthnRequest {
            data: RequestData {
                request: self.request,
                raw_relay_state: None,
                is_redirect: false,
            },
            signature: VerifiedSignature {
                cert: self.signing_cert,
                metadata_index: None,
            },
            verified_sp_entity_id: None,
        })
    }
}

impl Deref for VerifiedAuthnRequest {
    type Target = AuthnRequest;

    fn deref(&self) -> &AuthnRequest {
        &self.data.request
    }
}

impl ToXml for VerifiedAuthnRequest {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        self.data.request.write_xml(writer)
    }

    fn xml_size_hint(&self) -> usize {
        self.data.request.xml_size_hint()
    }
}

impl ToXmlDocument for VerifiedAuthnRequest {}

impl VerifiedAuthnRequest {
    /// Returns a reference to the verified `AuthnRequest`.
    #[must_use]
    pub fn request(&self) -> &AuthnRequest {
        &self.data.request
    }

    /// Consumes this wrapper and returns the underlying `AuthnRequest`.
    #[must_use]
    pub fn into_request(self) -> AuthnRequest {
        self.data.request
    }

    /// Returns the X.509 certificate that verified this request's signature.
    #[must_use]
    pub fn signing_cert(&self) -> &Certificate {
        &self.signature.cert
    }

    /// Returns the certificate index only when verified against SP metadata. An ad-hoc
    /// certificate list or [`SelfSignedAuthnRequest::trust_with`] has no metadata index.
    ///
    /// The index for [`SpMetadata::signing_cert`] is stable only within the [`SpMetadata`]
    /// snapshot used for verification. Use [`Self::signing_cert`] to access the actual
    /// certificate across metadata refreshes.
    #[must_use]
    pub fn signing_cert_index(&self) -> Option<usize> {
        self.signature.metadata_index
    }

    /// Returns `true` if this request arrived via the HTTP-Redirect binding.
    #[must_use]
    pub const fn is_redirect(&self) -> bool {
        self.data.is_redirect
    }

    /// Returns the verified raw percent-encoded `RelayState` query parameter for HTTP-Redirect
    /// requests that included `RelayState`, or `None` otherwise (including XML / HTTP-POST
    /// requests).
    ///
    /// The returned slice is raw and percent-encoded without validating its escapes (for example,
    /// `RelayState=%ZZ` yields `Some("%ZZ")`). An empty `RelayState=` parameter yields `Some("")`,
    /// distinct from `None` when absent, matching
    /// [`samael_crypto::VerifiedRedirectQuery::raw_relay_state`]. Callers needing a decoded string
    /// should use [`percent_decode_form_strict`] (also re-exported as
    /// `samael::crypto::percent_decode_form_strict`).
    #[must_use]
    pub fn raw_relay_state(&self) -> Option<&str> {
        self.data.raw_relay_state.as_deref()
    }

    /// Performs SAML 2.0 semantic validation against trusted `sp` metadata at the current
    /// system timestamp.
    ///
    /// Callers that obtained `self` without [`UnverifiedAuthnRequest::verify_with_sp`] (or
    /// [`UnverifiedAuthnRequest::verify_with_sp_at`]) must bind [`Self::signing_cert`] to
    /// `sp.entity_id()` themselves; this method does not check that `signing_cert` appears in
    /// `sp`.
    pub fn validate(
        self,
        sp: &SpMetadata,
        expected_destination: &str,
        timing: TimingPolicy,
    ) -> Result<ValidatedAuthnRequest, Error> {
        self.validate_at(sp, expected_destination, timing, Timestamp::now())
    }

    /// Performs SAML 2.0 semantic validation against trusted `sp` metadata at `now`,
    /// consuming `self` without cloning the underlying `AuthnRequest`. Metadata-backed
    /// verification requires the same SP entity ID here; signed requests must include
    /// a matching `Destination`.
    ///
    /// Callers that obtained `self` without [`UnverifiedAuthnRequest::verify_with_sp`] (or
    /// [`UnverifiedAuthnRequest::verify_with_sp_at`]) must bind [`Self::signing_cert`] to
    /// `sp.entity_id()` themselves; this method does not check that `signing_cert` appears in
    /// `sp`.
    pub fn validate_at(
        self,
        sp: &SpMetadata,
        expected_destination: &str,
        timing: TimingPolicy,
        now: Timestamp,
    ) -> Result<ValidatedAuthnRequest, Error> {
        if self
            .verified_sp_entity_id
            .as_deref()
            .is_some_and(|id| id != sp.entity_id())
        {
            return Err(Error::VerifiedSpMismatch);
        }
        self.data
            .validate(Some(self.signature), sp, expected_destination, timing, now)
    }
}

impl RequestData {
    fn validate(
        self,
        signature: Option<VerifiedSignature>,
        sp: &SpMetadata,
        expected_destination: &str,
        timing: TimingPolicy,
        now: Timestamp,
    ) -> Result<ValidatedAuthnRequest, Error> {
        let req = &self.request;
        if req.version != "2.0" {
            return Err(Error::InvalidProtocolVersion(self.request.version));
        }
        if !is_valid_ncname(&req.id) {
            return Err(Error::InvalidRequestId);
        }
        match timing.check_issue_instant(req.issue_instant, now) {
            IssueInstantStatus::Valid => {}
            IssueInstantStatus::Expired { .. } => return Err(Error::RequestExpired),
            IssueInstantStatus::InFuture => return Err(Error::RequestIssuedInFuture),
        }

        let expected = trim_xml_ws(expected_destination);
        let destination_matches = match req.destination.as_deref() {
            Some(actual) => trim_xml_ws(actual) == expected,
            None => signature.is_none(),
        };
        if expected.is_empty() || !destination_matches {
            return Err(Error::DestinationMismatch);
        }

        let issuer = req.issuer.as_ref().ok_or(Error::IssuerMismatch)?;
        if let Some(format) = issuer.format.as_deref()
            && trim_xml_ws(format) != NAMEID_FORMAT_ENTITY
        {
            return Err(Error::InvalidIssuerFormat(format.to_owned()));
        }
        if issuer.name_qualifier.is_some()
            || issuer.sp_name_qualifier.is_some()
            || issuer.sp_provided_id.is_some()
        {
            return Err(Error::InvalidIssuerQualifier);
        }
        if issuer.value.as_deref().map(trim_xml_ws) != Some(sp.entity_id()) {
            return Err(Error::IssuerMismatch);
        }
        if req
            .subject
            .as_ref()
            .is_some_and(|s| !s.subject_confirmations.is_empty())
        {
            return Err(Error::UnexpectedSubjectConfirmation);
        }

        let acs = sp.acs_for_request_at(req, now)?;
        Ok(ValidatedAuthnRequest {
            data: self,
            signature,
            acs_url: trim_xml_ws(&acs.location).to_owned(),
            acs_binding: trim_xml_ws(&acs.binding).to_owned(),
            wants_assertions_signed: sp.wants_assertions_signed_at(now)?,
        })
    }
}

impl Deref for ValidatedAuthnRequest {
    type Target = AuthnRequest;

    fn deref(&self) -> &AuthnRequest {
        &self.data.request
    }
}

impl ToXml for ValidatedAuthnRequest {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        self.data.request.write_xml(writer)
    }

    fn xml_size_hint(&self) -> usize {
        self.data.request.xml_size_hint()
    }
}

impl ToXmlDocument for ValidatedAuthnRequest {}

impl ValidatedAuthnRequest {
    /// Returns a reference to the validated `AuthnRequest`.
    #[must_use]
    pub fn request(&self) -> &AuthnRequest {
        &self.data.request
    }

    /// Consumes this wrapper and returns the underlying `AuthnRequest`.
    #[must_use]
    pub fn into_request(self) -> AuthnRequest {
        self.data.request
    }

    /// Whether a digital signature was verified for this request.
    #[must_use]
    pub fn is_signed(&self) -> bool {
        self.signature.is_some()
    }

    /// Returns the verifying certificate, or `None` for an unsigned request.
    #[must_use]
    pub fn signing_cert(&self) -> Option<&Certificate> {
        self.signature.as_ref().map(|signature| &signature.cert)
    }

    /// Returns the index for [`SpMetadata::signing_cert`] only for signatures verified
    /// against SP metadata. The index is stable only within the [`SpMetadata`] snapshot
    /// used for verification. Use [`Self::signing_cert`] to access the actual certificate
    /// across metadata refreshes.
    #[must_use]
    pub fn signing_cert_index(&self) -> Option<usize> {
        self.signature.as_ref()?.metadata_index
    }

    /// The validated request ID to use for `InResponseTo` and replay detection.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.data.request.id
    }

    /// Whether the SP requests fresh authentication (`ForceAuthn`, default `false`).
    #[must_use]
    pub fn force_authn(&self) -> bool {
        self.data.request.force_authn.unwrap_or(false)
    }

    /// Whether the SP forbids visible user interaction (`IsPassive`, default `false`).
    #[must_use]
    pub fn is_passive(&self) -> bool {
        self.data.request.is_passive.unwrap_or(false)
    }

    /// The SP's requested subject identifier policy, if present.
    #[must_use]
    pub fn name_id_policy(&self) -> Option<&NameIdPolicy> {
        self.data.request.name_id_policy.as_ref()
    }

    /// The SP's requested authentication context, if present.
    #[must_use]
    pub fn requested_authn_context(&self) -> Option<&RequestedAuthnContext> {
        self.data.request.requested_authn_context.as_ref()
    }

    /// Returns `true` if this request arrived via the HTTP-Redirect binding, matching
    /// [`VerifiedAuthnRequest::is_redirect`].
    #[must_use]
    pub const fn is_redirect(&self) -> bool {
        self.data.is_redirect
    }

    /// The raw percent-encoded HTTP-Redirect `RelayState`, if supplied. It is protected
    /// by a signature only when [`Self::is_signed`] is `true`.
    #[must_use]
    pub fn raw_relay_state(&self) -> Option<&str> {
        self.data.raw_relay_state.as_deref()
    }

    /// Returns the validated SP `entityID`.
    #[must_use]
    pub fn sp_entity_id(&self) -> &str {
        trim_xml_ws(self.data.request.issuer_value().expect("validated issuer"))
    }

    /// Returns the resolved `AssertionConsumerService` location URL.
    #[must_use]
    pub fn acs_url(&self) -> &str {
        &self.acs_url
    }

    /// Returns the resolved `AssertionConsumerService` binding URI.
    #[must_use]
    pub fn acs_binding(&self) -> &str {
        &self.acs_binding
    }
}

#[cfg(test)]
mod test {
    use jiff::{SignedDuration, Timestamp};
    #[cfg(feature = "sha1")]
    use samael_core::algorithms::DigestAlgorithm;
    use samael_core::ns::{NAMEID_FORMAT_ENTITY, SAML_PROTOCOL_NS};
    use samael_core::timing::TimingPolicy;
    #[cfg(feature = "sha1")]
    use samael_core::traits::ToXml;
    use samael_crypto::Certificate;
    #[cfg(feature = "sha1")]
    use samael_crypto::SignaturePolicy;
    use samael_metadata::HTTP_POST_BINDING;
    use samael_schema::{AuthnRequest, Issuer};

    use crate::idp::{Error, SpMetadata};

    #[cfg(feature = "sha1")]
    use super::UnverifiedAuthnRequest;
    use super::{RequestData, VerifiedAuthnRequest, VerifiedSignature};

    fn sample_verified_request(now: Timestamp) -> AuthnRequest {
        AuthnRequest {
            id: "req-1".to_owned(),
            version: "2.0".to_owned(),
            issue_instant: now,
            destination: Some("https://idp.example.com/sso".to_owned()),
            issuer: Some(Issuer {
                value: Some("https://sp.example.com".to_owned()),
                ..Issuer::default()
            }),
            ..AuthnRequest::default()
        }
    }

    fn verified(request: AuthnRequest) -> VerifiedAuthnRequest {
        let signing_cert =
            Certificate::from_der(include_bytes!("../../test_vectors/sp_cert.der")).unwrap();
        VerifiedAuthnRequest {
            data: RequestData {
                request,
                raw_relay_state: None,
                is_redirect: false,
            },
            signature: VerifiedSignature {
                cert: signing_cert,
                metadata_index: None,
            },
            verified_sp_entity_id: None,
        }
    }

    fn sample_sp_metadata() -> SpMetadata {
        let xml = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}" validUntil="2026-06-01T11:00:00Z">
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/expired-acs" index="0"/>
  </md:SPSSODescriptor>
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}" validUntil="2026-06-01T13:00:00Z">
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/active-acs" index="1"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
        );
        SpMetadata::from_xml(&xml).expect("valid SP metadata")
    }

    #[test]
    fn test_validate_issuer_format_and_sp_descriptor_expiry() {
        let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
        let timing =
            TimingPolicy::new(SignedDuration::from_secs(60), SignedDuration::from_secs(30))
                .unwrap();
        let dest = "https://idp.example.com/sso";
        let sp = sample_sp_metadata();

        // Explicit entity format accepted; expired sibling SPSSODescriptor is skipped.
        let mut req = sample_verified_request(now);
        req.issuer.as_mut().unwrap().format = Some(NAMEID_FORMAT_ENTITY.to_owned());
        let validated = verified(req.clone())
            .validate_at(&sp, dest, timing, now)
            .expect("entity Issuer/@Format and valid sibling descriptor should pass");
        assert_eq!(validated.sp_entity_id(), "https://sp.example.com");
        assert_eq!(validated.acs_url(), "https://sp.example.com/active-acs");
        assert_eq!(validated.acs_binding(), HTTP_POST_BINDING);
        assert_eq!(validated.into_request().id, "req-1");

        // Requesting the ACS URL belonging solely to the expired sibling fails.
        let mut req_expired_acs = req.clone();
        req_expired_acs.assertion_consumer_service_url =
            Some("https://sp.example.com/expired-acs".to_owned());
        assert!(matches!(
            verified(req_expired_acs).validate_at(&sp, dest, timing, now),
            Err(Error::InvalidAcsUrl)
        ));

        // Once all SAML 2.0 SPSSODescriptors expire, MetadataExpired is returned.
        let all_expired_now: Timestamp = "2026-06-01T13:00:00Z".parse().unwrap();
        let req_later = sample_verified_request(all_expired_now);
        assert!(matches!(
            verified(req_later).validate_at(&sp, dest, timing, all_expired_now),
            Err(Error::MetadataExpired { valid_until }) if valid_until <= all_expired_now
        ));

        // Non-entity Issuer/@Format is rejected.
        let mut req_bad_fmt = req;
        req_bad_fmt.issuer.as_mut().unwrap().format =
            Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".to_owned());
        assert!(matches!(
            verified(req_bad_fmt).validate_at(&sp, dest, timing, now),
            Err(Error::InvalidIssuerFormat(_))
        ));
    }

    #[test]
    fn test_validate_symmetric_clock_skew_and_strict_version() {
        let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
        let timing =
            TimingPolicy::new(SignedDuration::from_secs(60), SignedDuration::from_secs(30))
                .unwrap();
        let dest = "https://idp.example.com/sso";
        let sp = sample_sp_metadata();

        // SAML Version is xs:string and must match "2.0" verbatim (Core §§1.3.1, 4.1.3.1).
        let mut req_ws_ver = sample_verified_request(now);
        req_ws_ver.version = " 2.0 \n".to_owned();
        assert!(matches!(
            verified(req_ws_ver).validate_at(&sp, dest, timing, now),
            Err(Error::InvalidProtocolVersion(v)) if v == " 2.0 \n"
        ));

        let mut req_bad_ver = sample_verified_request(now);
        req_bad_ver.version = "1.1".to_owned();
        assert!(matches!(
            verified(req_bad_ver).validate_at(&sp, dest, timing, now),
            Err(Error::InvalidProtocolVersion(v)) if v == "1.1"
        ));

        let mut req_empty_id = sample_verified_request(now);
        req_empty_id.id = "   ".to_owned();
        assert!(matches!(
            verified(req_empty_id).validate_at(&sp, dest, timing, now),
            Err(Error::InvalidRequestId)
        ));

        // Symmetric past tolerance: max_issue_delay (60s) + max_clock_skew (30s) = 90s.
        let at_past_boundary = sample_verified_request("2026-06-01T11:58:30Z".parse().unwrap());
        assert!(
            verified(at_past_boundary)
                .validate_at(&sp, dest, timing, now)
                .is_ok()
        );

        let past_boundary = sample_verified_request("2026-06-01T11:58:29Z".parse().unwrap());
        assert!(matches!(
            verified(past_boundary).validate_at(&sp, dest, timing, now),
            Err(Error::RequestExpired)
        ));

        // Future tolerance: max_clock_skew (30s).
        let at_future_boundary = sample_verified_request("2026-06-01T12:00:30Z".parse().unwrap());
        assert!(
            verified(at_future_boundary)
                .validate_at(&sp, dest, timing, now)
                .is_ok()
        );

        let beyond_future = sample_verified_request("2026-06-01T12:00:31Z".parse().unwrap());
        assert!(matches!(
            verified(beyond_future).validate_at(&sp, dest, timing, now),
            Err(Error::RequestIssuedInFuture)
        ));
    }

    #[cfg(feature = "sha1")]
    #[test]
    fn test_request_deserialize_and_serialize() {
        let authn_request_xml = include_str!("../../test_vectors/authn_request.xml");
        let cert = Certificate::from_der(include_bytes!("../../test_vectors/sp_cert.der")).unwrap();
        let policy = SignaturePolicy::default().allow_digest_algorithm(DigestAlgorithm::Sha1);

        let unverified =
            UnverifiedAuthnRequest::from_xml(authn_request_xml).expect("failed to parse");
        assert_eq!(
            unverified.unverified_issuer(),
            Some("http://sp.example.com/demo1/metadata.php")
        );
        let expected_verified = unverified
            .verify_with_cert(&cert, &policy)
            .expect("failed to verify authn request signature");
        assert_eq!(expected_verified.signing_cert(), &cert);
        assert_eq!(expected_verified.signing_cert_index(), None);
        let verified_request_xml = expected_verified
            .to_xml()
            .expect("failed to serialize verified authn request");
        let reparsed_unverified =
            UnverifiedAuthnRequest::from_xml(&verified_request_xml).expect("failed to parse");
        assert_eq!(
            reparsed_unverified.unverified_request(),
            expected_verified.request()
        );
        assert_eq!(
            reparsed_unverified.unverified_request(),
            &expected_verified.into_request()
        );
    }

    mod props {
        use std::io::Write;

        use flate2::{Compression, write::DeflateEncoder};
        use hegel::TestCase;
        use hegel::generators as gs;
        use jiff::Timestamp;
        use samael_core::cert_encoding::encode_base64_compact;
        use samael_core::ns::DEFAULT_MAX_XML_BYTES;
        use samael_core::traits::{ParseError, ToXml};
        use samael_core::url::rfc3986_percent_encode;
        use samael_schema::{AuthnRequest, Issuer};

        use crate::idp::Error;

        use super::super::UnverifiedAuthnRequest;

        const MIN_YEAR1_NS: i128 = -62_135_596_800_i128 * 1_000_000_000;
        const NCNAME_START: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_";
        const NCNAME_CONT: &str =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.";
        const SAFE_URI_CHARS: &str =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:/?=&";
        const SAFE_ISSUER_CHARS: &str =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:/";
        const RAW_PARAM_VAL_CHARS: &str =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:/?+=@!$%()*,'";
        const SAFE_FRAGMENT_CHARS: &str =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:/?@!$&'()*+,;=%";

        fn draw_redirect_like(tc: &TestCase) -> String {
            const TOKENS: &[&str] = &[
                "https://idp.example.com/sso",
                "/sso",
                "?",
                "??",
                "&",
                "=",
                ";",
                "#",
                "#frag",
                "SAMLRequest=",
                "SAMLResponse=",
                "samlrequest=",
                "SAML%52equest=",
                "RelayState=",
                "SigAlg=",
                "Signature=",
                "foo=1",
                "%ZZ",
                "%20",
                "+",
                "/",
                "%2B",
                "%2F",
                "%3D",
                "AAAA",
                "==",
                " \t\r\n",
                "\0",
            ];
            tc.draw(gs::vecs(gs::sampled_from(TOKENS)).max_size(16))
                .concat()
        }

        fn draw_minimal_authn_request(tc: &TestCase) -> AuthnRequest {
            let first = tc.draw(gs::text().alphabet(NCNAME_START).min_size(1).max_size(1));
            let rest = tc.draw(gs::text().alphabet(NCNAME_CONT).max_size(24));
            let ns = tc.draw(
                gs::integers::<i128>()
                    .min_value(MIN_YEAR1_NS)
                    .max_value(Timestamp::MAX.as_nanosecond()),
            );
            let destination = tc.draw(gs::optional(
                gs::text().alphabet(SAFE_URI_CHARS).max_size(40),
            ));
            let issuer = tc
                .draw(gs::optional(
                    gs::text()
                        .alphabet(SAFE_ISSUER_CHARS)
                        .min_size(1)
                        .max_size(40),
                ))
                .map(|value| Issuer {
                    value: Some(value),
                    ..Issuer::default()
                });
            AuthnRequest {
                id: format!("{first}{rest}"),
                version: "2.0".to_owned(),
                issue_instant: Timestamp::from_nanosecond(ns).unwrap(),
                destination,
                issuer,
                ..AuthnRequest::default()
            }
        }

        fn deflate_raw(bytes: &[u8]) -> Vec<u8> {
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(bytes).unwrap();
            encoder.finish().unwrap()
        }

        #[hegel::test]
        fn from_redirect_never_panics(tc: TestCase) {
            let input = if tc.draw(gs::booleans()) {
                tc.draw(gs::text())
            } else {
                draw_redirect_like(&tc)
            };
            let max_bytes = tc.draw(gs::integers::<usize>().min_value(0).max_value(512));
            let _ = UnverifiedAuthnRequest::from_redirect_url_with_max_bytes(&input, max_bytes);
            let _ = UnverifiedAuthnRequest::from_redirect_query_with_max_bytes(&input, max_bytes);
        }

        #[hegel::test]
        fn from_redirect_round_trip_and_into_owned(tc: TestCase) {
            let req = draw_minimal_authn_request(&tc);
            let xml = req.to_xml().unwrap();
            let compressed = deflate_raw(xml.as_bytes());
            let raw_payload = rfc3986_percent_encode(&encode_base64_compact(&compressed));

            let relay_state: Option<String> = match tc.draw(gs::integers::<u8>().max_value(3)) {
                0 => None,
                1 => Some(String::new()),
                2 => Some("%ZZ".to_owned()),
                _ => Some(tc.draw(gs::text().alphabet(RAW_PARAM_VAL_CHARS).max_size(32))),
            };
            let sig_alg = tc.draw(gs::optional(
                gs::text().alphabet(RAW_PARAM_VAL_CHARS).max_size(32),
            ));
            let signature = tc.draw(gs::optional(
                gs::text().alphabet(RAW_PARAM_VAL_CHARS).max_size(32),
            ));
            let double_q_prefix = tc.draw(gs::booleans());
            let fragment = tc.draw(gs::optional(
                gs::text().alphabet(SAFE_FRAGMENT_CHARS).max_size(24),
            ));

            let mut query = format!("SAMLRequest={raw_payload}");
            if let Some(rs) = &relay_state {
                query.push_str("&RelayState=");
                query.push_str(rs);
            }
            if let Some(sa) = &sig_alg {
                query.push_str("&SigAlg=");
                query.push_str(sa);
            }
            if let Some(sig) = &signature {
                query.push_str("&Signature=");
                query.push_str(sig);
            }

            let mut url = String::from("https://idp.example.com/sso?");
            if double_q_prefix {
                // `??` must precede a non-reserved parameter name so `SAMLRequest` stays exact.
                url.push_str("?foo=1&");
            }
            url.push_str(&query);
            if let Some(frag) = &fragment {
                url.push('#');
                url.push_str(frag);
            }

            let expected_has_sig = sig_alg.is_some() || signature.is_some();
            let parsed = UnverifiedAuthnRequest::from_redirect_url_with_max_bytes(
                &url,
                DEFAULT_MAX_XML_BYTES,
            )
            .unwrap();
            assert_eq!(parsed.unverified_request(), &req);
            assert_eq!(parsed.unverified_raw_relay_state(), relay_state.as_deref());
            assert_eq!(parsed.has_signature(), expected_has_sig);
            assert!(parsed.is_redirect());

            let owned = parsed.into_owned();
            drop(url);
            assert_eq!(owned.unverified_request(), &req);
            assert_eq!(owned.unverified_raw_relay_state(), relay_state.as_deref());
            assert_eq!(owned.has_signature(), expected_has_sig);
            assert!(owned.is_redirect());

            assert!(
                UnverifiedAuthnRequest::from_redirect_query_with_max_bytes(
                    &format!("?{query}"),
                    DEFAULT_MAX_XML_BYTES,
                )
                .is_err()
            );
            let frag_text = fragment.as_deref().unwrap_or("");
            assert!(
                UnverifiedAuthnRequest::from_redirect_query_with_max_bytes(
                    &format!("{query}#{frag_text}"),
                    DEFAULT_MAX_XML_BYTES,
                )
                .is_err()
            );
        }

        #[hegel::test]
        fn from_redirect_rejects_trailing_deflate_bytes(tc: TestCase) {
            let req = draw_minimal_authn_request(&tc);
            let xml = req.to_xml().unwrap();
            let mut compressed = deflate_raw(xml.as_bytes());
            let trailing = tc.draw(gs::binary().min_size(1).max_size(16));
            compressed.extend_from_slice(&trailing);

            let raw_payload = rfc3986_percent_encode(&encode_base64_compact(&compressed));
            let query = format!("SAMLRequest={raw_payload}");
            let url = format!("https://idp.example.com/sso?{query}");
            assert!(
                UnverifiedAuthnRequest::from_redirect_url_with_max_bytes(
                    &url,
                    DEFAULT_MAX_XML_BYTES,
                )
                .is_err()
            );
            assert!(
                UnverifiedAuthnRequest::from_redirect_query_with_max_bytes(
                    &query,
                    DEFAULT_MAX_XML_BYTES,
                )
                .is_err()
            );
        }

        #[hegel::test]
        fn from_redirect_max_bytes_boundary_exact(tc: TestCase) {
            let req = draw_minimal_authn_request(&tc);
            let xml = req.to_xml().unwrap();
            let compressed = deflate_raw(xml.as_bytes());
            let raw_payload = rfc3986_percent_encode(&encode_base64_compact(&compressed));
            let relay_state = tc.draw(gs::optional(
                gs::text().alphabet(RAW_PARAM_VAL_CHARS).max_size(64),
            ));
            let relay_len = relay_state.as_deref().map_or(0, str::len);
            let query = match &relay_state {
                Some(rs) => format!("SAMLRequest={raw_payload}&RelayState={rs}"),
                None => format!("SAMLRequest={raw_payload}"),
            };

            let combined = raw_payload.len() + relay_len;
            let min_ok = [combined, compressed.len(), xml.len()]
                .into_iter()
                .max()
                .unwrap();
            assert!(
                UnverifiedAuthnRequest::from_redirect_query_with_max_bytes(&query, min_ok).is_ok()
            );
            let err =
                UnverifiedAuthnRequest::from_redirect_query_with_max_bytes(&query, min_ok - 1)
                    .unwrap_err();
            if xml.len() > combined {
                assert!(
                    matches!(
                        err,
                        Error::ParseAuthnRequest(ParseError::InputTooLarge { .. })
                    ),
                    "expected InputTooLarge at min_ok - 1, got {err:?}"
                );
            }
        }
    }
}
