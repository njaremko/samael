use std::borrow::Cow;
use std::io::Write;
use std::ops::Deref;

use jiff::Timestamp;
use samael_core::cert_encoding::{Base64DecodeError, decode_base64_xml_bounded};
use samael_core::ns::{
    DEFAULT_MAX_SIGNATURES, DEFAULT_MAX_XML_BYTES, NAMEID_FORMAT_ENTITY, SAML_PROTOCOL_NS,
};
use samael_core::timing::{IssueInstantStatus, TimingPolicy};
use samael_core::traits::{
    ParseError, ToXml, XmlWriteError, XmlWriter, deserialize_xml_bounded, non_empty_trimmed,
};
use samael_crypto::{
    Certificate, CryptoError, SignaturePolicy, VerifiedXml, verify_and_extract_self_signed,
    verify_and_extract_signed,
};
use samael_schema::AuthnRequest;

use super::error::Error;
use super::sp_metadata::SpMetadata;

/// Upper bound on embedded `<ds:X509Certificate>` entries examined during
/// self-signed verification, matching [`DEFAULT_MAX_SIGNATURES`] to bound work
/// against untrusted `KeyInfo` payloads.
const MAX_SELF_SIGNED_CERTIFICATES: usize = DEFAULT_MAX_SIGNATURES;

/// A parsed `AuthnRequest` whose XML digital signature has NOT yet been verified.
///
/// The parsed struct is only intended for routing (for example, looking up SP
/// metadata by `Issuer` to obtain trusted verification certificates). Never make
/// authentication or authorization decisions on [`Self::unverified_request`].
#[derive(Clone, Debug)]
pub struct UnverifiedAuthnRequest<'a> {
    request: AuthnRequest,
    xml: Cow<'a, str>,
}

/// An `AuthnRequest` whose signature verified against a certificate carried inside
/// its own `<ds:KeyInfo>`.
///
/// Because the signing certificate is untrusted (supplied in the XML), this type is
/// intentionally distinct from [`VerifiedAuthnRequest`]. Callers must independently
/// establish trust in [`Self::signing_cert`] via [`Self::trust_with`] before acting on
/// [`Self::request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfSignedAuthnRequest {
    request: AuthnRequest,
    signing_cert: Certificate,
}

/// A cryptographically verified `AuthnRequest` deserialized strictly from the
/// verified pre-digest XML bytes of a root-signed document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAuthnRequest {
    request: AuthnRequest,
    signing_cert: Certificate,
    signing_cert_index: Option<usize>,
}

/// A cryptographically verified `AuthnRequest` that has also passed SAML 2.0
/// semantic validation against trusted SP metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedAuthnRequest {
    request: AuthnRequest,
    signing_cert: Certificate,
    signing_cert_index: Option<usize>,
    sp_entity_id: String,
    acs_url: String,
    acs_binding: String,
}

fn deserialize_verified_authn_request(
    verified: &VerifiedXml,
    policy: &SignaturePolicy,
) -> Result<AuthnRequest, Error> {
    if !verified.root_was_signed() {
        return Err(Error::RootNotSigned);
    }
    if verified.root_namespace() != Some(SAML_PROTOCOL_NS)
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
        CryptoError::EmptyCertificates => Error::NoCertificate,
        other => Error::Crypto(other),
    })?;
    let request = deserialize_verified_authn_request(&verified, policy)?;
    Ok((request, verified.matched_cert_index()))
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
        let bytes =
            decode_base64_xml_bounded(saml_request_b64, max_bytes).map_err(|err| match err {
                Base64DecodeError::TooLarge { actual, max } => {
                    Error::ParseAuthnRequest(ParseError::InputTooLarge { actual, max })
                }
                other => Error::ParseAuthnRequest(ParseError::InvalidValue(format!(
                    "SAMLRequest: {other}"
                ))),
            })?;
        let xml = String::from_utf8(bytes).map_err(|err| {
            Error::ParseAuthnRequest(ParseError::InvalidValue(format!(
                "invalid UTF-8 in SAMLRequest: {err}"
            )))
        })?;
        Self::from_xml_cow(Cow::Owned(xml), max_bytes)
    }
}

impl<'a> UnverifiedAuthnRequest<'a> {
    fn from_xml_cow(xml: Cow<'a, str>, max_bytes: usize) -> Result<Self, Error> {
        let request: AuthnRequest =
            deserialize_xml_bounded(&xml, max_bytes).map_err(Error::ParseAuthnRequest)?;
        Ok(Self { request, xml })
    }

    /// Parses an unverified `AuthnRequest` XML document bounded by [`DEFAULT_MAX_XML_BYTES`],
    /// rejecting documents whose root element is not a SAML 2.0 `AuthnRequest`.
    ///
    /// Callers inflating HTTP-Redirect `SAMLRequest` payloads **must** bound raw-DEFLATE
    /// decompression (for example via `DeflateDecoder::take(DEFAULT_MAX_XML_BYTES as u64 + 1)`)
    /// before calling this method.
    pub fn from_xml(xml: &'a str) -> Result<Self, Error> {
        Self::from_xml_with_max_bytes(xml, DEFAULT_MAX_XML_BYTES)
    }

    /// Parses an unverified `AuthnRequest` XML document, rejecting inputs larger than
    /// `max_bytes` bytes or documents whose root element is not a SAML 2.0 `AuthnRequest` with
    /// [`Error::ParseAuthnRequest`].
    ///
    /// Callers inflating HTTP-Redirect `SAMLRequest` payloads **must** bound raw-DEFLATE
    /// decompression (for example via `DeflateDecoder::take(max_bytes as u64 + 1)`) before
    /// calling this method.
    pub fn from_xml_with_max_bytes(xml: &'a str, max_bytes: usize) -> Result<Self, Error> {
        Self::from_xml_cow(Cow::Borrowed(xml), max_bytes)
    }

    /// Converts this unverified request into an owned value that does not borrow from its
    /// input XML string, avoiding allocation when the XML is already owned (such as from
    /// [`UnverifiedAuthnRequest::from_post`]).
    #[must_use]
    pub fn into_owned(self) -> UnverifiedAuthnRequest<'static> {
        UnverifiedAuthnRequest {
            request: self.request,
            xml: Cow::Owned(self.xml.into_owned()),
        }
    }

    /// Returns a reference to the unverified parsed request (for routing lookups only).
    #[must_use]
    pub fn unverified_request(&self) -> &AuthnRequest {
        &self.request
    }

    /// Returns the trimmed, non-empty unverified `Issuer` value (for routing lookups only).
    #[must_use]
    pub fn unverified_issuer(&self) -> Option<&str> {
        non_empty_trimmed(self.request.issuer_value())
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
    /// recording the matched certificate's stable global index in
    /// [`VerifiedAuthnRequest::signing_cert_index`].
    pub fn verify_with_sp_at(
        self,
        sp: &SpMetadata,
        policy: &SignaturePolicy,
        now: Timestamp,
    ) -> Result<VerifiedAuthnRequest, Error> {
        let active = sp.active_signing_certs_at(now)?;
        let (request, local_index) =
            verify_authn_request_xml(&self.xml, active.as_slice(), policy)?;
        let (global_index, signing_cert) = active.cert_with_global_index(local_index);
        Ok(VerifiedAuthnRequest {
            request,
            signing_cert,
            signing_cert_index: Some(global_index),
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

    /// Verifies the request against one or more trusted X.509 certificates, requiring a
    /// root-enveloped signature over a SAML 2.0 `AuthnRequest`, and deserializes the
    /// returned request strictly from the verified pre-digest XML.
    ///
    /// Unlike [`Self::verify_with_sp`], this method does not associate `certs` with any
    /// [`SpMetadata`]; callers must bind [`VerifiedAuthnRequest::signing_cert`] to
    /// `sp.entity_id()` themselves before calling [`VerifiedAuthnRequest::validate`].
    pub fn verify_with_certs(
        self,
        certs: &[Certificate],
        policy: &SignaturePolicy,
    ) -> Result<VerifiedAuthnRequest, Error> {
        let (request, signing_cert_index) = verify_authn_request_xml(&self.xml, certs, policy)?;
        let signing_cert = certs[signing_cert_index].clone();
        Ok(VerifiedAuthnRequest {
            request,
            signing_cert,
            signing_cert_index: Some(signing_cert_index),
        })
    }

    /// Verifies the request against the embedded `<ds:X509Certificate>` entries in the
    /// root signature's `<ds:KeyInfo>` in a single XML signature verification pass,
    /// returning the matching certificate.
    ///
    /// Returns [`SelfSignedAuthnRequest`] rather than [`VerifiedAuthnRequest`] because
    /// the certificate is extracted from the untrusted XML itself.
    pub fn verify_self_signed(
        self,
        policy: &SignaturePolicy,
    ) -> Result<SelfSignedAuthnRequest, Error> {
        let (verified, signing_cert) =
            verify_and_extract_self_signed(&self.xml, MAX_SELF_SIGNED_CERTIFICATES, policy)
                .map_err(|err| match err {
                    CryptoError::MissingSignature => Error::NoSignature,
                    CryptoError::EmptyCertificates => Error::NoCertificate,
                    CryptoError::TooManyCertificates { actual, max } => {
                        Error::TooManyCertificates { actual, max }
                    }
                    CryptoError::InvalidCertificate { .. } => Error::InvalidCertificateEncoding,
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
    /// that [`Self::signing_cert`] is trusted.
    ///
    /// Callers must ensure `check` binds [`Self::signing_cert`] to the expected
    /// `sp.entity_id()` (unlike [`UnverifiedAuthnRequest::verify_with_sp`],
    /// [`VerifiedAuthnRequest::validate`] does not re-check that `signing_cert` belongs to `sp`).
    pub fn trust_with<E>(
        self,
        check: impl FnOnce(&Certificate) -> Result<(), E>,
    ) -> Result<VerifiedAuthnRequest, E> {
        check(&self.signing_cert)?;
        Ok(VerifiedAuthnRequest {
            request: self.request,
            signing_cert: self.signing_cert,
            signing_cert_index: None,
        })
    }
}

impl Deref for VerifiedAuthnRequest {
    type Target = AuthnRequest;

    fn deref(&self) -> &AuthnRequest {
        &self.request
    }
}

impl ToXml for VerifiedAuthnRequest {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        self.request.write_xml(writer)
    }
}

impl VerifiedAuthnRequest {
    /// Returns a reference to the verified `AuthnRequest`.
    #[must_use]
    pub fn request(&self) -> &AuthnRequest {
        &self.request
    }

    /// Consumes this wrapper and returns the underlying `AuthnRequest`.
    #[must_use]
    pub fn into_request(self) -> AuthnRequest {
        self.request
    }

    /// Returns the X.509 certificate that verified this request's signature.
    #[must_use]
    pub fn signing_cert(&self) -> &Certificate {
        &self.signing_cert
    }

    /// Returns the index of the certificate that verified this request's signature, or
    /// `None` when promoted via [`SelfSignedAuthnRequest::trust_with`].
    ///
    /// When verified via [`UnverifiedAuthnRequest::verify_with_sp`] or
    /// [`UnverifiedAuthnRequest::verify_with_sp_at`], this is the stable global index
    /// accepted by [`SpMetadata::signing_cert`].
    #[must_use]
    pub fn signing_cert_index(&self) -> Option<usize> {
        self.signing_cert_index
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
    /// consuming `self` without cloning the underlying `AuthnRequest`.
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
        let signing_cert = self.signing_cert;
        let signing_cert_index = self.signing_cert_index;
        let req = self.request;

        if req.version.trim() != "2.0" {
            return Err(Error::InvalidProtocolVersion(req.version));
        }
        if req.id.trim().is_empty() {
            return Err(Error::MissingRequestId);
        }

        match timing.check_issue_instant(req.issue_instant, now) {
            IssueInstantStatus::Valid => {}
            IssueInstantStatus::Expired { .. } => return Err(Error::RequestExpired),
            IssueInstantStatus::InFuture => return Err(Error::RequestIssuedInFuture),
        }

        let expected =
            non_empty_trimmed(Some(expected_destination)).ok_or(Error::DestinationMismatch)?;
        if req.destination.as_deref().map(str::trim) != Some(expected) {
            return Err(Error::DestinationMismatch);
        }

        let issuer = req.issuer.as_ref().ok_or(Error::IssuerMismatch)?;
        if let Some(format) = issuer.format.as_deref()
            && format.trim() != NAMEID_FORMAT_ENTITY
        {
            return Err(Error::InvalidIssuerFormat(format.to_owned()));
        }
        let sp_entity_id = sp.entity_id();
        if non_empty_trimmed(issuer.value.as_deref()) != Some(sp_entity_id) {
            return Err(Error::IssuerMismatch);
        }

        let acs = sp.acs_for_request_at(&req, now)?;
        let acs_url = acs.location.clone();
        let acs_binding = acs.binding.clone();

        Ok(ValidatedAuthnRequest {
            request: req,
            signing_cert,
            signing_cert_index,
            sp_entity_id: sp_entity_id.to_owned(),
            acs_url,
            acs_binding,
        })
    }
}

impl Deref for ValidatedAuthnRequest {
    type Target = AuthnRequest;

    fn deref(&self) -> &AuthnRequest {
        &self.request
    }
}

impl ToXml for ValidatedAuthnRequest {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        self.request.write_xml(writer)
    }
}

impl ValidatedAuthnRequest {
    /// Returns a reference to the verified and validated `AuthnRequest`.
    #[must_use]
    pub fn request(&self) -> &AuthnRequest {
        &self.request
    }

    /// Consumes this wrapper and returns the underlying `AuthnRequest`.
    #[must_use]
    pub fn into_request(self) -> AuthnRequest {
        self.request
    }

    /// Returns the X.509 certificate that verified this request's signature, matching
    /// [`VerifiedAuthnRequest::signing_cert`].
    #[must_use]
    pub fn signing_cert(&self) -> &Certificate {
        &self.signing_cert
    }

    /// Returns the index of the certificate that verified this request's signature,
    /// matching [`VerifiedAuthnRequest::signing_cert_index`].
    #[must_use]
    pub fn signing_cert_index(&self) -> Option<usize> {
        self.signing_cert_index
    }

    /// Returns the validated SP `entityID`.
    #[must_use]
    pub fn sp_entity_id(&self) -> &str {
        &self.sp_entity_id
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
    use super::VerifiedAuthnRequest;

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
            request,
            signing_cert,
            signing_cert_index: Some(0),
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
    fn test_validate_symmetric_clock_skew_and_version_trimming() {
        let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
        let timing =
            TimingPolicy::new(SignedDuration::from_secs(60), SignedDuration::from_secs(30))
                .unwrap();
        let dest = "https://idp.example.com/sso";
        let sp = sample_sp_metadata();

        // Surrounding whitespace around version "2.0" is trimmed before comparison.
        let mut req_ws_ver = sample_verified_request(now);
        req_ws_ver.version = " 2.0 \n".to_owned();
        assert!(
            verified(req_ws_ver)
                .validate_at(&sp, dest, timing, now)
                .is_ok()
        );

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
            Err(Error::MissingRequestId)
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
        assert_eq!(expected_verified.signing_cert_index(), Some(0));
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
}
