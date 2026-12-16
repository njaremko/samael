use std::io::Write;

use jiff::{SignedDuration, Timestamp};
use quick_xml::Writer;

use crate::crypto::{
    decode_x509_cert, CertificateDer, Crypto, CryptoError, CryptoProvider, SignaturePolicy,
    DEFAULT_MAX_XML_BYTES, SAML_PROTOCOL_NS,
};
use crate::metadata::EntityDescriptor;
use crate::schema::AuthnRequest;
use crate::traits::{deserialize_xml, non_empty_trimmed, ToXml, XmlWriteError};

use super::error::Error;
use super::sp_extractor::{acs_for_request_from_descriptors, active_saml2_sp_descriptors_at};

/// Upper bound on embedded `<ds:X509Certificate>` entries examined during
/// self-signed verification, matching `crate::crypto::DEFAULT_MAX_SIGNATURES` to
/// bound work against untrusted `KeyInfo` payloads.
const MAX_SELF_SIGNED_CERTIFICATES: usize = 8;

const NAMEID_FORMAT_ENTITY: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";

/// A parsed `AuthnRequest` whose XML digital signature has NOT yet been verified.
///
/// The parsed struct is only intended for routing (for example, looking up SP
/// metadata by `Issuer` to obtain trusted verification certificates). Never make
/// authentication or authorization decisions on [`Self::unverified_request`].
#[derive(Clone, Debug)]
pub struct UnverifiedAuthnRequest<'a> {
    request: AuthnRequest,
    xml: &'a str,
}

/// An `AuthnRequest` whose signature verified against a certificate carried inside
/// its own `<ds:KeyInfo>`.
///
/// Because the signing certificate is untrusted (supplied in the XML), this type is
/// intentionally distinct from [`VerifiedAuthnRequest`]. Callers must independently
/// establish trust in [`Self::signing_cert`] before acting on [`Self::request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfSignedAuthnRequest {
    pub request: AuthnRequest,
    pub signing_cert: CertificateDer,
}

/// A cryptographically verified `AuthnRequest` deserialized strictly from the
/// verified pre-digest XML bytes of a root-signed document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAuthnRequest(AuthnRequest);

/// A cryptographically verified `AuthnRequest` that has also passed SAML 2.0
/// semantic validation against trusted SP metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedAuthnRequest {
    pub request: AuthnRequest,
    pub acs_url: String,
    pub acs_binding: String,
}

fn verify_authn_request_xml(
    xml: &str,
    der_certs: &[CertificateDer],
    policy: &SignaturePolicy,
) -> Result<(AuthnRequest, usize), Error> {
    let verified = Crypto::verify_and_extract_signed(xml, der_certs, policy)?;
    if !verified.root_was_signed {
        return Err(Error::RootNotSigned);
    }
    if verified.root_namespace.as_deref() != Some(SAML_PROTOCOL_NS)
        || verified.root_local_name != "AuthnRequest"
    {
        return Err(Error::UnexpectedRootElement);
    }
    let request: AuthnRequest =
        deserialize_xml(&verified.xml).map_err(crate::schema::authn_request::Error::from)?;
    Ok((request, verified.matched_cert_index))
}

impl<'a> UnverifiedAuthnRequest<'a> {
    /// Parses an unverified `AuthnRequest` XML document bounded by [`DEFAULT_MAX_XML_BYTES`].
    pub fn from_xml(xml: &'a str) -> Result<UnverifiedAuthnRequest<'a>, Error> {
        Self::from_xml_with_max_bytes(xml, DEFAULT_MAX_XML_BYTES)
    }

    /// Parses an unverified `AuthnRequest` XML document, rejecting inputs larger than
    /// `max_xml_bytes` bytes with [`CryptoError::InputTooLarge`] wrapped in
    /// [`Error::VerificationError`].
    pub fn from_xml_with_max_bytes(
        xml: &'a str,
        max_xml_bytes: usize,
    ) -> Result<UnverifiedAuthnRequest<'a>, Error> {
        if xml.len() > max_xml_bytes {
            return Err(Error::VerificationError {
                error: CryptoError::InputTooLarge {
                    actual: xml.len(),
                    max: max_xml_bytes,
                },
            });
        }
        let request: AuthnRequest =
            deserialize_xml(xml).map_err(crate::schema::authn_request::Error::from)?;
        Ok(UnverifiedAuthnRequest { request, xml })
    }

    /// Returns a reference to the unverified parsed request (for routing lookups only).
    pub fn unverified_request(&self) -> &AuthnRequest {
        &self.request
    }

    fn get_certs_der(&self) -> Result<Vec<CertificateDer>, Error> {
        let key_infos = self
            .request
            .signature
            .as_ref()
            .ok_or(Error::NoSignature)?
            .key_info
            .as_ref()
            .ok_or(Error::NoKeyInfo)?;

        let mut x509_certs = Vec::new();
        for cert_b64 in key_infos
            .iter()
            .flat_map(|ki| ki.x509_data.as_ref())
            .flat_map(|x509| x509.certificates.iter())
        {
            if x509_certs.len() >= MAX_SELF_SIGNED_CERTIFICATES {
                let actual = key_infos
                    .iter()
                    .flat_map(|ki| ki.x509_data.as_ref())
                    .map(|x509| x509.certificates.len())
                    .sum();
                return Err(Error::TooManyCertificates {
                    actual,
                    max: MAX_SELF_SIGNED_CERTIFICATES,
                });
            }
            let cert = decode_x509_cert(cert_b64).map_err(|_| Error::InvalidCertificateEncoding)?;
            x509_certs.push(cert);
        }

        if x509_certs.is_empty() {
            return Err(Error::NoCertificate);
        }

        Ok(x509_certs)
    }

    /// Verifies the request against the embedded `<ds:X509Certificate>` entries in a single
    /// XML signature verification pass, returning the first matching certificate.
    ///
    /// Returns [`SelfSignedAuthnRequest`] rather than [`VerifiedAuthnRequest`] because
    /// the certificate is extracted from the untrusted XML itself.
    pub fn try_verify_self_signed(
        self,
        policy: &SignaturePolicy,
    ) -> Result<SelfSignedAuthnRequest, Error> {
        if self.xml.len() > policy.max_xml_bytes {
            return Err(Error::VerificationError {
                error: CryptoError::InputTooLarge {
                    actual: self.xml.len(),
                    max: policy.max_xml_bytes,
                },
            });
        }

        let mut certs = self.get_certs_der()?;
        let (request, matched_cert_index) = verify_authn_request_xml(self.xml, &certs, policy)?;
        if matched_cert_index >= certs.len() {
            return Err(Error::NoCertificate);
        }
        let signing_cert = certs.swap_remove(matched_cert_index);
        Ok(SelfSignedAuthnRequest {
            request,
            signing_cert,
        })
    }

    /// Verifies the request against a single trusted DER-encoded X.509 certificate.
    pub fn try_verify_with_cert(
        self,
        der_cert: &CertificateDer,
        policy: &SignaturePolicy,
    ) -> Result<VerifiedAuthnRequest, Error> {
        self.try_verify_with_certs(std::slice::from_ref(der_cert), policy)
    }

    /// Verifies the request against one or more trusted DER-encoded X.509 certificates,
    /// requiring a root-enveloped signature over a SAML 2.0 `AuthnRequest`, and
    /// deserializes the returned request strictly from the verified pre-digest XML.
    pub fn try_verify_with_certs(
        self,
        der_certs: &[CertificateDer],
        policy: &SignaturePolicy,
    ) -> Result<VerifiedAuthnRequest, Error> {
        let (request, _) = verify_authn_request_xml(self.xml, der_certs, policy)?;
        Ok(VerifiedAuthnRequest(request))
    }
}

impl std::ops::Deref for VerifiedAuthnRequest {
    type Target = AuthnRequest;
    fn deref(&self) -> &AuthnRequest {
        &self.0
    }
}

impl ToXml for VerifiedAuthnRequest {
    fn write_xml<W: Write>(&self, writer: &mut Writer<W>) -> Result<(), XmlWriteError> {
        self.0.write_xml(writer)
    }
}

impl VerifiedAuthnRequest {
    /// Performs SAML 2.0 semantic validation against trusted `sp_metadata` at `now`.
    pub fn validate(
        &self,
        sp_metadata: &EntityDescriptor,
        expected_destination: &str,
        max_issue_delay: SignedDuration,
        max_clock_skew: SignedDuration,
        now: Timestamp,
    ) -> Result<ValidatedAuthnRequest, Error> {
        if max_issue_delay < SignedDuration::ZERO {
            return Err(Error::InvalidConfiguration(
                "max_issue_delay must be non-negative".to_string(),
            ));
        }
        if max_clock_skew < SignedDuration::ZERO {
            return Err(Error::InvalidConfiguration(
                "max_clock_skew must be non-negative".to_string(),
            ));
        }

        let active_descriptors = active_saml2_sp_descriptors_at(sp_metadata, now)?;

        let req = &self.0;
        if req.version != "2.0" {
            return Err(Error::InvalidProtocolVersion(req.version.clone()));
        }
        if req.id.trim().is_empty() {
            return Err(Error::MissingRequestId);
        }

        let earliest_valid = now.checked_sub(max_issue_delay).map_err(|err| {
            Error::InvalidConfiguration(format!("max_issue_delay underflows timestamp: {err}"))
        })?;
        if req.issue_instant < earliest_valid {
            return Err(Error::RequestExpired);
        }

        let latest_valid = now.checked_add(max_clock_skew).map_err(|err| {
            Error::InvalidConfiguration(format!("max_clock_skew overflows timestamp: {err}"))
        })?;
        if req.issue_instant > latest_valid {
            return Err(Error::RequestIssuedInFuture);
        }

        if req.destination.as_deref() != Some(expected_destination) {
            return Err(Error::DestinationMismatch);
        }

        let expected_issuer =
            non_empty_trimmed(sp_metadata.entity_id.as_deref()).ok_or(Error::MissingEntityId)?;
        let issuer = req.issuer.as_ref().ok_or(Error::IssuerMismatch)?;
        if let Some(format) = issuer.format.as_deref() {
            if format.trim() != NAMEID_FORMAT_ENTITY {
                return Err(Error::InvalidIssuerFormat(format.to_string()));
            }
        }
        if non_empty_trimmed(issuer.value.as_deref()) != Some(expected_issuer) {
            return Err(Error::IssuerMismatch);
        }

        let acs = acs_for_request_from_descriptors(
            &active_descriptors,
            req.assertion_consumer_service_index,
            req.assertion_consumer_service_url.as_deref(),
            req.protocol_binding.as_deref(),
        )?;

        Ok(ValidatedAuthnRequest {
            request: req.clone(),
            acs_url: acs.location,
            acs_binding: acs.binding,
        })
    }
}

#[cfg(test)]
mod test {
    use jiff::{SignedDuration, Timestamp};

    use crate::crypto::{CertificateDer, SignaturePolicy, SAML_PROTOCOL_NS};
    use crate::idp::error::Error;
    use crate::metadata::{EntityDescriptor, HTTP_POST_BINDING};
    use crate::schema::{AuthnRequest, Issuer};
    #[cfg(feature = "xmlsec")]
    use crate::traits::ToXml;

    use super::{UnverifiedAuthnRequest, VerifiedAuthnRequest, NAMEID_FORMAT_ENTITY};

    fn sample_verified_request(now: Timestamp) -> AuthnRequest {
        AuthnRequest {
            id: "req-1".to_string(),
            version: "2.0".to_string(),
            issue_instant: now,
            destination: Some("https://idp.example.com/sso".to_string()),
            issuer: Some(Issuer {
                value: Some("https://sp.example.com".to_string()),
                ..Issuer::default()
            }),
            ..AuthnRequest::default()
        }
    }

    #[test]
    fn test_validate_issuer_format_and_sp_descriptor_expiry() {
        let now: Timestamp = "2026-06-01T12:00:00Z".parse().unwrap();
        let delay = SignedDuration::from_secs(60);
        let skew = SignedDuration::from_secs(30);
        let dest = "https://idp.example.com/sso";

        let sp_meta: EntityDescriptor = format!(
            r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example.com">
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}" validUntil="2026-06-01T11:00:00Z">
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/expired-acs" index="0"/>
  </md:SPSSODescriptor>
  <md:SPSSODescriptor protocolSupportEnumeration="{SAML_PROTOCOL_NS}" validUntil="2026-06-01T13:00:00Z">
    <md:AssertionConsumerService Binding="{HTTP_POST_BINDING}" Location="https://sp.example.com/active-acs" index="1"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#
        )
        .parse()
        .unwrap();

        // Explicit entity format accepted; expired sibling SPSSODescriptor is skipped.
        let mut req = sample_verified_request(now);
        req.issuer.as_mut().unwrap().format = Some(NAMEID_FORMAT_ENTITY.to_string());
        let validated = VerifiedAuthnRequest(req.clone())
            .validate(&sp_meta, dest, delay, skew, now)
            .expect("entity Issuer/@Format and valid sibling descriptor should pass");
        assert_eq!(validated.acs_url, "https://sp.example.com/active-acs");

        // Requesting the ACS URL belonging solely to the expired sibling fails.
        let mut req_expired_acs = req.clone();
        req_expired_acs.assertion_consumer_service_url =
            Some("https://sp.example.com/expired-acs".to_string());
        assert!(matches!(
            VerifiedAuthnRequest(req_expired_acs).validate(&sp_meta, dest, delay, skew, now),
            Err(Error::InvalidAcsUrl)
        ));

        // Once all SAML 2.0 SPSSODescriptors expire, MetadataExpired is returned.
        let all_expired_now: Timestamp = "2026-06-01T13:00:00Z".parse().unwrap();
        let req_later = sample_verified_request(all_expired_now);
        assert!(matches!(
            VerifiedAuthnRequest(req_later).validate(&sp_meta, dest, delay, skew, all_expired_now),
            Err(Error::MetadataExpired)
        ));

        // Non-entity Issuer/@Format is rejected.
        let mut req_bad_fmt = req;
        req_bad_fmt.issuer.as_mut().unwrap().format =
            Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".to_string());
        assert!(matches!(
            VerifiedAuthnRequest(req_bad_fmt).validate(&sp_meta, dest, delay, skew, now),
            Err(Error::InvalidIssuerFormat(_))
        ));
    }

    #[cfg(feature = "xmlsec")]
    #[test]
    fn test_request_deserialize_and_serialize() {
        let authn_request_xml = include_str!("../../test_vectors/authn_request.xml");
        let cert_der =
            CertificateDer::from(include_bytes!("../../test_vectors/sp_cert.der").to_vec());
        let mut policy = SignaturePolicy::default();
        policy
            .digest_algorithms
            .push(crate::crypto::AllowedDigestAlgorithm::Sha1);

        let unverified =
            UnverifiedAuthnRequest::from_xml(authn_request_xml).expect("failed to parse");
        let expected_verified = unverified
            .try_verify_with_cert(&cert_der, &policy)
            .expect("failed to verify authn request signature");
        let verified_request_xml = expected_verified
            .to_xml()
            .expect("failed to serialize verified authn request");
        let reparsed_unverified =
            UnverifiedAuthnRequest::from_xml(&verified_request_xml).expect("failed to parse");
        assert_eq!(
            reparsed_unverified.unverified_request(),
            &expected_verified.0
        );
    }

    #[cfg(not(feature = "xmlsec"))]
    #[test]
    fn test_verify_with_cert_fails_without_xmlsec() {
        let authn_request_xml = include_str!("../../test_vectors/authn_request.xml");
        let cert_der =
            CertificateDer::from(include_bytes!("../../test_vectors/sp_cert.der").to_vec());
        let unverified =
            UnverifiedAuthnRequest::from_xml(authn_request_xml).expect("failed to parse");
        let err = unverified
            .try_verify_with_cert(&cert_der, &SignaturePolicy::default())
            .expect_err("verification must fail when xmlsec feature is disabled");
        assert!(matches!(
            err,
            Error::VerificationError {
                error: crate::crypto::CryptoError::CryptoDisabled
            }
        ));
    }
}
