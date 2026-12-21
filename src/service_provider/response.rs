//! SAML 2.0 `Response` decoding, signature verification, decryption, and validation.

use jiff::{SignedDuration, Timestamp};
use samael_core::algorithms::ContentEncryptionAlgorithm;
use samael_core::attribute::Attribute;
use samael_core::cert_encoding::{Base64DecodeError, decode_base64_xml_bounded};
use samael_core::ns::{
    NAMEID_FORMAT_ENTITY, SAML_ASSERTION_NS, SAML_PROTOCOL_NS, SAML_STATUS_SUCCESS,
    SUBJECT_CONFIRMATION_METHOD_BEARER,
};
use samael_core::timing::IssueInstantStatus;
use samael_core::traits::{
    ParseError, deserialize_xml_bounded, deserialize_xml_bounded_strict_root, is_valid_ncname,
    non_empty_trimmed, trim_xml_ws,
};
use samael_crypto::{
    Certificate, CryptoError, EntropySource, SystemRng, VerifiedXml, VerifyResponseOutcome,
    verify_and_extract_signed, verify_and_extract_signed_or_unsigned_encrypted,
};
use samael_schema::{Assertion, EncryptedAssertion, Issuer, Response, SubjectConfirmationData};

use crate::cert_cache::ActiveCerts;
use crate::xmlenc_ext::{decrypt_prepared_assertion_xml, prepare_encrypted_assertion};

use super::{Error, ServiceProvider};

/// Expected `InResponseTo` correlation policy when validating a SAML 2.0 response.
///
/// Empty or whitespace-only strings never match. `AnyOf(&[])` fails closed and rejects every
/// response. `SpOrIdpInitiated { allowed_ids: &[] }` accepts absent `InResponseTo` and rejects
/// any present `InResponseTo`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ExpectedRequest<'a> {
    /// Accepts only `Some(id)` matching the given non-empty request ID.
    One(&'a str),
    /// Accepts `Some(id)` matching any non-empty request ID in the slice.
    /// An empty slice fails closed.
    AnyOf(&'a [&'a str]),
    /// Accepts only unsolicited (IdP-initiated) responses where `InResponseTo` is absent.
    IdpInitiated,
    /// Accepts either an unsolicited response (`InResponseTo` absent) or `Some(id)` matching
    /// any non-empty request ID in `allowed_ids`.
    SpOrIdpInitiated {
        /// Allowed non-empty request IDs when `InResponseTo` is present; an empty slice
        /// accepts only absent `InResponseTo`.
        allowed_ids: &'a [&'a str],
    },
}

impl ExpectedRequest<'_> {
    /// Returns `true` if `received` satisfies this correlation policy.
    #[must_use]
    pub fn matches(self, received: Option<&str>) -> bool {
        match (self, received) {
            (_, Some(id)) if trim_xml_ws(id).is_empty() => false,
            (Self::One(expected), Some(id)) => expected == id,
            (
                Self::AnyOf(allowed)
                | Self::SpOrIdpInitiated {
                    allowed_ids: allowed,
                },
                Some(id),
            ) => allowed.contains(&id),
            (Self::IdpInitiated | Self::SpOrIdpInitiated { .. }, None) => true,
            (Self::One(_) | Self::AnyOf(_) | Self::IdpInitiated, _) => false,
        }
    }
}

/// A cryptographically verified and validated SAML 2.0 [`Assertion`] together with
/// verification metadata.
///
/// `<OneTimeUse>` and `<ProxyRestriction>` conditions are parsed rather than rejected; callers
/// caching assertions or acting as SAML proxies should inspect [`Assertion::conditions`]
/// directly.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifiedAssertion {
    assertion: Assertion,
    matched_confirmation_index: usize,
    authn_instant: Timestamp,
    not_on_or_after: Timestamp,
    replay_until: Timestamp,
    response_id: Option<String>,
    assertion_was_signed: bool,
    was_encrypted: bool,
    signing_cert_index: usize,
    signing_cert: Certificate,
}

impl std::ops::Deref for VerifiedAssertion {
    type Target = Assertion;

    fn deref(&self) -> &Self::Target {
        &self.assertion
    }
}

impl VerifiedAssertion {
    fn new(
        assertion: Assertion,
        info: ValidatedAssertionInfo,
        response_id: Option<String>,
        assertion_was_signed: bool,
        was_encrypted: bool,
        (signing_cert_index, signing_cert): (usize, Certificate),
    ) -> Self {
        Self {
            assertion,
            matched_confirmation_index: info.matched_confirmation_index,
            authn_instant: info.authn_instant,
            not_on_or_after: info.not_on_or_after,
            replay_until: info.replay_until,
            response_id,
            assertion_was_signed,
            was_encrypted,
            signing_cert_index,
            signing_cert,
        }
    }

    /// Returns the matched bearer `<saml2:SubjectConfirmationData>` element.
    #[must_use]
    pub fn subject_confirmation_data(&self) -> &SubjectConfirmationData {
        self.assertion
            .subject
            .as_ref()
            .and_then(|subject| {
                subject
                    .subject_confirmations
                    .get(self.matched_confirmation_index)
            })
            .and_then(|confirmation| confirmation.subject_confirmation_data.as_ref())
            .expect("validated VerifiedAssertion always stores a valid confirmation index")
    }

    /// Returns a reference to the verified [`Assertion`].
    #[must_use]
    pub fn assertion(&self) -> &Assertion {
        &self.assertion
    }

    /// Consumes this wrapper and returns the verified [`Assertion`].
    #[must_use]
    pub fn into_assertion(self) -> Assertion {
        self.assertion
    }

    /// Returns the assertion's `ID` attribute.
    #[must_use]
    pub fn assertion_id(&self) -> &str {
        &self.assertion.id
    }

    /// Returns the `<saml2:Subject>/<saml2:NameID>` text value, if present.
    ///
    /// Empty or whitespace-only `<saml2:NameID>` values return `Some("")` or `Some(...)` (callers
    /// should reject blank strings when keying users on `NameID`), and `NameID/@SPNameQualifier`
    /// is not compared against [`ServiceProvider::entity_id`]. `<saml2:EncryptedID>` elements are
    /// unsupported and ignored.
    #[must_use]
    pub fn subject_name_id(&self) -> Option<&str> {
        self.assertion
            .subject
            .as_ref()
            .and_then(|subject| subject.name_id.as_ref())
            .map(|name_id| name_id.value.as_str())
    }

    /// Returns the `<saml2:Subject>/<saml2:NameID>` `Format` attribute (trimmed of XML
    /// whitespace), or `None` if absent or whitespace-only.
    #[must_use]
    pub fn subject_name_id_format(&self) -> Option<&str> {
        non_empty_trimmed(
            self.assertion
                .subject
                .as_ref()?
                .name_id
                .as_ref()?
                .format
                .as_deref(),
        )
    }

    /// Returns an iterator over all attributes across every `<saml2:AttributeStatement>`.
    pub fn attributes(&self) -> impl std::iter::FusedIterator<Item = &Attribute> {
        self.assertion.attributes()
    }

    /// Returns an iterator over all present values for attributes named `name`.
    pub fn attribute_values<'a>(
        &'a self,
        name: &str,
    ) -> impl std::iter::FusedIterator<Item = &'a str> {
        self.assertion.attribute_values(name)
    }

    /// Returns the first present value for attributes named `name`, if any.
    #[must_use]
    pub fn attribute(&self, name: &str) -> Option<&str> {
        self.assertion.attribute(name)
    }

    /// Returns the `InResponseTo` attribute from the matched bearer `SubjectConfirmationData`.
    #[must_use]
    pub fn in_response_to(&self) -> Option<&str> {
        self.subject_confirmation_data().in_response_to.as_deref()
    }

    /// Returns the `NotOnOrAfter` timestamp from the matched bearer `SubjectConfirmationData`.
    #[must_use]
    pub fn not_on_or_after(&self) -> Timestamp {
        self.not_on_or_after
    }

    /// Returns a conservative deadline for retaining this assertion's `ID` in a replay cache.
    ///
    /// Computed as `max(SubjectConfirmationData/@NotOnOrAfter)` across all structurally valid
    /// bearer confirmations with no `NotBefore` and `Recipient == acs_url`, clamped to
    /// `min(..., Conditions/@NotOnOrAfter)` when present, plus `max_clock_skew` (saturating at
    /// [`Timestamp::MAX`]).
    #[must_use]
    pub fn replay_until(&self) -> Timestamp {
        self.replay_until
    }

    /// Returns the first `SessionIndex` across all `<saml2:AuthnStatement>`s, if any.
    #[must_use]
    pub fn session_index(&self) -> Option<&str> {
        self.assertion
            .authn_statements
            .iter()
            .find_map(|stmt| stmt.session_index.as_deref())
    }

    /// Returns the first `AuthnInstant` across all `<saml2:AuthnStatement>`s.
    #[must_use]
    pub fn authn_instant(&self) -> Timestamp {
        self.authn_instant
    }

    /// Returns the first non-empty `AuthnContextClassRef` URI across all
    /// `<saml2:AuthnStatement>`s (trimmed of XML whitespace), if any.
    #[must_use]
    pub fn authn_context_class_ref(&self) -> Option<&str> {
        self.assertion.authn_statements.iter().find_map(|stmt| {
            non_empty_trimmed(
                stmt.authn_context
                    .as_ref()?
                    .authn_context_class_ref
                    .as_deref(),
            )
        })
    }

    /// Returns the earliest `SessionNotOnOrAfter` across all `<saml2:AuthnStatement>`s, if any.
    #[must_use]
    pub fn session_not_on_or_after(&self) -> Option<Timestamp> {
        self.assertion
            .authn_statements
            .iter()
            .filter_map(|stmt| stmt.session_not_on_or_after)
            .min()
    }

    /// Returns the outer `Response/@ID` when the outer `Response` was signed, or `None` when
    /// the outer `Response` was unsigned.
    #[must_use]
    pub fn response_id(&self) -> Option<&str> {
        self.response_id.as_deref()
    }

    /// Returns `true` if the outer `Response` itself carried a verified IdP signature.
    #[must_use]
    pub fn response_was_signed(&self) -> bool {
        self.response_id.is_some()
    }

    /// Returns `true` if the `Assertion` itself carried a verified IdP signature.
    #[must_use]
    pub fn assertion_was_signed(&self) -> bool {
        self.assertion_was_signed
    }

    /// Returns `true` if the assertion was delivered inside an `<saml2:EncryptedAssertion>`.
    #[must_use]
    pub fn was_encrypted(&self) -> bool {
        self.was_encrypted
    }

    /// Returns the index in the original IdP metadata snapshot's signing certificate list (lookup
    /// via [`ServiceProvider::idp_signing_cert`]) for the outermost verifying signature
    /// (`Response` when signed, otherwise the inner `Assertion`).
    ///
    /// This index is stable only within the [`ServiceProvider`] metadata snapshot that verified
    /// the assertion and may shift across metadata refreshes (for example after
    /// [`ServiceProvider::with_idp`]). Prefer [`Self::signing_cert`] to identify the verifying
    /// certificate across metadata refreshes.
    #[must_use]
    pub fn signing_cert_index(&self) -> usize {
        self.signing_cert_index
    }

    /// Returns the IdP certificate that verified the outermost signature.
    #[must_use]
    pub fn signing_cert(&self) -> &Certificate {
        &self.signing_cert
    }
}

pub(super) struct ValidatedAssertionInfo {
    pub(super) matched_confirmation_index: usize,
    pub(super) authn_instant: Timestamp,
    pub(super) not_on_or_after: Timestamp,
    pub(super) replay_until: Timestamp,
}

impl ServiceProvider {
    /// Decodes a Base64-encoded HTTP-POST `SAMLResponse` (allowing MIME whitespace) and
    /// verifies it against the current system timestamp.
    ///
    /// # Replay protection
    ///
    /// This method is stateless and does not persist previously accepted assertions or consume
    /// request IDs. Callers must record each accepted
    /// ([`VerifiedAssertion::assertion_id`], [`VerifiedAssertion::replay_until`]) pair
    /// until `replay_until` and treat each expected `InResponseTo` request ID as single-use.
    pub fn parse_post_response(
        &self,
        saml_response_b64: &str,
        expected: ExpectedRequest<'_>,
    ) -> Result<VerifiedAssertion, Error> {
        self.parse_post_response_at(saml_response_b64, expected, Timestamp::now())
    }

    /// Decodes a Base64-encoded HTTP-POST `SAMLResponse` (allowing MIME whitespace) and
    /// verifies it at `now`.
    ///
    /// Rejects oversized payloads prior to full allocation using
    /// [`crate::SignaturePolicy::max_xml_bytes`]. See [`Self::parse_xml_response_at`]
    /// for the unsigned-wrapper validation boundary.
    pub fn parse_post_response_at(
        &self,
        saml_response_b64: &str,
        expected: ExpectedRequest<'_>,
        now: Timestamp,
    ) -> Result<VerifiedAssertion, Error> {
        self.parse_post_response_at_with_rng(saml_response_b64, expected, now, &mut SystemRng)
    }

    /// Like [`Self::parse_post_response_at`], drawing any required decryption randomness (such as
    /// RSA blinding and constant-time fallback bytes) from `rng` instead of [`SystemRng`].
    ///
    /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    pub fn parse_post_response_at_with_rng<R: EntropySource + ?Sized>(
        &self,
        saml_response_b64: &str,
        expected: ExpectedRequest<'_>,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<VerifiedAssertion, Error> {
        let active_certs = self.active_idp_certs_at(now)?;
        let max_xml_bytes = self.signature_policy().max_xml_bytes;
        let bytes =
            decode_base64_xml_bounded(saml_response_b64, max_xml_bytes).map_err(
                |err| match err {
                    Base64DecodeError::TooLarge { actual, max } => {
                        Error::ParseSamlResponse(ParseError::InputTooLarge { actual, max })
                    }
                    other => Error::ParseSamlResponse(ParseError::InvalidValue(format!(
                        "SAMLResponse: {other}"
                    ))),
                },
            )?;
        let decoded = std::str::from_utf8(&bytes).map_err(|err| {
            Error::ParseSamlResponse(ParseError::InvalidValue(format!(
                "invalid UTF-8 in SAMLResponse: {err}"
            )))
        })?;
        let mut rng = rng;
        self.parse_xml_response_with_certs_at(decoded, &active_certs, expected, now, &mut rng)
    }

    /// Verifies, decrypts (if encrypted), and validates a SAML 2.0 `Response` XML document
    /// against the current system timestamp.
    ///
    /// # Replay protection
    ///
    /// This method is stateless; see [`Self::parse_post_response`]'s `# Replay protection`
    /// requirements to persist accepted assertion IDs until [`VerifiedAssertion::replay_until`]
    /// and consume expected `InResponseTo` request IDs after a single use.
    pub fn parse_xml_response(
        &self,
        response_xml: &str,
        expected: ExpectedRequest<'_>,
    ) -> Result<VerifiedAssertion, Error> {
        self.parse_xml_response_at(response_xml, expected, Timestamp::now())
    }

    /// Verifies, decrypts (if encrypted), and validates a SAML 2.0 `Response` XML document
    /// at `now`.
    ///
    /// # Replay protection
    ///
    /// This method is stateless and does not persist previously accepted assertions or consume
    /// request IDs. Callers must record each accepted
    /// ([`VerifiedAssertion::assertion_id`], [`VerifiedAssertion::replay_until`]) pair
    /// until `replay_until` and treat each expected `InResponseTo` request ID as single-use
    /// (see also [`Self::parse_post_response`]).
    ///
    /// # Unsigned-wrapper boundary
    ///
    /// - **Case 1 (signed outer `Response`):** Full outer validation, optional inner
    ///   signature (verified if present), and `response_id()` populated. When the outer
    ///   `Response` wraps an `EncryptedAssertion` (Case 1b), inner-signature detection checks
    ///   only a direct-child `{http://www.w3.org/2000/09/xmldsig#}Signature` element on the
    ///   decrypted `<Assertion>`, and an inner assertion exceeding `max_xml_nodes` or
    ///   `max_xml_depth` during candidate inspection collapses to [`Error::DecryptionFailed`] so
    ///   multi-key and `rsa-1_5` implicit-rejection probing continue scanning.
    /// - **Case 2 (unsigned outer `Response` + signed plaintext `Assertion`):** The outer
    ///   wrapper is never deserialized; `response_id()` is `None`. Rejected if the outer
    ///   `Response` also contains a direct-child `EncryptedAssertion`.
    /// - **Case 3 (unsigned outer `Response` + `EncryptedAssertion`, sign-then-encrypt):**
    ///   Outer fields are checked as a structural pre-decryption gate. `rsa-1_5` is always
    ///   refused, and all errors from `allow_unsigned_cbc` through decryption, UTF-8, root
    ///   inspection, inner signature verification, and inner XML parsing collapse into opaque
    ///   [`Error::DecryptionFailed`]. `response_id()` is `None`.
    pub fn parse_xml_response_at(
        &self,
        response_xml: &str,
        expected: ExpectedRequest<'_>,
        now: Timestamp,
    ) -> Result<VerifiedAssertion, Error> {
        self.parse_xml_response_at_with_rng(response_xml, expected, now, &mut SystemRng)
    }

    /// Like [`Self::parse_xml_response_at`], drawing any required decryption randomness (such as
    /// RSA blinding and constant-time fallback bytes) from `rng` instead of [`SystemRng`].
    ///
    /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    pub fn parse_xml_response_at_with_rng<R: EntropySource + ?Sized>(
        &self,
        response_xml: &str,
        expected: ExpectedRequest<'_>,
        now: Timestamp,
        rng: &mut R,
    ) -> Result<VerifiedAssertion, Error> {
        let active_certs = self.active_idp_certs_at(now)?;
        let mut rng = rng;
        self.parse_xml_response_with_certs_at(response_xml, &active_certs, expected, now, &mut rng)
    }

    fn parse_xml_response_with_certs_at(
        &self,
        response_xml: &str,
        active_certs: &ActiveCerts<'_>,
        expected: ExpectedRequest<'_>,
        now: Timestamp,
        rng: &mut dyn EntropySource,
    ) -> Result<VerifiedAssertion, Error> {
        match verify_and_extract_signed_or_unsigned_encrypted(
            response_xml,
            active_certs.as_slice(),
            self.signature_policy(),
        ) {
            Ok(VerifyResponseOutcome::Verified(verified)) => {
                let signing_cert =
                    active_certs.cert_with_global_index(verified.matched_cert_index());

                if verified.root_was_signed() {
                    if !verified_is_element(&verified, SAML_PROTOCOL_NS, "Response") {
                        return Err(Error::ParseSamlResponse(ParseError::InvalidValue(
                            "unexpected SAML root element".to_owned(),
                        )));
                    }
                    let response: Response = deserialize_xml_bounded(
                        verified.xml(),
                        self.signature_policy().max_canonical_bytes,
                    )
                    .map_err(Error::ParseSamlResponse)?;
                    self.validate_parsed_response_at_with_rng(
                        response,
                        Some(signing_cert),
                        verified.has_signed_direct_assertion(),
                        active_certs,
                        expected,
                        now,
                        rng,
                    )
                } else {
                    if verified.has_encrypted_assertion() {
                        return Err(Error::ResponseContainsMultipleAssertions);
                    }
                    if !verified_is_element(&verified, SAML_ASSERTION_NS, "Assertion") {
                        return Err(Error::ParseSamlResponse(ParseError::InvalidValue(
                            "unexpected SAML root element".to_owned(),
                        )));
                    }
                    let assertion: Assertion = deserialize_xml_bounded(
                        verified.xml(),
                        self.signature_policy().max_canonical_bytes,
                    )
                    .map_err(Error::ParseSamlAssertion)?;
                    let info = self.validate_assertion_at(&assertion, expected, now)?;
                    Ok(VerifiedAssertion::new(
                        assertion,
                        info,
                        None,
                        true,
                        false,
                        signing_cert,
                    ))
                }
            }
            Ok(VerifyResponseOutcome::UnsignedEncryptedResponse) => {
                let response: Response =
                    deserialize_xml_bounded(response_xml, self.signature_policy().max_xml_bytes)
                        .map_err(Error::ParseSamlResponse)?;
                if response.encrypted_assertion.is_none() || response.assertion.is_some() {
                    return Err(Error::SignatureValidation(CryptoError::MissingSignature));
                }
                self.validate_parsed_response_at_with_rng(
                    response,
                    None,
                    false,
                    active_certs,
                    expected,
                    now,
                    rng,
                )
            }
            Err(err) => Err(Error::SignatureValidation(err)),
        }
    }

    #[cfg(test)]
    pub(super) fn validate_parsed_response_at(
        &self,
        response: Response,
        outer_cert: Option<(usize, Certificate)>,
        has_signed_direct_assertion: bool,
        active_certs: &ActiveCerts<'_>,
        expected: ExpectedRequest<'_>,
        now: Timestamp,
    ) -> Result<VerifiedAssertion, Error> {
        self.validate_parsed_response_at_with_rng(
            response,
            outer_cert,
            has_signed_direct_assertion,
            active_certs,
            expected,
            now,
            &mut SystemRng,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_parsed_response_at_with_rng(
        &self,
        response: Response,
        outer_cert: Option<(usize, Certificate)>,
        has_signed_direct_assertion: bool,
        active_certs: &ActiveCerts<'_>,
        expected: ExpectedRequest<'_>,
        now: Timestamp,
        rng: &mut dyn EntropySource,
    ) -> Result<VerifiedAssertion, Error> {
        let response_was_signed = outer_cert.is_some();

        if response.version != "2.0" {
            return Err(Error::InvalidProtocolVersion {
                version: response.version,
            });
        }
        if trim_xml_ws(&response.id).is_empty() {
            return Err(Error::MissingElementId);
        }

        validate_destination(&response, response_was_signed, self.acs_url())?;

        if !expected.matches(response.in_response_to.as_deref()) {
            return Err(Error::ResponseInResponseToInvalid {
                received: response.in_response_to,
            });
        }

        match self
            .timing_policy()
            .check_issue_instant(response.issue_instant, now)
        {
            IssueInstantStatus::Valid => {}
            IssueInstantStatus::Expired { deadline } => {
                return Err(Error::ResponseExpired { time: deadline });
            }
            IssueInstantStatus::InFuture => {
                return Err(Error::ResponseIssuedInFuture {
                    time: response.issue_instant,
                });
            }
        }

        if let Some(issuer) = &response.issuer {
            validate_issuer_format(issuer)?;
            if issuer.value.as_deref().map(trim_xml_ws) != Some(self.idp_entity_id()) {
                return Err(Error::ResponseIssuerMismatch {
                    issuer: issuer.value.clone(),
                    entity_id: self.idp_entity_id().to_owned(),
                });
            }
        } else if response_was_signed || response.encrypted_assertion.is_some() {
            // SAML 2.0 Profiles §4.1.4.2 / Core Errata E17: signed or encrypted Responses
            // MUST carry an <Issuer> element.
            return Err(Error::MissingResponseIssuer);
        }

        let status = &response.status;
        let status_value = non_empty_trimmed(Some(status.status_code.value.as_str()))
            .ok_or(Error::ResponseMissingStatus)?;
        if status_value != SAML_STATUS_SUCCESS {
            return Err(Error::ResponseBadStatusCode {
                code: status_value.to_owned(),
                sub_code: status
                    .status_code
                    .nested
                    .as_deref()
                    .and_then(|nested| non_empty_trimmed(Some(nested.value.as_str())))
                    .map(str::to_owned),
                message: status
                    .status_message
                    .as_ref()
                    .and_then(|msg| msg.value.clone()),
            });
        }

        let response_id = response_was_signed.then_some(response.id);
        let assertion_expected = if response_was_signed {
            match response.in_response_to.as_deref() {
                Some(id) => ExpectedRequest::One(id),
                None => ExpectedRequest::IdpInitiated,
            }
        } else {
            expected
        };

        let (assertion, assertion_was_signed, was_encrypted, signing_cert) =
            match (response.encrypted_assertion, response.assertion) {
                (Some(_), Some(_)) => return Err(Error::ResponseContainsMultipleAssertions),
                (None, None) => return Err(Error::ResponseMissingAssertion),
                (Some(encrypted_assertion), None) => {
                    let (assertion, assertion_was_signed, signing_cert) = self
                        .decrypt_and_parse_assertion(
                            &encrypted_assertion,
                            outer_cert,
                            active_certs,
                            rng,
                        )?;
                    (assertion, assertion_was_signed, true, signing_cert)
                }
                (None, Some(assertion)) => {
                    let signing_cert = outer_cert
                        .ok_or(Error::SignatureValidation(CryptoError::MissingSignature))?;
                    (assertion, has_signed_direct_assertion, false, signing_cert)
                }
            };

        if self.requires_assertions_signed() && !assertion_was_signed {
            return Err(Error::AssertionNotSigned);
        }
        let info = self.validate_assertion_at(&assertion, assertion_expected, now)?;
        Ok(VerifiedAssertion::new(
            assertion,
            info,
            response_id,
            assertion_was_signed,
            was_encrypted,
            signing_cert,
        ))
    }

    fn decrypt_and_parse_assertion(
        &self,
        encrypted_assertion: &EncryptedAssertion,
        outer_cert: Option<(usize, Certificate)>,
        active_certs: &ActiveCerts<'_>,
        rng: &mut dyn EntropySource,
    ) -> Result<(Assertion, bool, (usize, Certificate)), Error> {
        let decryption = self.decryption().ok_or(Error::MissingDecryptionKey)?;
        let policy = self.signature_policy();
        let response_was_signed = outer_cert.is_some();

        let verify_inner =
            |decrypted_xml: &str| -> Result<(Assertion, (usize, Certificate)), Error> {
                let verified =
                    verify_and_extract_signed(decrypted_xml, active_certs.as_slice(), policy)
                        .map_err(Error::SignatureValidation)?;
                if !verified.root_was_signed()
                    || !verified_is_element(&verified, SAML_ASSERTION_NS, "Assertion")
                {
                    return Err(Error::ParseSamlAssertion(ParseError::InvalidValue(
                        "decrypted SAML payload is not a signed Assertion".to_owned(),
                    )));
                }
                let assertion: Assertion =
                    deserialize_xml_bounded(verified.xml(), policy.max_canonical_bytes)
                        .map_err(Error::ParseSamlAssertion)?;
                let cert = active_certs.cert_with_global_index(verified.matched_cert_index());
                Ok((assertion, cert))
            };

        let allow_rsa_1_5 = response_was_signed && decryption.allows_rsa_1_5();
        let constant_candidate_count = !response_was_signed;
        let prefer_signed = !response_was_signed || self.requires_assertions_signed();

        let result: Result<_, Error> = (|| {
            if !response_was_signed
                && !decryption.allow_unsigned_cbc
                && encrypted_assertion
                    .value_encryption_method()
                    .and_then(ContentEncryptionAlgorithm::from_uri)
                    .is_some_and(|alg| !alg.is_aead())
            {
                return Err(Error::DecryptionFailed);
            }

            let prepared = prepare_encrypted_assertion(encrypted_assertion)?;
            // On unsigned outer responses, `allow_rsa_1_5` is always `false` and
            // `constant_candidate_count` is `true`, so every (key, candidate) pair is evaluated
            // without breaking early on a match.
            let (decrypted_xml, has_signature) = decrypt_prepared_assertion_xml(
                &prepared,
                decryption.keys.iter().map(|entry| &entry.private_key),
                allow_rsa_1_5,
                constant_candidate_count,
                prefer_signed,
                policy.max_xml_depth,
                policy.max_xml_nodes.saturating_sub(1),
                rng,
            )?;

            if has_signature {
                let (assertion, inner_cert) = verify_inner(&decrypted_xml)?;
                Ok((assertion, true, outer_cert.unwrap_or(inner_cert)))
            } else {
                let Some(signing_cert) = outer_cert.filter(|_| !prefer_signed) else {
                    return Err(Error::AssertionNotSigned);
                };
                let (assertion, xml_nodes, xml_depth) =
                    deserialize_xml_bounded_strict_root::<Assertion>(
                        &decrypted_xml,
                        policy.max_xml_bytes,
                        &["Assertion"],
                        SAML_ASSERTION_NS,
                    )
                    .map_err(Error::ParseSamlAssertion)?;
                // Retained as defense-in-depth alongside the pre-parse inspection cap above
                // (which already subtracts 1 for the synthetic document root node counted by
                // `samael-crypto`'s XML parser and `deserialize_xml_bounded_strict_root`).
                if xml_nodes > policy.max_xml_nodes {
                    return Err(Error::SignatureValidation(CryptoError::TooManyXmlNodes {
                        max: policy.max_xml_nodes,
                    }));
                }
                if xml_depth > policy.max_xml_depth {
                    return Err(Error::SignatureValidation(CryptoError::XmlDepthExceeded {
                        max: policy.max_xml_depth,
                    }));
                }
                if assertion.signature.is_some() {
                    return Err(Error::SignatureValidation(CryptoError::InvalidSignature));
                }
                if trim_xml_ws(&assertion.id).is_empty() {
                    return Err(Error::MissingElementId);
                }
                if !is_valid_ncname(&assertion.id) {
                    return Err(Error::SignatureValidation(
                        CryptoError::InvalidIdAttribute { id: assertion.id },
                    ));
                }
                Ok((assertion, false, signing_cert))
            }
        })();

        if response_was_signed {
            result
        } else {
            result.map_err(|_| Error::DecryptionFailed)
        }
    }

    pub(super) fn validate_assertion_at(
        &self,
        assertion: &Assertion,
        expected: ExpectedRequest<'_>,
        now: Timestamp,
    ) -> Result<ValidatedAssertionInfo, Error> {
        let timing = self.timing_policy();
        let max_clock_skew = timing.max_clock_skew();

        if assertion.version != "2.0" {
            return Err(Error::InvalidProtocolVersion {
                version: assertion.version.clone(),
            });
        }
        if trim_xml_ws(&assertion.id).is_empty() {
            return Err(Error::MissingElementId);
        }

        match timing.check_issue_instant(assertion.issue_instant, now) {
            IssueInstantStatus::Valid => {}
            IssueInstantStatus::Expired { deadline } => {
                return Err(Error::AssertionExpired { time: deadline });
            }
            IssueInstantStatus::InFuture => {
                return Err(Error::AssertionIssuedInFuture {
                    time: assertion.issue_instant,
                });
            }
        }

        validate_issuer_format(&assertion.issuer)?;
        if assertion.issuer.value.as_deref().map(trim_xml_ws) != Some(self.idp_entity_id()) {
            return Err(Error::AssertionIssuerMismatch {
                issuer: assertion.issuer.value.clone(),
                entity_id: self.idp_entity_id().to_owned(),
            });
        }

        let conditions = assertion
            .conditions
            .as_ref()
            .ok_or(Error::AssertionMissingConditions)?;
        if !conditions.unknown_conditions.is_empty() {
            return Err(Error::AssertionUnsupportedCondition);
        }
        if let (Some(not_before), Some(not_on_or_after)) =
            (conditions.not_before, conditions.not_on_or_after)
            && not_before >= not_on_or_after
        {
            return Err(Error::AssertionInvalidValidityWindow);
        }
        if let Some(not_before) = conditions.not_before
            && let Some(earliest) = before_not_before_at(not_before, max_clock_skew, now)
        {
            return Err(Error::AssertionConditionNotYetValid { time: earliest });
        }
        if let Some(not_on_or_after) = conditions.not_on_or_after
            && let Some(expiry) = on_or_after_expired_at(not_on_or_after, max_clock_skew, now)
        {
            return Err(Error::AssertionConditionExpired { time: expiry });
        }

        if conditions.audience_restrictions.is_empty() {
            return Err(Error::AssertionMissingAudienceRestriction);
        }
        let all_restrictions_satisfied =
            conditions.audience_restrictions.iter().all(|restriction| {
                restriction
                    .audiences
                    .iter()
                    .any(|audience| trim_xml_ws(audience) == self.entity_id())
            });
        if !all_restrictions_satisfied {
            return Err(Error::AssertionConditionAudienceRestrictionFailed {
                requirement: self.entity_id().to_owned(),
            });
        }

        let (matched_confirmation_index, matched_not_on_or_after, max_bearer_not_on_or_after) =
            self.validate_assertion_subject_confirmation(assertion, expected, now)?;

        let mut first_authn_instant: Option<Timestamp> = None;
        for statement in &assertion.authn_statements {
            let authn_instant = statement
                .authn_instant
                .ok_or(Error::AssertionMissingAuthnInstant)?;
            if statement.authn_context.is_none() {
                return Err(Error::AssertionMissingAuthnContext);
            }
            first_authn_instant.get_or_insert(authn_instant);
            if authn_instant > now && authn_instant.duration_since(now) > max_clock_skew {
                return Err(Error::AssertionAuthnInstantInFuture {
                    time: authn_instant,
                });
            }
            if let Some(session_not_on_or_after) = statement.session_not_on_or_after
                && let Some(expiry) =
                    on_or_after_expired_at(session_not_on_or_after, max_clock_skew, now)
            {
                return Err(Error::AssertionSessionExpired { time: expiry });
            }
        }
        let authn_instant = first_authn_instant.ok_or(Error::AssertionMissingAuthnStatement)?;

        let base_replay = conditions
            .not_on_or_after
            .map_or(max_bearer_not_on_or_after, |cond| {
                max_bearer_not_on_or_after.min(cond)
            });
        let replay_until = base_replay
            .checked_add(max_clock_skew)
            .unwrap_or(Timestamp::MAX);

        Ok(ValidatedAssertionInfo {
            matched_confirmation_index,
            authn_instant,
            not_on_or_after: matched_not_on_or_after,
            replay_until,
        })
    }

    fn validate_assertion_subject_confirmation(
        &self,
        assertion: &Assertion,
        expected: ExpectedRequest<'_>,
        now: Timestamp,
    ) -> Result<(usize, Timestamp, Timestamp), Error> {
        let confirmations = assertion
            .subject
            .as_ref()
            .map_or(&[][..], |subject| subject.subject_confirmations.as_slice());

        let acs_url = self.acs_url();
        let max_clock_skew = self.timing_policy().max_clock_skew();

        let mut first_error = None;
        let mut matched: Option<(usize, Timestamp)> = None;
        let mut max_bearer_not_on_or_after: Option<Timestamp> = None;

        for (idx, confirmation) in confirmations.iter().enumerate() {
            if trim_xml_ws(&confirmation.method) != SUBJECT_CONFIRMATION_METHOD_BEARER {
                continue;
            }

            let Some(data) = confirmation.subject_confirmation_data.as_ref() else {
                first_error.get_or_insert(Error::AssertionSubjectConfirmationMissing);
                continue;
            };

            // SAML2 Profiles §4.1.4.2: bearer SubjectConfirmationData MUST NOT contain NotBefore.
            if data.not_before.is_some() {
                first_error.get_or_insert(Error::AssertionSubjectConfirmationNotBeforeForbidden);
                continue;
            }

            let Some(not_on_or_after) = data.not_on_or_after else {
                first_error.get_or_insert(Error::AssertionSubjectConfirmationNotOnOrAfterMissing);
                continue;
            };

            let recipient_matches = data.recipient.as_deref().map(trim_xml_ws) == Some(acs_url);
            if recipient_matches {
                max_bearer_not_on_or_after = Some(
                    max_bearer_not_on_or_after
                        .map_or(not_on_or_after, |prev| prev.max(not_on_or_after)),
                );
            }

            if matched.is_some() {
                continue;
            }

            if let Some(expiry) = on_or_after_expired_at(not_on_or_after, max_clock_skew, now) {
                first_error
                    .get_or_insert(Error::AssertionSubjectConfirmationExpired { time: expiry });
                continue;
            }

            if !recipient_matches {
                first_error.get_or_insert_with(|| Error::AssertionRecipientMismatch {
                    assertion_recipient: data.recipient.clone(),
                    sp_acs_url: acs_url.to_owned(),
                });
                continue;
            }

            if !expected.matches(data.in_response_to.as_deref()) {
                first_error.get_or_insert_with(|| Error::AssertionInResponseToInvalid {
                    received: data.in_response_to.clone(),
                });
                continue;
            }

            matched = Some((idx, not_on_or_after));
        }

        let (matched_idx, matched_noa) = matched.ok_or_else(|| {
            first_error.unwrap_or(Error::AssertionBearerSubjectConfirmationMissing)
        })?;
        let max_noa = max_bearer_not_on_or_after
            .expect("matched bearer confirmation recorded its NotOnOrAfter");
        debug_assert!(max_noa >= matched_noa);
        Ok((matched_idx, matched_noa, max_noa))
    }
}

fn verified_is_element(verified: &VerifiedXml, namespace: &str, local_name: &str) -> bool {
    verified.root_namespace() == Some(namespace) && verified.root_local_name() == local_name
}

fn validate_issuer_format(issuer: &Issuer) -> Result<(), Error> {
    if let Some(format) = issuer.format.as_deref()
        && trim_xml_ws(format) != NAMEID_FORMAT_ENTITY
    {
        return Err(Error::InvalidIssuerFormat {
            format: format.to_owned(),
        });
    }
    if issuer.name_qualifier.is_some()
        || issuer.sp_name_qualifier.is_some()
        || issuer.sp_provided_id.is_some()
    {
        return Err(Error::InvalidIssuerQualifier);
    }
    Ok(())
}

fn validate_destination(
    response: &Response,
    response_was_signed: bool,
    acs_url: &str,
) -> Result<(), Error> {
    if (response_was_signed || response.destination.is_some())
        && response.destination.as_deref().map(trim_xml_ws) != Some(acs_url)
    {
        return Err(Error::DestinationValidationError {
            response_destination: response.destination.clone(),
            sp_acs_url: acs_url.to_owned(),
        });
    }
    Ok(())
}

fn before_not_before_at(
    not_before: Timestamp,
    max_skew: SignedDuration,
    now: Timestamp,
) -> Option<Timestamp> {
    not_before
        .checked_sub(max_skew)
        .ok()
        .filter(|earliest| now < *earliest)
}

pub(super) fn on_or_after_expired_at(
    not_on_or_after: Timestamp,
    max_skew: SignedDuration,
    now: Timestamp,
) -> Option<Timestamp> {
    let expiry = not_on_or_after
        .checked_add(max_skew)
        .unwrap_or(Timestamp::MAX);
    (expiry <= now).then_some(expiry)
}
