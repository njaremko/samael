use super::{Error, ServiceProvider, NAMEID_FORMAT_ENTITY};
use crate::crypto::{
    self, is_unauthenticated_cbc_method, CertificateDer, Crypto, CryptoError, CryptoProvider,
    VerifiedXml, SAML_ASSERTION_NS, SAML_PROTOCOL_NS,
};
use crate::schema::encrypted_assertion::inspect_single_assertion_root;
use crate::schema::{Assertion, EncryptedAssertion, Issuer, Response};
use crate::traits::{
    deserialize_xml, element_is, format_timestamp_secs, non_empty_trimmed, saml_root_element,
    SamlRootElement,
};
use jiff::{SignedDuration, Timestamp};
use quick_xml::{de::DeError, events::Event as XmlEvent, NsReader};

const SUBJECT_CONFIRMATION_METHOD_BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
const SAML_STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";

pub(super) struct ValidatedSpConfig<'a> {
    acs_url: &'a str,
    audience: &'a str,
    idp_entity_id: &'a str,
}

impl ServiceProvider {
    /// Decodes a Base64-encoded SAML 2.0 `Response` (allowing MIME whitespace) and
    /// verifies it against the current system timestamp.
    ///
    /// # Replay protection
    ///
    /// This method is stateless and does not persist previously accepted assertions or
    /// consume request IDs. Callers must enforce replay protection by tracking each
    /// accepted `(Assertion.id, NotOnOrAfter)` pair until expiry (plus
    /// [`Self::max_clock_skew`]) and by treating each `InResponseTo` request ID in
    /// `possible_request_ids` as single-use.
    ///
    /// # Unsigned-wrapper boundary
    ///
    /// See [`Self::parse_xml_response_at`] for how signed assertions inside unsigned outer
    /// `Response` wrappers and sign-then-encrypt responses are validated.
    pub fn parse_base64_response(
        &self,
        encoded_resp: &str,
        possible_request_ids: Option<&[&str]>,
    ) -> Result<Assertion, Error> {
        self.parse_base64_response_at(encoded_resp, possible_request_ids, Timestamp::now())
    }

    /// Decodes a Base64-encoded SAML 2.0 `Response` (allowing MIME whitespace) and
    /// verifies it at `now`.
    ///
    /// See [`Self::parse_xml_response_at`] for the replay-protection contract and the
    /// unsigned-wrapper validation boundary.
    pub fn parse_base64_response_at(
        &self,
        encoded_resp: &str,
        possible_request_ids: Option<&[&str]>,
        now: Timestamp,
    ) -> Result<Assertion, Error> {
        let max_encoded_bytes = self.signature_policy.max_xml_bytes.saturating_mul(2);
        if encoded_resp.len() > max_encoded_bytes {
            return Err(Error::CryptoXmlError(CryptoError::InputTooLarge {
                actual: encoded_resp.len(),
                max: max_encoded_bytes,
            }));
        }
        let bytes = crypto::decode_base64_xml(encoded_resp)?;
        let decoded = std::str::from_utf8(&bytes)?;
        self.parse_xml_response_at(decoded, possible_request_ids, now)
    }

    /// Verifies, decrypts (if encrypted), and validates a SAML 2.0 `Response` XML document
    /// against the current system timestamp.
    ///
    /// # Replay protection
    ///
    /// This method is stateless and does not persist previously accepted assertions or
    /// consume request IDs. Callers must enforce replay protection by tracking each
    /// accepted `(Assertion.id, NotOnOrAfter)` pair until expiry (plus
    /// [`Self::max_clock_skew`]) and by treating each `InResponseTo` request ID in
    /// `possible_request_ids` as single-use.
    ///
    /// # Unsigned-wrapper boundary
    ///
    /// See [`Self::parse_xml_response_at`] for how signed assertions inside unsigned outer
    /// `Response` wrappers and sign-then-encrypt responses are validated.
    pub fn parse_xml_response(
        &self,
        response_xml: &str,
        possible_request_ids: Option<&[&str]>,
    ) -> Result<Assertion, Error> {
        self.parse_xml_response_at(response_xml, possible_request_ids, Timestamp::now())
    }

    /// Verifies, decrypts (if encrypted), and validates a SAML 2.0 `Response` XML document
    /// at `now`.
    ///
    /// # Replay protection
    ///
    /// This method is stateless and does not persist previously accepted assertions or
    /// consume request IDs. Callers must enforce replay protection by tracking each
    /// accepted `(Assertion.id, NotOnOrAfter)` pair until expiry (plus
    /// [`Self::max_clock_skew`]) and by treating each `InResponseTo` request ID in
    /// `possible_request_ids` as single-use.
    ///
    /// # Unsigned-wrapper boundary
    ///
    /// - When the outer `Response` is unsigned and wraps a single plaintext signed
    ///   `Assertion`, only the verified pre-digest `Assertion` is parsed and validated;
    ///   fields on the unsigned outer `Response` wrapper are ignored so they cannot be
    ///   spoofed to influence validation.
    /// - When the outer `Response` is unsigned and wraps an `EncryptedAssertion`
    ///   (sign-then-encrypt), outer `Response` fields are validated as a structural
    ///   pre-check (and decryption is refused unless the inner plaintext `Assertion` carries
    ///   a valid IdP signature covering its root). All decryption and inner-verification
    ///   failures collapse into [`Error::FailedToDecryptAssertion`] to avoid padding and
    ///   content oracles.
    pub fn parse_xml_response_at(
        &self,
        response_xml: &str,
        possible_request_ids: Option<&[&str]>,
        now: Timestamp,
    ) -> Result<Assertion, Error> {
        self.validate_timing_config()?;

        let sign_certs = self.idp_signing_certs_at(now)?;
        if sign_certs.is_empty() {
            return Err(Error::MissingIdpSigningCertificates);
        }

        let config = self.validated_config()?;

        match Crypto::verify_and_extract_signed(response_xml, &sign_certs, &self.signature_policy) {
            Ok(verified) => {
                if verified.root_was_signed {
                    if !verified_is_element(&verified, SAML_PROTOCOL_NS, "Response") {
                        return Err(Error::FailedToParseSamlResponse(DeError::Custom(
                            "unexpected SAML root element".to_string(),
                        )));
                    }
                    let response: Response =
                        deserialize_xml(&verified.xml).map_err(Error::FailedToParseSamlResponse)?;
                    self.validate_parsed_response_at(
                        response,
                        true,
                        &config,
                        &sign_certs,
                        possible_request_ids,
                        now,
                    )
                } else {
                    if verified.has_encrypted_assertion {
                        return Err(Error::ResponseContainsMultipleAssertions);
                    }
                    // `verify_and_extract_signed` sets `root_was_signed = false` only when an
                    // unsigned `samlp:Response` wraps a single direct-child signed
                    // `saml:Assertion`.
                    if !verified_is_element(&verified, SAML_ASSERTION_NS, "Assertion") {
                        return Err(Error::FailedToParseSamlResponse(DeError::Custom(
                            "unexpected SAML root element".to_string(),
                        )));
                    }
                    let assertion: Assertion = deserialize_xml(&verified.xml)
                        .map_err(Error::FailedToParseSamlAssertion)?;
                    self.validate_assertion_at(
                        &assertion,
                        &config,
                        possible_request_ids,
                        None,
                        now,
                    )?;
                    Ok(assertion)
                }
            }
            Err(CryptoError::MissingSignature) => {
                // Sign-then-encrypt: an unsigned outer Response is allowed only when it carries
                // an EncryptedAssertion (no plaintext Assertion) whose decrypted XML carries a
                // valid signature covering the Assertion root. `verify_and_extract_signed` has
                // already enforced `max_xml_bytes` and rejected DTD declarations before
                // returning `MissingSignature`.
                let root = saml_root_element(response_xml).ok().flatten();
                if root != Some(SamlRootElement::ProtocolResponse) {
                    return Err(Error::FailedToValidateSignature(
                        CryptoError::MissingSignature,
                    ));
                }
                let response: Response = match deserialize_xml(response_xml) {
                    Ok(response) => response,
                    Err(err) => {
                        return if has_direct_encrypted_assertion(response_xml) {
                            Err(Error::FailedToParseSamlResponse(err))
                        } else {
                            Err(Error::FailedToValidateSignature(
                                CryptoError::MissingSignature,
                            ))
                        };
                    }
                };
                if response.encrypted_assertion.is_none() || response.assertion.is_some() {
                    return Err(Error::FailedToValidateSignature(
                        CryptoError::MissingSignature,
                    ));
                }
                self.validate_parsed_response_at(
                    response,
                    false,
                    &config,
                    &sign_certs,
                    possible_request_ids,
                    now,
                )
            }
            Err(err) => Err(Error::FailedToValidateSignature(err)),
        }
    }

    fn validate_timing_config(&self) -> Result<(), Error> {
        if self.max_issue_delay < SignedDuration::ZERO {
            return Err(Error::InvalidConfiguration(
                "max_issue_delay must not be negative".to_string(),
            ));
        }
        if self.max_clock_skew < SignedDuration::ZERO {
            return Err(Error::InvalidConfiguration(
                "max_clock_skew must not be negative".to_string(),
            ));
        }
        Ok(())
    }

    pub(super) fn validated_config(&self) -> Result<ValidatedSpConfig<'_>, Error> {
        let acs_url = non_empty_trimmed(self.acs_url.as_deref()).ok_or(Error::MissingAcsUrl)?;
        let audience = self
            .configured_entity_id()
            .ok_or(Error::MissingSpAudience)?;
        let idp_entity_id = non_empty_trimmed(self.idp_metadata.entity_id.as_deref())
            .ok_or(Error::MissingIdpEntityId)?;
        Ok(ValidatedSpConfig {
            acs_url,
            audience,
            idp_entity_id,
        })
    }

    pub(super) fn validate_parsed_response_at(
        &self,
        response: Response,
        response_was_signed: bool,
        config: &ValidatedSpConfig<'_>,
        sign_certs: &[CertificateDer],
        possible_request_ids: Option<&[&str]>,
        now: Timestamp,
    ) -> Result<Assertion, Error> {
        if response.version.trim() != "2.0" {
            return Err(Error::InvalidProtocolVersion {
                version: response.version,
            });
        }
        if response.id.trim().is_empty() {
            return Err(Error::MissingElementId);
        }

        validate_destination(&response, response_was_signed, config.acs_url)?;

        if !validate_in_response_to(
            response.in_response_to.as_deref(),
            self.allow_idp_initiated,
            possible_request_ids,
        ) {
            return Err(Error::ResponseInResponseToInvalid {
                received: response.in_response_to,
            });
        }

        if let Some(deadline) = issue_instant_expired_at(
            response.issue_instant,
            self.max_issue_delay,
            self.max_clock_skew,
            now,
        ) {
            return Err(Error::ResponseExpired {
                time: format_timestamp_secs(deadline),
            });
        }
        if issue_instant_in_future_at(response.issue_instant, self.max_clock_skew, now).is_some() {
            return Err(Error::ResponseIssuedInFuture {
                time: format_timestamp_secs(response.issue_instant),
            });
        }

        if let Some(issuer) = &response.issuer {
            validate_issuer_format(issuer)?;
            if non_empty_trimmed(issuer.value.as_deref()) != Some(config.idp_entity_id) {
                return Err(Error::ResponseIssuerMismatch {
                    issuer: issuer.value.clone(),
                    entity_id: Some(config.idp_entity_id.to_string()),
                });
            }
        }

        let status_value = response
            .status
            .as_ref()
            .and_then(|status| status.status_code.value.as_deref())
            .and_then(|value| non_empty_trimmed(Some(value)))
            .ok_or(Error::ResponseMissingStatus)?;
        if status_value != SAML_STATUS_SUCCESS {
            return Err(Error::ResponseBadStatusCode {
                code: status_value.to_string(),
            });
        }

        let response_in_response_to = response.in_response_to.as_deref();
        match (response.encrypted_assertion, response.assertion) {
            (Some(_), Some(_)) => Err(Error::ResponseContainsMultipleAssertions),
            (None, None) => Err(Error::ResponseMissingAssertion),
            (Some(encrypted_assertion), None) => {
                let assertion = self.decrypt_and_parse_assertion(
                    &encrypted_assertion,
                    response_was_signed,
                    sign_certs,
                )?;
                self.validate_assertion_at(
                    &assertion,
                    config,
                    possible_request_ids,
                    response_in_response_to,
                    now,
                )?;
                Ok(assertion)
            }
            (None, Some(assertion)) => {
                self.validate_assertion_at(
                    &assertion,
                    config,
                    possible_request_ids,
                    response_in_response_to,
                    now,
                )?;
                Ok(assertion)
            }
        }
    }

    fn decrypt_and_parse_assertion(
        &self,
        encrypted_assertion: &EncryptedAssertion,
        response_was_signed: bool,
        sign_certs: &[CertificateDer],
    ) -> Result<Assertion, Error> {
        let key = self.key.as_ref().ok_or(Error::MissingPrivateKeySP)?;

        if !response_was_signed {
            if !self.allow_unsigned_cbc
                && encrypted_assertion
                    .value_encryption_method()
                    .is_some_and(is_unauthenticated_cbc_method)
            {
                return Err(Error::FailedToDecryptAssertion);
            }

            let decrypted_xml = encrypted_assertion
                .decrypt_to_xml(key, self.allow_rsa_1_5)
                .map_err(|err| match err {
                    CryptoError::CryptoDisabled => Error::CryptoDisabled,
                    _ => Error::FailedToDecryptAssertion,
                })?;

            let has_signature = inspect_single_assertion_root(&decrypted_xml)
                .map_err(|_| Error::FailedToDecryptAssertion)?;
            if !has_signature {
                return Err(Error::FailedToDecryptAssertion);
            }

            let verified = Crypto::verify_and_extract_signed(
                &decrypted_xml,
                sign_certs,
                &self.signature_policy,
            )
            .map_err(|err| match err {
                CryptoError::CryptoDisabled => Error::CryptoDisabled,
                _ => Error::FailedToDecryptAssertion,
            })?;

            if !verified.root_was_signed
                || !verified_is_element(&verified, SAML_ASSERTION_NS, "Assertion")
            {
                return Err(Error::FailedToDecryptAssertion);
            }

            return deserialize_xml(&verified.xml).map_err(|_| Error::FailedToDecryptAssertion);
        }

        let decrypted_xml = encrypted_assertion
            .decrypt_to_xml(key, self.allow_rsa_1_5)
            .map_err(|err| match err {
                CryptoError::CryptoDisabled => Error::CryptoDisabled,
                CryptoError::EncryptedAssertionKeyMethodUnsupported { method } => {
                    Error::EncryptedAssertionKeyMethodUnsupported { method }
                }
                CryptoError::EncryptedAssertionValueMethodUnsupported { method } => {
                    Error::EncryptedAssertionValueMethodUnsupported { method }
                }
                _ => Error::FailedToDecryptAssertion,
            })?;

        let has_signature = inspect_single_assertion_root(&decrypted_xml)
            .map_err(|err| Error::FailedToParseSamlAssertion(DeError::Custom(err.to_string())))?;

        if has_signature {
            let verified = Crypto::verify_and_extract_signed(
                &decrypted_xml,
                sign_certs,
                &self.signature_policy,
            )
            .map_err(Error::FailedToValidateSignature)?;
            if !verified.root_was_signed
                || !verified_is_element(&verified, SAML_ASSERTION_NS, "Assertion")
            {
                return Err(Error::FailedToParseSamlAssertion(DeError::Custom(
                    "decrypted SAML payload is not a signed Assertion".to_string(),
                )));
            }
            deserialize_xml(&verified.xml).map_err(Error::FailedToParseSamlAssertion)
        } else {
            deserialize_xml(&decrypted_xml).map_err(Error::FailedToParseSamlAssertion)
        }
    }

    pub(super) fn validate_assertion_at(
        &self,
        assertion: &Assertion,
        config: &ValidatedSpConfig<'_>,
        possible_request_ids: Option<&[&str]>,
        response_in_response_to: Option<&str>,
        now: Timestamp,
    ) -> Result<(), Error> {
        if assertion.version.trim() != "2.0" {
            return Err(Error::InvalidProtocolVersion {
                version: assertion.version.clone(),
            });
        }
        if assertion.id.trim().is_empty() {
            return Err(Error::MissingElementId);
        }

        if let Some(deadline) = issue_instant_expired_at(
            assertion.issue_instant,
            self.max_issue_delay,
            self.max_clock_skew,
            now,
        ) {
            return Err(Error::AssertionExpired {
                time: format_timestamp_secs(deadline),
            });
        }
        if issue_instant_in_future_at(assertion.issue_instant, self.max_clock_skew, now).is_some() {
            return Err(Error::AssertionIssuedInFuture {
                time: format_timestamp_secs(assertion.issue_instant),
            });
        }

        validate_issuer_format(&assertion.issuer)?;
        if non_empty_trimmed(assertion.issuer.value.as_deref()) != Some(config.idp_entity_id) {
            return Err(Error::AssertionIssuerMismatch {
                issuer: assertion.issuer.value.clone(),
                entity_id: Some(config.idp_entity_id.to_string()),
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
        {
            if not_before >= not_on_or_after {
                return Err(Error::AssertionInvalidValidityWindow);
            }
        }
        if let Some(not_before) = conditions.not_before {
            if let Some(earliest) = before_not_before_at(not_before, self.max_clock_skew, now) {
                return Err(Error::AssertionConditionExpiredBefore {
                    time: format_timestamp_secs(earliest),
                });
            }
        }
        if let Some(not_on_or_after) = conditions.not_on_or_after {
            if let Some(expiry) = on_or_after_expired_at(not_on_or_after, self.max_clock_skew, now)
            {
                return Err(Error::AssertionConditionExpired {
                    time: format_timestamp_secs(expiry),
                });
            }
        }

        let audience_restrictions = conditions
            .audience_restrictions
            .as_deref()
            .filter(|restrictions| !restrictions.is_empty())
            .ok_or(Error::AssertionMissingAudienceRestriction)?;
        let all_restrictions_satisfied = audience_restrictions.iter().all(|restriction| {
            restriction
                .audience
                .iter()
                .any(|audience| audience.trim() == config.audience)
        });
        if !all_restrictions_satisfied {
            return Err(Error::AssertionConditionAudienceRestrictionFailed {
                requirement: config.audience.to_string(),
            });
        }

        self.validate_assertion_subject_confirmation(
            assertion,
            config.acs_url,
            possible_request_ids,
            response_in_response_to,
            now,
        )?;

        let authn_statements = assertion
            .authn_statements
            .as_deref()
            .filter(|statements| !statements.is_empty())
            .ok_or(Error::AssertionMissingAuthnStatement)?;
        for statement in authn_statements {
            if let Some(session_not_on_or_after) = statement.session_not_on_or_after {
                if let Some(expiry) =
                    on_or_after_expired_at(session_not_on_or_after, self.max_clock_skew, now)
                {
                    return Err(Error::AssertionSessionExpired {
                        time: format_timestamp_secs(expiry),
                    });
                }
            }
        }

        Ok(())
    }

    fn validate_assertion_subject_confirmation(
        &self,
        assertion: &Assertion,
        acs_url: &str,
        possible_request_ids: Option<&[&str]>,
        response_in_response_to: Option<&str>,
        now: Timestamp,
    ) -> Result<(), Error> {
        let bearer_confirmations: Vec<_> = assertion
            .subject
            .as_ref()
            .and_then(|subject| subject.subject_confirmations.as_ref())
            .into_iter()
            .flatten()
            .filter(|confirmation| {
                confirmation.method.as_deref().map(str::trim)
                    == Some(SUBJECT_CONFIRMATION_METHOD_BEARER)
            })
            .collect();

        if bearer_confirmations.is_empty() {
            return Err(Error::AssertionBearerSubjectConfirmationMissing);
        }

        let mut first_error = None;
        for confirmation in bearer_confirmations {
            let Some(data) = confirmation.subject_confirmation_data.as_ref() else {
                first_error.get_or_insert(Error::AssertionSubjectConfirmationMissing);
                continue;
            };

            // SAML2 Profiles §4.1.4.2: bearer SubjectConfirmationData MUST NOT contain NotBefore.
            if data.not_before.is_some() {
                first_error.get_or_insert(Error::AssertionInvalidValidityWindow);
                continue;
            }

            let Some(not_on_or_after) = data.not_on_or_after else {
                first_error.get_or_insert(Error::AssertionSubjectConfirmationMissing);
                continue;
            };

            if let Some(expiry) = on_or_after_expired_at(not_on_or_after, self.max_clock_skew, now)
            {
                first_error.get_or_insert(Error::AssertionSubjectConfirmationExpired {
                    time: format_timestamp_secs(expiry),
                });
                continue;
            }

            if data.recipient.as_deref().map(str::trim) != Some(acs_url) {
                first_error.get_or_insert(Error::AssertionRecipientMismatch {
                    assertion_recipient: data.recipient.clone(),
                    sp_acs_url: Some(acs_url.to_string()),
                });
                continue;
            }

            let received_irt = data.in_response_to.as_deref();
            if !validate_in_response_to(
                received_irt,
                self.allow_idp_initiated,
                possible_request_ids,
            ) {
                first_error.get_or_insert(Error::AssertionInResponseToInvalid {
                    received: data.in_response_to.clone(),
                });
                continue;
            }

            if let (Some(resp_irt), Some(assert_irt)) = (response_in_response_to, received_irt) {
                if resp_irt != assert_irt {
                    first_error.get_or_insert(Error::AssertionInResponseToInvalid {
                        received: data.in_response_to.clone(),
                    });
                    continue;
                }
            }

            return Ok(());
        }

        Err(first_error.unwrap_or(Error::AssertionSubjectConfirmationMissing))
    }
}

fn verified_is_element(verified: &VerifiedXml, namespace: &str, local_name: &str) -> bool {
    verified.root_namespace.as_deref() == Some(namespace) && verified.root_local_name == local_name
}

fn has_direct_encrypted_assertion(xml: &str) -> bool {
    let mut reader = NsReader::from_str(xml);
    let mut depth = 0usize;
    loop {
        let Ok((namespace, event)) = reader.read_resolved_event() else {
            return false;
        };
        match event {
            XmlEvent::Start(start) => {
                if depth == 1
                    && element_is(
                        &namespace,
                        start.local_name().as_ref(),
                        SAML_ASSERTION_NS,
                        "EncryptedAssertion",
                    )
                {
                    return true;
                }
                depth += 1;
            }
            XmlEvent::Empty(empty) => {
                if depth == 1
                    && element_is(
                        &namespace,
                        empty.local_name().as_ref(),
                        SAML_ASSERTION_NS,
                        "EncryptedAssertion",
                    )
                {
                    return true;
                }
            }
            XmlEvent::End(_) => {
                depth = depth.saturating_sub(1);
            }
            XmlEvent::Eof => return false,
            _ => {}
        }
    }
}

fn validate_issuer_format(issuer: &Issuer) -> Result<(), Error> {
    if let Some(format) = issuer.format.as_deref() {
        if format.trim() != NAMEID_FORMAT_ENTITY {
            return Err(Error::AssertionInvalidIssuerFormat {
                format: format.to_string(),
            });
        }
    }
    Ok(())
}

fn validate_destination(
    response: &Response,
    response_was_signed: bool,
    acs_url: &str,
) -> Result<(), Error> {
    if (response_was_signed || response.destination.is_some())
        && response.destination.as_deref().map(str::trim) != Some(acs_url)
    {
        return Err(Error::DestinationValidationError {
            response_destination: response.destination.clone(),
            sp_acs_url: Some(acs_url.to_string()),
        });
    }
    Ok(())
}

pub(super) fn validate_in_response_to(
    received: Option<&str>,
    allow_idp_initiated: bool,
    possible_request_ids: Option<&[&str]>,
) -> bool {
    match received {
        Some("") => false,
        Some(id) => possible_request_ids.is_some_and(|ids| {
            ids.iter()
                .any(|possible| !possible.is_empty() && *possible == id)
        }),
        None => allow_idp_initiated && possible_request_ids.is_none_or(<[&str]>::is_empty),
    }
}

fn issue_instant_expired_at(
    instant: Timestamp,
    max_delay: SignedDuration,
    max_skew: SignedDuration,
    now: Timestamp,
) -> Option<Timestamp> {
    instant
        .checked_add(max_delay)
        .and_then(|deadline| deadline.checked_add(max_skew))
        .ok()
        .filter(|deadline| *deadline < now)
}

fn issue_instant_in_future_at(
    instant: Timestamp,
    max_skew: SignedDuration,
    now: Timestamp,
) -> Option<Timestamp> {
    now.checked_add(max_skew)
        .ok()
        .filter(|latest| *latest < instant)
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

fn on_or_after_expired_at(
    not_on_or_after: Timestamp,
    max_skew: SignedDuration,
    now: Timestamp,
) -> Option<Timestamp> {
    not_on_or_after
        .checked_add(max_skew)
        .ok()
        .filter(|expiry| *expiry <= now)
}
