//! Extension traits bridging crypto-free `samael-schema` AST types with `samael-crypto`.

mod sealed {
    pub trait Sealed {}

    impl Sealed for samael_schema::AuthnRequest {}

    #[cfg(feature = "xmlenc")]
    impl Sealed for samael_schema::EncryptedAssertion {}
}

mod sign_ext {
    use samael_core::signature::Signature;
    use samael_core::traits::{XmlWriteError, trim_xml_ws};
    use samael_crypto::{
        CryptoError, EntropySource, SignaturePolicy, SigningCredentials, SystemRng,
    };
    use samael_schema::AuthnRequest;

    /// Error returned when serializing and XML-signing an [`AuthnRequest`].
    #[cfg_attr(docsrs, doc(cfg(all(feature = "schema", feature = "crypto"))))]
    #[derive(Debug, thiserror::Error)]
    #[non_exhaustive]
    pub enum SignXmlError {
        /// The `AuthnRequest` has an empty or whitespace-only `ID` attribute.
        #[error("AuthnRequest is missing a non-empty ID attribute")]
        MissingId,
        /// Serializing the `AuthnRequest` to XML failed.
        #[error("failed to serialize AuthnRequest XML: {0}")]
        XmlWrite(#[from] XmlWriteError),
        /// Signing the serialized XML document failed.
        #[error("failed to sign AuthnRequest XML: {0}")]
        Crypto(#[from] CryptoError),
    }

    pub(crate) fn build_signature_template(
        reference_id: &str,
        creds: &SigningCredentials,
    ) -> Signature {
        let sig_alg = creds.default_signature_algorithm();
        let mut sig = Signature::template_with_encoded_cert(
            reference_id,
            creds.certificate_mime_base64().to_owned(),
            sig_alg,
            sig_alg.digest(),
        );
        for mime in creds.intermediate_mime_base64() {
            sig.add_encoded_key_info(mime.clone());
        }
        sig
    }

    pub(crate) fn sign_authn_request_xml(
        req: &AuthnRequest,
        creds: &SigningCredentials,
        policy: &SignaturePolicy,
        include_decl: bool,
        rng: &mut dyn EntropySource,
    ) -> Result<String, SignXmlError> {
        let id = trim_xml_ws(&req.id);
        if id.is_empty() {
            return Err(SignXmlError::MissingId);
        }
        let generated;
        let sig_opt = if let Some(sig) = req.signature.as_ref() {
            Some(sig)
        } else {
            generated = build_signature_template(id, creds);
            Some(&generated)
        };
        let xml = req.to_xml_with_signature(sig_opt, include_decl)?;

        Ok(samael_crypto::sign_xml_with_rng(
            &xml,
            creds.private_key(),
            policy,
            rng,
        )?)
    }

    /// Extension methods for serializing and enveloped-signing an [`AuthnRequest`].
    #[cfg_attr(docsrs, doc(cfg(all(feature = "schema", feature = "crypto"))))]
    pub trait AuthnRequestSignExt: super::sealed::Sealed {
        /// Serializes this request (omitting any leading `<?xml ...?>` declaration) and signs
        /// it with an enveloped XML digital signature under [`SignaturePolicy::default`].
        ///
        /// If `self.signature` is `Some`, serializes `self` as-is (expecting an empty
        /// `<ds:Signature>` template) and signs it. If `self.signature` is `None`, inserts
        /// a template built from `creds` referencing `self.id` without modifying `self`.
        fn to_signed_xml(&self, creds: &SigningCredentials) -> Result<String, SignXmlError>;

        /// Like [`Self::to_signed_xml`], validating the signature template and key against
        /// `policy`.
        fn to_signed_xml_with_policy(
            &self,
            creds: &SigningCredentials,
            policy: &SignaturePolicy,
        ) -> Result<String, SignXmlError>;

        /// Like [`Self::to_signed_xml_with_policy`], drawing any required signing randomness
        /// from `rng` instead of [`SystemRng`].
        ///
        /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
        fn to_signed_xml_with_policy_and_rng<R: EntropySource + ?Sized>(
            &self,
            creds: &SigningCredentials,
            policy: &SignaturePolicy,
            rng: &mut R,
        ) -> Result<String, SignXmlError>
        where
            Self: Sized;
    }

    impl AuthnRequestSignExt for AuthnRequest {
        fn to_signed_xml(&self, creds: &SigningCredentials) -> Result<String, SignXmlError> {
            self.to_signed_xml_with_policy(creds, samael_crypto::default_policy())
        }

        fn to_signed_xml_with_policy(
            &self,
            creds: &SigningCredentials,
            policy: &SignaturePolicy,
        ) -> Result<String, SignXmlError> {
            self.to_signed_xml_with_policy_and_rng(creds, policy, &mut SystemRng)
        }

        fn to_signed_xml_with_policy_and_rng<R: EntropySource + ?Sized>(
            &self,
            creds: &SigningCredentials,
            policy: &SignaturePolicy,
            rng: &mut R,
        ) -> Result<String, SignXmlError> {
            let mut rng = rng;
            sign_authn_request_xml(self, creds, policy, false, &mut rng)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use samael_crypto::{Certificate, PrivateKey};

        #[test]
        fn blank_request_id_is_missing_with_or_without_a_signature_template() {
            let key =
                PrivateKey::from_pem(include_bytes!("../test_vectors/ec_private.pem")).unwrap();
            let cert =
                Certificate::from_der(include_bytes!("../test_vectors/ec_cert.der").as_slice())
                    .unwrap();
            let creds = SigningCredentials::new(key, cert).unwrap();
            for id in ["", " \t\r\n"] {
                for signature in [None, Some(build_signature_template("request", &creds))] {
                    let req = AuthnRequest {
                        id: id.to_owned(),
                        signature,
                        ..AuthnRequest::default()
                    };
                    assert!(matches!(
                        req.to_signed_xml(&creds),
                        Err(SignXmlError::MissingId)
                    ));
                }
            }
        }
    }
}

#[cfg(feature = "idp")]
pub(crate) use sign_ext::build_signature_template;
#[cfg(feature = "sp")]
pub(crate) use sign_ext::sign_authn_request_xml;
pub use sign_ext::{AuthnRequestSignExt, SignXmlError};

#[cfg(feature = "xmlenc")]
mod xmlenc_ext {
    use samael_core::algorithms::ContentEncryptionAlgorithm;
    use samael_core::ns::{DEFAULT_MAX_XML_DEPTH, DEFAULT_MAX_XML_NODES, XMLENC_ELEMENT_TYPE};
    use samael_core::traits::trim_xml_ws;
    use samael_crypto::{
        CryptoError, EntropySource, KeyTransportParams, PrivateKey, SecretString, SystemRng,
        decode_encrypted_value, decrypt_assertion_key_info_with_rng,
        decrypt_assertion_value_bytes_with_rng,
    };
    use samael_schema::{
        EncryptedAssertion, EncryptedKey, MAX_ENCRYPTED_KEYS,
        inspect_single_assertion_root_with_limits,
    };

    /// Extension methods for decrypting a SAML 2.0 [`EncryptedAssertion`].
    ///
    /// Candidate `<xenc:EncryptedKey>` elements are collected from both
    /// `<xenc:EncryptedData>/<ds:KeyInfo>` and direct `<saml2:EncryptedAssertion>`
    /// children. `<ds:RetrievalMethod>` references are not resolved.
    ///
    /// Whitespace-only `<xenc:OAEPparams>` values are normalized to absent on OAEP transports
    /// and rejected on `rsa-1_5`.
    #[cfg_attr(docsrs, doc(cfg(all(feature = "schema", feature = "xmlenc"))))]
    pub trait EncryptedAssertionExt: super::sealed::Sealed {
        /// Decrypts this encrypted assertion into its UTF-8 `<saml2:Assertion>` XML string
        /// wrapped in a zeroizing [`SecretString`].
        ///
        /// # Security warning
        ///
        /// This method does **not** verify XML digital signatures on either the enclosing
        /// `Response` or the decrypted `Assertion`. Callers must verify an IdP signature
        /// (for example via `ServiceProvider` or [`samael_crypto::verify_and_extract_signed`])
        /// before trusting the returned XML.
        ///
        /// This method also permits AES-CBC content encryption
        /// (`xmlenc#aes{128,192,256}-cbc`) without requiring an outer signature. Calling it on
        /// an unauthenticated `EncryptedAssertion` encrypted with AES-CBC exposes callers to
        /// XML-Enc CBC chosen-ciphertext / padding timing oracles.
        ///
        /// Legacy RSA PKCS#1 v1.5 (`xmlenc#rsa-1_5`) key transport is rejected. If you must
        /// interoperate with a legacy IdP that sends `rsa-1_5`, enable the `rsa-1-5` Cargo
        /// feature and call `decrypt_to_xml_allowing_rsa_1_5` only after verifying an outer
        /// IdP signature.
        fn decrypt_to_xml(&self, key: &PrivateKey) -> Result<SecretString, CryptoError>;

        /// Like [`Self::decrypt_to_xml`], drawing RSA blinding and constant-time fallback
        /// randomness from `rng` instead of [`SystemRng`].
        ///
        /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
        fn decrypt_to_xml_with_rng<R: EntropySource + ?Sized>(
            &self,
            key: &PrivateKey,
            rng: &mut R,
        ) -> Result<SecretString, CryptoError>
        where
            Self: Sized;

        /// Like [`Self::decrypt_to_xml`], additionally permitting legacy RSA PKCS#1 v1.5
        /// (`xmlenc#rsa-1_5`) key transport.
        ///
        /// # Security warning
        ///
        /// Only call this method after authenticating the enclosing `Response` with a valid
        /// IdP signature.
        #[cfg(feature = "rsa-1-5")]
        #[cfg_attr(docsrs, doc(cfg(feature = "rsa-1-5")))]
        fn decrypt_to_xml_allowing_rsa_1_5(
            &self,
            key: &PrivateKey,
        ) -> Result<SecretString, CryptoError>;

        /// Like [`Self::decrypt_to_xml_allowing_rsa_1_5`], drawing RSA blinding and
        /// constant-time fallback randomness from `rng` instead of [`SystemRng`].
        ///
        /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
        #[cfg(feature = "rsa-1-5")]
        #[cfg_attr(docsrs, doc(cfg(feature = "rsa-1-5")))]
        fn decrypt_to_xml_allowing_rsa_1_5_with_rng<R: EntropySource + ?Sized>(
            &self,
            key: &PrivateKey,
            rng: &mut R,
        ) -> Result<SecretString, CryptoError>
        where
            Self: Sized;
    }

    impl EncryptedAssertionExt for EncryptedAssertion {
        fn decrypt_to_xml(&self, key: &PrivateKey) -> Result<SecretString, CryptoError> {
            self.decrypt_to_xml_with_rng(key, &mut SystemRng)
        }

        fn decrypt_to_xml_with_rng<R: EntropySource + ?Sized>(
            &self,
            key: &PrivateKey,
            rng: &mut R,
        ) -> Result<SecretString, CryptoError> {
            let prepared = prepare_encrypted_assertion(self)?;
            let mut rng = rng;
            let (xml, _has_signature) = decrypt_prepared_assertion_xml(
                &prepared,
                [key],
                false,
                true,
                false,
                DEFAULT_MAX_XML_DEPTH,
                DEFAULT_MAX_XML_NODES.saturating_sub(1),
                &mut rng,
            )?;
            Ok(xml)
        }

        #[cfg(feature = "rsa-1-5")]
        fn decrypt_to_xml_allowing_rsa_1_5(
            &self,
            key: &PrivateKey,
        ) -> Result<SecretString, CryptoError> {
            self.decrypt_to_xml_allowing_rsa_1_5_with_rng(key, &mut SystemRng)
        }

        #[cfg(feature = "rsa-1-5")]
        fn decrypt_to_xml_allowing_rsa_1_5_with_rng<R: EntropySource + ?Sized>(
            &self,
            key: &PrivateKey,
            rng: &mut R,
        ) -> Result<SecretString, CryptoError> {
            let prepared = prepare_encrypted_assertion(self)?;
            let mut rng = rng;
            let (xml, _has_signature) = decrypt_prepared_assertion_xml(
                &prepared,
                [key],
                true,
                true,
                false,
                DEFAULT_MAX_XML_DEPTH,
                DEFAULT_MAX_XML_NODES.saturating_sub(1),
                &mut rng,
            )?;
            Ok(xml)
        }
    }

    /// Validated, key-independent view of an [`EncryptedAssertion`] with its `EncryptedData`
    /// `CipherValue` already Base64-decoded.
    pub(crate) struct PreparedEncryptedAssertion<'a> {
        value_alg: ContentEncryptionAlgorithm,
        nested: &'a [EncryptedKey],
        sibling: &'a [EncryptedKey],
        decoded_value: Vec<u8>,
    }

    /// Tracks decrypted assertion candidates and error precedence across `<xenc:EncryptedKey>`
    /// entries or configured decryption keys.
    struct DecryptionCandidateTracker {
        best_valid: Option<(SecretString, bool)>,
        saw_supported_key: bool,
        unsupported_key_method: Option<String>,
        last_rng_err: Option<String>,
        constant_candidate_count: bool,
        prefer_signed: bool,
    }

    impl DecryptionCandidateTracker {
        const fn new(constant_candidate_count: bool, prefer_signed: bool) -> Self {
            Self {
                best_valid: None,
                saw_supported_key: false,
                unsupported_key_method: None,
                last_rng_err: None,
                constant_candidate_count,
                prefer_signed,
            }
        }

        /// Records a valid decrypted assertion candidate and returns `true` when the caller
        /// may stop evaluating remaining candidates.
        fn record_valid(&mut self, xml: SecretString, is_signed: bool) -> bool {
            self.saw_supported_key = true;
            let should_store = match &self.best_valid {
                None => true,
                Some((_, prev_signed)) => self.prefer_signed && is_signed && !*prev_signed,
            };
            if should_store {
                self.best_valid = Some((xml, is_signed));
            }
            !self.constant_candidate_count && (!self.prefer_signed || is_signed)
        }

        fn record_unsupported_key_method(&mut self, method: String) {
            self.unsupported_key_method.get_or_insert(method);
        }

        fn record_other_error(&mut self, err: CryptoError) {
            self.saw_supported_key = true;
            if let CryptoError::RandomGenerationFailed(msg) = err {
                self.last_rng_err = Some(msg);
            }
        }

        fn finish(self) -> Result<(SecretString, bool), CryptoError> {
            if let Some(valid) = self.best_valid {
                if self.prefer_signed
                    && !valid.1
                    && let Some(msg) = self.last_rng_err
                {
                    return Err(CryptoError::RandomGenerationFailed(msg));
                }
                return Ok(valid);
            }
            if let Some(msg) = self.last_rng_err {
                return Err(CryptoError::RandomGenerationFailed(msg));
            }
            if !self.saw_supported_key
                && let Some(method) = self.unsupported_key_method
            {
                return Err(CryptoError::EncryptedAssertionKeyMethodUnsupported { method });
            }
            Err(CryptoError::DecryptionFailed)
        }
    }

    /// Validates `ea`'s `EncryptedData`, type, content encryption algorithm, and candidate
    /// `EncryptedKey` count, and Base64-decodes its `CipherValue` once for reuse across keys.
    pub(crate) fn prepare_encrypted_assertion(
        ea: &EncryptedAssertion,
    ) -> Result<PreparedEncryptedAssertion<'_>, CryptoError> {
        let ed = ea.data.as_ref().ok_or(CryptoError::DecryptionFailed)?;
        if ed
            .ty
            .as_deref()
            .is_some_and(|ty| trim_xml_ws(ty) != XMLENC_ELEMENT_TYPE)
        {
            return Err(CryptoError::DecryptionFailed);
        }

        let (value_cipher, value_method_uri) =
            ed.value_info().ok_or(CryptoError::DecryptionFailed)?;
        // Validate the content encryption method before touching any private key.
        let value_alg =
            ContentEncryptionAlgorithm::from_uri(value_method_uri).ok_or_else(|| {
                CryptoError::EncryptedAssertionValueMethodUnsupported {
                    method: value_method_uri.to_owned(),
                }
            })?;

        let nested = ed
            .key_info
            .as_ref()
            .map_or(&[][..], |ki| ki.encrypted_keys.as_slice());
        let sibling = ea.encrypted_keys.as_slice();
        let total = nested.len().saturating_add(sibling.len());
        if total == 0 || total > MAX_ENCRYPTED_KEYS {
            return Err(CryptoError::DecryptionFailed);
        }

        let decoded_value = decode_encrypted_value(&value_cipher.value)?;
        Ok(PreparedEncryptedAssertion {
            value_alg,
            nested,
            sibling,
            decoded_value,
        })
    }

    /// Decrypts a [`PreparedEncryptedAssertion`], returning `(xml, has_direct_signature)` for a
    /// candidate whose decrypted plaintext is valid UTF-8 and a single SAML 2.0 `<Assertion>` root
    /// element.
    ///
    /// When `constant_candidate_count` is `true` (used for unsigned outer `Response`s), all
    /// candidates are evaluated without breaking early after a valid match. When `prefer_signed`
    /// is `true`, the first candidate with `has_direct_signature == true` wins over any earlier
    /// unsigned candidate (falling back to the first unsigned candidate if none is signed).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn decrypt_prepared_assertion_xml<'k>(
        prepared: &PreparedEncryptedAssertion<'_>,
        keys: impl IntoIterator<Item = &'k PrivateKey>,
        allow_rsa_1_5: bool,
        constant_candidate_count: bool,
        prefer_signed: bool,
        max_depth: usize,
        max_nodes: u32,
        rng: &mut dyn EntropySource,
    ) -> Result<(SecretString, bool), CryptoError> {
        let mut tracker = DecryptionCandidateTracker::new(constant_candidate_count, prefer_signed);

        'keys: for key in keys {
            for candidate in prepared.nested.iter().chain(prepared.sibling.iter()) {
                let Some((cipher_value, em)) = candidate
                    .cipher_data
                    .as_ref()
                    .and_then(|cd| cd.cipher_value.as_ref())
                    .zip(candidate.encryption_method.as_ref())
                else {
                    continue;
                };

                let params = KeyTransportParams::new(&em.algorithm)
                    .with_digest_method(em.digest_method.as_ref().map(|dm| dm.algorithm.uri()))
                    .with_oaep_params(em.oaep_params.as_deref())
                    .with_mgf(em.mgf.as_ref().map(|m| m.algorithm.uri()))
                    .with_allow_rsa_1_5(cfg!(feature = "rsa-1-5") && allow_rsa_1_5);

                match decrypt_assertion_key_info_with_rng(&cipher_value.value, &params, key, rng) {
                    Ok(cek) => {
                        match decrypt_assertion_value_bytes_with_rng(
                            &prepared.decoded_value,
                            prepared.value_alg,
                            &cek,
                            rng,
                        ) {
                            Ok(pt_bytes) => {
                                if let Ok(xml) = SecretString::try_from_bytes(pt_bytes)
                                    && let Ok(has_sig) = inspect_single_assertion_root_with_limits(
                                        &xml, max_depth, max_nodes,
                                    )
                                {
                                    if tracker.record_valid(xml, has_sig) {
                                        break 'keys;
                                    }
                                } else {
                                    tracker.record_other_error(CryptoError::DecryptionFailed);
                                }
                            }
                            Err(err) => tracker.record_other_error(err),
                        }
                    }
                    Err(CryptoError::EncryptedAssertionKeyMethodUnsupported { method }) => {
                        tracker.record_unsupported_key_method(method);
                    }
                    Err(err) => {
                        tracker.record_other_error(err);
                        // When evaluating all candidates without early exit, run constant-time
                        // content decryption even on key-unwrap failure so GHASH/AES work does not
                        // distinguish OAEP failure from a mismatched or malformed CEK.
                        if constant_candidate_count
                            && let Err(rng_err @ CryptoError::RandomGenerationFailed(_)) =
                                decrypt_assertion_value_bytes_with_rng(
                                    &prepared.decoded_value,
                                    prepared.value_alg,
                                    &[],
                                    rng,
                                )
                        {
                            tracker.record_other_error(rng_err);
                        }
                    }
                }
            }
        }

        tracker.finish()
    }

    #[cfg(test)]
    mod tests {
        use hegel::TestCase;
        use hegel::generators as gs;
        use samael_crypto::{CryptoError, SecretString};

        use super::DecryptionCandidateTracker;

        #[derive(Clone, Copy, Debug)]
        enum Event {
            Valid { id: u8, is_signed: bool },
            Unsupported(u8),
            RngErr(u8),
            OtherErr,
        }

        #[derive(Debug, PartialEq, Eq)]
        enum ErrKind {
            Rng(String),
            Unsupported(String),
            Failed,
        }

        type Outcome = Result<(String, bool), ErrKind>;

        fn replay(
            constant_candidate_count: bool,
            prefer_signed: bool,
            events: &[Event],
        ) -> Outcome {
            let mut tracker =
                DecryptionCandidateTracker::new(constant_candidate_count, prefer_signed);
            for &event in events {
                match event {
                    Event::Valid { id, is_signed } => {
                        let _ = tracker
                            .record_valid(SecretString::from(format!("xml-{id}")), is_signed);
                    }
                    Event::Unsupported(id) => {
                        tracker.record_unsupported_key_method(format!("urn:unsupported:{id}"));
                    }
                    Event::RngErr(id) => {
                        tracker.record_other_error(CryptoError::RandomGenerationFailed(format!(
                            "rng-{id}"
                        )));
                    }
                    Event::OtherErr => {
                        tracker.record_other_error(CryptoError::DecryptionFailed);
                    }
                }
            }
            match tracker.finish() {
                Ok((xml, is_signed)) => Ok((xml.as_str().to_owned(), is_signed)),
                Err(CryptoError::RandomGenerationFailed(msg)) => Err(ErrKind::Rng(msg)),
                Err(CryptoError::EncryptedAssertionKeyMethodUnsupported { method }) => {
                    Err(ErrKind::Unsupported(method))
                }
                Err(CryptoError::DecryptionFailed) => Err(ErrKind::Failed),
                Err(other) => panic!("unexpected CryptoError from tracker.finish(): {other:?}"),
            }
        }

        fn oracle(prefer_signed: bool, events: &[Event]) -> Outcome {
            let first_valid = events.iter().find_map(|&e| match e {
                Event::Valid { id, is_signed } => Some((format!("xml-{id}"), is_signed)),
                Event::Unsupported(_) | Event::RngErr(_) | Event::OtherErr => None,
            });
            let first_signed = events.iter().find_map(|&e| match e {
                Event::Valid {
                    id,
                    is_signed: true,
                } => Some((format!("xml-{id}"), true)),
                Event::Valid {
                    is_signed: false, ..
                }
                | Event::Unsupported(_)
                | Event::RngErr(_)
                | Event::OtherErr => None,
            });
            let last_rng = events.iter().rev().find_map(|&e| match e {
                Event::RngErr(id) => Some(format!("rng-{id}")),
                Event::Valid { .. } | Event::Unsupported(_) | Event::OtherErr => None,
            });
            let saw_supported = events.iter().any(|e| !matches!(e, Event::Unsupported(_)));
            let first_unsupported = events.iter().find_map(|&e| match e {
                Event::Unsupported(id) => Some(format!("urn:unsupported:{id}")),
                Event::Valid { .. } | Event::RngErr(_) | Event::OtherErr => None,
            });

            let chosen = if prefer_signed {
                first_signed.or(first_valid)
            } else {
                first_valid
            };

            if let Some(valid) = chosen {
                if prefer_signed
                    && !valid.1
                    && let Some(msg) = last_rng
                {
                    return Err(ErrKind::Rng(msg));
                }
                return Ok(valid);
            }
            if let Some(msg) = last_rng {
                return Err(ErrKind::Rng(msg));
            }
            if !saw_supported && let Some(method) = first_unsupported {
                return Err(ErrKind::Unsupported(method));
            }
            Err(ErrKind::Failed)
        }

        struct TrackerMachine {
            constant_candidate_count: bool,
            prefer_signed: bool,
            live: DecryptionCandidateTracker,
            events: Vec<Event>,
            stopped_at: Option<usize>,
        }

        #[hegel::state_machine]
        impl TrackerMachine {
            #[rule]
            fn record_valid(&mut self, tc: TestCase) {
                let id = tc.draw(gs::integers::<u8>().max_value(7));
                let is_signed = tc.draw(gs::booleans());
                let stop = self
                    .live
                    .record_valid(SecretString::from(format!("xml-{id}")), is_signed);
                assert_eq!(
                    stop,
                    !self.constant_candidate_count && (!self.prefer_signed || is_signed)
                );
                let idx = self.events.len();
                self.events.push(Event::Valid { id, is_signed });
                if stop {
                    self.stopped_at.get_or_insert(idx);
                }
            }

            #[rule]
            fn record_unsupported(&mut self, tc: TestCase) {
                let id = tc.draw(gs::integers::<u8>().max_value(7));
                self.live
                    .record_unsupported_key_method(format!("urn:unsupported:{id}"));
                self.events.push(Event::Unsupported(id));
            }

            #[rule]
            fn record_rng_err(&mut self, tc: TestCase) {
                let id = tc.draw(gs::integers::<u8>().max_value(7));
                self.live
                    .record_other_error(CryptoError::RandomGenerationFailed(format!("rng-{id}")));
                self.events.push(Event::RngErr(id));
            }

            #[rule]
            fn record_other_err(&mut self, tc: TestCase) {
                let err = if tc.draw(gs::booleans()) {
                    CryptoError::DecryptionFailed
                } else {
                    CryptoError::SigningFailed
                };
                self.live.record_other_error(err);
                self.events.push(Event::OtherErr);
            }

            #[invariant(always_run)]
            fn matches_oracle(&self, _: TestCase) {
                let expected = oracle(self.prefer_signed, &self.events);
                assert_eq!(
                    replay(
                        self.constant_candidate_count,
                        self.prefer_signed,
                        &self.events,
                    ),
                    expected
                );
                if let Some(stop) = self.stopped_at {
                    assert_eq!(
                        replay(
                            self.constant_candidate_count,
                            self.prefer_signed,
                            &self.events[..=stop],
                        ),
                        expected
                    );
                }
                let live_snapshot = DecryptionCandidateTracker {
                    best_valid: self.live.best_valid.clone(),
                    saw_supported_key: self.live.saw_supported_key,
                    unsupported_key_method: self.live.unsupported_key_method.clone(),
                    last_rng_err: self.live.last_rng_err.clone(),
                    constant_candidate_count: self.live.constant_candidate_count,
                    prefer_signed: self.live.prefer_signed,
                };
                let live_outcome = match live_snapshot.finish() {
                    Ok((xml, is_signed)) => Ok((xml.as_str().to_owned(), is_signed)),
                    Err(CryptoError::RandomGenerationFailed(msg)) => Err(ErrKind::Rng(msg)),
                    Err(CryptoError::EncryptedAssertionKeyMethodUnsupported { method }) => {
                        Err(ErrKind::Unsupported(method))
                    }
                    Err(CryptoError::DecryptionFailed) => Err(ErrKind::Failed),
                    Err(other) => panic!("unexpected CryptoError from live.finish(): {other:?}"),
                };
                assert_eq!(live_outcome, expected);
            }
        }

        #[test]
        fn decryption_candidate_tracker_prefers_first_signed_when_configured() {
            let mut tracker = DecryptionCandidateTracker::new(true, true);
            assert!(!tracker.record_valid(SecretString::from("unsigned"), false));
            assert!(!tracker.record_valid(SecretString::from("signed-1"), true));
            assert!(!tracker.record_valid(SecretString::from("signed-2"), true));
            assert!(!tracker.record_valid(SecretString::from("unsigned-2"), false));
            let (best_xml, best_sig) = tracker.finish().unwrap();
            assert_eq!((best_xml.as_str(), best_sig), ("signed-1", true));

            let mut tracker_no_pref = DecryptionCandidateTracker::new(false, false);
            assert!(tracker_no_pref.record_valid(SecretString::from("unsigned"), false));
            assert!(tracker_no_pref.record_valid(SecretString::from("signed"), true));
            let (best_xml, best_sig) = tracker_no_pref.finish().unwrap();
            assert_eq!((best_xml.as_str(), best_sig), ("unsigned", false));
        }

        #[hegel::test]
        fn decryption_candidate_tracker_matches_oracle(tc: TestCase) {
            let constant_candidate_count = tc.draw(gs::booleans());
            let prefer_signed = tc.draw(gs::booleans());
            let machine = TrackerMachine {
                constant_candidate_count,
                prefer_signed,
                live: DecryptionCandidateTracker::new(constant_candidate_count, prefer_signed),
                events: Vec::new(),
                stopped_at: None,
            };
            hegel::stateful::machine(machine).steps(30).run(tc);
        }
    }
}

#[cfg(feature = "xmlenc")]
pub use xmlenc_ext::EncryptedAssertionExt;
#[cfg(feature = "sp")]
pub(crate) use xmlenc_ext::{decrypt_prepared_assertion_xml, prepare_encrypted_assertion};
