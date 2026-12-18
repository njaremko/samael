//! Extension traits bridging crypto-free `samael-schema` AST types with `samael-crypto`.

mod sealed {
    pub trait Sealed {}

    impl Sealed for samael_schema::AuthnRequest {}

    #[cfg(feature = "xmlenc")]
    impl Sealed for samael_schema::EncryptedAssertion {}
}

mod sign_ext {
    use samael_core::signature::Signature;
    use samael_core::traits::XmlWriteError;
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
        let generated;
        let sig_opt = if let Some(sig) = req.signature.as_ref() {
            Some(sig)
        } else {
            let id = req.id.trim();
            if id.is_empty() {
                return Err(SignXmlError::MissingId);
            }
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
}

#[cfg(feature = "idp")]
pub(crate) use sign_ext::build_signature_template;
#[cfg(feature = "sp")]
pub(crate) use sign_ext::sign_authn_request_xml;
pub use sign_ext::{AuthnRequestSignExt, SignXmlError};

#[cfg(feature = "xmlenc")]
mod xmlenc_ext {
    use samael_core::algorithms::{ContentEncryptionAlgorithm, KeyTransportAlgorithm};
    use samael_core::ns::{DEFAULT_MAX_XML_DEPTH, DEFAULT_MAX_XML_NODES, XMLENC_ELEMENT_TYPE};
    use samael_crypto::{
        CryptoError, EntropySource, KeyTransportParams, PrivateKey, SecretString, SystemRng,
        decode_encrypted_value, decrypt_assertion_key_info_with_rng, decrypt_assertion_value_bytes,
        decrypt_assertion_value_bytes_ct_with_rng,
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
        /// Setting `allow_rsa_1_5` to `true` additionally requires the `rsa-1-5` Cargo
        /// feature and must only be used when the outer `Response` is already authenticated
        /// by a valid IdP signature.
        fn decrypt_to_xml(
            &self,
            key: &PrivateKey,
            allow_rsa_1_5: bool,
        ) -> Result<SecretString, CryptoError>;

        /// Like [`Self::decrypt_to_xml`], drawing RSA blinding and constant-time fallback
        /// randomness from `rng` instead of [`SystemRng`].
        ///
        /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
        fn decrypt_to_xml_with_rng<R: EntropySource + ?Sized>(
            &self,
            key: &PrivateKey,
            allow_rsa_1_5: bool,
            rng: &mut R,
        ) -> Result<SecretString, CryptoError>
        where
            Self: Sized;
    }

    impl EncryptedAssertionExt for EncryptedAssertion {
        fn decrypt_to_xml(
            &self,
            key: &PrivateKey,
            allow_rsa_1_5: bool,
        ) -> Result<SecretString, CryptoError> {
            self.decrypt_to_xml_with_rng(key, allow_rsa_1_5, &mut SystemRng)
        }

        fn decrypt_to_xml_with_rng<R: EntropySource + ?Sized>(
            &self,
            key: &PrivateKey,
            allow_rsa_1_5: bool,
            rng: &mut R,
        ) -> Result<SecretString, CryptoError> {
            let prepared = prepare_encrypted_assertion(self)?;
            let mut rng = rng;
            let (xml, _has_signature) = decrypt_prepared_assertion_xml(
                &prepared,
                key,
                allow_rsa_1_5,
                true,
                false,
                DEFAULT_MAX_XML_DEPTH,
                DEFAULT_MAX_XML_NODES,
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
    pub(crate) struct DecryptionCandidateTracker {
        best_valid: Option<(SecretString, bool)>,
        saw_supported_key: bool,
        unsupported_key_method: Option<String>,
        last_rng_err: Option<String>,
        constant_candidate_count: bool,
        prefer_signed: bool,
    }

    impl DecryptionCandidateTracker {
        pub(crate) const fn new(constant_candidate_count: bool, prefer_signed: bool) -> Self {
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
        pub(crate) fn record_valid(&mut self, xml: SecretString, is_signed: bool) -> bool {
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

        pub(crate) fn record_unsupported_key_method(&mut self, method: String) {
            self.unsupported_key_method.get_or_insert(method);
        }

        pub(crate) fn record_other_error(&mut self, err: CryptoError) {
            self.saw_supported_key = true;
            if let CryptoError::RandomGenerationFailed(msg) = err {
                self.last_rng_err = Some(msg);
            }
        }

        pub(crate) fn finish(self) -> Result<(SecretString, bool), CryptoError> {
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
        if ed.ty.as_deref().is_some_and(|ty| ty != XMLENC_ELEMENT_TYPE) {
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
            .map_or(&[][..], |ki| ki.encrypted_key.as_slice());
        let sibling = ea.encrypted_key.as_slice();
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
    pub(crate) fn decrypt_prepared_assertion_xml(
        prepared: &PreparedEncryptedAssertion<'_>,
        key: &PrivateKey,
        allow_rsa_1_5: bool,
        constant_candidate_count: bool,
        prefer_signed: bool,
        max_depth: usize,
        max_nodes: u32,
        rng: &mut dyn EntropySource,
    ) -> Result<(SecretString, bool), CryptoError> {
        let mut tracker = DecryptionCandidateTracker::new(constant_candidate_count, prefer_signed);

        for candidate in prepared.nested.iter().chain(prepared.sibling.iter()) {
            let Some((cipher_value, em)) = candidate
                .cipher_data
                .as_ref()
                .and_then(|cd| cd.cipher_value.as_ref())
                .zip(candidate.encryption_method.as_ref())
            else {
                continue;
            };
            let Some(method_uri) = em.algorithm.as_deref() else {
                continue;
            };

            let is_rsa_1_5 = KeyTransportAlgorithm::from_uri(method_uri)
                == Some(KeyTransportAlgorithm::RsaPkcs1v15);
            let params = KeyTransportParams::new(method_uri)
                .with_digest_method(em.digest_method.as_ref().map(|dm| dm.algorithm.uri()))
                .with_oaep_params(if is_rsa_1_5 {
                    em.oaep_params.as_deref()
                } else {
                    em.oaep_params
                        .as_deref()
                        .map(|s| s.trim_matches([' ', '\t', '\r', '\n']))
                        .filter(|s| !s.is_empty())
                })
                .with_mgf(em.mgf.as_ref().map(|m| m.algorithm.as_str()))
                .with_allow_rsa_1_5(cfg!(feature = "rsa-1-5") && allow_rsa_1_5);

            match decrypt_assertion_key_info_with_rng(&cipher_value.value, &params, key, rng) {
                Ok(cek) => {
                    let plaintext_res = if is_rsa_1_5 || constant_candidate_count {
                        decrypt_assertion_value_bytes_ct_with_rng(
                            &prepared.decoded_value,
                            prepared.value_alg,
                            &cek,
                            rng,
                        )
                    } else {
                        decrypt_assertion_value_bytes(
                            &prepared.decoded_value,
                            prepared.value_alg,
                            &cek,
                        )
                    };
                    if let Ok(pt_bytes) = plaintext_res
                        && let Ok(xml) = SecretString::try_from_bytes(pt_bytes)
                        && let Ok(has_sig) =
                            inspect_single_assertion_root_with_limits(&xml, max_depth, max_nodes)
                    {
                        if tracker.record_valid(xml, has_sig) {
                            break;
                        }
                    } else {
                        tracker.record_other_error(CryptoError::DecryptionFailed);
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
                    if constant_candidate_count {
                        let _ = decrypt_assertion_value_bytes_ct_with_rng(
                            &prepared.decoded_value,
                            prepared.value_alg,
                            &[],
                            rng,
                        );
                    }
                }
            }
        }

        tracker.finish()
    }
}

#[cfg(feature = "xmlenc")]
pub use xmlenc_ext::EncryptedAssertionExt;
#[cfg(feature = "sp")]
pub(crate) use xmlenc_ext::{
    DecryptionCandidateTracker, decrypt_prepared_assertion_xml, prepare_encrypted_assertion,
};
