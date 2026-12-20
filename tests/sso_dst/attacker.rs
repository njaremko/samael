//! Adversarial mutation operators for SAML 2.0 `Response`s, HTTP-Redirect URLs/queries,
//! and `AuthnRequest`s.

use std::io::{Read as _, Write as _};
use std::sync::OnceLock;

use base64::{Engine as _, engine::general_purpose};
use flate2::Compression;
use flate2::bufread::DeflateDecoder;
use flate2::write::DeflateEncoder;
use samael::crypto::{
    ContentEncryptionAlgorithm, DEFAULT_MAX_XML_BYTES, SignatureAlgorithm, SignaturePolicy,
    SigningCredentials, percent_decode_form_strict, rfc3986_percent_encode, sign_xml_with_rng,
};
use samael::ns::SAML_STATUS_SUCCESS;
use samael::schema::{AuthnRequest, Response};
use samael::signature::{DigestValue, Signature};
use samael::traits::{ToXml as _, ToXmlDocument as _};

use crate::fixtures::{
    ANCESTOR_ATTACK_XML, BuiltResponse, KeyBank, KeyWrapSpec, LOGOUT_REQUEST_XML,
    OBJECT_ATTACK_XML, ResponseMode, XPATH_ATTACK_XML, XPOINTER_ATTACK_XML,
    build_encrypted_assertion_with_rng, build_encrypted_key_with_rng, encrypt_content_with_rng,
    extract_id_after, make_sig_template, pick_oaep_spec, wrap_encrypted_assertion,
};
use crate::sim::SimRng;

/// Whether a mutation invalidates a message or must preserve its exact verified semantics
/// (or be cleanly rejected).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MutationClass {
    /// Any acceptance is a safety violation.
    Invalidating,
    /// Acceptance is permitted only if it preserves the exact ground-truth identity/attributes.
    MustPreserveOrReject,
}

/// Attack operators applied to SAML 2.0 `Response` messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ResponseAttackKind {
    /// Wrap a signed response/assertion inside a forged outer `<saml2p:Response>`.
    XswWrapInForgedOuter,
    /// Inject a second unsigned `<saml2:Assertion>` before `</saml2p:Response>`.
    XswInjectSecondUnsignedAssertion,
    /// Static `ancestor_attack_signed.xml` vector.
    XswStaticAncestor,
    /// Static `object_attack_response.xml` vector.
    XswStaticObject,
    /// Static `xpath_transform.xml` vector.
    XswStaticXpath,
    /// Static `xpointer_attack_signed.xml` vector.
    XswStaticXpointer,
    /// Add a sibling `<saml2:EncryptedAssertion>` alongside a Case 2 assertion.
    Case2AddSiblingEncryptedAssertion,
    /// Remove the outer `<ds:Signature>...</ds:Signature>`.
    StripOuterSignature,
    /// Remove the inner `<ds:Signature>...</ds:Signature>` (plaintext or Case 3 re-encrypted).
    StripInnerSignature,
    /// Flip one decoded byte inside `<ds:SignatureValue>`.
    FlipSignatureValueByte,
    /// Inject non-XMLDSig `<evil:Signature xmlns:evil="urn:evil"/>` inside Case 1b inner assertion.
    Case1bNonXmldsigSignature,
    /// Inject an unbound element or attribute prefix inside a Case 1b unsigned inner assertion.
    Case1bUnboundPrefix,
    /// Swap `InResponseTo` attribute value.
    SwapInResponseTo,
    /// Swap `Recipient` attribute value.
    SwapRecipient,
    /// Swap `Destination` attribute value.
    SwapDestination,
    /// Swap `<saml2:Audience>` value.
    SwapAudience,
    /// Swap `<saml2:Issuer>` value.
    SwapIssuer,
    /// Remove `<Response>/<Issuer>` on signed or encrypted responses (Profiles §4.1.4.2 / Errata E17).
    RemoveResponseIssuer,
    /// Swap `Issuer/@Format` to a non-entity URI.
    SwapIssuerFormat,
    /// Replace `StatusCode/@Value` with a non-Success URI.
    NonSuccessStatusCode,
    /// Remove `AuthnInstant` attribute.
    RemoveAuthnInstant,
    /// Remove `<saml2:AuthnContext>` element from `<saml2:AuthnStatement>`.
    RemoveAuthnContext,
    /// Add forbidden `NotBefore` attribute to bearer `SubjectConfirmationData`.
    AddNotBeforeOnBearer,
    /// Pad `<saml2:Issuer>` with non-XML-1.0 whitespace (`U+00A0`).
    NbspPadIssuer,
    /// Pad `Destination` with non-XML-1.0 whitespace (`U+00A0`).
    NbspPadDestination,
    /// Re-encrypt a Case 3 assertion with `rsa-1_5` (must always fail with opaque `DecryptionFailed`).
    #[cfg(feature = "rsa-1-5")]
    XmlEncRsa15InCase3,
    /// Re-encrypt a Case 1b assertion with `rsa-1_5` when disallowed on the SP.
    #[cfg(feature = "rsa-1-5")]
    XmlEncRsa15DisallowedCase1b,
    /// Re-encrypt a Case 3 assertion with AES-CBC when `allow_unsigned_cbc` is false.
    XmlEncAesCbcDisallowedCase3,
    /// Flip a byte inside the encrypted assertion ciphertext body.
    XmlEncFlipCiphertextByte,
    /// Flip a byte inside the encrypted assertion IV prefix.
    XmlEncFlipIvByte,
    /// Flip a byte inside the encrypted assertion trailing GCM tag.
    XmlEncFlipTagByte,
    /// Flip a byte inside the wrapped `<EncryptedKey>` cipher value.
    XmlEncFlipWrappedKeyByte,
    /// Encrypt a Case 3 assertion under a wrong RSA key.
    XmlEncWrongKey,
    /// Inject non-empty `<xenc:OAEPparams>AA==</xenc:OAEPparams>` into `<EncryptedKey>`.
    XmlEncOaepParamsNonEmpty,
    /// Inject empty `<xenc:OAEPparams/>` on an `rsa-1_5` `<EncryptedKey>`.
    #[cfg(feature = "rsa-1-5")]
    XmlEncOaepParamsEmptyOnRsa15,
    /// Place 9 `<EncryptedKey>` entries (> `MAX_ENCRYPTED_KEYS = 8`).
    XmlEncTooManyEncryptedKeys,
    /// Prepend `<!DOCTYPE x>` to the XML document.
    DtdInjection,
    /// Sign a forged response with a CA cert (`cert.pem` / `private.der`) mixed with a leaf cert.
    SignWithCaCert,
    /// Sign a response with an expired or not-yet-valid certificate.
    SignWithInvalidValidityCert,
    /// Text-changing comment injection (`admin<!--x-->@example.com`).
    TextChangingCommentInNameId,
    /// Equivalence-preserving comment injection in `NameID` (`alice<!--x-->@example.com`).
    EquivCommentInNameId,
    /// Equivalence-preserving comment injection in `AttributeValue`.
    EquivCommentInAttrValue,
    /// Equivalence-preserving mutation of a Case 2 unsigned outer `Response` wrapper.
    EquivCase2MutateOuterWrapper,
}

impl ResponseAttackKind {
    /// Classification of this attack.
    #[must_use]
    pub const fn class(self) -> MutationClass {
        match self {
            Self::EquivCommentInNameId
            | Self::EquivCommentInAttrValue
            | Self::EquivCase2MutateOuterWrapper => MutationClass::MustPreserveOrReject,
            _ => MutationClass::Invalidating,
        }
    }

    /// Whether this attack mutates a semantic SAML protocol field and is re-signed (when
    /// credentials are provided) so the SP's semantic validator is exercised rather than only
    /// signature verification.
    #[must_use]
    pub const fn is_semantic_field_swap(self) -> bool {
        matches!(
            self,
            Self::SwapInResponseTo
                | Self::SwapRecipient
                | Self::SwapDestination
                | Self::SwapAudience
                | Self::SwapIssuer
                | Self::RemoveResponseIssuer
                | Self::SwapIssuerFormat
                | Self::NonSuccessStatusCode
                | Self::RemoveAuthnInstant
                | Self::RemoveAuthnContext
                | Self::AddNotBeforeOnBearer
                | Self::NbspPadIssuer
                | Self::NbspPadDestination
        )
    }

    /// Whether a Case 3 rejection caused by this attack must yield opaque `SpError::DecryptionFailed`
    /// (assuming the outer structural gate, active IdP certs, and SP decryption config are valid).
    #[must_use]
    pub const fn expects_opaque_case3_error(self) -> bool {
        match self {
            #[cfg(feature = "rsa-1-5")]
            Self::XmlEncRsa15InCase3 | Self::XmlEncOaepParamsEmptyOnRsa15 => true,
            Self::StripInnerSignature
            | Self::XmlEncAesCbcDisallowedCase3
            | Self::XmlEncFlipCiphertextByte
            | Self::XmlEncFlipIvByte
            | Self::XmlEncFlipTagByte
            | Self::XmlEncFlipWrappedKeyByte
            | Self::XmlEncWrongKey
            | Self::XmlEncOaepParamsNonEmpty => true,
            _ => false,
        }
    }
}

/// Output of applying a [`ResponseAttackKind`].
pub struct MutatedResponse {
    /// Mutated XML payload.
    pub xml: String,
    /// Attack kind applied.
    pub kind: ResponseAttackKind,
    /// Effective mutation class (e.g., stripping outer signature from a dual-signed response
    /// downgrades it to Case 2/Case 3 unless disallowed `rsa-1_5` or `AES-CBC` applies).
    pub class: MutationClass,
    /// Effective resulting [`ResponseMode`] when a downgrade keeps the inner signature intact.
    pub effective_mode: Option<ResponseMode>,
    /// Whether this payload is a Case 3 unsigned outer encrypted response whose outer wrapper
    /// stayed valid and expects opaque `DecryptionFailed`.
    pub opaque_case3: bool,
    /// Whether the mutated element was freshly re-signed with honest credentials (or is an
    /// unsigned Case 3 outer wrapper), so semantic validation runs past signature verification.
    pub was_resigned: bool,
}

/// Context needed by response mutation operators.
pub struct ResponseAttackCtx<'a> {
    /// Key bank for wrong-key encryption or CA-cert signing.
    pub keys: &'a KeyBank,
    /// Target SP's RSA public key (when available).
    pub target_sp_rsa_pub: Option<&'a rsa::PublicKey>,
    /// An RSA public key NOT held by the target SP.
    pub wrong_rsa_pub: &'a rsa::PublicKey,
    /// Signing policy permissive enough for test/attack outer re-signing (e.g. Case 1b).
    pub permissive_policy: &'a SignaturePolicy,
    /// Honest outer credentials (used only for protocol-reachable Case 1b inner tests such as
    /// `<evil:Signature>` and disallowed `rsa-1_5`).
    pub honest_outer_creds: Option<&'a SigningCredentials>,
    /// Whether the target SP permits unauthenticated AES-CBC in Case 3.
    pub allow_unsigned_cbc: bool,
}

fn flip_base64_element_byte(
    xml: &str,
    open_tag: &str,
    close_tag: &str,
    which: BytePos,
) -> Option<String> {
    let start = xml.find(open_tag)? + open_tag.len();
    let end = start + xml[start..].find(close_tag)?;
    let raw_b64: String = xml[start..end]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let mut bytes = general_purpose::STANDARD.decode(&raw_b64).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let idx = match which {
        BytePos::First => 0,
        BytePos::Middle => bytes.len() / 2,
        BytePos::Last => bytes.len() - 1,
    };
    bytes[idx] ^= 0x01;
    let encoded = general_purpose::STANDARD.encode(&bytes);
    let mut out = String::with_capacity(xml.len() + 8);
    out.push_str(&xml[..start]);
    out.push_str(&encoded);
    out.push_str(&xml[end..]);
    Some(out)
}

#[derive(Clone, Copy)]
enum BytePos {
    First,
    Middle,
    Last,
}

fn flip_encrypted_data_cipher_value(xml: &str, which: BytePos) -> Option<String> {
    let ed_pos = xml.find("EncryptedData")?;
    let tail = &xml[ed_pos..];
    // The last CipherValue inside EncryptedData belongs to EncryptedData (after KeyInfo).
    let close_tag = "</xenc:CipherValue>";
    let open_tag = "<xenc:CipherValue>";
    let rel_end = tail.rfind(close_tag)?;
    let rel_open = tail[..rel_end].rfind(open_tag)?;
    let abs_start = ed_pos + rel_open + open_tag.len();
    let abs_end = ed_pos + rel_end;
    let raw_b64: String = xml[abs_start..abs_end]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let mut bytes = general_purpose::STANDARD.decode(&raw_b64).ok()?;
    if bytes.len() < 16 {
        return None;
    }
    let idx = match which {
        BytePos::First => 0,
        BytePos::Middle => (bytes.len() / 2).max(16).min(bytes.len() - 1),
        BytePos::Last => bytes.len() - 1,
    };
    bytes[idx] ^= 0x01;
    let encoded = general_purpose::STANDARD.encode(&bytes);
    let mut out = String::with_capacity(xml.len() + 8);
    out.push_str(&xml[..abs_start]);
    out.push_str(&encoded);
    out.push_str(&xml[abs_end..]);
    Some(out)
}

fn flip_encrypted_key_cipher_value(xml: &str) -> Option<String> {
    let ek_pos = xml.find("EncryptedKey")?;
    let flipped = flip_base64_element_byte(
        &xml[ek_pos..],
        "<xenc:CipherValue>",
        "</xenc:CipherValue>",
        BytePos::Middle,
    )?;
    let mut out = String::with_capacity(xml.len() + 8);
    out.push_str(&xml[..ek_pos]);
    out.push_str(&flipped);
    Some(out)
}

fn strip_signature_occurrence(xml: &str, from_offset: usize) -> Option<String> {
    let tail = &xml[from_offset..];
    let rel_start = tail.find("<ds:Signature")?;
    let rel_end = tail[rel_start..].find("</ds:Signature>")? + "</ds:Signature>".len();
    let mut out = String::with_capacity(xml.len());
    out.push_str(&xml[..from_offset + rel_start]);
    out.push_str(&tail[rel_start + rel_end..]);
    Some(out)
}

fn strip_xml_decl(xml: &str) -> &str {
    if let Some(rest) = xml.strip_prefix("<?xml")
        && let Some(end) = rest.find("?>")
    {
        return rest[end + 2..].trim_start();
    }
    xml
}

fn rebuild_unsigned_case3_with_ea(
    base_xml: &str,
    ea: samael::schema::EncryptedAssertion,
) -> Option<String> {
    let mut resp: Response = base_xml.parse().ok()?;
    resp.signature = None;
    resp.assertion = None;
    resp.encrypted_assertion = Some(ea);
    resp.to_xml_document().ok()
}

fn rebuild_signed_case1b_with_ea(
    base_xml: &str,
    ea: samael::schema::EncryptedAssertion,
    creds: &SigningCredentials,
    policy: &SignaturePolicy,
    rng: &mut SimRng,
) -> Option<String> {
    let mut resp: Response = base_xml.parse().ok()?;
    resp.assertion = None;
    resp.encrypted_assertion = Some(ea);
    let (sig, _) = make_sig_template(&resp.id, creds, false, false);
    resp.signature = Some(sig);
    let unsigned = resp.to_xml_document().ok()?;
    sign_xml_with_rng(&unsigned, creds.private_key(), policy, rng).ok()
}

fn replace_signature_with_template(
    xml: &str,
    from_offset: usize,
    reference_id: &str,
    creds: &SigningCredentials,
) -> Option<String> {
    let tail = &xml[from_offset..];
    let rel_start = tail.find("<ds:Signature")?;
    let rel_end = tail[rel_start..].find("</ds:Signature>")? + "</ds:Signature>".len();
    let (sig, _) = make_sig_template(reference_id, creds, false, false);
    let sig_xml = sig.to_xml().ok()?;
    let abs_start = from_offset + rel_start;
    let mut out = String::with_capacity(xml.len() + sig_xml.len());
    out.push_str(&xml[..abs_start]);
    out.push_str(&sig_xml);
    out.push_str(&tail[rel_start + rel_end..]);
    Some(out)
}

fn resign_mutated_response(
    mutated: &str,
    base: &BuiltResponse,
    creds: &SigningCredentials,
    policy: &SignaturePolicy,
    rng: &mut SimRng,
) -> Option<String> {
    match base.mode {
        ResponseMode::Case1a | ResponseMode::Case1b | ResponseMode::Case1bInnerSigned => {
            let with_tmpl = replace_signature_with_template(mutated, 0, &base.response_id, creds)?;
            sign_xml_with_rng(&with_tmpl, creds.private_key(), policy, rng).ok()
        }
        ResponseMode::Case2 => {
            let a_pos = mutated.find("<saml2:Assertion")?;
            let with_tmpl =
                replace_signature_with_template(mutated, a_pos, &base.assertion_id, creds)?;
            sign_xml_with_rng(&with_tmpl, creds.private_key(), policy, rng).ok()
        }
        ResponseMode::Case1aInnerSigned => {
            let orig_a_pos = mutated.find("<saml2:Assertion")?;
            let outer_start = mutated.find("<ds:Signature")?;
            let outer_end = outer_start
                + mutated[outer_start..].find("</ds:Signature>")?
                + "</ds:Signature>".len();
            if outer_end > orig_a_pos {
                return None;
            }
            let without_outer = format!("{}{}", &mutated[..outer_start], &mutated[outer_end..]);
            let a_pos = without_outer.find("<saml2:Assertion")?;
            let with_inner_tmpl =
                replace_signature_with_template(&without_outer, a_pos, &base.assertion_id, creds)?;
            let inner_signed =
                sign_xml_with_rng(&with_inner_tmpl, creds.private_key(), policy, rng).ok()?;
            let (outer_sig, _) = make_sig_template(&base.response_id, creds, false, false);
            let outer_tmpl = outer_sig.to_xml().ok()?;
            let mut with_outer_tmpl = String::with_capacity(inner_signed.len() + outer_tmpl.len());
            with_outer_tmpl.push_str(&inner_signed[..outer_start]);
            with_outer_tmpl.push_str(&outer_tmpl);
            with_outer_tmpl.push_str(&inner_signed[outer_start..]);
            sign_xml_with_rng(&with_outer_tmpl, creds.private_key(), policy, rng).ok()
        }
        ResponseMode::Case3 => Some(mutated.to_owned()),
    }
}

/// Applies `kind` to `base`, returning `None` if `kind` does not apply to `base.mode` or XML shape.
pub fn mutate_response(
    base: &BuiltResponse,
    kind: ResponseAttackKind,
    ctx: &ResponseAttackCtx<'_>,
    rng: &mut SimRng,
) -> Option<MutatedResponse> {
    let xml = &base.xml;
    let is_case3 = base.mode == ResponseMode::Case3;
    let opaque_case3 = is_case3 && kind.expects_opaque_case3_error();

    let mutated = match kind {
        ResponseAttackKind::XswWrapInForgedOuter => {
            let body = strip_xml_decl(xml);
            format!(
                r#"<saml2p:Response xmlns:saml2p="urn:oasis:names:tc:SAML:2.0:protocol" ID="_forged_outer" Version="2.0" IssueInstant="2026-06-01T12:00:00Z"><saml2:Issuer xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion">https://evil.example{body}</saml2:Issuer></saml2p:Response>"#
            )
        }
        ResponseAttackKind::XswInjectSecondUnsignedAssertion => {
            // In Case 2 (unsigned outer Response), `ServiceProvider` intentionally extracts
            // strictly the verified signed Assertion and ignores unsigned decoy siblings
            // (see `src/service_provider/tests.rs`). On Case 1a/1b/3 this attack must be rejected.
            if base.mode == ResponseMode::Case2 {
                return None;
            }
            let forged = r#"<saml2:Assertion xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion" ID="_evil_assertion" Version="2.0" IssueInstant="2026-06-01T12:00:00Z"><saml2:Issuer>https://evil.example</saml2:Issuer><saml2:Subject><saml2:NameID>admin@example.com</saml2:NameID></saml2:Subject></saml2:Assertion>"#;
            let idx = xml.rfind("</saml2p:Response>")?;
            format!("{}{forged}{}", &xml[..idx], &xml[idx..])
        }
        ResponseAttackKind::XswStaticAncestor => ANCESTOR_ATTACK_XML.to_owned(),
        ResponseAttackKind::XswStaticObject => OBJECT_ATTACK_XML.to_owned(),
        ResponseAttackKind::XswStaticXpath => XPATH_ATTACK_XML.to_owned(),
        ResponseAttackKind::XswStaticXpointer => XPOINTER_ATTACK_XML.to_owned(),
        ResponseAttackKind::Case2AddSiblingEncryptedAssertion => {
            if base.mode != ResponseMode::Case2 {
                return None;
            }
            let sp_pub = ctx.target_sp_rsa_pub.unwrap_or(ctx.wrong_rsa_pub);
            let ea = build_encrypted_assertion_with_rng(
                sp_pub,
                &[],
                false,
                KeyWrapSpec::OaepMgf1pDefaultSha1,
                ContentEncryptionAlgorithm::Aes128Gcm,
                b"<saml2:Assertion xmlns:saml2=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_sib\" Version=\"2.0\" IssueInstant=\"2026-06-01T12:00:00Z\"><saml2:Issuer>https://evil.example</saml2:Issuer></saml2:Assertion>",
                rng,
            );
            let ea_xml = ea.to_xml().ok()?;
            let idx = xml.rfind("</saml2p:Response>")?;
            format!("{}{ea_xml}{}", &xml[..idx], &xml[idx..])
        }
        ResponseAttackKind::StripOuterSignature => {
            if !base.mode.outer_signed() {
                return None;
            }
            let stripped = strip_signature_occurrence(xml, 0)?;
            if base.mode == ResponseMode::Case1aInnerSigned {
                return Some(MutatedResponse {
                    xml: stripped,
                    kind,
                    class: MutationClass::MustPreserveOrReject,
                    effective_mode: Some(ResponseMode::Case2),
                    opaque_case3: false,
                    was_resigned: false,
                });
            }
            if base.mode == ResponseMode::Case1bInnerSigned {
                let uses_rsa15 = base.key_wrap.is_some_and(KeyWrapSpec::is_rsa_1_5);
                let uses_disallowed_cbc =
                    base.content_alg.is_some_and(|a| !a.is_aead()) && !ctx.allow_unsigned_cbc;
                let (class, opaque) = if uses_rsa15 || uses_disallowed_cbc {
                    (MutationClass::Invalidating, true)
                } else {
                    (MutationClass::MustPreserveOrReject, false)
                };
                return Some(MutatedResponse {
                    xml: stripped,
                    kind,
                    class,
                    effective_mode: Some(ResponseMode::Case3),
                    opaque_case3: opaque,
                    was_resigned: false,
                });
            }
            stripped
        }
        ResponseAttackKind::StripInnerSignature => {
            if is_case3 {
                let sp_pub = ctx.target_sp_rsa_pub?;
                let unsigned_inner = strip_signature_occurrence(&base.inner_assertion_xml, 0)?;
                let ea = build_encrypted_assertion_with_rng(
                    sp_pub,
                    &[],
                    false,
                    pick_oaep_spec(rng),
                    ContentEncryptionAlgorithm::Aes128Gcm,
                    unsigned_inner.as_bytes(),
                    rng,
                );
                rebuild_unsigned_case3_with_ea(xml, ea)?
            } else if base.mode.inner_signed() && !base.mode.is_encrypted() {
                let a_pos = xml.find("<saml2:Assertion")?;
                strip_signature_occurrence(xml, a_pos)?
            } else {
                return None;
            }
        }
        ResponseAttackKind::FlipSignatureValueByte => {
            if is_case3 {
                let sp_pub = ctx.target_sp_rsa_pub?;
                let flipped_inner = flip_base64_element_byte(
                    &base.inner_assertion_xml,
                    "<ds:SignatureValue>",
                    "</ds:SignatureValue>",
                    BytePos::Middle,
                )?;
                let ea = build_encrypted_assertion_with_rng(
                    sp_pub,
                    &[],
                    false,
                    pick_oaep_spec(rng),
                    ContentEncryptionAlgorithm::Aes128Gcm,
                    flipped_inner.as_bytes(),
                    rng,
                );
                let out = rebuild_unsigned_case3_with_ea(xml, ea)?;
                return Some(MutatedResponse {
                    xml: out,
                    kind,
                    class: MutationClass::Invalidating,
                    effective_mode: None,
                    opaque_case3: true,
                    was_resigned: false,
                });
            }
            flip_base64_element_byte(
                xml,
                "<ds:SignatureValue>",
                "</ds:SignatureValue>",
                BytePos::Middle,
            )?
        }
        ResponseAttackKind::Case1bNonXmldsigSignature => {
            let sp_pub = ctx.target_sp_rsa_pub?;
            let creds = ctx.honest_outer_creds?;
            if base.mode != ResponseMode::Case1b {
                return None;
            }
            let mut inner = base.inner_assertion_xml.clone();
            let pos = inner.find("</saml2:Issuer>")? + "</saml2:Issuer>".len();
            inner.insert_str(pos, r#"<evil:Signature xmlns:evil="urn:evil"/>"#);
            let ea = build_encrypted_assertion_with_rng(
                sp_pub,
                &[],
                false,
                pick_oaep_spec(rng),
                ContentEncryptionAlgorithm::Aes128Gcm,
                inner.as_bytes(),
                rng,
            );
            rebuild_signed_case1b_with_ea(xml, ea, creds, ctx.permissive_policy, rng)?
        }
        // Constructed directly by targeted scenario arm 0 (injects unbound prefix into Case 1b).
        ResponseAttackKind::Case1bUnboundPrefix => return None,
        ResponseAttackKind::SwapInResponseTo => {
            if base.mode.is_encrypted() && !is_case3 {
                return None;
            }
            let search_from = if base.mode == ResponseMode::Case2 {
                // Case 2 ignores the unsigned outer wrapper, so target the inner Assertion.
                xml.find("<saml2:Assertion")?
            } else {
                0
            };
            let needle = "InResponseTo=\"";
            let pos = search_from + xml[search_from..].find(needle)? + needle.len();
            let end = pos + xml[pos..].find('"')?;
            format!("{}_tampered_irt{}", &xml[..pos], &xml[end..])
        }
        ResponseAttackKind::SwapRecipient => {
            if base.mode.is_encrypted() {
                return None;
            }
            let needle = "Recipient=\"";
            let pos = xml.find(needle)? + needle.len();
            let end = pos + xml[pos..].find('"')?;
            format!("{}https://evil.example/acs{}", &xml[..pos], &xml[end..])
        }
        ResponseAttackKind::SwapDestination => {
            if base.mode == ResponseMode::Case2 {
                // Case 2 ignores the unsigned outer wrapper; handled by EquivCase2MutateOuterWrapper.
                return None;
            }
            let needle = "Destination=\"";
            let pos = xml.find(needle)? + needle.len();
            let end = pos + xml[pos..].find('"')?;
            format!("{}https://evil.example/acs{}", &xml[..pos], &xml[end..])
        }
        ResponseAttackKind::SwapAudience => {
            if base.mode.is_encrypted() {
                return None;
            }
            let open = "<saml2:Audience>";
            let close = "</saml2:Audience>";
            let pos = xml.find(open)? + open.len();
            let end = pos + xml[pos..].find(close)?;
            format!("{}https://evil-sp.example{}", &xml[..pos], &xml[end..])
        }
        ResponseAttackKind::SwapIssuer => {
            if base.mode == ResponseMode::Case2 {
                let a_pos = xml.find("<saml2:Assertion")?;
                let open = "<saml2:Issuer>";
                let close = "</saml2:Issuer>";
                let rel_pos = xml[a_pos..].find(open)? + open.len();
                let rel_end = rel_pos + xml[a_pos + rel_pos..].find(close)?;
                format!(
                    "{}https://evil-idp.example{}",
                    &xml[..a_pos + rel_pos],
                    &xml[a_pos + rel_end..]
                )
            } else {
                let open = "<saml2:Issuer>";
                let close = "</saml2:Issuer>";
                let pos = xml.find(open)? + open.len();
                let end = pos + xml[pos..].find(close)?;
                format!("{}https://evil-idp.example{}", &xml[..pos], &xml[end..])
            }
        }
        ResponseAttackKind::RemoveResponseIssuer => {
            if base.mode == ResponseMode::Case2 {
                return None;
            }
            let status_pos = xml.find("<saml2p:Status")?;
            let open = "<saml2:Issuer>";
            let close = "</saml2:Issuer>";
            let pos = xml[..status_pos].find(open)?;
            let end = pos + xml[pos..status_pos].find(close)? + close.len();
            format!("{}{}", &xml[..pos], &xml[end..])
        }
        ResponseAttackKind::SwapIssuerFormat => {
            if base.mode == ResponseMode::Case2 {
                let a_pos = xml.find("<saml2:Assertion")?;
                let rel = xml[a_pos..].find("<saml2:Issuer>")?;
                format!(
                    "{}<saml2:Issuer Format=\"urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress\">{}",
                    &xml[..a_pos + rel],
                    &xml[a_pos + rel + "<saml2:Issuer>".len()..]
                )
            } else {
                if !xml.contains("<saml2:Issuer>") {
                    return None;
                }
                xml.replacen(
                    "<saml2:Issuer>",
                    r#"<saml2:Issuer Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">"#,
                    1,
                )
            }
        }
        ResponseAttackKind::NonSuccessStatusCode => {
            if base.mode == ResponseMode::Case2 || !xml.contains(SAML_STATUS_SUCCESS) {
                return None;
            }
            xml.replacen(
                SAML_STATUS_SUCCESS,
                "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed",
                1,
            )
        }
        ResponseAttackKind::RemoveAuthnInstant => {
            if base.mode.is_encrypted() {
                return None;
            }
            let needle = " AuthnInstant=\"";
            let pos = xml.find(needle)?;
            let end = pos + needle.len() + xml[pos + needle.len()..].find('"')? + 1;
            format!("{}{}", &xml[..pos], &xml[end..])
        }
        ResponseAttackKind::RemoveAuthnContext => {
            if base.mode.is_encrypted() {
                return None;
            }
            let open = "<saml2:AuthnContext>";
            let close = "</saml2:AuthnContext>";
            let pos = xml.find(open)?;
            let end = pos + xml[pos..].find(close)? + close.len();
            format!("{}{}", &xml[..pos], &xml[end..])
        }
        ResponseAttackKind::AddNotBeforeOnBearer => {
            if base.mode.is_encrypted() {
                return None;
            }
            let needle = "<saml2:SubjectConfirmationData ";
            if !xml.contains(needle) {
                return None;
            }
            xml.replacen(
                needle,
                r#"<saml2:SubjectConfirmationData NotBefore="2026-06-01T11:59:00Z" "#,
                1,
            )
        }
        ResponseAttackKind::NbspPadIssuer => {
            let search_from = if base.mode == ResponseMode::Case2 {
                xml.find("<saml2:Assertion")?
            } else {
                0
            };
            let open = "<saml2:Issuer>";
            let close = "</saml2:Issuer>";
            let pos = search_from + xml[search_from..].find(open)? + open.len();
            let end = pos + xml[pos..].find(close)?;
            format!(
                "{}\u{00A0}{}\u{00A0}{}",
                &xml[..pos],
                &xml[pos..end],
                &xml[end..]
            )
        }
        ResponseAttackKind::NbspPadDestination => {
            if base.mode == ResponseMode::Case2 {
                return None;
            }
            let needle = "Destination=\"";
            let pos = xml.find(needle)? + needle.len();
            let end = pos + xml[pos..].find('"')?;
            format!(
                "{}\u{00A0}{}\u{00A0}{}",
                &xml[..pos],
                &xml[pos..end],
                &xml[end..]
            )
        }
        #[cfg(feature = "rsa-1-5")]
        ResponseAttackKind::XmlEncRsa15InCase3 => {
            if !is_case3 {
                return None;
            }
            let sp_pub = ctx.target_sp_rsa_pub?;
            let ea = build_encrypted_assertion_with_rng(
                sp_pub,
                &[],
                false,
                KeyWrapSpec::Pkcs1v15,
                ContentEncryptionAlgorithm::Aes128Gcm,
                base.inner_assertion_xml.as_bytes(),
                rng,
            );
            rebuild_unsigned_case3_with_ea(xml, ea)?
        }
        #[cfg(feature = "rsa-1-5")]
        ResponseAttackKind::XmlEncRsa15DisallowedCase1b => {
            if base.mode != ResponseMode::Case1b {
                return None;
            }
            let sp_pub = ctx.target_sp_rsa_pub?;
            let creds = ctx.honest_outer_creds?;
            let ea = build_encrypted_assertion_with_rng(
                sp_pub,
                &[],
                false,
                KeyWrapSpec::Pkcs1v15,
                ContentEncryptionAlgorithm::Aes128Gcm,
                base.inner_assertion_xml.as_bytes(),
                rng,
            );
            rebuild_signed_case1b_with_ea(xml, ea, creds, ctx.permissive_policy, rng)?
        }
        ResponseAttackKind::XmlEncAesCbcDisallowedCase3 => {
            if !is_case3 {
                return None;
            }
            let sp_pub = ctx.target_sp_rsa_pub?;
            let ea = build_encrypted_assertion_with_rng(
                sp_pub,
                &[],
                false,
                pick_oaep_spec(rng),
                ContentEncryptionAlgorithm::Aes128Cbc,
                base.inner_assertion_xml.as_bytes(),
                rng,
            );
            rebuild_unsigned_case3_with_ea(xml, ea)?
        }
        ResponseAttackKind::XmlEncFlipCiphertextByte => {
            if !base.mode.is_encrypted() {
                return None;
            }
            flip_encrypted_data_cipher_value(xml, BytePos::Middle)?
        }
        ResponseAttackKind::XmlEncFlipIvByte => {
            if !base.mode.is_encrypted() {
                return None;
            }
            flip_encrypted_data_cipher_value(xml, BytePos::First)?
        }
        ResponseAttackKind::XmlEncFlipTagByte => {
            if !base.mode.is_encrypted() || !base.content_alg.is_some_and(|a| a.is_aead()) {
                return None;
            }
            flip_encrypted_data_cipher_value(xml, BytePos::Last)?
        }
        ResponseAttackKind::XmlEncFlipWrappedKeyByte => {
            if !base.mode.is_encrypted() {
                return None;
            }
            flip_encrypted_key_cipher_value(xml)?
        }
        ResponseAttackKind::XmlEncWrongKey => {
            if !is_case3 {
                return None;
            }
            let ea = build_encrypted_assertion_with_rng(
                ctx.wrong_rsa_pub,
                &[],
                false,
                pick_oaep_spec(rng),
                ContentEncryptionAlgorithm::Aes128Gcm,
                base.inner_assertion_xml.as_bytes(),
                rng,
            );
            rebuild_unsigned_case3_with_ea(xml, ea)?
        }
        ResponseAttackKind::XmlEncOaepParamsNonEmpty => {
            if !is_case3 {
                return None;
            }
            let sp_pub = ctx.target_sp_rsa_pub?;
            let mut ea = build_encrypted_assertion_with_rng(
                sp_pub,
                &[],
                false,
                KeyWrapSpec::OaepMgf1pDefaultSha1,
                ContentEncryptionAlgorithm::Aes128Gcm,
                base.inner_assertion_xml.as_bytes(),
                rng,
            );
            ea.data.as_mut()?.key_info.as_mut()?.encrypted_keys[0]
                .encryption_method
                .as_mut()?
                .oaep_params = Some("AA==".to_owned());
            rebuild_unsigned_case3_with_ea(xml, ea)?
        }
        #[cfg(feature = "rsa-1-5")]
        ResponseAttackKind::XmlEncOaepParamsEmptyOnRsa15 => {
            if base.mode != ResponseMode::Case1b {
                return None;
            }
            let sp_pub = ctx.target_sp_rsa_pub?;
            let creds = ctx.honest_outer_creds?;
            let mut ea = build_encrypted_assertion_with_rng(
                sp_pub,
                &[],
                false,
                KeyWrapSpec::Pkcs1v15,
                ContentEncryptionAlgorithm::Aes128Gcm,
                base.inner_assertion_xml.as_bytes(),
                rng,
            );
            ea.data.as_mut()?.key_info.as_mut()?.encrypted_keys[0]
                .encryption_method
                .as_mut()?
                .oaep_params = Some(String::new());
            rebuild_signed_case1b_with_ea(xml, ea, creds, ctx.permissive_policy, rng)?
        }
        ResponseAttackKind::XmlEncTooManyEncryptedKeys => {
            if !is_case3 {
                return None;
            }
            let sp_pub = ctx.target_sp_rsa_pub?;
            let alg = ContentEncryptionAlgorithm::Aes128Gcm;
            let mut cek = vec![0u8; alg.key_len()];
            rng.fill(&mut cek);
            let mut keys = Vec::with_capacity(9);
            for _ in 0..9 {
                keys.push(build_encrypted_key_with_rng(
                    sp_pub,
                    KeyWrapSpec::OaepMgf1pDefaultSha1,
                    &cek,
                    rng,
                ));
            }
            let ct = encrypt_content_with_rng(alg, &cek, base.inner_assertion_xml.as_bytes(), rng);
            let ea = wrap_encrypted_assertion(alg, keys, Vec::new(), &ct);
            rebuild_unsigned_case3_with_ea(xml, ea)?
        }
        ResponseAttackKind::DtdInjection => {
            format!("<!DOCTYPE x>{}", strip_xml_decl(xml))
        }
        ResponseAttackKind::SignWithCaCert => {
            if base.mode != ResponseMode::Case1a {
                return None;
            }
            let ca = ctx.keys.get(ctx.keys.rsa1024_ca);
            let mut resp: Response = xml.parse().ok()?;
            let (sig, _) = make_sig_template(&resp.id, &ca.creds, false, false);
            resp.signature = Some(sig);
            let unsigned = resp.to_xml_document().ok()?;
            sign_xml_with_rng(&unsigned, &ca.private_key, ctx.permissive_policy, rng).ok()?
        }
        // Constructed directly by targeted scenario 2 (which installs invalid-validity certs).
        ResponseAttackKind::SignWithInvalidValidityCert => return None,
        ResponseAttackKind::TextChangingCommentInNameId => {
            if base.mode.is_encrypted() {
                return None;
            }
            let tag_pos = xml.find("<saml2:NameID")?;
            let content_start = tag_pos + xml[tag_pos..].find('>')? + 1;
            let content_end = content_start + xml[content_start..].find("</saml2:NameID>")?;
            format!(
                "{}admin<!--x-->@example.com{}",
                &xml[..content_start],
                &xml[content_end..]
            )
        }
        ResponseAttackKind::EquivCommentInNameId => {
            if base.mode.is_encrypted() {
                return None;
            }
            let tag_pos = xml.find("<saml2:NameID")?;
            let content_start = tag_pos + xml[tag_pos..].find('>')? + 1;
            let content_end = content_start + xml[content_start..].find("</saml2:NameID>")?;
            let val = &xml[content_start..content_end];
            let at = val.find('@')?;
            format!(
                "{}{}<!--x-->{}{}",
                &xml[..content_start],
                &val[..at],
                &val[at..],
                &xml[content_end..]
            )
        }
        ResponseAttackKind::EquivCommentInAttrValue => {
            if base.mode.is_encrypted() {
                return None;
            }
            let tag_pos = xml.find("<saml2:AttributeValue")?;
            let content_start = tag_pos + xml[tag_pos..].find('>')? + 1;
            let content_end =
                content_start + xml[content_start..].find("</saml2:AttributeValue>")?;
            let val = &xml[content_start..content_end];
            if val.len() < 2 {
                return None;
            }
            let mid = val.len() / 2;
            if !val.is_char_boundary(mid) {
                return None;
            }
            format!(
                "{}{}<!--x-->{}{}",
                &xml[..content_start],
                &val[..mid],
                &val[mid..],
                &xml[content_end..]
            )
        }
        ResponseAttackKind::EquivCase2MutateOuterWrapper => {
            if base.mode != ResponseMode::Case2 {
                return None;
            }
            let a_pos = xml.find("<saml2:Assertion")?;
            let (prefix, suffix) = xml.split_at(a_pos);
            let mut mutated_prefix = prefix.to_owned();
            if let Some(id_pos) = mutated_prefix.find("ID=\"") {
                let s = id_pos + 4;
                if let Some(e) = mutated_prefix[s..].find('"') {
                    mutated_prefix.replace_range(s..s + e, "_outer_mutated_case2");
                }
            }
            format!("{mutated_prefix}{suffix}")
        }
    };

    let (mutated, was_resigned) = if kind.is_semantic_field_swap() {
        if is_case3 {
            (mutated, true)
        } else if let Some(creds) = ctx.honest_outer_creds
            && let Some(resigned) =
                resign_mutated_response(&mutated, base, creds, ctx.permissive_policy, rng)
        {
            (resigned, true)
        } else {
            (mutated, false)
        }
    } else {
        (mutated, false)
    };

    Some(MutatedResponse {
        xml: mutated,
        kind,
        class: kind.class(),
        effective_mode: None,
        opaque_case3,
        was_resigned,
    })
}

/// Attack operators applied to signed/unsigned HTTP-Redirect URLs and raw queries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedirectAttackKind {
    /// Duplicate `SAMLRequest` parameter (HTTP Parameter Pollution).
    HppDuplicateParam,
    /// Percent-encoded `SAMLRequest` key (`%53AMLRequest`).
    PercentEncodedKey,
    /// ASCII case-variant key (`samlrequest`).
    CaseVariantKey,
    /// Semicolon `;` inside the query string.
    Semicolon,
    /// Raw query string containing `#` (must be tested via `UnverifiedAuthnRequest::from_redirect_query`).
    QueryHash,
    /// `#` inserted right before `Signature=` (must be tested via `UnverifiedAuthnRequest::from_redirect_url`).
    HashBeforeSignature,
    /// Downgrade `SigAlg` parameter to RSA-SHA1.
    SigAlgDowngrade,
    /// Flip a character in `RelayState`.
    FlipRelayState,
    /// Include both `SAMLRequest` and `SAMLResponse`.
    BothRequestAndResponse,
    /// Insert an unencoded `+` inside `SAMLRequest` (decoded as whitespace).
    RawPlusInPayload,
    /// Insert percent-encoded space `%20` inside `SAMLRequest`.
    Percent20InPayload,
    /// Embed a `<ds:Signature>` inside the DEFLATE-compressed `SAMLRequest` XML.
    EmbeddedSignature,
    /// Replace `SAMLRequest` with a DEFLATE payload inflating past `DEFAULT_MAX_XML_BYTES`.
    DeflateZipBomb,
    /// Append trailing bytes after the end of the raw DEFLATE stream in `SAMLRequest`.
    TrailingDeflateBytes,
    /// Append trailing `#fragment` (equivalence-preserving on full URL).
    EquivTrailingFragment,
    /// Append benign extra query parameter (equivalence-preserving on full URL).
    EquivBenignExtraParam,
}

impl RedirectAttackKind {
    /// All redirect attack kinds.
    pub const ALL: &'static [Self] = &[
        Self::HppDuplicateParam,
        Self::PercentEncodedKey,
        Self::CaseVariantKey,
        Self::Semicolon,
        Self::QueryHash,
        Self::HashBeforeSignature,
        Self::SigAlgDowngrade,
        Self::FlipRelayState,
        Self::BothRequestAndResponse,
        Self::RawPlusInPayload,
        Self::Percent20InPayload,
        Self::EmbeddedSignature,
        Self::DeflateZipBomb,
        Self::TrailingDeflateBytes,
        Self::EquivTrailingFragment,
        Self::EquivBenignExtraParam,
    ];

    /// Selection weights parallel to [`Self::ALL`], boosting body-level attacks so all four
    /// `SometimesRejectedRedirectBody*` probes fire reliably in 24-seed campaigns.
    pub const WEIGHTS: &'static [u32] = &[
        1, // HppDuplicateParam
        1, // PercentEncodedKey
        1, // CaseVariantKey
        1, // Semicolon
        1, // QueryHash
        1, // HashBeforeSignature
        1, // SigAlgDowngrade
        1, // FlipRelayState
        1, // BothRequestAndResponse
        2, // RawPlusInPayload
        2, // Percent20InPayload
        4, // EmbeddedSignature
        4, // DeflateZipBomb
        4, // TrailingDeflateBytes
        1, // EquivTrailingFragment
        1, // EquivBenignExtraParam
    ];

    /// Whether this attack targets a signed HTTP-Redirect URL specifically (and would be a no-op
    /// or non-invalidating on an unsigned redirect URL).
    #[must_use]
    pub const fn requires_signed_redirect(self) -> bool {
        matches!(
            self,
            Self::HashBeforeSignature | Self::SigAlgDowngrade | Self::FlipRelayState
        )
    }

    /// Whether this attack targets the decoded/inflated `SAMLRequest` body rather than URL framing
    /// or the detached query signature.
    #[must_use]
    pub const fn is_body_attack(self) -> bool {
        matches!(
            self,
            Self::RawPlusInPayload
                | Self::Percent20InPayload
                | Self::EmbeddedSignature
                | Self::DeflateZipBomb
                | Self::TrailingDeflateBytes
        )
    }
}

const _: () = assert!(RedirectAttackKind::ALL.len() == RedirectAttackKind::WEIGHTS.len());

fn get_query_param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query.split('&').find_map(|part| {
        part.strip_prefix(name)
            .and_then(|rest| rest.strip_prefix('='))
    })
}

fn replace_query_param(query: &str, name: &str, new_val: &str) -> Option<String> {
    let mut out = String::with_capacity(query.len() + new_val.len());
    let mut replaced = false;
    for (i, part) in query.split('&').enumerate() {
        if i > 0 {
            out.push('&');
        }
        if let Some(rest) = part.strip_prefix(name)
            && rest.starts_with('=')
        {
            out.push_str(name);
            out.push('=');
            out.push_str(new_val);
            replaced = true;
        } else {
            out.push_str(part);
        }
    }
    replaced.then_some(out)
}

/// Applies `kind` to a signed Redirect URL. Returns `(mutated_url_or_query, is_raw_query)`.
#[must_use]
pub fn mutate_redirect_url(url: &str, kind: RedirectAttackKind) -> Option<(String, bool)> {
    let (base, query_and_frag) = url.split_once('?')?;
    let query = query_and_frag.split('#').next().unwrap_or(query_and_frag);
    let out = match kind {
        RedirectAttackKind::HppDuplicateParam => format!("{base}?{query}&SAMLRequest=AAAA"),
        RedirectAttackKind::PercentEncodedKey => {
            if !query.contains("SAMLRequest=") {
                return None;
            }
            format!(
                "{base}?{}",
                query.replacen("SAMLRequest=", "%53AMLRequest=", 1)
            )
        }
        RedirectAttackKind::CaseVariantKey => {
            if !query.contains("SAMLRequest=") {
                return None;
            }
            format!(
                "{base}?{}",
                query.replacen("SAMLRequest=", "samlrequest=", 1)
            )
        }
        RedirectAttackKind::Semicolon => format!("{base}?{query};foo=bar"),
        RedirectAttackKind::QueryHash => return Some((format!("{query}#frag"), true)),
        RedirectAttackKind::HashBeforeSignature => {
            if !query.contains("&Signature=") {
                return None;
            }
            format!(
                "{base}?{}",
                query.replacen("&Signature=", "#&Signature=", 1)
            )
        }
        RedirectAttackKind::SigAlgDowngrade => {
            let needle = "SigAlg=";
            let pos = query.find(needle)? + needle.len();
            let end = query[pos..].find('&').map_or(query.len(), |i| pos + i);
            let sha1_enc = rfc3986_percent_encode(SignatureAlgorithm::RsaSha1.uri());
            if query[pos..end] == sha1_enc {
                return None;
            }
            format!("{base}?{}{sha1_enc}{}", &query[..pos], &query[end..])
        }
        RedirectAttackKind::FlipRelayState => {
            let needle = "RelayState=";
            let pos = query.find(needle)? + needle.len();
            let end = query[pos..].find('&').map_or(query.len(), |i| pos + i);
            format!("{base}?{}tampered{}", &query[..pos], &query[end..])
        }
        RedirectAttackKind::BothRequestAndResponse => format!("{base}?{query}&SAMLResponse=AAAA"),
        RedirectAttackKind::RawPlusInPayload => {
            let val = get_query_param(query, "SAMLRequest")?;
            let new_q = replace_query_param(query, "SAMLRequest", &format!("+{val}"))?;
            format!("{base}?{new_q}")
        }
        RedirectAttackKind::Percent20InPayload => {
            let val = get_query_param(query, "SAMLRequest")?;
            let new_q = replace_query_param(query, "SAMLRequest", &format!("{val}%20"))?;
            format!("{base}?{new_q}")
        }
        RedirectAttackKind::EmbeddedSignature => {
            let val = get_query_param(query, "SAMLRequest")?;
            let b64 = percent_decode_form_strict(val).ok()?;
            let compressed = general_purpose::STANDARD.decode(b64).ok()?;
            let mut inflated = String::new();
            DeflateDecoder::new(compressed.as_slice())
                .take(DEFAULT_MAX_XML_BYTES as u64 + 1)
                .read_to_string(&mut inflated)
                .ok()?;
            if inflated.len() > DEFAULT_MAX_XML_BYTES {
                return None;
            }
            let mut req: AuthnRequest = inflated.parse().ok()?;
            let mut sig = Signature::template_with_encoded_cert(
                &req.id,
                String::from("AAAA"),
                SignatureAlgorithm::EcdsaSha256,
                SignatureAlgorithm::EcdsaSha256.digest(),
            );
            if let Some(reference) = sig.signed_info.references.first_mut() {
                reference.digest_value = Some(DigestValue {
                    base64_content: Some(String::from("AAAA")),
                });
            }
            sig.signature_value.base64_content = Some(String::from("AAAA"));
            sig.key_info = None;
            req.signature = Some(sig);
            let with_sig = req.to_xml_document().ok()?;
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(with_sig.as_bytes()).ok()?;
            let recompressed = encoder.finish().ok()?;
            let encoded = rfc3986_percent_encode(&general_purpose::STANDARD.encode(recompressed));
            let new_q = replace_query_param(query, "SAMLRequest", &encoded)?;
            format!("{base}?{new_q}")
        }
        RedirectAttackKind::DeflateZipBomb => {
            static ZIP_BOMB_PARAM: OnceLock<String> = OnceLock::new();
            let encoded = ZIP_BOMB_PARAM.get_or_init(|| {
                let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
                let chunk = [b'A'; 4096];
                let mut remaining = DEFAULT_MAX_XML_BYTES + 1;
                while remaining > 0 {
                    let n = remaining.min(chunk.len());
                    encoder.write_all(&chunk[..n]).expect("deflate write");
                    remaining -= n;
                }
                let compressed = encoder.finish().expect("deflate finish");
                rfc3986_percent_encode(&general_purpose::STANDARD.encode(compressed))
            });
            let new_q = replace_query_param(query, "SAMLRequest", encoded)?;
            format!("{base}?{new_q}")
        }
        RedirectAttackKind::TrailingDeflateBytes => {
            let val = get_query_param(query, "SAMLRequest")?;
            let b64 = percent_decode_form_strict(val).ok()?;
            let mut compressed = general_purpose::STANDARD.decode(b64).ok()?;
            compressed.extend_from_slice(b"TRAILING");
            let encoded = rfc3986_percent_encode(&general_purpose::STANDARD.encode(compressed));
            let new_q = replace_query_param(query, "SAMLRequest", &encoded)?;
            format!("{base}?{new_q}")
        }
        RedirectAttackKind::EquivTrailingFragment => format!("{base}?{query}#dst-section"),
        RedirectAttackKind::EquivBenignExtraParam => format!("{base}?{query}&utm_dst=1"),
    };
    Some((out, false))
}

/// Attack operators applied to XML `AuthnRequest` messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthnRequestAttackKind {
    /// Spoof `AssertionConsumerServiceURL` to an attacker endpoint.
    SpoofAcsUrl,
    /// Append `#fragment` to `AssertionConsumerServiceURL`.
    AcsUrlWithFragment,
    /// Set both `AssertionConsumerServiceIndex` and `AssertionConsumerServiceURL`.
    BothAcsIndexAndUrl,
    /// Replace `Destination` with a mismatched IdP URL.
    WrongDestination,
    /// Replace `Issuer` with an unknown SP entity ID.
    WrongIssuer,
    /// Set `Version="1.1"`.
    Version11,
    /// Substitute a `<LogoutRequest>` document (wrong root tag).
    WrongRootLogoutRequest,
    /// Prepend `<!DOCTYPE x>`.
    DtdInjection,
    /// Flip a decoded byte inside `<ds:SignatureValue>`.
    FlipSignatureByte,
    /// Sign a forged `AuthnRequest` with the CA cert (`cert.pem` / `private.der`).
    SignWithCaCert,
    /// Replace `<saml2:Issuer>` with `<Issuer xmlns="">` (and re-sign when signed).
    XmlnsEmptyIssuer,
    /// Pad `Issuer` with non-XML-1.0 whitespace (`U+00A0`).
    NbspPadIssuer,
    /// Pad `Destination` with non-XML-1.0 whitespace (`U+00A0`).
    NbspPadDestination,
}

impl AuthnRequestAttackKind {
    /// All `AuthnRequest` attack kinds.
    pub const ALL: &'static [Self] = &[
        Self::SpoofAcsUrl,
        Self::AcsUrlWithFragment,
        Self::BothAcsIndexAndUrl,
        Self::WrongDestination,
        Self::WrongIssuer,
        Self::Version11,
        Self::WrongRootLogoutRequest,
        Self::DtdInjection,
        Self::FlipSignatureByte,
        Self::SignWithCaCert,
        Self::XmlnsEmptyIssuer,
        Self::NbspPadIssuer,
        Self::NbspPadDestination,
    ];
}

/// Mutates an unsigned or signed `AuthnRequest` XML document.
/// When `resign_with` is `Some`, semantic mutations are re-signed so the IdP's semantic validator
/// (rather than only signature verification) is exercised.
pub fn mutate_authn_request_xml(
    xml: &str,
    kind: AuthnRequestAttackKind,
    resign_with: Option<&SigningCredentials>,
    ca_creds: &SigningCredentials,
    policy: &SignaturePolicy,
    rng: &mut SimRng,
) -> Option<String> {
    let resign = |req: &mut AuthnRequest, rng: &mut SimRng| -> Option<String> {
        if let Some(creds) = resign_with {
            let (sig, _) = make_sig_template(&req.id, creds, false, false);
            req.signature = Some(sig);
            let raw = req.to_xml_document().ok()?;
            sign_xml_with_rng(&raw, creds.private_key(), policy, rng).ok()
        } else {
            req.signature = None;
            req.to_xml_document().ok()
        }
    };

    match kind {
        AuthnRequestAttackKind::SpoofAcsUrl => {
            let mut req: AuthnRequest = xml.parse().ok()?;
            req.assertion_consumer_service_url = Some("https://evil.example/steal".to_owned());
            resign(&mut req, rng)
        }
        AuthnRequestAttackKind::AcsUrlWithFragment => {
            let mut req: AuthnRequest = xml.parse().ok()?;
            let url = req.assertion_consumer_service_url.clone()?;
            req.assertion_consumer_service_url = Some(format!("{url}#frag"));
            resign(&mut req, rng)
        }
        AuthnRequestAttackKind::BothAcsIndexAndUrl => {
            let mut req: AuthnRequest = xml.parse().ok()?;
            req.assertion_consumer_service_index = Some(0);
            if req.assertion_consumer_service_url.is_none() {
                req.assertion_consumer_service_url = Some("https://sp-0.example/acs".to_owned());
            }
            resign(&mut req, rng)
        }
        AuthnRequestAttackKind::WrongDestination => {
            let mut req: AuthnRequest = xml.parse().ok()?;
            req.destination = Some("https://wrong-idp.example/sso".to_owned());
            resign(&mut req, rng)
        }
        AuthnRequestAttackKind::WrongIssuer => {
            let mut req: AuthnRequest = xml.parse().ok()?;
            req.issuer.as_mut()?.value = Some("https://unknown-sp.example".to_owned());
            resign(&mut req, rng)
        }
        AuthnRequestAttackKind::Version11 => {
            let mut req: AuthnRequest = xml.parse().ok()?;
            req.version = "1.1".to_owned();
            resign(&mut req, rng)
        }
        AuthnRequestAttackKind::WrongRootLogoutRequest => Some(LOGOUT_REQUEST_XML.to_owned()),
        AuthnRequestAttackKind::DtdInjection => {
            Some(format!("<!DOCTYPE x>{}", strip_xml_decl(xml)))
        }
        AuthnRequestAttackKind::FlipSignatureByte => flip_base64_element_byte(
            xml,
            "<ds:SignatureValue>",
            "</ds:SignatureValue>",
            BytePos::Middle,
        ),
        AuthnRequestAttackKind::SignWithCaCert => {
            let mut req: AuthnRequest = xml.parse().ok()?;
            let (sig, _) = make_sig_template(&req.id, ca_creds, false, false);
            req.signature = Some(sig);
            let raw = req.to_xml_document().ok()?;
            sign_xml_with_rng(&raw, ca_creds.private_key(), policy, rng).ok()
        }
        AuthnRequestAttackKind::XmlnsEmptyIssuer => {
            let open_pos = xml.find("<saml2:Issuer")?;
            let open_end = open_pos + xml[open_pos..].find('>')? + 1;
            let close_tag = "</saml2:Issuer>";
            let close_pos = open_end + xml[open_end..].find(close_tag)?;
            let issuer_text = &xml[open_end..close_pos];
            let mut raw = format!(
                "{}<Issuer xmlns=\"\">{issuer_text}</Issuer>{}",
                &xml[..open_pos],
                &xml[close_pos + close_tag.len()..]
            );
            if let Some(stripped) = strip_signature_occurrence(&raw, 0) {
                raw = stripped;
            }
            if let Some(creds) = resign_with {
                let id = extract_id_after(&raw, "<saml2p:AuthnRequest")?;
                let (sig, _) = make_sig_template(id, creds, false, false);
                let sig_xml = sig.to_xml().ok()?;
                let close_req = raw.rfind("</saml2p:AuthnRequest>")?;
                let mut with_sig = String::with_capacity(raw.len() + sig_xml.len());
                with_sig.push_str(&raw[..close_req]);
                with_sig.push_str(&sig_xml);
                with_sig.push_str(&raw[close_req..]);
                sign_xml_with_rng(&with_sig, creds.private_key(), policy, rng).ok()
            } else {
                Some(raw)
            }
        }
        AuthnRequestAttackKind::NbspPadIssuer => {
            let mut req: AuthnRequest = xml.parse().ok()?;
            let val = req.issuer.as_mut()?.value.as_mut()?;
            *val = format!("\u{00A0}{val}\u{00A0}");
            resign(&mut req, rng)
        }
        AuthnRequestAttackKind::NbspPadDestination => {
            let mut req: AuthnRequest = xml.parse().ok()?;
            let dest = req.destination.as_mut()?;
            *dest = format!("\u{00A0}{dest}\u{00A0}");
            resign(&mut req, rng)
        }
    }
}
