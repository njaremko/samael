use super::{
    AllowedDigestAlgorithm, AllowedSignatureAlgorithm, CertificateDer, CryptoError, CryptoProvider,
    KeyTransportParams, SignaturePolicy, VerifiedXml, ZeroizingBytes, SAML_ASSERTION_NS,
    SAML_PROTOCOL_NS, XML_DSIG_NS,
};
use crate::schema::CipherValue;
use libxml::bindings::{xmlAttr, xmlChar, xmlElementType, xmlNode};
use libxml::parser::{Parser as XmlParser, ParserOptions, XmlParseError};
use openssl::pkey::{PKey, Private};
use std::collections::HashMap;
use std::ffi::{c_char, CStr, CString};
use std::marker::PhantomData;
use std::os::raw::c_int;
use thiserror::Error;

#[cfg(test)]
mod tests;
mod wrapper;
use wrapper::{
    resolve_verification_transforms, XmlSecKey, XmlSecKeyFormat, XmlSecSignatureContext,
};

const XML_NAMESPACE: &[u8] = b"http://www.w3.org/XML/1998/namespace";

const TRANSFORM_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const TRANSFORM_EXCL_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const TRANSFORM_EXCL_C14N_WITH_COMMENTS: &str =
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";

const ALLOWED_C14N_TRANSFORMS: &[&str] = &[TRANSFORM_EXCL_C14N, TRANSFORM_EXCL_C14N_WITH_COMMENTS];

const ALLOWED_REFERENCE_TRANSFORMS: &[&str] = &[
    TRANSFORM_ENVELOPED,
    TRANSFORM_EXCL_C14N,
    TRANSFORM_EXCL_C14N_WITH_COMMENTS,
];

const ALL_SIGNATURE_URIS: &[&str] = &[
    AllowedSignatureAlgorithm::RsaSha256.uri(),
    AllowedSignatureAlgorithm::EcdsaSha256.uri(),
    AllowedSignatureAlgorithm::RsaSha224.uri(),
    AllowedSignatureAlgorithm::RsaSha384.uri(),
    AllowedSignatureAlgorithm::RsaSha512.uri(),
    AllowedSignatureAlgorithm::EcdsaSha224.uri(),
    AllowedSignatureAlgorithm::EcdsaSha384.uri(),
    AllowedSignatureAlgorithm::EcdsaSha512.uri(),
    AllowedSignatureAlgorithm::DsaSha256.uri(),
    AllowedSignatureAlgorithm::RsaSha1.uri(),
];

const ALL_DIGEST_URIS: &[&str] = &[
    AllowedDigestAlgorithm::Sha256.uri(),
    AllowedDigestAlgorithm::Sha384.uri(),
    AllowedDigestAlgorithm::Sha512.uri(),
    AllowedDigestAlgorithm::Sha224.uri(),
    AllowedDigestAlgorithm::Sha1.uri(),
];

#[derive(Debug, Error)]
enum XmlSecProviderError {
    #[error("failed to register XML ID attribute value: {id}")]
    IdRegistration { id: String },
    #[error("XML input contains an interior NUL byte")]
    InteriorNul,
    #[error("XML input is not valid UTF-8")]
    InvalidUtf8,
    #[error("failed to serialize signed XML document")]
    Serialization,
}

impl From<wrapper::XmlSecError> for CryptoError {
    fn from(value: wrapper::XmlSecError) -> Self {
        CryptoError::CryptoProviderError(Box::new(value))
    }
}

impl From<XmlSecProviderError> for CryptoError {
    fn from(value: XmlSecProviderError) -> Self {
        CryptoError::CryptoProviderError(Box::new(value))
    }
}

impl From<XmlParseError> for CryptoError {
    fn from(value: XmlParseError) -> Self {
        CryptoError::CryptoProviderError(Box::new(value))
    }
}

pub struct XmlSec;

impl CryptoProvider for XmlSec {
    fn is_enabled() -> bool {
        true
    }

    fn verify_and_extract_signed(
        xml: &str,
        certs_der: &[CertificateDer],
        policy: &SignaturePolicy,
    ) -> Result<VerifiedXml, CryptoError> {
        if xml.len() > policy.max_xml_bytes {
            return Err(CryptoError::InputTooLarge {
                actual: xml.len(),
                max: policy.max_xml_bytes,
            });
        }
        if certs_der.is_empty() {
            return Err(CryptoError::EmptyCertificates);
        }

        wrapper::guarantee_xmlsec_init()?;
        let mut doc = parse_xml_strict(xml)?;

        let scan = scan_document(&mut doc)?;
        let root_ptr = scan.root_ptr as usize;

        if scan.signature_nodes.is_empty() {
            return Err(CryptoError::MissingSignature);
        }
        if scan.signature_nodes.len() > policy.max_signatures {
            return Err(CryptoError::TooManySignatures {
                actual: scan.signature_nodes.len(),
                max: policy.max_signatures,
            });
        }

        let sig_uris: Vec<&str> = policy
            .signature_algorithms
            .iter()
            .map(AllowedSignatureAlgorithm::uri)
            .collect();
        let digest_uris: Vec<&str> = policy
            .digest_algorithms
            .iter()
            .map(AllowedDigestAlgorithm::uri)
            .collect();

        let mut total_references = 0usize;
        let mut sig_parents = Vec::with_capacity(scan.signature_nodes.len());
        for &sig_node in &scan.signature_nodes {
            // SAFETY: `sig_node` came from `scan_document(&mut doc)` and `doc` stays alive.
            let (parent_ptr, ref_count) = unsafe {
                validate_signature_structure(
                    sig_node,
                    root_ptr,
                    &scan.id_to_ptr,
                    &sig_uris,
                    &digest_uris,
                    total_references,
                    policy.max_references,
                )?
            };
            total_references = ref_count;
            sig_parents.push(parent_ptr);
        }

        let resolved_transforms = resolve_verification_transforms(&sig_uris, &digest_uris)?;

        enum LazyKey {
            Unloaded,
            Loaded(XmlSecKey),
            Invalid,
        }
        let mut keys: Vec<LazyKey> = (0..certs_der.len()).map(|_| LazyKey::Unloaded).collect();
        let mut any_valid_key = false;
        let mut last_load_err: Option<wrapper::XmlSecError> = None;

        let mut verified_refs: Vec<(usize, usize, String)> = Vec::new();
        for (&sig_node, sig_parent_ptr) in scan.signature_nodes.iter().zip(sig_parents) {
            let mut matched = None;
            for (cert_idx, (cert, slot)) in certs_der.iter().zip(keys.iter_mut()).enumerate() {
                let key = match std::mem::replace(slot, LazyKey::Invalid) {
                    LazyKey::Unloaded => {
                        match XmlSecKey::from_memory(cert.der_data(), XmlSecKeyFormat::CertDer) {
                            Ok(key) => {
                                any_valid_key = true;
                                key
                            }
                            Err(err) => {
                                last_load_err = Some(err);
                                continue;
                            }
                        }
                    }
                    LazyKey::Loaded(key) => key,
                    LazyKey::Invalid => continue,
                };

                let mut sig_ctx = XmlSecSignatureContext::new()?;
                sig_ctx.configure_verification_with_resolved(&resolved_transforms)?;
                sig_ctx.insert_key(key);
                // SAFETY: `sig_node` came from `scan_document(&mut doc)` and `doc` is alive
                // and unmutated across verification.
                let verify_res = unsafe { sig_ctx.verify_node_ptr(sig_node) };
                let failed_on_ref = sig_ctx.failed_on_reference();
                // Reclaim the key before dropping `sig_ctx` so we never duplicate keys per try.
                if let Some(returned_key) = sig_ctx.take_key() {
                    *slot = LazyKey::Loaded(returned_key);
                }

                match verify_res {
                    Ok(true) => {
                        matched = Some((cert_idx, sig_ctx.get_verified_references()?));
                        break;
                    }
                    // Reference digest mismatches do not depend on the verification key.
                    Ok(false) if failed_on_ref => {
                        return Err(CryptoError::InvalidSignature);
                    }
                    Ok(false) | Err(_) => continue,
                }
            }

            let Some((matched_cert_index, refs)) = matched else {
                if !any_valid_key {
                    return Err(last_load_err
                        .map(CryptoError::from)
                        .unwrap_or(CryptoError::InvalidSignature));
                }
                return Err(CryptoError::InvalidSignature);
            };
            if refs.len() != 1 {
                return Err(CryptoError::InvalidSignature);
            }
            let verified_ref = refs.into_iter().next().expect("checked single reference");
            let target_ptr =
                resolve_reference_target(verified_ref.uri.as_deref(), root_ptr, &scan.id_to_ptr)?;
            if target_ptr != sig_parent_ptr {
                return Err(CryptoError::InvalidSignature);
            }
            verified_refs.push((target_ptr, matched_cert_index, verified_ref.predigest_xml));
        }

        select_verified_xml(&scan, root_ptr, verified_refs)
    }

    fn decrypt_assertion_key_info(
        cipher_value: &CipherValue,
        params: &KeyTransportParams<'_>,
        decryption_key: &PKey<Private>,
    ) -> Result<ZeroizingBytes, CryptoError> {
        super::xmlenc::decrypt_assertion_key_info(cipher_value, params, decryption_key)
    }

    fn decrypt_assertion_value_info(
        cipher_value: &CipherValue,
        method: &str,
        decryption_key: &[u8],
    ) -> Result<ZeroizingBytes, CryptoError> {
        super::xmlenc::decrypt_assertion_value_info(cipher_value, method, decryption_key)
    }

    fn sign_xml<Bytes: AsRef<[u8]>>(
        xml: Bytes,
        private_key_der: &[u8],
    ) -> Result<String, CryptoError> {
        let xml_str =
            std::str::from_utf8(xml.as_ref()).map_err(|_| XmlSecProviderError::InvalidUtf8)?;
        wrapper::guarantee_xmlsec_init()?;
        let mut document = parse_xml_strict(xml_str)?;
        // Validate NCName syntax, reject duplicate IDs / `xml:id` collisions / attribute entity
        // references, and register `ID` attributes strictly before signing.
        let _ = scan_document(&mut document)?;

        let key = XmlSecKey::from_memory(private_key_der, XmlSecKeyFormat::Der)?;
        let mut context = XmlSecSignatureContext::new()?;
        context.configure_signing(ALL_SIGNATURE_URIS, ALL_DIGEST_URIS)?;
        context.insert_key(key);

        context.sign_document(&mut document)?;

        serialize_document(&document)
    }
}

fn parse_xml_strict(xml: &str) -> Result<libxml::tree::Document, CryptoError> {
    if xml.as_bytes().contains(&0) {
        return Err(XmlSecProviderError::InteriorNul.into());
    }
    let options = ParserOptions {
        recover: false,
        // CRITICAL: In `libxml` 0.3.28, `XmlParserOption::Nodefdtd = 4` maps to
        // `XML_PARSE_DTDLOAD` (`1 << 2`) for XML, NOT `HTML_PARSE_NODEFDTD`. Setting
        // `no_def_dtd: true` would enable external DTD loading! Always keep it `false`.
        no_def_dtd: false,
        no_error: true,
        no_warning: true,
        no_net: true,
        ignore_enc: true,
        encoding: Some("UTF-8"),
        ..ParserOptions::default()
    };
    let doc = XmlParser::default().parse_string_with_options(xml, options)?;
    reject_dtd(&doc)?;
    Ok(doc)
}

fn serialize_document(doc: &libxml::tree::Document) -> Result<String, CryptoError> {
    let mut buf: *mut xmlChar = std::ptr::null_mut();
    let mut len: c_int = 0;
    // SAFETY: `doc.doc_ptr()` is a valid libxml2 document owned by `doc`, `buf` and `len`
    // are valid out-pointers, and `c"UTF-8"` is NUL-terminated.
    unsafe {
        libxml::bindings::xmlDocDumpMemoryEnc(doc.doc_ptr(), &mut buf, &mut len, c"UTF-8".as_ptr());
    }
    if buf.is_null() {
        return Err(XmlSecProviderError::Serialization.into());
    }

    struct XmlMemGuard(*mut xmlChar);
    impl Drop for XmlMemGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` was allocated by `xmlDocDumpMemoryEnc` via libxml2's allocator.
            unsafe {
                if let Some(free_fn) = libxml::bindings::xmlFree {
                    free_fn(self.0.cast());
                }
            }
        }
    }
    let _guard = XmlMemGuard(buf);

    let byte_len = usize::try_from(len).map_err(|_| XmlSecProviderError::Serialization)?;
    if byte_len == 0 {
        return Err(XmlSecProviderError::Serialization.into());
    }
    // SAFETY: `buf` is non-null and initialized for `byte_len` bytes until `_guard` drops.
    let bytes = unsafe { std::slice::from_raw_parts(buf, byte_len) };
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| XmlSecProviderError::Serialization.into())
}

struct DocumentScan<'doc> {
    _doc: PhantomData<&'doc libxml::tree::Document>,
    root_ptr: *mut xmlNode,
    id_to_ptr: HashMap<String, usize>,
    signature_nodes: Vec<*mut xmlNode>,
    root_has_encrypted_assertion: bool,
}

struct ChildElements {
    next: *mut xmlNode,
}

impl ChildElements {
    /// # Safety
    /// `parent` must be a valid, non-null `xmlNode` pointer whose document remains alive
    /// and unmutated while iterating.
    unsafe fn new(parent: *mut xmlNode) -> Self {
        Self {
            next: (*parent).children,
        }
    }
}

impl Iterator for ChildElements {
    type Item = *mut xmlNode;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.next.is_null() {
            let cur = self.next;
            // SAFETY: `cur` is a live sibling node within the document.
            unsafe {
                self.next = (*cur).next;
                if (*cur).type_ == libxml::bindings::xmlElementType_XML_ELEMENT_NODE {
                    return Some(cur);
                }
            }
        }
        None
    }
}

fn reject_dtd(doc: &libxml::tree::Document) -> Result<(), CryptoError> {
    // SAFETY: `doc.doc_ptr()` is a valid libxml2 document owned by `doc`.
    unsafe {
        let doc_ptr = doc.doc_ptr();
        if !(*doc_ptr).intSubset.is_null() || !(*doc_ptr).extSubset.is_null() {
            return Err(CryptoError::DtdNotAllowed);
        }
        let mut child = (*doc_ptr).children;
        while !child.is_null() {
            if is_dtd_or_entity_node_type((*child).type_) {
                return Err(CryptoError::DtdNotAllowed);
            }
            child = (*child).next;
        }
    }
    Ok(())
}

fn scan_document(doc: &mut libxml::tree::Document) -> Result<DocumentScan<'_>, CryptoError> {
    let doc_ptr = doc.doc_ptr();
    // SAFETY: `doc_ptr` is a valid libxml2 document owned by `doc`.
    let root_ptr = unsafe { libxml::bindings::xmlDocGetRootElement(doc_ptr) };
    if root_ptr.is_null() {
        return Err(CryptoError::XmlMissingRootElement);
    }

    let mut id_to_ptr = HashMap::new();
    let mut signature_nodes = Vec::new();
    let mut root_has_encrypted_assertion = false;
    let mut stack = vec![root_ptr];

    while let Some(node_ptr) = stack.pop() {
        // SAFETY: Every pointer pushed onto `stack` is a live node inside `doc`.
        unsafe {
            let node_type = (*node_ptr).type_;
            if is_dtd_or_entity_node_type(node_type) {
                return Err(CryptoError::DtdNotAllowed);
            }

            if node_type == libxml::bindings::xmlElementType_XML_ELEMENT_NODE {
                let mut id_attr: Option<*mut xmlAttr> = None;
                let mut xml_id_attr: Option<*mut xmlAttr> = None;

                let mut attr = (*node_ptr).properties;
                while !attr.is_null() {
                    let mut attr_child = (*attr).children;
                    while !attr_child.is_null() {
                        if is_dtd_or_entity_node_type((*attr_child).type_) {
                            return Err(CryptoError::DtdNotAllowed);
                        }
                        attr_child = (*attr_child).next;
                    }

                    if !(*attr).name.is_null() {
                        let attr_name = CStr::from_ptr((*attr).name.cast::<c_char>()).to_bytes();
                        let attr_ns = (*attr).ns;
                        if attr_ns.is_null() {
                            if attr_name == b"ID" {
                                id_attr = Some(attr);
                            }
                        } else if attr_name == b"id"
                            && !(*attr_ns).href.is_null()
                            && CStr::from_ptr((*attr_ns).href.cast::<c_char>()).to_bytes()
                                == XML_NAMESPACE
                        {
                            xml_id_attr = Some(attr);
                        }
                    }

                    attr = (*attr).next;
                }

                if let Some(xml_attr) = xml_id_attr {
                    let xml_id = read_attr_value(xml_attr)?;
                    if id_to_ptr.contains_key(&xml_id) {
                        return Err(CryptoError::DuplicateIdAttribute { id: xml_id });
                    }
                    if let Ok(xml_id_cstr) = CString::new(xml_id.as_str()) {
                        let existing = libxml::bindings::xmlGetID(
                            doc_ptr,
                            xml_id_cstr.as_bytes_with_nul().as_ptr(),
                        );
                        if !existing.is_null() && !std::ptr::eq(existing, xml_attr) {
                            return Err(CryptoError::DuplicateIdAttribute { id: xml_id });
                        }
                    }
                }

                if let Some(attr) = id_attr {
                    let id_value = read_attr_value(attr)?;
                    let id_cstr = CString::new(id_value.as_str()).map_err(|_| {
                        CryptoError::InvalidIdAttribute {
                            id: id_value.clone(),
                        }
                    })?;
                    let is_valid = libxml::bindings::xmlValidateNCName(
                        id_cstr.as_bytes_with_nul().as_ptr(),
                        0,
                    ) == 0;
                    if !is_valid {
                        return Err(CryptoError::InvalidIdAttribute { id: id_value });
                    }
                    if id_to_ptr.contains_key(&id_value) {
                        return Err(CryptoError::DuplicateIdAttribute { id: id_value });
                    }
                    // Detect collisions with `xml:id` attributes already registered by libxml2
                    // during parsing so callers receive `DuplicateIdAttribute`.
                    let existing =
                        libxml::bindings::xmlGetID(doc_ptr, id_cstr.as_bytes_with_nul().as_ptr());
                    if !existing.is_null() {
                        return Err(CryptoError::DuplicateIdAttribute { id: id_value });
                    }

                    let added = libxml::bindings::xmlAddID(
                        std::ptr::null_mut(),
                        doc_ptr,
                        id_cstr.as_bytes_with_nul().as_ptr(),
                        attr,
                    );
                    if added.is_null() {
                        return Err(XmlSecProviderError::IdRegistration { id: id_value }.into());
                    }
                    id_to_ptr.insert(id_value, node_ptr as usize);
                }

                if raw_is_element_with_qname(node_ptr, XML_DSIG_NS, "Signature") {
                    signature_nodes.push(node_ptr);
                } else if std::ptr::eq((*node_ptr).parent, root_ptr)
                    && raw_is_element_with_qname(node_ptr, SAML_ASSERTION_NS, "EncryptedAssertion")
                {
                    root_has_encrypted_assertion = true;
                }
            }

            // Push children in reverse so `signature_nodes` remain in document order.
            let mut child = (*node_ptr).last;
            while !child.is_null() {
                stack.push(child);
                child = (*child).prev;
            }
        }
    }

    Ok(DocumentScan {
        _doc: PhantomData,
        root_ptr,
        id_to_ptr,
        signature_nodes,
        root_has_encrypted_assertion,
    })
}

/// # Safety
/// `sig_node` must be a valid, non-null `xmlNode` pointer belonging to a live, unmutated doc.
unsafe fn validate_signature_structure(
    sig_node: *mut xmlNode,
    root_ptr: usize,
    id_to_ptr: &HashMap<String, usize>,
    allowed_sig_uris: &[&str],
    allowed_digest_uris: &[&str],
    existing_references: usize,
    max_references: usize,
) -> Result<(usize, usize), CryptoError> {
    let parent = (*sig_node).parent;
    if parent.is_null() || (*parent).type_ != libxml::bindings::xmlElementType_XML_ELEMENT_NODE {
        return Err(CryptoError::InvalidSignature);
    }
    let sig_parent_ptr = parent as usize;

    let signed_info = single_dsig_child_raw(sig_node, "SignedInfo")?;

    let sig_method = single_dsig_child_raw(signed_info, "SignatureMethod")?;
    let sig_alg = get_unnamespaced_attr_raw(sig_method, b"Algorithm")?
        .ok_or(CryptoError::InvalidSignature)?;
    if !allowed_sig_uris.contains(&sig_alg.as_str()) {
        return Err(CryptoError::SignatureAlgorithmNotAllowed { algorithm: sig_alg });
    }

    let c14n_method = single_dsig_child_raw(signed_info, "CanonicalizationMethod")?;
    let c14n_alg = get_unnamespaced_attr_raw(c14n_method, b"Algorithm")?
        .ok_or(CryptoError::InvalidSignature)?;
    if !ALLOWED_C14N_TRANSFORMS.contains(&c14n_alg.as_str()) {
        return Err(CryptoError::TransformNotAllowed {
            transform: c14n_alg,
        });
    }

    let references = dsig_children_raw(signed_info, "Reference");
    if references.is_empty() {
        return Err(CryptoError::InvalidSignature);
    }
    if references.len() > 1 {
        return Err(CryptoError::TooManyReferences {
            actual: references.len(),
            max: 1,
        });
    }

    let total_references = existing_references.saturating_add(1);
    if total_references > max_references {
        return Err(CryptoError::TooManyReferences {
            actual: total_references,
            max: max_references,
        });
    }

    let reference = references[0];
    validate_reference_transforms(reference)?;

    let digest_method = single_dsig_child_raw(reference, "DigestMethod")?;
    let digest_alg = get_unnamespaced_attr_raw(digest_method, b"Algorithm")?
        .ok_or(CryptoError::InvalidSignature)?;
    if !allowed_digest_uris.contains(&digest_alg.as_str()) {
        return Err(CryptoError::DigestAlgorithmNotAllowed {
            algorithm: digest_alg,
        });
    }

    let uri = get_unnamespaced_attr_raw(reference, b"URI")?;
    let target_ptr = resolve_reference_target(uri.as_deref(), root_ptr, id_to_ptr)?;
    if target_ptr != sig_parent_ptr {
        return Err(CryptoError::InvalidSignature);
    }

    Ok((sig_parent_ptr, total_references))
}

/// Enforces SAML Core §5.4.4 transform rules: at most 2 transforms, with `enveloped-signature`
/// required first and at most one optional exclusive C14N transform second.
///
/// # Safety
/// `reference` must be a valid, non-null `xmlNode` pointer belonging to a live, unmutated doc.
unsafe fn validate_reference_transforms(reference: *mut xmlNode) -> Result<(), CryptoError> {
    let transforms_elems = dsig_children_raw(reference, "Transforms");
    let transforms = match transforms_elems.as_slice() {
        [one] => *one,
        [] => {
            return Err(CryptoError::TransformNotAllowed {
                transform: "missing required enveloped-signature transform".to_string(),
            });
        }
        _ => return Err(CryptoError::InvalidSignature),
    };

    let mut transform_algs = Vec::with_capacity(2);
    for transform in ChildElements::new(transforms) {
        if !raw_is_element_with_qname(transform, XML_DSIG_NS, "Transform") {
            return Err(CryptoError::InvalidSignature);
        }
        let transform_alg = get_unnamespaced_attr_raw(transform, b"Algorithm")?
            .ok_or(CryptoError::InvalidSignature)?;
        if !ALLOWED_REFERENCE_TRANSFORMS.contains(&transform_alg.as_str()) {
            return Err(CryptoError::TransformNotAllowed {
                transform: transform_alg,
            });
        }
        if transform_algs.len() >= 2 {
            return Err(CryptoError::TransformNotAllowed {
                transform: transform_alg,
            });
        }
        transform_algs.push(transform_alg);
    }

    match transform_algs.as_slice() {
        [first] if first == TRANSFORM_ENVELOPED => Ok(()),
        [first, second]
            if first == TRANSFORM_ENVELOPED
                && ALLOWED_C14N_TRANSFORMS.contains(&second.as_str()) =>
        {
            Ok(())
        }
        [] => Err(CryptoError::TransformNotAllowed {
            transform: "missing required enveloped-signature transform".to_string(),
        }),
        [first, rest @ ..] => {
            let offending = if first == TRANSFORM_ENVELOPED {
                rest.first().cloned().unwrap_or_else(|| first.clone())
            } else {
                first.clone()
            };
            Err(CryptoError::TransformNotAllowed {
                transform: offending,
            })
        }
    }
}

fn select_verified_xml(
    scan: &DocumentScan<'_>,
    root_ptr: usize,
    verified_refs: Vec<(usize, usize, String)>,
) -> Result<VerifiedXml, CryptoError> {
    let root_ref_count = verified_refs
        .iter()
        .filter(|(target_ptr, _, _)| *target_ptr == root_ptr)
        .count();
    if root_ref_count > 1 {
        return Err(CryptoError::InvalidSignature);
    }
    if root_ref_count == 1 {
        let (_, matched_cert_index, xml) = verified_refs
            .into_iter()
            .find(|(target_ptr, _, _)| *target_ptr == root_ptr)
            .expect("counted exactly one root reference");
        // SAFETY: `scan.root_ptr` is a valid element node for the lifetime of `scan`.
        let (root_local_name, root_namespace, is_saml_response) = unsafe {
            (
                raw_node_local_name(scan.root_ptr)?,
                raw_node_namespace(scan.root_ptr)?,
                raw_is_element_with_qname(scan.root_ptr, SAML_PROTOCOL_NS, "Response"),
            )
        };
        return Ok(VerifiedXml {
            xml,
            root_was_signed: true,
            matched_cert_index,
            root_local_name,
            root_namespace,
            has_encrypted_assertion: is_saml_response && scan.root_has_encrypted_assertion,
        });
    }

    // SAFETY: `scan.root_ptr` is a valid element node for the lifetime of `scan`.
    let root_is_response =
        unsafe { raw_is_element_with_qname(scan.root_ptr, SAML_PROTOCOL_NS, "Response") };
    if !root_is_response || verified_refs.len() != 1 {
        return Err(CryptoError::InvalidSignature);
    }
    let (target_ptr, matched_cert_index, xml) = verified_refs
        .into_iter()
        .next()
        .expect("verified_refs length checked");
    // SAFETY: `scan.root_ptr` and its children remain alive for the lifetime of `scan`.
    let is_direct_assertion = unsafe {
        ChildElements::new(scan.root_ptr).any(|child| {
            child as usize == target_ptr
                && raw_is_element_with_qname(child, SAML_ASSERTION_NS, "Assertion")
        })
    };
    if !is_direct_assertion {
        return Err(CryptoError::InvalidSignature);
    }

    Ok(VerifiedXml {
        xml,
        root_was_signed: false,
        matched_cert_index,
        root_local_name: "Assertion".to_string(),
        root_namespace: Some(SAML_ASSERTION_NS.to_string()),
        has_encrypted_assertion: scan.root_has_encrypted_assertion,
    })
}

fn resolve_reference_target(
    uri: Option<&str>,
    root_ptr: usize,
    id_to_ptr: &HashMap<String, usize>,
) -> Result<usize, CryptoError> {
    match uri {
        None => Err(CryptoError::InvalidReferenceUri {
            uri: "<missing>".to_string(),
        }),
        Some("") => Ok(root_ptr),
        Some(raw_uri) => {
            if let Some(id) = raw_uri.strip_prefix('#') {
                id_to_ptr
                    .get(id)
                    .copied()
                    .ok_or_else(|| CryptoError::InvalidReferenceUri {
                        uri: raw_uri.to_string(),
                    })
            } else {
                Err(CryptoError::InvalidReferenceUri {
                    uri: raw_uri.to_string(),
                })
            }
        }
    }
}

unsafe fn dsig_children_raw(parent: *mut xmlNode, local_name: &str) -> Vec<*mut xmlNode> {
    ChildElements::new(parent)
        .filter(|&child| raw_is_element_with_qname(child, XML_DSIG_NS, local_name))
        .collect()
}

unsafe fn single_dsig_child_raw(
    parent: *mut xmlNode,
    local_name: &str,
) -> Result<*mut xmlNode, CryptoError> {
    let mut matches = ChildElements::new(parent)
        .filter(|&child| raw_is_element_with_qname(child, XML_DSIG_NS, local_name));
    match (matches.next(), matches.next()) {
        (Some(node), None) => Ok(node),
        _ => Err(CryptoError::InvalidSignature),
    }
}

unsafe fn raw_is_element_with_qname(node: *mut xmlNode, ns_href: &str, local_name: &str) -> bool {
    if (*node).type_ != libxml::bindings::xmlElementType_XML_ELEMENT_NODE {
        return false;
    }
    if (*node).name.is_null() || (*node).ns.is_null() || (*(*node).ns).href.is_null() {
        return false;
    }
    let name = CStr::from_ptr((*node).name.cast::<c_char>()).to_bytes();
    let href = CStr::from_ptr((*(*node).ns).href.cast::<c_char>()).to_bytes();
    name == local_name.as_bytes() && href == ns_href.as_bytes()
}

unsafe fn raw_node_local_name(node: *mut xmlNode) -> Result<String, CryptoError> {
    if (*node).name.is_null() {
        return Err(CryptoError::XmlMissingRootElement);
    }
    CStr::from_ptr((*node).name.cast::<c_char>())
        .to_str()
        .map(str::to_owned)
        .map_err(|_| CryptoError::InvalidSignature)
}

unsafe fn raw_node_namespace(node: *mut xmlNode) -> Result<Option<String>, CryptoError> {
    if (*node).ns.is_null() || (*(*node).ns).href.is_null() {
        return Ok(None);
    }
    CStr::from_ptr((*(*node).ns).href.cast::<c_char>())
        .to_str()
        .map(|s| Some(s.to_owned()))
        .map_err(|_| CryptoError::InvalidSignature)
}

fn is_dtd_or_entity_node_type(node_type: xmlElementType) -> bool {
    matches!(
        node_type,
        libxml::bindings::xmlElementType_XML_DTD_NODE
            | libxml::bindings::xmlElementType_XML_DOCUMENT_TYPE_NODE
            | libxml::bindings::xmlElementType_XML_ENTITY_REF_NODE
            | libxml::bindings::xmlElementType_XML_ENTITY_NODE
    )
}

unsafe fn get_unnamespaced_attr_raw(
    node_ptr: *mut xmlNode,
    name: &[u8],
) -> Result<Option<String>, CryptoError> {
    let mut attr = (*node_ptr).properties;
    while !attr.is_null() {
        if (*attr).ns.is_null()
            && !(*attr).name.is_null()
            && CStr::from_ptr((*attr).name.cast::<c_char>()).to_bytes() == name
        {
            return read_attr_value(attr).map(Some);
        }
        attr = (*attr).next;
    }
    Ok(None)
}

/// Reads the text children of a libxml2 `xmlAttr` without allocating or calling `xmlFree`.
///
/// # Safety
/// `attr_ptr` must be a valid, non-null pointer to an `xmlAttr` belonging to a live document.
unsafe fn read_attr_value(attr_ptr: *mut xmlAttr) -> Result<String, CryptoError> {
    let mut value = String::new();
    let mut child = (*attr_ptr).children;
    while !child.is_null() {
        let child_type = (*child).type_;
        if child_type == libxml::bindings::xmlElementType_XML_TEXT_NODE
            || child_type == libxml::bindings::xmlElementType_XML_CDATA_SECTION_NODE
        {
            if !(*child).content.is_null() {
                let text = CStr::from_ptr((*child).content.cast::<c_char>())
                    .to_str()
                    .map_err(|_| CryptoError::InvalidSignature)?;
                value.push_str(text);
            }
        } else if is_dtd_or_entity_node_type(child_type) {
            return Err(CryptoError::DtdNotAllowed);
        } else {
            return Err(CryptoError::InvalidSignature);
        }
        child = (*child).next;
    }
    Ok(value)
}
