//! XML length checks, iterative scanning, NCName validation, bounded base64 decoding,
//! and root-signature certificate extraction.

use std::collections::HashMap;

use base64::{Engine as _, engine::general_purpose};

use samael_core::cert_encoding::XmlBase64Decoder;
use samael_core::ns::{
    DEFAULT_MAX_XML_DEPTH, MAX_CERT_DER_BYTES, SAML_ASSERTION_NS, XML_DSIG_NS, XML_NAMESPACE,
};
use samael_core::traits::{is_valid_ncname, is_xml_whitespace, is_xml_ws_byte};

use crate::error::CryptoError;
use crate::signing::DigestBytes;
use crate::x509::Certificate;

use super::dom::{Node, NodeId, XmlDoc, parse_xml_or_missing_signature};

const MAX_XML_BYTES_CAP: usize = i32::MAX as usize;
/// Hard ceiling on cumulative attributes (including `xmlns` declarations) across a document.
///
/// The effective limit per document is `(max_xml_nodes as usize).saturating_mul(8).min(MAX_TOTAL_XML_ATTRS)`.
pub(crate) const MAX_TOTAL_XML_ATTRS: usize = 65_536;

/// Checks that `xml.len()` does not exceed `max_xml_bytes` (clamped to `i32::MAX`).
#[inline]
pub(crate) fn check_xml_len(xml: &str, max_xml_bytes: usize) -> Result<(), CryptoError> {
    let limit = max_xml_bytes.min(MAX_XML_BYTES_CAP);
    if xml.len() > limit {
        return Err(CryptoError::InputTooLarge {
            actual: xml.len(),
            max: limit,
        });
    }
    Ok(())
}

/// Summary collected by a single iterative pass over a parsed XML document.
pub(crate) struct DocumentScan<'a> {
    pub(crate) root_id: NodeId,
    /// Tracks all `ID` and `xml:id` attribute values for uniqueness; stores `Some(NodeId)` for
    /// unprefixed `ID` attributes and `None` for `xml:id`.
    pub(crate) id_to_node: HashMap<&'a str, Option<NodeId>>,
    /// All `{XML_DSIG_NS}Signature` elements in document order.
    pub(crate) signature_nodes: Vec<NodeId>,
    /// `true` if a direct child of the document root element is `{SAML_ASSERTION_NS}EncryptedAssertion`.
    pub(crate) root_has_encrypted_assertion: bool,
    /// `true` if an element with depth `> DEFAULT_MAX_XML_DEPTH` was encountered in document
    /// order before any direct-child `{SAML_ASSERTION_NS}EncryptedAssertion`.
    pub(crate) depth_exceeded_before_encrypted: bool,
}

/// Iteratively scans `doc`, enforcing `max_depth`, rejecting nested `<ds:Signature>` elements
/// at any depth, validating `ID` and `xml:id` values against XML 1.0 5th ed. `NCName`, and
/// rejecting duplicate or cross-colliding `ID` / `xml:id` values.
///
/// Per SAML Core §5.4.2, only unprefixed `ID` attributes map to `Some(NodeId)` in `id_to_node`.
pub(crate) fn scan_document<'a>(
    doc: &'a XmlDoc<'a>,
    max_depth: usize,
) -> Result<DocumentScan<'a>, CryptoError> {
    let root = doc.root_element();
    let root_id = root.id();

    let mut id_to_node: HashMap<&str, Option<NodeId>> = HashMap::new();
    let mut signature_nodes: Vec<NodeId> = Vec::new();
    let mut root_has_encrypted_assertion = false;
    let mut depth_exceeded_before_encrypted = false;

    let mut stack: Vec<(Node<'_>, usize, bool)> = Vec::with_capacity(32);
    stack.push((root, 1, false));

    while let Some((node, depth, inside_sig)) = stack.pop() {
        if depth > max_depth {
            return Err(CryptoError::XmlDepthExceeded { max: max_depth });
        }
        if depth > DEFAULT_MAX_XML_DEPTH && !root_has_encrypted_assertion {
            depth_exceeded_before_encrypted = true;
        }

        for attr in node.attributes() {
            let name = attr.name();
            let is_xml_id = name == "id" && attr.namespace() == Some(XML_NAMESPACE);
            let is_unprefixed_id = name == "ID" && attr.namespace().is_none();
            if !is_xml_id && !is_unprefixed_id {
                continue;
            }
            let val = attr.value();
            if !is_valid_ncname(val) {
                return Err(CryptoError::InvalidIdAttribute { id: val.to_owned() });
            }
            if id_to_node
                .insert(val, is_unprefixed_id.then_some(node.id()))
                .is_some()
            {
                return Err(CryptoError::DuplicateIdAttribute { id: val.to_owned() });
            }
        }

        let child_inside_sig = if is_element_qname(node, XML_DSIG_NS, "Signature") {
            if inside_sig {
                return Err(CryptoError::InvalidSignature);
            }
            signature_nodes.push(node.id());
            true
        } else {
            if depth == 2 && is_element_qname(node, SAML_ASSERTION_NS, "EncryptedAssertion") {
                root_has_encrypted_assertion = true;
            }
            inside_sig
        };

        // Push child elements in reverse so `signature_nodes` stays in document order.
        let next_depth = depth.saturating_add(1);
        let base = stack.len();
        for c in node.children() {
            if c.is_element() {
                stack.push((c, next_depth, child_inside_sig));
            }
        }
        stack[base..].reverse();
    }

    Ok(DocumentScan {
        root_id,
        id_to_node,
        signature_nodes,
        root_has_encrypted_assertion,
        depth_exceeded_before_encrypted,
    })
}

/// Returns `true` if `node` is an element whose resolved namespace and local name match.
#[inline]
pub(crate) fn is_element_qname(node: Node<'_>, ns: &str, local: &str) -> bool {
    node.is_element() && node.local_name() == local && node.namespace() == Some(ns)
}

/// Returns the value of the unprefixed attribute named `name` on `node`, if present.
///
/// Never matches namespace-prefixed attributes such as `evil:URI`.
#[inline]
pub(crate) fn unprefixed_attr<'a>(node: Node<'a>, name: &str) -> Option<&'a str> {
    node.attributes()
        .find(|a| a.name() == name && a.namespace().is_none())
        .map(|a| a.value())
}

/// Rejects any non-whitespace direct text child of `node` with `CryptoError::InvalidSignature`.
pub(crate) fn check_no_non_ws_text(node: Node<'_>) -> Result<(), CryptoError> {
    for child in node.children() {
        if child.is_text() && !is_xml_whitespace(child.text().unwrap_or("").as_bytes()) {
            return Err(CryptoError::InvalidSignature);
        }
    }
    Ok(())
}

/// Rejects any direct child element of `node` with `CryptoError::InvalidSignature`.
pub(crate) fn check_no_child_elements(node: Node<'_>) -> Result<(), CryptoError> {
    if node.children().any(|c| c.is_element()) {
        return Err(CryptoError::InvalidSignature);
    }
    Ok(())
}

/// Decodes a `<ds:DigestValue>` node's base64 text directly into a stack-allocated
/// [`DigestBytes`] of exact length `expected_len` (`<= 64`), skipping comments/PIs, stripping
/// XML whitespace, and rejecting child elements or inputs exceeding `max_raw_bytes`.
pub(crate) fn decode_node_digest(
    node: Node<'_>,
    max_raw_bytes: usize,
    expected_len: usize,
) -> Result<DigestBytes, ()> {
    if expected_len > 64 {
        return Err(());
    }
    let max_encoded = expected_len.div_ceil(3) * 4;
    let mut encoded = [0u8; 88];
    let mut encoded_len = 0usize;
    let mut raw_seen = 0usize;

    for child in node.children() {
        if child.is_element() {
            return Err(());
        }
        if !child.is_text() {
            continue;
        }
        let text = child.text().unwrap_or("");
        raw_seen = raw_seen.checked_add(text.len()).ok_or(())?;
        if raw_seen > max_raw_bytes {
            return Err(());
        }
        for &b in text.as_bytes() {
            if !is_xml_ws_byte(b) {
                if encoded_len >= max_encoded {
                    return Err(());
                }
                encoded[encoded_len] = b;
                encoded_len += 1;
            }
        }
    }

    // `base64::Engine::decode_slice` requires `decoded_len_estimate(encoded_len)` bytes (up to 66).
    let mut decoded = [0u8; 66];
    let written = general_purpose::STANDARD
        .decode_slice(&encoded[..encoded_len], &mut decoded)
        .map_err(|_| ())?;
    if written != expected_len {
        return Err(());
    }
    DigestBytes::try_from_slice(&decoded[..written]).ok_or(())
}

/// Concatenates all text children of `node` (skipping comments and PIs, rejecting child
/// elements), strips XML whitespace, and decodes standard base64 within `max_raw_bytes`
/// and `max_decoded_bytes`.
pub(crate) fn decode_node_base64_bounded(
    node: Node<'_>,
    max_raw_bytes: usize,
    max_decoded_bytes: usize,
) -> Result<Vec<u8>, ()> {
    let max_encoded = max_decoded_bytes.div_ceil(3).saturating_mul(4);
    let mut raw_seen = 0usize;
    let mut encoded_len = 0usize;
    let mut single_text: Option<&str> = None;
    let mut multiple_texts = false;
    let mut has_ws = false;

    for child in node.children() {
        if child.is_element() {
            return Err(());
        }
        if !child.is_text() {
            continue;
        }
        let text = child.text().unwrap_or("");
        raw_seen = raw_seen.checked_add(text.len()).ok_or(())?;
        if raw_seen > max_raw_bytes {
            return Err(());
        }
        if single_text.is_none() && !multiple_texts {
            single_text = Some(text);
        } else {
            multiple_texts = true;
        }
        let non_ws = text.bytes().filter(|&b| !is_xml_ws_byte(b)).count();
        if non_ws != text.len() {
            has_ws = true;
        }
        encoded_len = encoded_len.checked_add(non_ws).ok_or(())?;
        if encoded_len > max_encoded {
            return Err(());
        }
    }

    let decoded = if let Some(text) = single_text
        && !multiple_texts
        && !has_ws
    {
        general_purpose::STANDARD.decode(text).map_err(|_| ())?
    } else if encoded_len == 0 {
        Vec::new()
    } else if !encoded_len.is_multiple_of(4) {
        return Err(());
    } else {
        let mut decoder = XmlBase64Decoder::new((encoded_len / 4) * 3, max_decoded_bytes);
        for child in node.children() {
            if !child.is_text() {
                continue;
            }
            decoder
                .push_bytes(child.text().unwrap_or("").as_bytes())
                .map_err(|_| ())?;
        }
        decoder.finish().map_err(|_| ())?
    };
    if decoded.len() > max_decoded_bytes {
        return Err(());
    }
    Ok(decoded)
}

/// Extracts all `{XML_DSIG_NS}X509Certificate` entries inside `{XML_DSIG_NS}KeyInfo` of the
/// root element's direct-child `{XML_DSIG_NS}Signature` (namespace-aware, rejecting DTDs).
///
/// Returns `Err(CryptoError::MissingSignature)` if the root element has no direct-child
/// `<ds:Signature>`, `Err(CryptoError::InvalidSignature)` if there is more than one root
/// `<ds:Signature>` or more than one `<ds:KeyInfo>`, `Err(CryptoError::TooManyCertificates)`
/// if the embedded certificate count exceeds `max_certs`, or `Ok(Vec::new())` if `<ds:KeyInfo>`
/// is absent or carries no `<ds:X509Certificate>` elements.
pub fn extract_root_signature_certs(
    xml: &str,
    max_xml_bytes: usize,
    max_xml_nodes: u32,
    max_certs: usize,
) -> Result<Vec<Certificate>, CryptoError> {
    let doc = parse_xml_or_missing_signature(
        xml,
        max_xml_bytes,
        max_xml_nodes,
        DEFAULT_MAX_XML_DEPTH,
        false,
        false,
    )?;
    extract_root_signature_certs_from_doc(&doc, max_certs)
}

pub(crate) fn extract_root_signature_certs_from_doc(
    doc: &XmlDoc<'_>,
    max_certs: usize,
) -> Result<Vec<Certificate>, CryptoError> {
    let root = doc.root_element();

    let mut sigs = root
        .children()
        .filter(|&c| is_element_qname(c, XML_DSIG_NS, "Signature"));
    let sig = match (sigs.next(), sigs.next()) {
        (Some(node), None) => node,
        (None, _) => return Err(CryptoError::MissingSignature),
        (Some(_), Some(_)) => return Err(CryptoError::InvalidSignature),
    };

    let mut key_infos = sig
        .children()
        .filter(|&c| is_element_qname(c, XML_DSIG_NS, "KeyInfo"));
    let Some(key_info) = (match (key_infos.next(), key_infos.next()) {
        (Some(node), None) => Some(node),
        (None, _) => None,
        (Some(_), Some(_)) => return Err(CryptoError::InvalidSignature),
    }) else {
        return Ok(Vec::new());
    };

    let mut cert_nodes = Vec::new();
    let mut total_found = 0usize;

    for x509_data in key_info
        .children()
        .filter(|&c| is_element_qname(c, XML_DSIG_NS, "X509Data"))
    {
        for cert_node in x509_data
            .children()
            .filter(|&c| is_element_qname(c, XML_DSIG_NS, "X509Certificate"))
        {
            total_found += 1;
            if cert_nodes.len() < max_certs {
                cert_nodes.push(cert_node);
            }
        }
    }

    if total_found > max_certs {
        return Err(CryptoError::TooManyCertificates {
            actual: total_found,
            max: max_certs,
        });
    }

    let max_raw_b64 = MAX_CERT_DER_BYTES * 2;
    let mut certs = Vec::with_capacity(cert_nodes.len());
    for cert_node in cert_nodes {
        let der = decode_node_base64_bounded(cert_node, max_raw_b64, MAX_CERT_DER_BYTES).map_err(
            |()| CryptoError::InvalidCertificate {
                reason: "invalid base64 in embedded X509Certificate",
            },
        )?;
        certs.push(Certificate::from_der(der)?);
    }

    Ok(certs)
}
