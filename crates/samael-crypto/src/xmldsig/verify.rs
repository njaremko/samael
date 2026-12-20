//! Strict XMLDSig grammar validation, digest-first verification, lazy key resolution, and
//! structural extraction of the verified SAML element.

use std::borrow::Cow;
use std::collections::HashSet;

use samael_core::algorithms::{C14nAlgorithm, DigestAlgorithm, SignatureAlgorithm};
use samael_core::ns::{
    SAML_ASSERTION_NS, SAML_METADATA_NS, SAML_PROTOCOL_NS, TRANSFORM_ENVELOPED, XML_DSIG_NS,
    XML_EXC_C14N_NS,
};

use crate::error::CryptoError;
use crate::keys::PublicKey;
use crate::signing::{self, DigestBytes, Hasher};
use crate::x509::Certificate;
use crate::{SignaturePolicy, VerifiedXml};

use super::c14n::{
    BoundedDigestSink, BoundedTeeSink, C14nBudget, C14nMode, C14nOptions, C14nWorkspace,
    PrefixList, canonicalize,
};
use super::dom::{Node, NodeId, XmlDoc, parse_xml_or_missing_signature};
use super::parse::{
    DocumentScan, check_no_child_elements, check_no_non_ws_text, check_xml_len,
    decode_node_base64_bounded, decode_node_digest, extract_root_signature_certs_from_doc,
    is_element_qname, scan_document, unprefixed_attr,
};

/// Maximum raw text length accepted for `<ds:DigestValue>` before base64 decoding (1 KiB).
const MAX_DIGEST_B64_BYTES: usize = 1024;
/// Maximum raw text length accepted for `<ds:SignatureValue>` before base64 decoding (16 KiB).
const MAX_SIGNATURE_B64_BYTES: usize = 16 * 1024;
/// Maximum decoded signature byte length (covers `rsa` 0.10's 8192-bit / 1024-byte RSA maximum
/// with decoding headroom).
const MAX_SIGNATURE_BYTES: usize = 2048;

/// Outcome returned by [`verify_and_extract_signed_or_unsigned_encrypted`].
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyResponseOutcome {
    /// At least one XML signature was present and verified.
    Verified(VerifiedXml),
    /// The document is an unsigned `samlp:Response` containing a direct-child
    /// `saml:EncryptedAssertion` without exceeding `DEFAULT_MAX_XML_DEPTH`.
    UnsignedEncryptedResponse,
}

/// Deduplicates signature target [`NodeId`]s inline without hashing for `<= 16` entries.
enum SeenTargets {
    Inline {
        ids: [Option<NodeId>; 16],
        len: usize,
    },
    Large(HashSet<NodeId>),
}

impl SeenTargets {
    fn with_capacity(count: usize) -> Self {
        if count <= 16 {
            Self::Inline {
                ids: [None; 16],
                len: 0,
            }
        } else {
            Self::Large(HashSet::with_capacity(count))
        }
    }

    fn insert(&mut self, id: NodeId) -> bool {
        match self {
            Self::Inline { ids, len } => {
                if ids[..*len].contains(&Some(id)) {
                    return false;
                }
                if *len < ids.len() {
                    ids[*len] = Some(id);
                    *len += 1;
                } else {
                    let mut set = HashSet::with_capacity(ids.len() + 1);
                    set.extend(ids.iter().copied().flatten());
                    set.insert(id);
                    *self = Self::Large(set);
                }
                true
            }
            Self::Large(set) => set.insert(id),
        }
    }
}

/// Validated metadata for a single enveloped `<ds:Signature>` element.
pub(crate) struct ParsedSignature<'a> {
    pub(crate) sig: Node<'a>,
    pub(crate) signed_info: Node<'a>,
    pub(crate) digest_value: Node<'a>,
    pub(crate) signature_value: Node<'a>,
    pub(crate) si_c14n: C14nAlgorithm,
    pub(crate) si_inclusive_prefixes: PrefixList<'a>,
    pub(crate) sig_alg: SignatureAlgorithm,
    pub(crate) ref_c14n_mode: C14nMode,
    pub(crate) ref_inclusive_prefixes: PrefixList<'a>,
    pub(crate) digest_alg: DigestAlgorithm,
    pub(crate) target: Node<'a>,
    pub(crate) is_empty_uri: bool,
}

impl ParsedSignature<'_> {
    pub(crate) fn ref_c14n_options(&self, max_depth: usize) -> C14nOptions<'_> {
        // Per XMLDSig §4.3.3.2, same-document references strip comments before transforms.
        C14nOptions {
            mode: self.ref_c14n_mode,
            with_comments: false,
            inclusive_prefixes: &self.ref_inclusive_prefixes,
            excluded: Some(self.sig.id()),
            include_doc_root_misc: self.is_empty_uri,
            max_depth,
            inject_text: None,
        }
    }

    pub(crate) fn signed_info_c14n_options<'b>(
        &'b self,
        max_depth: usize,
        inject_digest: Option<&'b str>,
    ) -> C14nOptions<'b> {
        C14nOptions {
            mode: C14nMode::from(self.si_c14n),
            with_comments: self.si_c14n.with_comments(),
            inclusive_prefixes: &self.si_inclusive_prefixes,
            excluded: None,
            include_doc_root_misc: false,
            max_depth,
            inject_text: inject_digest.map(|text| (self.digest_value.id(), text)),
        }
    }
}

struct VerifiedSignatureCandidate<'a> {
    meta: ParsedSignature<'a>,
    expected_digest: DigestBytes,
    sig_bytes: Vec<u8>,
}

/// Validates every `<ds:Signature>` in `scan` against `policy` (count,
/// grammar, and unique targets), invoking `on_sig` before recording each target so callers can
/// enforce template checks ahead of duplicate-target errors.
pub(crate) fn for_each_signature<'a>(
    doc: &'a XmlDoc<'a>,
    scan: &DocumentScan<'_>,
    policy: &SignaturePolicy,
    mut on_sig: impl FnMut(ParsedSignature<'a>) -> Result<(), CryptoError>,
) -> Result<(), CryptoError> {
    if scan.signature_nodes.is_empty() {
        return Err(CryptoError::MissingSignature);
    }
    if scan.signature_nodes.len() > policy.max_signatures {
        return Err(CryptoError::TooManySignatures {
            actual: scan.signature_nodes.len(),
            max: policy.max_signatures,
        });
    }

    let mut seen_targets = SeenTargets::with_capacity(scan.signature_nodes.len());
    for &sig_id in &scan.signature_nodes {
        let sig_node = doc.node(sig_id);
        let meta = parse_signature_structure(sig_node, scan, policy)?;
        let target_id = meta.target.id();
        on_sig(meta)?;
        if !seen_targets.insert(target_id) {
            return Err(CryptoError::InvalidSignature);
        }
    }
    Ok(())
}

fn expect_dsig_child<'a>(
    iter: &mut impl Iterator<Item = Node<'a>>,
    local: &str,
) -> Result<Node<'a>, CryptoError> {
    let node = iter.next().ok_or(CryptoError::InvalidSignature)?;
    if !is_element_qname(node, XML_DSIG_NS, local) {
        return Err(CryptoError::InvalidSignature);
    }
    Ok(node)
}

fn parse_c14n_method<'a>(
    node: Node<'a>,
    policy: &SignaturePolicy,
) -> Result<(C14nAlgorithm, PrefixList<'a>), CryptoError> {
    check_no_non_ws_text(node)?;
    let alg_uri = unprefixed_attr(node, "Algorithm").ok_or(CryptoError::InvalidSignature)?;
    let alg = C14nAlgorithm::from_uri(alg_uri)
        .filter(|&alg| policy.allows_c14n(alg))
        .ok_or_else(|| CryptoError::TransformNotAllowed {
            transform: alg_uri.to_owned(),
        })?;
    let prefixes = parse_inclusive_namespaces(node, alg.is_exclusive())?;
    Ok((alg, prefixes))
}

fn parse_inclusive_namespaces<'a>(
    parent: Node<'a>,
    allow_inclusive_ns: bool,
) -> Result<PrefixList<'a>, CryptoError> {
    let mut children = parent.children().filter(Node::is_element);
    let Some(child) = children.next() else {
        return Ok(PrefixList::empty());
    };
    if !allow_inclusive_ns || children.next().is_some() {
        return Err(CryptoError::InvalidSignature);
    }
    if !is_element_qname(child, XML_EXC_C14N_NS, "InclusiveNamespaces") {
        return Err(CryptoError::InvalidSignature);
    }
    check_no_child_elements(child)?;
    check_no_non_ws_text(child)?;
    let raw = unprefixed_attr(child, "PrefixList").ok_or(CryptoError::InvalidSignature)?;
    PrefixList::parse(raw)
}

/// Strictly validates an enveloped `<ds:Signature>` element against SAML Core §5.4 and `policy`.
///
/// Validates transforms *before* checking `target_id == sig_parent.id()` so disallowed transforms
/// (such as XPath/XSLT) consistently report [`CryptoError::TransformNotAllowed`].
fn parse_signature_structure<'a>(
    sig_node: Node<'a>,
    scan: &DocumentScan<'_>,
    policy: &SignaturePolicy,
) -> Result<ParsedSignature<'a>, CryptoError> {
    let sig_parent = sig_node
        .parent()
        .filter(Node::is_element)
        .ok_or(CryptoError::InvalidSignature)?;

    check_no_non_ws_text(sig_node)?;
    let mut sig_children = sig_node.children().filter(Node::is_element);
    let signed_info = expect_dsig_child(&mut sig_children, "SignedInfo")?;
    let signature_value = expect_dsig_child(&mut sig_children, "SignatureValue")?;
    if let Some(third) = sig_children.next() {
        if !is_element_qname(third, XML_DSIG_NS, "KeyInfo") {
            return Err(CryptoError::InvalidSignature);
        }
        if sig_children.next().is_some() {
            return Err(CryptoError::InvalidSignature);
        }
    }

    check_no_non_ws_text(signed_info)?;
    let mut si_children = signed_info.children().filter(Node::is_element);
    let c14n_method = expect_dsig_child(&mut si_children, "CanonicalizationMethod")?;
    let sig_method = expect_dsig_child(&mut si_children, "SignatureMethod")?;

    let mut first_ref: Option<Node<'a>> = None;
    let mut ref_count = 0usize;
    for child in si_children {
        if !is_element_qname(child, XML_DSIG_NS, "Reference") {
            return Err(CryptoError::InvalidSignature);
        }
        first_ref.get_or_insert(child);
        ref_count += 1;
    }

    check_no_non_ws_text(sig_method)?;
    check_no_child_elements(sig_method)?;
    let sig_alg_uri =
        unprefixed_attr(sig_method, "Algorithm").ok_or(CryptoError::InvalidSignature)?;
    let sig_alg = SignatureAlgorithm::from_uri(sig_alg_uri)
        .filter(|&alg| policy.allows_signature(alg))
        .ok_or_else(|| CryptoError::SignatureAlgorithmNotAllowed {
            algorithm: sig_alg_uri.to_owned(),
        })?;

    let (si_c14n, si_inclusive_prefixes) = parse_c14n_method(c14n_method, policy)?;

    let reference = first_ref.ok_or(CryptoError::InvalidSignature)?;
    if ref_count > 1 {
        return Err(CryptoError::TooManyReferences {
            actual: ref_count,
            max: 1,
        });
    }
    if unprefixed_attr(reference, "Type").is_some() {
        return Err(CryptoError::InvalidSignature);
    }
    check_no_non_ws_text(reference)?;

    let mut ref_children = reference.children().filter(Node::is_element);
    let first_ref_child = ref_children.next().ok_or(CryptoError::InvalidSignature)?;
    let transforms = if is_element_qname(first_ref_child, XML_DSIG_NS, "Transforms") {
        first_ref_child
    } else if is_element_qname(first_ref_child, XML_DSIG_NS, "DigestMethod") {
        return Err(CryptoError::TransformNotAllowed {
            transform: "missing required enveloped-signature transform".to_owned(),
        });
    } else {
        return Err(CryptoError::InvalidSignature);
    };
    let digest_method = expect_dsig_child(&mut ref_children, "DigestMethod")?;
    let digest_value = expect_dsig_child(&mut ref_children, "DigestValue")?;
    if ref_children.next().is_some() {
        return Err(CryptoError::InvalidSignature);
    }

    let (ref_c14n_mode, ref_inclusive_prefixes) = parse_reference_transforms(transforms, policy)?;

    check_no_non_ws_text(digest_method)?;
    check_no_child_elements(digest_method)?;
    let digest_alg_uri =
        unprefixed_attr(digest_method, "Algorithm").ok_or(CryptoError::InvalidSignature)?;
    let digest_alg = DigestAlgorithm::from_uri(digest_alg_uri)
        .filter(|&alg| policy.allows_digest(alg))
        .ok_or_else(|| CryptoError::DigestAlgorithmNotAllowed {
            algorithm: digest_alg_uri.to_owned(),
        })?;

    let (target_id, is_empty_uri) = match unprefixed_attr(reference, "URI") {
        None => {
            return Err(CryptoError::InvalidReferenceUri {
                uri: "<missing>".to_owned(),
            });
        }
        Some("") => {
            // SAML Core §5.4.2 and Metadata §3.1.2 require a same-document ID reference.
            if matches!(
                sig_parent.namespace(),
                Some(SAML_PROTOCOL_NS | SAML_METADATA_NS)
            ) || is_element_qname(sig_parent, SAML_ASSERTION_NS, "Assertion")
            {
                return Err(CryptoError::InvalidReferenceUri { uri: String::new() });
            }
            (scan.root_id, true)
        }
        Some(raw) => {
            let id = raw
                .strip_prefix('#')
                .and_then(|frag| scan.id_to_node.get(frag).copied().flatten())
                .ok_or_else(|| CryptoError::InvalidReferenceUri {
                    uri: raw.to_owned(),
                })?;
            (id, false)
        }
    };

    if target_id != sig_parent.id() {
        return Err(CryptoError::InvalidSignature);
    }

    Ok(ParsedSignature {
        sig: sig_node,
        signed_info,
        digest_value,
        signature_value,
        si_c14n,
        si_inclusive_prefixes,
        sig_alg,
        ref_c14n_mode,
        ref_inclusive_prefixes,
        digest_alg,
        target: sig_parent,
        is_empty_uri,
    })
}

fn parse_reference_transforms<'a>(
    transforms: Node<'a>,
    policy: &SignaturePolicy,
) -> Result<(C14nMode, PrefixList<'a>), CryptoError> {
    check_no_non_ws_text(transforms)?;
    let mut iter = transforms.children().filter(Node::is_element);

    let Some(first) = iter.next() else {
        return Err(CryptoError::TransformNotAllowed {
            transform: "missing required enveloped-signature transform".to_owned(),
        });
    };
    if !is_element_qname(first, XML_DSIG_NS, "Transform") {
        return Err(CryptoError::InvalidSignature);
    }
    check_no_non_ws_text(first)?;
    let first_alg = unprefixed_attr(first, "Algorithm").ok_or(CryptoError::InvalidSignature)?;
    if first_alg != TRANSFORM_ENVELOPED {
        return Err(CryptoError::TransformNotAllowed {
            transform: first_alg.to_owned(),
        });
    }
    check_no_child_elements(first)?;

    let Some(second) = iter.next() else {
        // W3C XMLDSig §4.3.3.5: single `[enveloped-signature]` uses implicit Inclusive C14N 1.0
        // without comments to convert the node-set to octets.
        if !policy.allows_c14n(C14nAlgorithm::Inclusive) {
            return Err(CryptoError::TransformNotAllowed {
                transform: C14nAlgorithm::Inclusive.uri().to_owned(),
            });
        }
        return Ok((C14nMode::Inclusive, PrefixList::empty()));
    };
    if !is_element_qname(second, XML_DSIG_NS, "Transform") {
        return Err(CryptoError::InvalidSignature);
    }
    let (c14n, prefixes) = parse_c14n_method(second, policy)?;

    if let Some(third) = iter.next() {
        if !is_element_qname(third, XML_DSIG_NS, "Transform") {
            return Err(CryptoError::InvalidSignature);
        }
        let third_alg = unprefixed_attr(third, "Algorithm").ok_or(CryptoError::InvalidSignature)?;
        return Err(CryptoError::TransformNotAllowed {
            transform: third_alg.to_owned(),
        });
    }

    Ok((C14nMode::from(c14n), prefixes))
}

enum KeySource<'a> {
    Certs(&'a [Certificate]),
    Embedded(&'a [Certificate]),
    Keys(&'a [PublicKey]),
}

impl<'a> KeySource<'a> {
    fn len(&self) -> usize {
        match self {
            Self::Certs(c) | Self::Embedded(c) => c.len(),
            Self::Keys(k) => k.len(),
        }
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn get(&self, idx: usize) -> Result<&'a PublicKey, CryptoError> {
        match self {
            Self::Certs(certs) | Self::Embedded(certs) => certs[idx].public_key(),
            Self::Keys(keys) => Ok(&keys[idx]),
        }
    }
}

/// Parses `xml`, rejects DTDs and excessive size/depth/node/signature/reference/canonical-byte
/// counts, strictly validates and verifies **every** `<ds:Signature>` against `certs` (lazily
/// extracting each certificate's public key after digest verification), enforces SAML
/// enveloped-signature structural binding, and returns the canonicalized pre-digest XML.
///
/// XML 1.0, DTD, depth, node-count, attribute-count, and `ID`/`xml:id` errors precede
/// [`CryptoError::MissingSignature`] even on unsigned documents, while
/// [`CryptoError::EmptyCertificates`] precedes XML parsing (after the byte-length check).
pub fn verify_and_extract_signed(
    xml: &str,
    certs: &[Certificate],
    policy: &SignaturePolicy,
) -> Result<VerifiedXml, CryptoError> {
    verify_with_source(xml, &KeySource::Certs(certs), policy)
}

/// Like [`verify_and_extract_signed`], but returns
/// [`VerifyResponseOutcome::UnsignedEncryptedResponse`] when the document has no
/// `<ds:Signature>` elements and is a `samlp:Response` with a direct-child
/// `saml:EncryptedAssertion` (without exceeding `DEFAULT_MAX_XML_DEPTH`).
#[doc(hidden)]
pub fn verify_and_extract_signed_or_unsigned_encrypted(
    xml: &str,
    certs: &[Certificate],
    policy: &SignaturePolicy,
) -> Result<VerifyResponseOutcome, CryptoError> {
    let source = KeySource::Certs(certs);
    with_scanned_doc(xml, &source, policy, true, |doc, scan| {
        if scan.signature_nodes.is_empty()
            && is_element_qname(doc.root_element(), SAML_PROTOCOL_NS, "Response")
            && scan.root_has_encrypted_assertion
            && !scan.exceeds_default_depth
        {
            return Ok(VerifyResponseOutcome::UnsignedEncryptedResponse);
        }
        verify_scanned_doc(doc, scan, &source, policy).map(VerifyResponseOutcome::Verified)
    })
}

/// Like [`verify_and_extract_signed`], verifying directly against pre-parsed [`PublicKey`]s.
pub fn verify_and_extract_signed_with_keys(
    xml: &str,
    keys: &[PublicKey],
    policy: &SignaturePolicy,
) -> Result<VerifiedXml, CryptoError> {
    verify_with_source(xml, &KeySource::Keys(keys), policy)
}

/// Parses `xml` once, extracts up to `max_certs` embedded `{XML_DSIG_NS}X509Certificate` entries
/// from the root element's direct-child `<ds:Signature>`'s `<ds:KeyInfo>`, finds the certificate
/// that signed the root, and verifies every other signature with that same certificate.
/// Returns the verified XML (matched index zero) and the single **untrusted** certificate.
///
/// Returns [`CryptoError::MissingSignature`] if the root element has no direct-child
/// `<ds:Signature>`, [`CryptoError::TooManyCertificates`] if the embedded certificate count
/// exceeds `max_certs`, [`CryptoError::InvalidCertificate`] if an embedded certificate is
/// malformed, or [`CryptoError::EmptyCertificates`] if `<ds:KeyInfo>` contains no certificates.
///
/// XML 1.0, DTD, depth, node-count, attribute-count, and `ID`/`xml:id` errors precede
/// [`CryptoError::MissingSignature`] even on unsigned documents, while
/// [`CryptoError::EmptyCertificates`] follows [`CryptoError::MissingSignature`] and
/// [`CryptoError::TooManySignatures`].
pub fn verify_and_extract_self_signed(
    xml: &str,
    max_certs: usize,
    policy: &SignaturePolicy,
) -> Result<(VerifiedXml, Certificate), CryptoError> {
    let doc = parse_xml_or_missing_signature(
        xml,
        policy.max_xml_bytes,
        policy.max_xml_nodes,
        policy.max_xml_depth,
        false,
        true,
    )?;
    let scan = scan_document(&doc, policy.max_xml_depth)?;
    if scan.signature_nodes.len() > policy.max_signatures {
        return Err(CryptoError::TooManySignatures {
            actual: scan.signature_nodes.len(),
            max: policy.max_signatures,
        });
    }
    let mut certs = extract_root_signature_certs_from_doc(&doc, max_certs)?;
    if certs.is_empty() {
        return Err(CryptoError::EmptyCertificates);
    }
    let mut verified = verify_scanned_doc(&doc, scan, &KeySource::Embedded(&certs), policy)?;
    let cert = certs.swap_remove(verified.matched_cert_index());
    verified.matched_cert_index = 0;
    Ok((verified, cert))
}

fn verify_with_source(
    xml: &str,
    source: &KeySource<'_>,
    policy: &SignaturePolicy,
) -> Result<VerifiedXml, CryptoError> {
    with_scanned_doc(xml, source, policy, false, |doc, scan| {
        verify_scanned_doc(doc, scan, source, policy)
    })
}

fn with_scanned_doc<R>(
    xml: &str,
    source: &KeySource<'_>,
    policy: &SignaturePolicy,
    allow_encrypted: bool,
    f: impl for<'a> FnOnce(&'a XmlDoc<'a>, DocumentScan<'a>) -> Result<R, CryptoError>,
) -> Result<R, CryptoError> {
    check_xml_len(xml, policy.max_xml_bytes)?;
    if source.is_empty() {
        return Err(CryptoError::EmptyCertificates);
    }

    let doc = parse_xml_or_missing_signature(
        xml,
        policy.max_xml_bytes,
        policy.max_xml_nodes,
        policy.max_xml_depth,
        allow_encrypted,
        true,
    )?;
    let scan = scan_document(&doc, policy.max_xml_depth)?;
    f(&doc, scan)
}

fn verify_scanned_doc(
    doc: &XmlDoc<'_>,
    scan: DocumentScan<'_>,
    source: &KeySource<'_>,
    policy: &SignaturePolicy,
) -> Result<VerifiedXml, CryptoError> {
    let mut parsed_metas =
        Vec::with_capacity(scan.signature_nodes.len().min(policy.max_signatures));
    for_each_signature(doc, &scan, policy, |meta| {
        parsed_metas.push(meta);
        Ok(())
    })?;

    let mut candidates = Vec::with_capacity(parsed_metas.len());
    for meta in parsed_metas {
        let expected_len = meta.digest_alg.output_len();
        let expected_digest =
            decode_node_digest(meta.digest_value, MAX_DIGEST_B64_BYTES, expected_len)
                .map_err(|()| CryptoError::InvalidSignature)?;

        let sig_bytes = decode_node_base64_bounded(
            meta.signature_value,
            MAX_SIGNATURE_B64_BYTES,
            MAX_SIGNATURE_BYTES,
        )
        .map_err(|()| CryptoError::InvalidSignature)?;

        candidates.push(VerifiedSignatureCandidate {
            meta,
            expected_digest,
            sig_bytes,
        });
    }

    let root = doc.root_element();
    let (primary_idx, root_was_signed) = select_primary_signature(root, &candidates)?;

    let mut budget = C14nBudget::new(policy.max_canonical_bytes);
    let mut workspace = C14nWorkspace::new();
    let mut primary_xml: Option<String> = None;

    // Pass 1: verify every reference digest before canonicalizing any `SignedInfo`, extracting
    // any certificate's public key, or performing asymmetric signature verification.
    for (idx, candidate) in candidates.iter().enumerate() {
        let meta = &candidate.meta;
        let hasher = Hasher::new(meta.digest_alg)?;
        let ref_opts = meta.ref_c14n_options(policy.max_xml_depth);

        let computed = if idx == primary_idx {
            // `BoundedTeeSink::new` takes an initial capacity hint (not a hard cap; `budget`
            // enforces `policy.max_canonical_bytes`). Subtracting the excluded enveloped
            // `<ds:Signature>` avoids over-allocating its length when C14N omits it.
            let mut sink = BoundedTeeSink::new(
                hasher,
                meta.target
                    .range()
                    .len()
                    .saturating_sub(meta.sig.range().len()),
                &mut budget,
            );
            canonicalize(doc, meta.target, &ref_opts, &mut sink, &mut workspace)?;
            let (digest, xml) = sink.finalize();
            primary_xml = Some(xml);
            digest
        } else {
            let mut sink = BoundedDigestSink::new(hasher, &mut budget);
            canonicalize(doc, meta.target, &ref_opts, &mut sink, &mut workspace)?;
            sink.finalize()
        };

        if !signing::ct_eq(computed.as_slice(), candidate.expected_digest.as_slice()) {
            return Err(CryptoError::InvalidSignature);
        }
    }

    // Pass 2: authenticate the primary signer first, even when its signature comes last.
    let mut verify_candidate = |idx: usize, source: &KeySource<'_>| {
        let candidate = &candidates[idx];
        let meta = &candidate.meta;
        let si_opts = meta.signed_info_c14n_options(policy.max_xml_depth, None);
        let si_hasher = Hasher::new(meta.sig_alg.digest())?;
        let mut si_sink = BoundedDigestSink::new(si_hasher, &mut budget);
        canonicalize(
            doc,
            meta.signed_info,
            &si_opts,
            &mut si_sink,
            &mut workspace,
        )?;
        let si_digest = si_sink.finalize();

        let mut any_usable_key = false;
        let mut key_too_small_err: Option<CryptoError> = None;
        let mut last_key_err: Option<CryptoError> = None;

        for key_idx in 0..source.len() {
            let key = match source.get(key_idx) {
                Ok(k) => k,
                Err(err) => {
                    last_key_err = Some(err);
                    continue;
                }
            };
            if meta.sig_alg.is_rsa()
                && let Err(err) = policy.check_rsa_bits(key.rsa_bits())
            {
                key_too_small_err.get_or_insert(err);
                continue;
            }

            match signing::verify_prehash(
                key,
                meta.sig_alg,
                si_digest.as_slice(),
                &candidate.sig_bytes,
            ) {
                Ok(true) => return Ok(key_idx),
                Ok(false) => {
                    any_usable_key = true;
                }
                Err(CryptoError::KeyAlgorithmMismatch) => {}
                Err(err) => return Err(err),
            }
        }

        if !any_usable_key {
            return Err(key_too_small_err
                .or(last_key_err)
                .unwrap_or(CryptoError::InvalidSignature));
        }
        Err(CryptoError::InvalidSignature)
    };
    let primary_matched_cert_index = verify_candidate(primary_idx, source)?;
    let remaining = match source {
        KeySource::Embedded(certs) => {
            &KeySource::Certs(std::slice::from_ref(&certs[primary_matched_cert_index]))
        }
        _ => source,
    };
    for idx in 0..candidates.len() {
        if idx != primary_idx {
            verify_candidate(idx, remaining)?;
        }
    }

    let xml = primary_xml.expect("primary signature was canonicalized");
    let extracted = candidates[primary_idx].meta.target;
    let is_response = is_element_qname(root, SAML_PROTOCOL_NS, "Response");
    Ok(VerifiedXml {
        xml,
        root_was_signed,
        matched_cert_index: primary_matched_cert_index,
        root_local_name: intern_root_local_name(extracted.local_name()),
        root_namespace: extracted
            .namespace()
            .filter(|ns| !ns.is_empty())
            .map(intern_root_namespace),
        has_encrypted_assertion: is_response && scan.root_has_encrypted_assertion,
        has_signed_direct_assertion: is_response
            && candidates
                .iter()
                .any(|candidate| is_direct_assertion(root, candidate.meta.target)),
    })
}

fn intern_root_local_name(name: &str) -> Cow<'static, str> {
    match name {
        "Response" => Cow::Borrowed("Response"),
        "Assertion" => Cow::Borrowed("Assertion"),
        "AuthnRequest" => Cow::Borrowed("AuthnRequest"),
        "LogoutRequest" => Cow::Borrowed("LogoutRequest"),
        "LogoutResponse" => Cow::Borrowed("LogoutResponse"),
        "EntityDescriptor" => Cow::Borrowed("EntityDescriptor"),
        "EntitiesDescriptor" => Cow::Borrowed("EntitiesDescriptor"),
        other => Cow::Owned(other.to_owned()),
    }
}

fn intern_root_namespace(ns: &str) -> Cow<'static, str> {
    match ns {
        SAML_PROTOCOL_NS => Cow::Borrowed(SAML_PROTOCOL_NS),
        SAML_ASSERTION_NS => Cow::Borrowed(SAML_ASSERTION_NS),
        SAML_METADATA_NS => Cow::Borrowed(SAML_METADATA_NS),
        other => Cow::Owned(other.to_owned()),
    }
}

fn is_direct_assertion(root: Node<'_>, node: Node<'_>) -> bool {
    node.parent() == Some(root) && is_element_qname(node, SAML_ASSERTION_NS, "Assertion")
}

fn select_primary_signature(
    root: Node<'_>,
    candidates: &[VerifiedSignatureCandidate<'_>],
) -> Result<(usize, bool), CryptoError> {
    if let Some(idx) = candidates
        .iter()
        .position(|candidate| candidate.meta.target == root)
    {
        return Ok((idx, true));
    }

    if !is_element_qname(root, SAML_PROTOCOL_NS, "Response")
        || candidates.len() != 1
        || !is_direct_assertion(root, candidates[0].meta.target)
    {
        return Err(CryptoError::InvalidSignature);
    }
    Ok((0, false))
}
