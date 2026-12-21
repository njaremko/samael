//! Single-parse XMLDSig template signing with quote-aware dual-range splicing.

use samael_core::cert_encoding::encode_base64_compact;
use samael_core::traits::is_xml_whitespace;

use crate::SignaturePolicy;
use crate::error::CryptoError;
use crate::keys::PrivateKey;
use crate::rng::{EntropySource, SystemRng};
use crate::signing::{self, Hasher};

use super::c14n::{BoundedDigestSink, C14nBudget, C14nWorkspace, canonicalize};
use super::dom::{Node, parse_xml};
use super::parse::scan_document;
use super::verify::{ParsedSignature, for_each_signature};

/// Scans an XML start tag beginning at `bytes[0]` (`b'<'`), returning `(gt_index, self_closing)`.
fn scan_start_tag_end(bytes: &[u8]) -> Option<(usize, bool)> {
    if bytes.first() != Some(&b'<') {
        return None;
    }
    let mut quote: Option<u8> = None;
    for (i, &b) in bytes.iter().enumerate().skip(1) {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some((i, bytes[i - 1] == b'/')),
            None => {}
        }
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SlotState {
    Empty,
    Filled,
}

fn classify_slot(node: Node<'_>) -> Result<SlotState, CryptoError> {
    let mut saw_non_ws = false;
    let mut saw_comment_or_pi = false;
    for child in node.children() {
        if child.is_element() {
            return Err(CryptoError::InvalidSignatureTemplate(
                "signature value element must not contain child elements".to_owned(),
            ));
        }
        if child.is_comment() || child.is_pi() {
            saw_comment_or_pi = true;
        } else if child.is_text() && !is_xml_whitespace(child.text().unwrap_or("").as_bytes()) {
            saw_non_ws = true;
        }
    }
    if !saw_non_ws && saw_comment_or_pi {
        return Err(CryptoError::InvalidSignatureTemplate(
            "empty signature template slot must not contain comments or processing instructions"
                .to_owned(),
        ));
    }
    Ok(if saw_non_ws {
        SlotState::Filled
    } else {
        SlotState::Empty
    })
}

enum SlotReplacement<'a> {
    SelfClosing {
        open_prefix: &'a str,
        qname: &'a str,
    },
    OpenClose {
        open_tag: &'a str,
        close_tag: &'a str,
    },
}

impl<'a> SlotReplacement<'a> {
    fn from_node(input: &'a str, node: Node<'a>) -> Result<Self, CryptoError> {
        let raw = &input[node.range()];
        let (open_end, self_closing) = scan_start_tag_end(raw.as_bytes()).ok_or_else(|| {
            CryptoError::InvalidSignatureTemplate(
                "unterminated start tag in signature slot".to_owned(),
            )
        })?;
        if self_closing {
            let open_prefix = raw[..open_end - 1].trim_end_matches([' ', '\t', '\r', '\n']);
            let qname = node.qname();
            Ok(Self::SelfClosing { open_prefix, qname })
        } else {
            let close_start = raw
                .rfind('<')
                .filter(|&idx| idx > open_end)
                .ok_or_else(|| {
                    CryptoError::InvalidSignatureTemplate(
                        "unterminated end tag in signature slot".to_owned(),
                    )
                })?;
            Ok(Self::OpenClose {
                open_tag: &raw[..=open_end],
                close_tag: &raw[close_start..],
            })
        }
    }

    fn encoded_len(&self, b64_len: usize) -> usize {
        match self {
            Self::SelfClosing { open_prefix, qname } => {
                open_prefix.len() + 1 + b64_len + 2 + qname.len() + 1
            }
            Self::OpenClose {
                open_tag,
                close_tag,
            } => open_tag.len() + b64_len + close_tag.len(),
        }
    }

    fn write_into(&self, out: &mut String, b64: &str) {
        match self {
            Self::SelfClosing { open_prefix, qname } => {
                out.push_str(open_prefix);
                out.push('>');
                out.push_str(b64);
                out.push_str("</");
                out.push_str(qname);
                out.push('>');
            }
            Self::OpenClose {
                open_tag,
                close_tag,
            } => {
                out.push_str(open_tag);
                out.push_str(b64);
                out.push_str(close_tag);
            }
        }
    }
}

/// Signs only the deepest empty enveloped `<ds:Signature>` template (first in document order
/// on ties) in a single parse. Preserves surrounding formatting, stripping at most one leading
/// UTF-8 BOM (`\u{FEFF}`).
///
/// Every `<ds:Signature>` in `xml` is structurally checked against `policy` (allowed algorithms,
/// transforms, unique target elements, and resource limits). Existing signatures are preserved
/// without cryptographic verification. The signing key is checked against `min_rsa_bits`.
///
/// In an empty template, `<ds:DigestValue>` and `<ds:SignatureValue>` must contain only
/// whitespace, with no child elements, comments, or PIs. Half-filled signatures and signing
/// inside an already signed target are rejected.
pub fn sign_xml(
    xml: &str,
    private_key: &PrivateKey,
    policy: &SignaturePolicy,
) -> Result<String, CryptoError> {
    sign_xml_inner(xml, private_key, policy, &mut SystemRng)
}

/// Like [`sign_xml`], supplying `rng` for RSA signature blinding.
///
/// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
pub fn sign_xml_with_rng<R: EntropySource + ?Sized>(
    xml: &str,
    private_key: &PrivateKey,
    policy: &SignaturePolicy,
    mut rng: &mut R,
) -> Result<String, CryptoError> {
    sign_xml_inner(xml, private_key, policy, &mut rng)
}

fn sign_xml_inner(
    xml: &str,
    private_key: &PrivateKey,
    policy: &SignaturePolicy,
    rng: &mut dyn EntropySource,
) -> Result<String, CryptoError> {
    let doc = parse_xml(
        xml,
        policy.max_xml_bytes,
        policy.max_xml_nodes,
        policy.max_xml_depth,
    )?;
    let scan = scan_document(&doc, policy.max_xml_depth)?;

    let mut selected: Option<ParsedSignature<'_>> = None;
    let mut selected_depth = 0;
    let mut signed_ranges = Vec::new();
    for_each_signature(&doc, &scan, policy, |meta| {
        let is_empty = match (
            classify_slot(meta.digest_value)?,
            classify_slot(meta.signature_value)?,
        ) {
            (SlotState::Empty, SlotState::Empty) => true,
            (SlotState::Filled, SlotState::Filled) => false,
            (SlotState::Empty, SlotState::Filled) | (SlotState::Filled, SlotState::Empty) => {
                return Err(CryptoError::InvalidSignatureTemplate(
                    "signature has only one of DigestValue or SignatureValue populated".to_owned(),
                ));
            }
        };
        if is_empty {
            let depth = std::iter::successors(Some(meta.target), |node| node.parent())
                .take_while(Node::is_element)
                .count();
            if depth > selected_depth {
                selected_depth = depth;
                selected = Some(meta);
            }
        } else {
            signed_ranges.push(meta.target.range());
        }
        Ok(())
    })?;

    let meta = selected.ok_or_else(|| {
        CryptoError::InvalidSignatureTemplate("no empty signature template found".to_owned())
    })?;

    // The enclosing signature may occur after the template in document order.
    let start = meta.target.range().start;
    if signed_ranges.iter().any(|range| range.contains(&start)) {
        return Err(CryptoError::InvalidSignatureTemplate(
            "template is inside an already signed target".to_owned(),
        ));
    }

    signing::check_key_algorithm_matches(private_key.key_algorithm(), meta.sig_alg)?;
    policy.check_rsa_bits(private_key.rsa_bits())?;

    let mut budget = C14nBudget::new(policy.max_canonical_bytes);
    let mut workspace = C14nWorkspace::new();

    let hasher = Hasher::new(meta.digest_alg)?;
    let ref_opts = meta.ref_c14n_options(policy.max_xml_depth);
    let mut digest_sink = BoundedDigestSink::new(hasher, &mut budget);
    canonicalize(
        &doc,
        meta.target,
        &ref_opts,
        &mut digest_sink,
        &mut workspace,
    )?;
    let digest = digest_sink.finalize();
    let dv_b64 = encode_base64_compact(digest.as_slice());

    let si_opts = meta.signed_info_c14n_options(policy.max_xml_depth, Some(&dv_b64));
    let si_hasher = Hasher::new(meta.sig_alg.digest())?;
    let mut si_sink = BoundedDigestSink::new(si_hasher, &mut budget);
    canonicalize(
        &doc,
        meta.signed_info,
        &si_opts,
        &mut si_sink,
        &mut workspace,
    )?;
    let si_digest = si_sink.finalize();

    let sig_bytes = signing::sign_prehash(private_key, meta.sig_alg, si_digest.as_slice(), rng)?;
    let sv_b64 = encode_base64_compact(&sig_bytes);

    // Splice directly into the unmodified, single-BOM-stripped input so bare `\r` bytes and XML
    // declaration whitespace remain verbatim.
    let input = doc.input_text();
    let dv_range = meta.digest_value.range();
    let sv_range = meta.signature_value.range();
    if dv_range.end > sv_range.start {
        return Err(CryptoError::InvalidSignatureTemplate(
            "DigestValue does not precede SignatureValue".to_owned(),
        ));
    }

    let dv_repl = SlotReplacement::from_node(input, meta.digest_value)?;
    let sv_repl = SlotReplacement::from_node(input, meta.signature_value)?;

    let out_len = dv_range.start
        + dv_repl.encoded_len(dv_b64.len())
        + (sv_range.start - dv_range.end)
        + sv_repl.encoded_len(sv_b64.len())
        + (input.len() - sv_range.end);
    let mut out = String::with_capacity(out_len);
    out.push_str(&input[..dv_range.start]);
    dv_repl.write_into(&mut out, &dv_b64);
    out.push_str(&input[dv_range.end..sv_range.start]);
    sv_repl.write_into(&mut out, &sv_b64);
    out.push_str(&input[sv_range.end..]);

    Ok(out)
}
