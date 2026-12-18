//! Strict XML 1.0 pre-checks, `roxmltree` parsing, iterative scanning, NCName validation,
//! exact source prefix extraction, and root-signature certificate extraction.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::ops::{ControlFlow, Range};

use base64::{Engine as _, engine::general_purpose};
use roxmltree::{Attribute, Document, Node, NodeId, ParsingOptions};

use samael_core::ns::{
    DEFAULT_MAX_XML_DEPTH, MAX_CERT_DER_BYTES, SAML_ASSERTION_NS, XML_DSIG_NS, XML_NAMESPACE,
};
pub(crate) use samael_core::ns::{
    MAX_XML_ATTRS_PER_ELEMENT as MAX_ATTRS_PER_ELEMENT, MAX_XML_NS_IN_SCOPE as MAX_XMLNS_IN_SCOPE,
    MAX_XML_NS_PER_ELEMENT as MAX_XMLNS_PER_ELEMENT, MAX_XMLNS_URI_BYTES,
};
use samael_core::traits::{
    PrologError, XmlnsKey, find_subslice, is_valid_ncname, is_xml_whitespace, is_xml_ws_byte,
    parse_xmlns_prefix, skip_xml_ws, strip_utf8_bom, validate_xml_pi, validate_xml_prolog,
};

use crate::error::CryptoError;
use crate::signing::DigestBytes;
use crate::x509::Certificate;

const MAX_XML_BYTES_CAP: usize = i32::MAX as usize;
/// Minimum cumulative attribute/namespace prefix comparison budget enforced while validating XML.
const MIN_ATTR_CMP_BUDGET: usize = 12 * 1024 * 1024;
/// Maximum number of distinct `(attr_name, raw_value)` `xmlns` bindings allowed per document.
///
/// Bounds `roxmltree`'s `Namespaces::sorted_order.insert` `memmove` work (at most
/// `4096^2 * 2` ≈ 32 MB shifted even on 65,535 distinct sibling bindings) while permitting
/// unlimited repetitions of the same binding.
pub(crate) const MAX_DISTINCT_XMLNS: usize = 4096;
/// Hard ceiling on cumulative expanded namespace references across a document.
///
/// `roxmltree` stores 2-byte `NamespaceIdx` entries in `tree_order` and `sorted_order`
/// (`sorted_order` is further bounded by [`MAX_DISTINCT_XMLNS`]), so `max_xml_nodes * 8` caps
/// combined growth at `<= 32` bytes/node (`<= 4 MiB` at the default `131_072` nodes), and this
/// ceiling clamps the total to `<= 32 MiB` (`16 MiB` each) while staying well below `u32::MAX`
/// for `roxmltree`'s `ShortRange`.
pub(crate) const MAX_EXPANDED_NS_REFS: usize = 8 * 1024 * 1024;
/// Hard ceiling on cumulative attributes (including `xmlns` declarations) across a document.
///
/// The effective limit per document is `(max_xml_nodes as usize).saturating_mul(8).min(MAX_TOTAL_XML_ATTRS)`.
pub(crate) const MAX_TOTAL_XML_ATTRS: usize = 65_536;

enum StartTagEvent<'a> {
    Name(&'a [u8]),
    AttrName(&'a [u8]),
    AttrValue { name: &'a [u8], value: &'a [u8] },
}

enum StartTagOutcome<T> {
    Closed { next: usize, self_closing: bool },
    Malformed,
    Break(T),
}

/// Scans an XML start tag beginning at `bytes[start]` (which must be `b'<'`), invoking `f`
/// for the element name, each attribute name (before scanning `=` and its quoted value), and
/// each attribute value so callers can enforce limits inline even on truncated tags.
#[inline]
fn for_each_start_tag_event<'a, T>(
    bytes: &'a [u8],
    start: usize,
    mut f: impl FnMut(StartTagEvent<'a>) -> ControlFlow<T>,
) -> StartTagOutcome<T> {
    let Some(mut i) = start.checked_add(1) else {
        return StartTagOutcome::Malformed;
    };
    let name_start = i;
    while let Some(&b) = bytes.get(i) {
        if is_xml_ws_byte(b) || b == b'>' || b == b'/' {
            break;
        }
        i += 1;
    }
    if i == name_start {
        return StartTagOutcome::Malformed;
    }
    if let ControlFlow::Break(val) = f(StartTagEvent::Name(&bytes[name_start..i])) {
        return StartTagOutcome::Break(val);
    }

    loop {
        skip_xml_ws(bytes, &mut i);
        let Some(&b) = bytes.get(i) else {
            return StartTagOutcome::Malformed;
        };
        if b == b'>' {
            return StartTagOutcome::Closed {
                next: i + 1,
                self_closing: false,
            };
        }
        if b == b'/' {
            return if bytes.get(i + 1) == Some(&b'>') {
                StartTagOutcome::Closed {
                    next: i + 2,
                    self_closing: true,
                }
            } else {
                StartTagOutcome::Malformed
            };
        }

        let attr_start = i;
        while let Some(&c) = bytes.get(i) {
            if is_xml_ws_byte(c) || matches!(c, b'=' | b'>' | b'/' | b'<' | b'"' | b'\'') {
                break;
            }
            i += 1;
        }
        if i == attr_start {
            return StartTagOutcome::Malformed;
        }
        let attr_name = &bytes[attr_start..i];
        if let ControlFlow::Break(val) = f(StartTagEvent::AttrName(attr_name)) {
            return StartTagOutcome::Break(val);
        }

        skip_xml_ws(bytes, &mut i);
        if bytes.get(i) != Some(&b'=') {
            return StartTagOutcome::Malformed;
        }
        i += 1;
        skip_xml_ws(bytes, &mut i);

        let Some(quote @ (b'"' | b'\'')) = bytes.get(i).copied() else {
            return StartTagOutcome::Malformed;
        };
        i += 1;
        let Some(rel_end) = bytes[i..].iter().position(|&c| c == quote) else {
            return StartTagOutcome::Malformed;
        };
        let value = &bytes[i..i + rel_end];
        i += rel_end + 1;
        if let ControlFlow::Break(val) = f(StartTagEvent::AttrValue {
            name: attr_name,
            value,
        }) {
            return StartTagOutcome::Break(val);
        }
    }
}

struct TagBudget<'a> {
    distinct_xmlns: HashSet<(&'a [u8], &'a [u8])>,
    attr_cmp_used: usize,
    attr_cmp_max: usize,
    total_attrs: usize,
    max_total_attrs: usize,
    node_count: u32,
    max_xml_nodes: u32,
}

impl TagBudget<'_> {
    #[inline]
    fn charge(&mut self, cost: usize) -> Result<(), CryptoError> {
        self.attr_cmp_used = self.attr_cmp_used.saturating_add(cost);
        if self.attr_cmp_used > self.attr_cmp_max {
            return Err(CryptoError::InvalidXml(
                "XML attribute comparison budget exceeded".to_owned(),
            ));
        }
        Ok(())
    }
}

struct StartTagStats<'a> {
    /// Byte index immediately after the closing `>`.
    next: usize,
    name: &'a [u8],
    own_xmlns: usize,
    prefixed_attrs: usize,
    max_own_uri_len: usize,
    self_closing: bool,
    saw_id_attr: bool,
}

/// Summary returned by `prescan_xml` and [`prepare_xml_with_summary`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PrescanSummary {
    /// `true` if any start tag had local name `Signature`.
    pub(crate) saw_signature: bool,
    /// `true` if any start tag had local name `EncryptedAssertion`.
    pub(crate) saw_encrypted_assertion: bool,
    /// `true` if any start tag carried an `ID` or `xml:id` attribute.
    pub(crate) saw_id_attr: bool,
    /// `true` if the pre-scan observed exactly one cleanly closed root element with matching
    /// start/end tag names, no non-whitespace text outside the root, and no syntax bailout.
    pub(crate) root_closed: bool,
}

/// Scans an XML start tag beginning at `bytes[start]` (which must be `b'<'`).
///
/// Enforces leading-colon rejection, `MAX_ATTRS_PER_ELEMENT`, `MAX_XMLNS_PER_ELEMENT`,
/// `max_own_xmlns`, reserved/duplicate/empty `xmlns` rules, prefixed `*:xmlns` rejection,
/// [`MAX_XMLNS_URI_BYTES`], [`MAX_DISTINCT_XMLNS`], and inline attribute/prefix comparison
/// budgeting while scanning so even malformed or truncated tags fail immediately before
/// `roxmltree` parses them.
///
/// Returns `Ok(None)` if the tag is otherwise malformed or truncated, leaving `roxmltree` to
/// report the exact parse error.
fn scan_start_tag<'a>(
    bytes: &'a [u8],
    start: usize,
    in_scope: usize,
    max_own_xmlns: usize,
    budget: &mut TagBudget<'a>,
) -> Result<Option<StartTagStats<'a>>, CryptoError> {
    let mut name: &'a [u8] = b"";
    let mut attr_count = 0usize;
    let mut non_xmlns_attrs = 0usize;
    let mut prev_attr_local_bytes = 0usize;
    let mut own_xmlns = 0usize;
    let mut prefixed_attrs = 0usize;
    let mut prefix_lookup_bytes = 0usize;
    let mut max_own_uri_len = 0usize;
    let mut saw_xmlns_xml = false;
    let mut saw_id_attr = false;

    let outcome = for_each_start_tag_event(bytes, start, |event| match event {
        StartTagEvent::Name(elem_name) => {
            if budget.node_count >= budget.max_xml_nodes {
                return ControlFlow::Break(CryptoError::TooManyXmlNodes {
                    max: budget.max_xml_nodes,
                });
            }
            budget.node_count = budget.node_count.saturating_add(1);
            if elem_name.starts_with(b":") {
                return ControlFlow::Break(CryptoError::InvalidXml(
                    "XML element name must not start with ':'".to_owned(),
                ));
            }
            name = elem_name;
            let prefix_len = elem_name.iter().position(|&b| b == b':').unwrap_or(1);
            if let Err(err) = budget.charge(in_scope.saturating_mul(prefix_len)) {
                return ControlFlow::Break(err);
            }
            prefix_lookup_bytes = prefix_len;
            ControlFlow::Continue(())
        }
        StartTagEvent::AttrName(attr_name) => {
            if attr_name.starts_with(b":") {
                return ControlFlow::Break(CryptoError::InvalidXml(
                    "XML attribute name must not start with ':'".to_owned(),
                ));
            }
            attr_count += 1;
            if attr_count > MAX_ATTRS_PER_ELEMENT {
                return ControlFlow::Break(CryptoError::InvalidXml(format!(
                    "XML element attribute count exceeds maximum {MAX_ATTRS_PER_ELEMENT}"
                )));
            }
            budget.total_attrs = budget.total_attrs.saturating_add(1);
            if budget.total_attrs > budget.max_total_attrs {
                return ControlFlow::Break(CryptoError::InvalidXml(format!(
                    "XML total attribute count exceeds maximum {}",
                    budget.max_total_attrs
                )));
            }
            if attr_name == b"ID" || attr_name == b"xml:id" {
                saw_id_attr = true;
            }
            if let Some(xmlns_key) = parse_xmlns_prefix(attr_name) {
                let in_scope_so_far = in_scope.saturating_add(own_xmlns);
                own_xmlns += 1;
                if own_xmlns > MAX_XMLNS_PER_ELEMENT {
                    return ControlFlow::Break(CryptoError::InvalidXml(format!(
                        "XML element namespace declaration count exceeds maximum {MAX_XMLNS_PER_ELEMENT}"
                    )));
                }
                if own_xmlns > max_own_xmlns {
                    return ControlFlow::Break(CryptoError::InvalidXml(format!(
                        "XML in-scope namespace count exceeds maximum {MAX_XMLNS_IN_SCOPE}"
                    )));
                }
                let prefix_len = match xmlns_key {
                    XmlnsKey::Default => 0,
                    XmlnsKey::Prefix(b"xmlns") => {
                        return ControlFlow::Break(CryptoError::InvalidXml(
                            "the 'xmlns' prefix must not be declared".to_owned(),
                        ));
                    }
                    XmlnsKey::Prefix(b"xml") => {
                        if saw_xmlns_xml {
                            return ControlFlow::Break(CryptoError::InvalidXml(
                                "duplicate 'xmlns:xml' namespace declaration".to_owned(),
                            ));
                        }
                        saw_xmlns_xml = true;
                        3
                    }
                    XmlnsKey::Prefix(p) => p.len(),
                };
                // Bounds `roxmltree`'s `Namespaces::exists` (against both `own_ns` and
                // `parent_ns` in `resolve_namespaces`) plus prefix lookups for already-seen
                // element/attribute prefixes on this tag.
                let ns_cost = in_scope_so_far
                    .saturating_mul(prefix_len.max(1))
                    .saturating_add(prefix_lookup_bytes);
                if let Err(err) = budget.charge(ns_cost) {
                    return ControlFlow::Break(err);
                }
            } else {
                let local_len = if let Some(colon) = attr_name.iter().position(|&b| b == b':') {
                    if attr_name.ends_with(b":xmlns") {
                        return ControlFlow::Break(CryptoError::InvalidXml(
                            "prefixed XML attribute local name must not be 'xmlns'".to_owned(),
                        ));
                    }
                    prefixed_attrs += 1;
                    let prefix = &attr_name[..colon];
                    if prefix != b"xml" {
                        let in_scope_so_far = in_scope.saturating_add(own_xmlns);
                        let cost = in_scope_so_far.saturating_mul(prefix.len());
                        if let Err(err) = budget.charge(cost) {
                            return ControlFlow::Break(err);
                        }
                        prefix_lookup_bytes = prefix_lookup_bytes.saturating_add(prefix.len());
                    }
                    attr_name.len() - colon - 1
                } else {
                    attr_name.len()
                };
                // Upper bound on pairwise `local_name` comparisons in
                // `roxmltree::resolve_attributes`.
                let pair_cost =
                    prev_attr_local_bytes.min(non_xmlns_attrs.saturating_mul(local_len));
                if let Err(err) = budget.charge(pair_cost) {
                    return ControlFlow::Break(err);
                }
                non_xmlns_attrs += 1;
                prev_attr_local_bytes = prev_attr_local_bytes.saturating_add(local_len);
            }
            ControlFlow::Continue(())
        }
        StartTagEvent::AttrValue { name, value } => {
            if let Some(xmlns_key) = parse_xmlns_prefix(name) {
                // With `allow_dtd: false`, every character/entity reference expands to `>= 1` char,
                // so a raw attribute value expands to empty iff it is literally empty.
                if let XmlnsKey::Prefix(prefix) = xmlns_key
                    && value.is_empty()
                {
                    let prefix = String::from_utf8_lossy(prefix);
                    return ControlFlow::Break(CryptoError::InvalidXml(format!(
                        "namespace prefix '{prefix}' must not be bound to an empty URI"
                    )));
                }
                if value.len() > MAX_XMLNS_URI_BYTES {
                    return ControlFlow::Break(CryptoError::InvalidXml(format!(
                        "XML namespace URI length {} exceeds maximum {MAX_XMLNS_URI_BYTES}",
                        value.len()
                    )));
                }
                max_own_uri_len = max_own_uri_len.max(value.len());
                let pair = (name, value);
                if budget.distinct_xmlns.len() >= MAX_DISTINCT_XMLNS
                    && !budget.distinct_xmlns.contains(&pair)
                {
                    return ControlFlow::Break(CryptoError::InvalidXml(format!(
                        "XML distinct namespace declaration count exceeds maximum {MAX_DISTINCT_XMLNS}"
                    )));
                }
                budget.distinct_xmlns.insert(pair);
            }
            ControlFlow::Continue(())
        }
    });

    match outcome {
        StartTagOutcome::Closed { next, self_closing } => Ok(Some(StartTagStats {
            next,
            name,
            own_xmlns,
            prefixed_attrs,
            max_own_uri_len,
            self_closing,
            saw_id_attr,
        })),
        StartTagOutcome::Malformed => Ok(None),
        StartTagOutcome::Break(err) => Err(err),
    }
}

/// Returns `true` if the opening tag of the element spanning `range` in `input` declares at
/// least one `xmlns`, `xmlns:*`, or `*:xmlns` attribute (or is malformed).
///
/// Exits immediately on the first matching attribute without scanning remaining attributes.
#[inline]
pub(crate) fn start_tag_declares_xmlns(input: &str, range: Range<usize>) -> bool {
    let Some(bytes) = input.as_bytes().get(range.start..range.end) else {
        return true;
    };
    if bytes.first() != Some(&b'<') {
        return true;
    }
    !matches!(
        for_each_start_tag_event(bytes, 0, |event| match event {
            StartTagEvent::AttrName(name)
                if parse_xmlns_prefix(name).is_some() || name.ends_with(b":xmlns") =>
            {
                ControlFlow::Break(())
            }
            _ => ControlFlow::Continue(()),
        }),
        StartTagOutcome::Closed { .. }
    )
}

/// Scans an XML start tag beginning at `bytes[0]` (which must be `b'<'`), returning
/// `(gt_index, self_closing)` where `gt_index` is the byte index of the closing `b'>'`.
pub(crate) fn scan_start_tag_end(bytes: &[u8]) -> Option<(usize, bool)> {
    if bytes.first() != Some(&b'<') {
        return None;
    }
    match for_each_start_tag_event::<Infallible>(bytes, 0, |_| ControlFlow::Continue(())) {
        StartTagOutcome::Closed { next, self_closing } => Some((next - 1, self_closing)),
        StartTagOutcome::Malformed => None,
        StartTagOutcome::Break(never) => match never {},
    }
}

/// Single linear, quote-aware pre-scan enforcing bounds before `roxmltree` allocates:
/// leading-colon QNames, reserved/empty prefixed `xmlns` bindings, element nesting depth,
/// per-element and cumulative attribute counts, simultaneously in-scope `xmlns` count, `xmlns` URI
/// length, distinct `xmlns` binding count, pairwise prefixed-attribute comparison work, and
/// cumulative expanded namespace references (bounding `roxmltree`'s `Namespaces::tree_order`
/// growth).
fn prescan_xml(
    input: &str,
    max_xml_nodes: u32,
    max_xml_depth: usize,
) -> Result<PrescanSummary, CryptoError> {
    let bytes = input.as_bytes();
    let max_expanded_ns_refs = (max_xml_nodes as usize)
        .saturating_mul(8)
        .min(input.len().saturating_mul(4))
        .clamp(4096, MAX_EXPANDED_NS_REFS);
    let max_total_attrs = (max_xml_nodes as usize)
        .saturating_mul(8)
        .min(MAX_TOTAL_XML_ATTRS);
    // `MIN_ATTR_CMP_BUDGET` (`12 MiB` = `192 KiB * 64`) permits a single element at
    // `MAX_ATTRS_PER_ELEMENT` with short names (~10 MiB pairwise bound) and `MAX_XMLNS_IN_SCOPE`
    // nested short-prefix bindings (~2.1 MiB including `resolve_namespaces` scans) while scaling
    // at `64x` above 192 KiB (up to 256 MiB at the default 4 MiB `max_xml_bytes`, vs ~4.2 GiB
    // unbounded). Clamping to `usize::MAX - 1` keeps `saturating_add` in `TagBudget::charge`
    // strictly above `attr_cmp_max` even on 32-bit targets with `max_xml_bytes >= 64 MiB`.
    let max_attr_cmp_budget = input
        .len()
        .min(MAX_XML_BYTES_CAP)
        .saturating_mul(64)
        .clamp(MIN_ATTR_CMP_BUDGET, usize::MAX - 1);
    // Stores `(elem_qname, own_xmlns, prev_max_in_scope_uri_len)` per open element.
    let mut scope_stack: Vec<(&[u8], usize, usize)> = Vec::with_capacity(max_xml_depth.min(64));
    let mut budget = TagBudget {
        distinct_xmlns: HashSet::new(),
        attr_cmp_used: 0,
        attr_cmp_max: max_attr_cmp_budget,
        total_attrs: 0,
        max_total_attrs,
        // Account for `roxmltree`'s synthetic `NodeKind::Root` (`NodeId(0)`).
        node_count: 1,
        max_xml_nodes,
    };
    let mut in_scope = 0usize;
    let mut max_in_scope_uri_len = 0usize;
    let mut expanded_ns_refs = 0usize;
    let mut root_seen = false;
    let mut saw_malformed = false;
    let mut saw_signature = false;
    let mut saw_encrypted_assertion = false;
    let mut saw_id_attr = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let Some(rel_lt) = bytes[i..].iter().position(|&b| b == b'<') else {
            if !is_xml_whitespace(&bytes[i..]) {
                saw_malformed = true;
            }
            break;
        };
        if scope_stack.is_empty() && !is_xml_whitespace(&bytes[i..i + rel_lt]) {
            saw_malformed = true;
        }
        i += rel_lt;
        let rest = &bytes[i..];

        if let Some(after) = rest.strip_prefix(b"<!--") {
            let Some(end_rel) = find_subslice(after, b"-->") else {
                saw_malformed = true;
                break;
            };
            i += 4 + end_rel + 3;
        } else if let Some(after) = rest.strip_prefix(b"<![CDATA[") {
            if scope_stack.is_empty() {
                saw_malformed = true;
            }
            let Some(end_rel) = find_subslice(after, b"]]>") else {
                saw_malformed = true;
                break;
            };
            i += 9 + end_rel + 3;
        } else if let Some(after) = rest.strip_prefix(b"<?") {
            let Some(end_rel) = find_subslice(after, b"?>") else {
                saw_malformed = true;
                break;
            };
            let is_leading_xml_decl = i == 0
                && after.starts_with(b"xml")
                && after.get(3).is_some_and(|&b| is_xml_ws_byte(b));
            if !is_leading_xml_decl {
                validate_xml_pi(&after[..end_rel])
                    .map_err(|err| CryptoError::InvalidXml(err.to_string()))?;
            }
            i += 2 + end_rel + 2;
        } else if rest.starts_with(b"</") {
            if bytes.get(i + 2) == Some(&b':') {
                return Err(CryptoError::InvalidXml(
                    "XML close tag name must not start with ':'".to_owned(),
                ));
            }
            let Some((popped_name, popped_xmlns, prev_max_uri_len)) = scope_stack.pop() else {
                saw_malformed = true;
                break;
            };
            in_scope -= popped_xmlns;
            max_in_scope_uri_len = prev_max_uri_len;
            let Some(end_rel) = bytes[i + 2..].iter().position(|&b| b == b'>') else {
                saw_malformed = true;
                break;
            };
            let close_raw = &bytes[i + 2..i + 2 + end_rel];
            let close_end = close_raw
                .iter()
                .rposition(|&b| !is_xml_ws_byte(b))
                .map_or(0, |idx| idx + 1);
            if &close_raw[..close_end] != popped_name {
                saw_malformed = true;
            }
            i += 2 + end_rel + 1;
        } else if rest.starts_with(b"<!") {
            // Unexpected markup declaration (e.g. `<!DOCTYPE` outside prolog); let `roxmltree`
            // stop and report `DtdNotAllowed` or `InvalidXml`.
            saw_malformed = true;
            break;
        } else {
            if root_seen && scope_stack.is_empty() {
                saw_malformed = true;
            }
            if scope_stack.len() >= max_xml_depth {
                return Err(CryptoError::XmlDepthExceeded { max: max_xml_depth });
            }
            let max_own_xmlns =
                MAX_XMLNS_PER_ELEMENT.min(MAX_XMLNS_IN_SCOPE.saturating_sub(in_scope));
            let Some(stats) = scan_start_tag(bytes, i, in_scope, max_own_xmlns, &mut budget)?
            else {
                saw_malformed = true;
                break;
            };
            root_seen = true;
            let (local_name, multiple_colons) = match stats.name.iter().position(|&b| b == b':') {
                Some(colon) => {
                    let after_colon = &stats.name[colon + 1..];
                    (after_colon, after_colon.contains(&b':'))
                }
                None => (stats.name, false),
            };
            if multiple_colons || local_name.is_empty() {
                saw_malformed = true;
            } else if local_name == b"Signature" {
                saw_signature = true;
            } else if local_name == b"EncryptedAssertion" {
                saw_encrypted_assertion = true;
            }
            if stats.saw_id_attr {
                saw_id_attr = true;
            }
            let new_in_scope = in_scope + stats.own_xmlns;
            if stats.own_xmlns > 0 {
                expanded_ns_refs = expanded_ns_refs.saturating_add(new_in_scope);
                if expanded_ns_refs > max_expanded_ns_refs {
                    return Err(CryptoError::InvalidXml(format!(
                        "XML expanded namespace reference count exceeds maximum {max_expanded_ns_refs}"
                    )));
                }
            }
            let new_max_uri_len = max_in_scope_uri_len.max(stats.max_own_uri_len);
            if stats.prefixed_attrs >= 2 {
                let pairs = stats
                    .prefixed_attrs
                    .saturating_mul(stats.prefixed_attrs.saturating_sub(1))
                    / 2;
                let cmp_cost = pairs.saturating_mul(new_max_uri_len.max(XML_NAMESPACE.len()));
                budget.charge(cmp_cost)?;
            }
            if !stats.self_closing {
                scope_stack.push((stats.name, stats.own_xmlns, max_in_scope_uri_len));
                in_scope = new_in_scope;
                max_in_scope_uri_len = new_max_uri_len;
            }
            i = stats.next;
        }
    }

    Ok(PrescanSummary {
        saw_signature,
        saw_encrypted_assertion,
        saw_id_attr,
        root_closed: root_seen && scope_stack.is_empty() && !saw_malformed,
    })
}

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

/// Replaces each bare `\r` (not immediately followed by `\n`) starting at `first` with `\n`,
/// preserving exact byte length and leaving `\r\n` pairs and `&#xD;` character references
/// untouched.
///
/// Works around `roxmltree` 0.21.3 leaving bare `\r` unnormalized when adjacent to a character
/// or entity reference (e.g. `a\r&amp;`, `&amp;\r`, `&#xD;\r`).
fn normalize_bare_cr_from(xml: &str, first: usize) -> Cow<'_, str> {
    let mut out = xml.as_bytes().to_vec();
    let mut j = first;
    while j < out.len() {
        if out[j] == b'\r' {
            if out.get(j + 1) == Some(&b'\n') {
                j += 2;
                continue;
            }
            out[j] = b'\n';
        }
        j += 1;
    }
    Cow::Owned(String::from_utf8(out).expect("replacing ASCII CR with LF preserves valid UTF-8"))
}

/// Validated, BOM-stripped XML whose 1-for-1 byte normalization (bare `\r` -> `\n` and
/// non-space whitespace right after `<?xml`) is deferred until [`Self::into_normalized`],
/// avoiding an owned copy when callers short-circuit unsigned documents.
pub(crate) struct PreparedXml<'a> {
    input: &'a str,
    first_bare_cr: Option<usize>,
    decl_ws_fix: bool,
}

impl<'a> PreparedXml<'a> {
    /// Materializes the normalized XML string for `roxmltree`, borrowing when no byte changed.
    pub(crate) fn into_normalized(self) -> Cow<'a, str> {
        let mut normalized = match self.first_bare_cr {
            None => Cow::Borrowed(self.input),
            Some(first) => normalize_bare_cr_from(self.input, first),
        };
        if self.decl_ws_fix {
            // `roxmltree` 0.21.3 only recognizes `<?xml ` (ASCII space) as an XML declaration.
            // `validate_xml_prolog` already validated the declaration, and swapping this single
            // ASCII byte preserves exact 1:1 byte offsets for `sign_xml`.
            normalized.to_mut().replace_range(5..6, " ");
        }
        normalized
    }
}

/// Validates size, NUL bytes, single-BOM stripping, XML 1.0 prolog/UTF-8/DTD rules, and
/// pre-scan limits before normalizing bare `\r` bytes (avoiding an owned copy on rejection).
///
/// The returned string has exact 1:1 byte offsets with `strip_utf8_bom(xml)`.
pub(crate) fn prepare_xml(
    xml: &str,
    max_xml_bytes: usize,
    max_xml_nodes: u32,
    max_xml_depth: usize,
) -> Result<Cow<'_, str>, CryptoError> {
    prepare_xml_with_summary(xml, max_xml_bytes, max_xml_nodes, max_xml_depth)
        .map(|(prepared, _)| prepared.into_normalized())
}

/// Like [`prepare_xml`], also returning the [`PrescanSummary`] and deferring normalization via
/// [`PreparedXml`] so callers can short-circuit cleanly closed unsigned documents without
/// allocating a normalized copy or invoking `roxmltree`.
pub(crate) fn prepare_xml_with_summary(
    xml: &str,
    max_xml_bytes: usize,
    max_xml_nodes: u32,
    max_xml_depth: usize,
) -> Result<(PreparedXml<'_>, PrescanSummary), CryptoError> {
    check_xml_len(xml, max_xml_bytes)?;
    let input = strip_utf8_bom(xml);
    let raw = input.as_bytes();
    let mut first_bare_cr: Option<usize> = None;
    for (i, &b) in raw.iter().enumerate() {
        if b == 0 {
            return Err(CryptoError::InvalidXml(
                "XML input contains an interior NUL byte".to_owned(),
            ));
        }
        if first_bare_cr.is_none() && b == b'\r' && raw.get(i + 1) != Some(&b'\n') {
            first_bare_cr = Some(i);
        }
    }

    validate_xml_prolog(input).map_err(|err| match err {
        PrologError::DtdNotAllowed => CryptoError::DtdNotAllowed,
        PrologError::InvalidDeclaration(msg) => CryptoError::InvalidXml(msg),
    })?;
    let summary = prescan_xml(input, max_xml_nodes, max_xml_depth)?;
    let decl_ws_fix =
        input.starts_with("<?xml") && matches!(raw.get(5), Some(b'\t' | b'\n' | b'\r'));
    Ok((
        PreparedXml {
            input,
            first_bare_cr,
            decl_ws_fix,
        },
        summary,
    ))
}

/// Parses XML previously validated and normalized by [`prepare_xml`].
pub(crate) fn parse_prepared_xml(
    prepared: &str,
    max_xml_nodes: u32,
) -> Result<Document<'_>, CryptoError> {
    Document::parse_with_options(
        prepared,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: max_xml_nodes,
            entity_resolver: None,
        },
    )
    .map_err(|err| match err {
        roxmltree::Error::DtdDetected => CryptoError::DtdNotAllowed,
        roxmltree::Error::NodesLimitReached => CryptoError::TooManyXmlNodes { max: max_xml_nodes },
        roxmltree::Error::NoRootNode => CryptoError::XmlMissingRootElement,
        other => CryptoError::InvalidXml(other.to_string()),
    })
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
pub(crate) fn scan_document<'a, 'input>(
    doc: &'a Document<'input>,
    max_depth: usize,
) -> Result<DocumentScan<'a>, CryptoError> {
    let root = doc.root_element();
    let root_id = root.id();

    let mut id_to_node: HashMap<&'a str, Option<NodeId>> = HashMap::new();
    let mut signature_nodes: Vec<NodeId> = Vec::new();
    let mut root_has_encrypted_assertion = false;
    let mut depth_exceeded_before_encrypted = false;

    let mut stack: Vec<(Node<'a, 'input>, usize, bool)> = Vec::with_capacity(32);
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
        let mut child = node.last_child();
        while let Some(c) = child {
            if c.is_element() {
                stack.push((c, next_depth, child_inside_sig));
            }
            child = c.prev_sibling();
        }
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
pub(crate) fn is_element_qname(node: Node<'_, '_>, ns: &str, local: &str) -> bool {
    node.is_element() && node.tag_name().name() == local && node.tag_name().namespace() == Some(ns)
}

/// Returns the value of the unprefixed attribute named `name` on `node`, if present.
///
/// Unlike `roxmltree::Node::attribute(name)` (which ignores namespace when given a bare `&str`),
/// this never matches namespace-prefixed attributes such as `evil:URI`.
#[inline]
pub(crate) fn unprefixed_attr<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    node.attributes()
        .find(|a| a.name() == name && a.namespace().is_none())
        .map(|a| a.value())
}

/// Extracts the exact source qualified name of an element from `doc.input_text()`.
///
/// Uses `usize` `node.range()` directly rather than `lookup_prefix` (which is wrong when
/// multiple prefixes alias the same namespace URI).
#[inline]
pub(crate) fn elem_qname<'input>(input: &'input str, node: Node<'_, 'input>) -> &'input str {
    let rest = &input[node.range().start + 1..];
    let end = rest
        .as_bytes()
        .iter()
        .position(|&b| is_xml_ws_byte(b) || b == b'>' || b == b'/')
        .unwrap_or(rest.len());
    &rest[..end]
}

/// Extracts the exact source qualified name of an attribute from `doc.input_text()`.
///
/// `MAX_XML_BYTES_CAP` is `i32::MAX`, so `roxmltree`'s `u32` `range_qname()` cannot truncate.
#[inline]
pub(crate) fn attr_qname<'input>(input: &'input str, attr: Attribute<'_, 'input>) -> &'input str {
    &input[attr.range_qname()]
}

/// Splits a source QName into `(prefix, local_name)` (`""` prefix if unprefixed).
#[inline]
pub(crate) fn split_qname(qname: &str) -> (&str, &str) {
    qname.split_once(':').unwrap_or(("", qname))
}

/// Rejects any non-whitespace direct text child of `node` with `CryptoError::InvalidSignature`.
pub(crate) fn check_no_non_ws_text(node: Node<'_, '_>) -> Result<(), CryptoError> {
    for child in node.children() {
        if child.is_text() && !is_xml_whitespace(child.text().unwrap_or("").as_bytes()) {
            return Err(CryptoError::InvalidSignature);
        }
    }
    Ok(())
}

/// Rejects any direct child element of `node` with `CryptoError::InvalidSignature`.
pub(crate) fn check_no_child_elements(node: Node<'_, '_>) -> Result<(), CryptoError> {
    if node.children().any(|c| c.is_element()) {
        return Err(CryptoError::InvalidSignature);
    }
    Ok(())
}

/// Decodes a `<ds:DigestValue>` node's base64 text directly into a stack-allocated
/// [`DigestBytes`] of exact length `expected_len` (`<= 64`), skipping comments/PIs, stripping
/// XML whitespace, and rejecting child elements or inputs exceeding `max_raw_bytes`.
pub(crate) fn decode_node_digest(
    node: Node<'_, '_>,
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
    node: Node<'_, '_>,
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
        const CHUNK_LEN: usize = 4096;
        const CHUNK_OUT_LEN: usize = (CHUNK_LEN / 4) * 3;
        let mut out = vec![0u8; (encoded_len / 4) * 3];
        let mut out_len = 0usize;
        let mut chunk = [0u8; CHUNK_LEN];
        let mut chunk_len = 0usize;
        for child in node.children() {
            if !child.is_text() {
                continue;
            }
            for &b in child.text().unwrap_or("").as_bytes() {
                if is_xml_ws_byte(b) {
                    continue;
                }
                if chunk_len == CHUNK_LEN {
                    let written = general_purpose::STANDARD
                        .decode_slice(chunk, &mut out[out_len..out_len + CHUNK_OUT_LEN])
                        .map_err(|_| ())?;
                    if written != CHUNK_OUT_LEN {
                        // Padding `=` is only valid at the end of the final 4-byte quantum.
                        return Err(());
                    }
                    out_len += written;
                    chunk_len = 0;
                }
                chunk[chunk_len] = b;
                chunk_len += 1;
            }
        }
        if chunk_len > 0 {
            let estimate = (chunk_len / 4) * 3;
            let written = general_purpose::STANDARD
                .decode_slice(&chunk[..chunk_len], &mut out[out_len..out_len + estimate])
                .map_err(|_| ())?;
            out_len += written;
        }
        out.truncate(out_len);
        out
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
    let (prepared, summary) =
        prepare_xml_with_summary(xml, max_xml_bytes, max_xml_nodes, DEFAULT_MAX_XML_DEPTH)?;
    if summary.root_closed && !summary.saw_signature {
        return Err(CryptoError::MissingSignature);
    }
    let normalized = prepared.into_normalized();
    let doc = parse_prepared_xml(&normalized, max_xml_nodes)?;
    extract_root_signature_certs_from_doc(&doc, max_certs)
}

pub(crate) fn extract_root_signature_certs_from_doc(
    doc: &Document<'_>,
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
