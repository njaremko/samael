//! Flat-arena XML 1.0 DOM backed by `quick-xml` (zero `unsafe`).
//!
//! Stores nodes, attributes, and literal `xmlns` declarations in bounded contiguous vectors so
//! retained and peak memory stay strictly bounded without per-value heap allocations or
//! ancestor-namespace copying.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::convert::Infallible;
use std::hash::{BuildHasher as _, BuildHasherDefault};
use std::ops::Range;

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

use samael_core::ns::{
    MAX_XML_ATTRS_PER_ELEMENT, MAX_XML_NS_IN_SCOPE, MAX_XML_NS_PER_ELEMENT, XML_NAMESPACE,
};
use samael_core::traits::{
    AttrScratch, IdentityHasher, ParseError, borrow_input_bytes, borrow_input_str, find_subslice,
    input_offset, is_doctype_read_error, is_invalid_xml_comment, is_xml_whitespace, is_xml_ws_byte,
    normalize_xml_attr, prepare_xml_str, reserve_capped, reserve_str_capped,
    resolve_xml_general_ref, validate_xml_pi, visit_valid_start_tag_attrs,
};

use crate::error::CryptoError;

use super::c14n::{ScopedNsMap, for_each_eol_normalized};
use super::parse::{MAX_TOTAL_XML_ATTRS, check_xml_len};

/// Bit 31 of [`XmlStr::start_and_tag`]: clear means `XmlDoc::input`, set means `XmlDoc::arena`.
///
/// Safe because `check_xml_len` caps `input.len() <= i32::MAX` and XML 1.0 normalization / entity
/// expansion operates on disjoint slices of `input` while strictly preserving or shrinking length.
const ARENA_BIT: u32 = 1 << 31;
/// Reserved namespace ID for the implicit `xml:` namespace (`XML_NAMESPACE`).
const NS_XML: u32 = 0;
/// Sentinel namespace ID meaning unbound or unprefixed.
const NS_NONE: u32 = u32::MAX;
/// Maximum distinct URIs scanned linearly before [`UriInterner`] promotes to a hash index.
const SMALL_URI_LIMIT: usize = 16;

const _: () = assert!(MAX_TOTAL_XML_ATTRS <= u16::MAX as usize + 1);
const _: () = assert!(MAX_XML_NS_IN_SCOPE <= u16::MAX as usize);
const _: () = assert!(MAX_XML_NS_PER_ELEMENT <= u16::MAX as usize);
const _: () = assert!(MAX_XML_ATTRS_PER_ELEMENT <= u16::MAX as usize);

/// Compact index identifying a node inside an [`XmlDoc`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub(crate) struct NodeId(u32);

impl NodeId {
    const ROOT: Self = Self(0);
    const NONE: Self = Self(u32::MAX);
}

/// Byte span `[start, end)` into `XmlDoc::input` (always borrowed).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Span {
    start: u32,
    end: u32,
}

/// Compact 8-byte string handle; bit 31 of `start_and_tag` selects `arena` vs `input`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct XmlStr {
    start_and_tag: u32,
    len: u32,
}

impl XmlStr {
    const EMPTY: Self = Self {
        start_and_tag: 0,
        len: 0,
    };

    #[inline]
    fn borrowed(input: &str, s: &str) -> Self {
        if s.is_empty() {
            return Self::EMPTY;
        }
        Self {
            start_and_tag: input_offset(input, s) as u32,
            len: s.len() as u32,
        }
    }
}

/// Inline arena node record (44 bytes on 64-bit targets).
#[derive(Clone, Copy, Debug)]
struct NodeData {
    parent: NodeId,
    next_sibling: NodeId,
    kind: NodeKind,
}

#[derive(Clone, Copy, Debug)]
enum NodeKind {
    Root {
        first_child: NodeId,
    },
    Element {
        first_child: NodeId,
        /// Byte offset of `<` in `input` (`qname` always starts at `range_start + 1`).
        range_start: u32,
        /// Byte offset immediately past the closing `>` (of `/>` or `</tag   >`).
        range_end: u32,
        qname_len: u32,
        prefix_len: u32,
        /// `NS_NONE`, `NS_XML`, or `1 + idx` into `XmlDoc::ns_uris`.
        ns_id: u32,
        /// Always `0` when `attrs_len == 0` so `MAX_TOTAL_XML_ATTRS = 65_536` fits without overflow.
        attrs_start: u16,
        attrs_len: u16,
        /// Always `0` when `ns_len == 0` so `MAX_TOTAL_XML_ATTRS = 65_536` fits without overflow.
        ns_start: u16,
        ns_len: u16,
    },
    Text(XmlStr),
    Comment(Span),
    Pi(Span),
}

/// Inline arena attribute record (24 bytes on 64-bit targets).
#[derive(Clone, Copy, Debug)]
struct AttrData {
    qname_start: u32,
    qname_len: u32,
    prefix_len: u32,
    /// `NS_NONE`, `NS_XML`, or `1 + idx` into `XmlDoc::ns_uris`.
    ns_id: u32,
    value: XmlStr,
}

/// Literal `xmlns` / `xmlns:*` declaration on an element (omitting `xmlns:xml`).
#[derive(Clone, Copy, Debug)]
struct NsDecl {
    prefix_start: u32,
    prefix_len: u32,
    /// `NS_NONE` for `xmlns=""`, else `1 + idx` into `XmlDoc::ns_uris`.
    uri_id: u32,
}

/// Parsed XML 1.0 document backed by flat, capacity-capped arenas.
///
/// Covariant in `'a` so `&'d XmlDoc<'a>` coerces to `&'d XmlDoc<'d>`.
#[derive(Debug)]
pub(crate) struct XmlDoc<'a> {
    input: &'a str,
    arena: String,
    nodes: Vec<NodeData>,
    attrs: Vec<AttrData>,
    ns_decls: Vec<NsDecl>,
    ns_uris: Vec<XmlStr>,
    root_elem: NodeId,
}

impl<'a> XmlDoc<'a> {
    /// Returns the synthetic document root node (`NodeId(0)`).
    #[inline]
    pub(crate) fn root(&self) -> Node<'_> {
        Node {
            doc: self,
            id: NodeId::ROOT,
        }
    }

    /// Returns the single root element of the document.
    #[inline]
    pub(crate) fn root_element(&self) -> Node<'_> {
        debug_assert_ne!(self.root_elem, NodeId::NONE);
        Node {
            doc: self,
            id: self.root_elem,
        }
    }

    /// Returns the node at `id` (caller guarantees `id` belongs to this document).
    #[inline]
    pub(crate) fn node(&self, id: NodeId) -> Node<'_> {
        debug_assert!((id.0 as usize) < self.nodes.len());
        Node { doc: self, id }
    }

    /// Returns the unmodified, single-BOM-stripped input string slice.
    #[inline]
    pub(crate) fn input_text(&self) -> &'a str {
        self.input
    }

    #[inline]
    fn resolve_str(&self, s: XmlStr) -> &str {
        resolve_xml_str(self.input, &self.arena, s)
    }

    #[inline]
    fn resolve_ns(&self, ns_id: u32) -> Option<&str> {
        match ns_id {
            NS_NONE => None,
            NS_XML => Some(XML_NAMESPACE),
            id => Some(self.resolve_str(self.ns_uris[(id - 1) as usize])),
        }
    }

    #[cfg(test)]
    pub(crate) fn descendants(&self) -> impl Iterator<Item = Node<'_>> {
        (0..self.nodes.len()).map(|i| Node {
            doc: self,
            id: NodeId(i as u32),
        })
    }

    #[cfg(test)]
    pub(crate) fn heap_bytes(&self) -> usize {
        use std::mem::size_of;
        self.arena.capacity()
            + self.nodes.capacity() * size_of::<NodeData>()
            + self.attrs.capacity() * size_of::<AttrData>()
            + self.ns_decls.capacity() * size_of::<NsDecl>()
            + self.ns_uris.capacity() * size_of::<XmlStr>()
    }

    #[cfg(test)]
    pub(crate) const fn node_size() -> usize {
        std::mem::size_of::<NodeData>()
    }
}

/// Borrowed handle to a node inside an [`XmlDoc`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct Node<'d> {
    doc: &'d XmlDoc<'d>,
    id: NodeId,
}

impl PartialEq for Node<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.doc, other.doc) && self.id == other.id
    }
}

impl Eq for Node<'_> {}

impl<'d> Node<'d> {
    #[inline]
    fn data(self) -> &'d NodeData {
        &self.doc.nodes[self.id.0 as usize]
    }

    #[inline]
    fn qname_parts(self) -> (&'d str, &'d str, &'d str) {
        match self.data().kind {
            NodeKind::Element {
                range_start,
                qname_len,
                prefix_len,
                ..
            } => split_qname_at(
                self.doc.input,
                range_start as usize + 1,
                qname_len,
                prefix_len,
            ),
            _ => ("", "", ""),
        }
    }

    #[inline]
    pub(crate) fn id(self) -> NodeId {
        self.id
    }

    /// Returns the exact byte span of an element in `doc.input_text()` (or `0..0` otherwise).
    #[inline]
    pub(crate) fn range(self) -> Range<usize> {
        match self.data().kind {
            NodeKind::Element {
                range_start,
                range_end,
                ..
            } => range_start as usize..range_end as usize,
            _ => 0..0,
        }
    }

    #[inline]
    pub(crate) fn is_element(&self) -> bool {
        matches!(self.data().kind, NodeKind::Element { .. })
    }

    #[inline]
    pub(crate) fn is_text(&self) -> bool {
        matches!(self.data().kind, NodeKind::Text(_))
    }

    #[inline]
    pub(crate) fn is_comment(&self) -> bool {
        matches!(self.data().kind, NodeKind::Comment(_))
    }

    #[inline]
    pub(crate) fn is_pi(&self) -> bool {
        matches!(self.data().kind, NodeKind::Pi(_))
    }

    /// Returns the exact source qualified name of an element (or `""` for non-elements).
    #[inline]
    pub(crate) fn qname(self) -> &'d str {
        self.qname_parts().0
    }

    /// Returns the namespace prefix of an element (or `""` if unprefixed / non-element).
    #[inline]
    pub(crate) fn prefix(self) -> &'d str {
        self.qname_parts().1
    }

    /// Returns the local name of an element (or `""` for non-elements).
    #[inline]
    pub(crate) fn local_name(self) -> &'d str {
        self.qname_parts().2
    }

    /// Returns the resolved namespace URI of an element, if any.
    #[inline]
    pub(crate) fn namespace(self) -> Option<&'d str> {
        match self.data().kind {
            NodeKind::Element { ns_id, .. } => self.doc.resolve_ns(ns_id),
            _ => None,
        }
    }

    /// Returns the text content of a text or comment node (or `None` otherwise).
    #[inline]
    pub(crate) fn text(self) -> Option<&'d str> {
        match self.data().kind {
            NodeKind::Text(s) => Some(self.doc.resolve_str(s)),
            NodeKind::Comment(span) => {
                Some(&self.doc.input[span.start as usize..span.end as usize])
            }
            _ => None,
        }
    }

    /// Returns the parsed target and optional data (preserving trailing whitespace) of a PI node.
    #[inline]
    pub(crate) fn pi(self) -> Option<Pi<'d>> {
        let NodeKind::Pi(span) = self.data().kind else {
            return None;
        };
        let body = &self.doc.input[span.start as usize..span.end as usize];
        let split = body
            .as_bytes()
            .iter()
            .position(|&b| is_xml_ws_byte(b))
            .unwrap_or(body.len());
        let rest = body[split..].trim_start_matches([' ', '\t', '\r', '\n']);
        Some(Pi {
            target: &body[..split],
            value: (!rest.is_empty()).then_some(rest),
        })
    }

    #[inline]
    pub(crate) fn parent(self) -> Option<Node<'d>> {
        let pid = self.data().parent;
        (pid != NodeId::NONE).then_some(Node {
            doc: self.doc,
            id: pid,
        })
    }

    #[inline]
    pub(crate) fn children(self) -> Children<'d> {
        let next = match self.data().kind {
            NodeKind::Root { first_child } | NodeKind::Element { first_child, .. } => first_child,
            NodeKind::Text(_) | NodeKind::Comment(_) | NodeKind::Pi(_) => NodeId::NONE,
        };
        Children {
            doc: self.doc,
            next,
        }
    }

    #[inline]
    pub(crate) fn attributes(self) -> impl Iterator<Item = Attr<'d>> {
        let slice = match self.data().kind {
            NodeKind::Element {
                attrs_start,
                attrs_len,
                ..
            } => {
                let start = usize::from(attrs_start);
                &self.doc.attrs[start..start + usize::from(attrs_len)]
            }
            _ => &[],
        };
        let doc = self.doc;
        slice.iter().map(move |data| Attr { doc, data })
    }

    /// Iterates the element's own literal `xmlns` / `xmlns:*` declarations (omitting `xmlns:xml`),
    /// yielding `""` for the default namespace prefix or `xmlns=""` undeclaration URI.
    #[inline]
    pub(crate) fn own_namespaces(self) -> impl Iterator<Item = (&'d str, &'d str)> {
        let slice = match self.data().kind {
            NodeKind::Element {
                ns_start, ns_len, ..
            } => {
                let start = usize::from(ns_start);
                &self.doc.ns_decls[start..start + usize::from(ns_len)]
            }
            _ => &[],
        };
        let doc = self.doc;
        slice.iter().map(move |decl| {
            let prefix = slice_prefix(doc.input, decl.prefix_start, decl.prefix_len);
            let uri = doc.resolve_ns(decl.uri_id).unwrap_or("");
            (prefix, uri)
        })
    }
}

#[derive(Clone, Debug)]
pub(super) struct Children<'d> {
    doc: &'d XmlDoc<'d>,
    next: NodeId,
}

impl<'d> Iterator for Children<'d> {
    type Item = Node<'d>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let id = self.next;
        if id == NodeId::NONE {
            return None;
        }
        self.next = self.doc.nodes[id.0 as usize].next_sibling;
        Some(Node { doc: self.doc, id })
    }
}

/// Borrowed handle to a non-`xmlns` attribute on an element.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Attr<'d> {
    doc: &'d XmlDoc<'d>,
    data: &'d AttrData,
}

impl<'d> Attr<'d> {
    #[inline]
    pub(crate) fn name(self) -> &'d str {
        split_qname_at(
            self.doc.input,
            self.data.qname_start as usize,
            self.data.qname_len,
            self.data.prefix_len,
        )
        .2
    }

    #[inline]
    pub(crate) fn prefix(self) -> &'d str {
        split_qname_at(
            self.doc.input,
            self.data.qname_start as usize,
            self.data.qname_len,
            self.data.prefix_len,
        )
        .1
    }

    #[inline]
    pub(crate) fn namespace(self) -> Option<&'d str> {
        self.doc.resolve_ns(self.data.ns_id)
    }

    #[inline]
    pub(crate) fn value(self) -> &'d str {
        self.doc.resolve_str(self.data.value)
    }
}

/// Parsed processing instruction target and optional body.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Pi<'d> {
    pub(crate) target: &'d str,
    pub(crate) value: Option<&'d str>,
}

struct UriHashIndex {
    state: RandomState,
    buckets: HashMap<u64, u32, BuildHasherDefault<IdentityHasher>>,
    next: Vec<u32>,
}

impl UriHashIndex {
    fn new() -> Self {
        Self {
            state: RandomState::new(),
            buckets: HashMap::default(),
            next: Vec::new(),
        }
    }

    #[inline]
    fn lookup_hashed(
        &self,
        hash: u64,
        uri_str: &str,
        input: &str,
        arena: &str,
        ns_uris: &[XmlStr],
    ) -> Option<u32> {
        let mut cursor = self.buckets.get(&hash).copied().unwrap_or(u32::MAX);
        while cursor != u32::MAX {
            if resolve_xml_str(input, arena, ns_uris[cursor as usize]) == uri_str {
                return Some(cursor + 1);
            }
            cursor = self.next[cursor as usize];
        }
        None
    }

    #[inline]
    fn insert_hashed(&mut self, hash: u64, idx: u32, max_cap: usize) {
        let prev = self.buckets.insert(hash, idx).unwrap_or(u32::MAX);
        push_capped(&mut self.next, prev, max_cap);
    }

    /// Removes the most-recently-inserted index `idx` from the head of `hash`'s bucket chain.
    #[inline]
    fn pop_hashed(&mut self, hash: u64, idx: u32) {
        debug_assert_eq!(self.buckets.get(&hash).copied(), Some(idx));
        let prev = self.next[idx as usize];
        if prev == u32::MAX {
            self.buckets.remove(&hash);
        } else {
            self.buckets.insert(hash, prev);
        }
    }
}

/// Hash-chained URI interner indexing `ns_uris` without duplicating URI bytes across reallocations.
///
/// Linearly scans `ns_uris` while at most [`SMALL_URI_LIMIT`] distinct URIs are present,
/// allocating a random-seeded hash index only on the 17th distinct URI.
#[derive(Default)]
struct UriInterner {
    index: Option<UriHashIndex>,
}

impl UriInterner {
    fn intern(
        &mut self,
        uri: Cow<'_, str>,
        input: &str,
        arena: &mut String,
        ns_uris: &mut Vec<XmlStr>,
        max_cap: usize,
    ) -> u32 {
        let uri_str: &str = &uri;
        debug_assert!(!uri_str.is_empty());

        match &mut self.index {
            Some(index) => {
                let hash = index.state.hash_one(uri_str.as_bytes());
                if let Some(id) = index.lookup_hashed(hash, uri_str, input, arena, ns_uris) {
                    return id;
                }
                let xml_str = store_uri(uri, input, arena);
                let idx = ns_uris.len() as u32;
                push_capped(ns_uris, xml_str, max_cap);
                index.insert_hashed(hash, idx, max_cap);
                idx + 1
            }
            None => {
                if let Some(pos) = ns_uris
                    .iter()
                    .position(|&s| resolve_xml_str(input, arena, s) == uri_str)
                {
                    return pos as u32 + 1;
                }
                let xml_str = store_uri(uri, input, arena);
                let idx = ns_uris.len() as u32;
                push_capped(ns_uris, xml_str, max_cap);
                if ns_uris.len() > SMALL_URI_LIMIT {
                    let mut index = UriHashIndex::new();
                    reserve_capped(&mut index.next, ns_uris.len(), 4, max_cap);
                    for (i, &entry) in ns_uris.iter().enumerate() {
                        let hash = index
                            .state
                            .hash_one(resolve_xml_str(input, arena, entry).as_bytes());
                        index.insert_hashed(hash, i as u32, max_cap);
                    }
                    self.index = Some(index);
                }
                idx + 1
            }
        }
    }

    /// Truncates `ns_uris` and `arena` back to a checkpoint in exact `O(popped)` LIFO order.
    fn truncate_to(
        &mut self,
        input: &str,
        ns_uris: &mut Vec<XmlStr>,
        arena: &mut String,
        ns_uris_cp: usize,
        arena_cp: usize,
    ) {
        if ns_uris.len() > ns_uris_cp {
            if let Some(index) = &mut self.index {
                for i in (ns_uris_cp..ns_uris.len()).rev() {
                    let hash = index
                        .state
                        .hash_one(resolve_xml_str(input, arena, ns_uris[i]).as_bytes());
                    index.pop_hashed(hash, i as u32);
                }
                index.next.truncate(ns_uris_cp);
            }
            ns_uris.truncate(ns_uris_cp);
        }
        arena.truncate(arena_cp);
    }
}

struct PendingXmlns<'a> {
    prefix_start: u32,
    prefix_len: u32,
    uri: Cow<'a, str>,
}

#[derive(Clone, Copy)]
struct OpenFrame {
    id: NodeId,
    last_child: NodeId,
    ns_cp: u16,
    own_xmlns: u16,
    ns_uris_cp: u32,
    arena_cp: u32,
}

#[derive(Clone, Copy)]
enum PendingText {
    None,
    Borrowed { start: u32, len: u32 },
    Arena { start: u32 },
}

#[inline]
fn split_qname_at(
    input: &str,
    start: usize,
    qname_len: u32,
    prefix_len: u32,
) -> (&str, &str, &str) {
    let end = start + qname_len as usize;
    let qname = &input[start..end];
    if prefix_len == 0 {
        (qname, "", qname)
    } else {
        let plen = prefix_len as usize;
        (
            qname,
            &input[start..start + plen],
            &input[start + plen + 1..end],
        )
    }
}

#[inline]
fn slice_prefix(input: &str, start: u32, len: u32) -> &str {
    if len == 0 {
        ""
    } else {
        let s = start as usize;
        &input[s..s + len as usize]
    }
}

#[inline]
fn push_capped<T>(vec: &mut Vec<T>, item: T, max_cap: usize) {
    reserve_capped(vec, 1, 4, max_cap);
    vec.push(item);
}

#[inline]
fn resolve_xml_str<'a>(input: &'a str, arena: &'a str, s: XmlStr) -> &'a str {
    let len = s.len as usize;
    if len == 0 {
        return "";
    }
    if s.start_and_tag & ARENA_BIT != 0 {
        let start = (s.start_and_tag & !ARENA_BIT) as usize;
        &arena[start..start + len]
    } else {
        let start = s.start_and_tag as usize;
        &input[start..start + len]
    }
}

// Canonical XML 1.0 §2.1 forbids relative namespaces. Test the RFC 3986 scheme
// on the normalized value, not on the source spelling of character references.
fn has_uri_scheme(uri: &str) -> bool {
    let Some((scheme, _)) = uri.split_once(':') else {
        return false;
    };
    let mut bytes = scheme.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

#[inline]
fn push_arena_str(arena: &mut String, s: &str, max_arena: usize) -> XmlStr {
    if s.is_empty() {
        return XmlStr::EMPTY;
    }
    assert!(arena.len() <= i32::MAX as usize);
    let start = arena.len() as u32;
    reserve_str_capped(arena, s.len(), 64, max_arena);
    arena.push_str(s);
    assert!(arena.len() <= max_arena);
    XmlStr {
        start_and_tag: start | ARENA_BIT,
        len: s.len() as u32,
    }
}

#[inline]
fn store_uri(uri: Cow<'_, str>, input: &str, arena: &mut String) -> XmlStr {
    match uri {
        Cow::Borrowed(s) => XmlStr::borrowed(input, s),
        Cow::Owned(s) => push_arena_str(arena, &s, input.len()),
    }
}

#[inline]
fn push_text_with_cr(arena: &mut String, raw: &str, first_cr: Option<usize>) {
    match first_cr {
        None => arena.push_str(raw),
        Some(pos) => {
            arena.push_str(&raw[..pos]);
            let _ = for_each_eol_normalized::<Infallible>(&raw[pos..], |chunk| {
                arena.push_str(chunk);
                Ok(())
            });
        }
    }
}

#[inline]
fn map_parse_error(err: ParseError) -> CryptoError {
    match err {
        ParseError::DtdNotAllowed => CryptoError::DtdNotAllowed,
        ParseError::MaxDepthExceeded { max } => CryptoError::XmlDepthExceeded { max },
        ParseError::MaxNodesExceeded { max } => CryptoError::TooManyXmlNodes { max },
        ParseError::InputTooLarge { actual, max } => CryptoError::InputTooLarge { actual, max },
        other => CryptoError::InvalidXml(other.to_string()),
    }
}

#[inline]
fn bump_total_attrs(total: &Cell<usize>, max_total_attrs: usize) -> Result<(), ParseError> {
    let next = total.get().saturating_add(1);
    if next > max_total_attrs {
        return Err(ParseError::InvalidValue(format!(
            "XML total attribute count exceeds maximum {max_total_attrs}"
        )));
    }
    total.set(next);
    Ok(())
}

struct DomBuilder<'a> {
    input: &'a str,
    arena: String,
    nodes: Vec<NodeData>,
    attrs: Vec<AttrData>,
    ns_decls: Vec<NsDecl>,
    ns_uris: Vec<XmlStr>,
    open_stack: Vec<OpenFrame>,
    ns_scope: ScopedNsMap<'a, u32>,
    uri_intern: UriInterner,
    // `AttrScratch` drops byte storage above 64 KiB. An `=`-dense 4 MiB input retains
    // only the initial four nodes (4 × 44 B on 64-bit); unsigned probes omit nodes
    // and namespace declarations entirely, scoping up to 1,024 live namespace URIs.
    attr_scratch: AttrScratch,
    tag_xmlns: Vec<PendingXmlns<'a>>,
    root_last_child: NodeId,
    root_elem: NodeId,
    root_seen: bool,
    node_count: u32,
    max_xml_nodes: u32,
    max_nodes_cap: usize,
    max_xml_depth: usize,
    max_total_attrs: usize,
    total_attrs: usize,
    in_scope_xmlns: usize,
    pending_text: PendingText,
}

impl<'a> DomBuilder<'a> {
    fn new<const BUILD_DOM: bool>(
        input: &'a str,
        max_xml_nodes: u32,
        max_xml_depth: usize,
    ) -> Self {
        let max_nodes_cap = (max_xml_nodes as usize).max(1);
        let max_total_attrs = (max_xml_nodes as usize)
            .saturating_mul(8)
            .min(MAX_TOTAL_XML_ATTRS);
        let mut nodes = Vec::new();
        if BUILD_DOM {
            push_capped(
                &mut nodes,
                NodeData {
                    parent: NodeId::NONE,
                    next_sibling: NodeId::NONE,
                    kind: NodeKind::Root {
                        first_child: NodeId::NONE,
                    },
                },
                max_nodes_cap,
            );
        }
        Self {
            input,
            arena: String::new(),
            nodes,
            attrs: Vec::new(),
            ns_decls: Vec::new(),
            ns_uris: Vec::new(),
            open_stack: Vec::new(),
            ns_scope: ScopedNsMap::new(),
            uri_intern: UriInterner::default(),
            attr_scratch: AttrScratch::new(),
            tag_xmlns: Vec::new(),
            root_last_child: NodeId::NONE,
            root_elem: NodeId::NONE,
            root_seen: false,
            node_count: 1,
            max_xml_nodes,
            max_nodes_cap,
            max_xml_depth,
            max_total_attrs,
            total_attrs: 0,
            in_scope_xmlns: 0,
            pending_text: PendingText::None,
        }
    }

    #[inline]
    fn bump_node_count(&mut self) -> Result<(), CryptoError> {
        if self.node_count >= self.max_xml_nodes {
            return Err(CryptoError::TooManyXmlNodes {
                max: self.max_xml_nodes,
            });
        }
        self.node_count += 1;
        Ok(())
    }

    fn push_child(&mut self, kind: NodeKind) -> NodeId {
        let (parent, last_child) = match self.open_stack.last_mut() {
            Some(frame) => (frame.id, &mut frame.last_child),
            None => (NodeId::ROOT, &mut self.root_last_child),
        };
        let id = NodeId(self.nodes.len() as u32);
        push_capped(
            &mut self.nodes,
            NodeData {
                parent,
                next_sibling: NodeId::NONE,
                kind,
            },
            self.max_nodes_cap,
        );
        if *last_child == NodeId::NONE {
            debug_assert!(matches!(
                self.nodes[parent.0 as usize].kind,
                NodeKind::Root { .. } | NodeKind::Element { .. }
            ));
            if let NodeKind::Root { first_child } | NodeKind::Element { first_child, .. } =
                &mut self.nodes[parent.0 as usize].kind
            {
                *first_child = id;
            }
        } else {
            self.nodes[last_child.0 as usize].next_sibling = id;
        }
        *last_child = id;
        id
    }

    #[inline]
    fn flush_pending_text<const BUILD_DOM: bool>(&mut self) {
        let state = std::mem::replace(&mut self.pending_text, PendingText::None);
        if !BUILD_DOM {
            return;
        }
        let xml_str = match state {
            PendingText::None => return,
            PendingText::Borrowed { start, len } => XmlStr {
                start_and_tag: start,
                len,
            },
            PendingText::Arena { start } => XmlStr {
                start_and_tag: start | ARENA_BIT,
                len: (self.arena.len() - start as usize) as u32,
            },
        };
        if xml_str.len > 0 {
            self.push_child(NodeKind::Text(xml_str));
        }
    }

    #[inline]
    fn ensure_pending_text<const BUILD_DOM: bool>(&mut self) -> Result<bool, CryptoError> {
        if matches!(self.pending_text, PendingText::None) {
            self.bump_node_count()?;
            if !BUILD_DOM {
                self.pending_text = PendingText::Borrowed { start: 0, len: 0 };
            }
        }
        Ok(BUILD_DOM)
    }

    /// Transitions `pending_text` into `PendingText::Arena` and reserves `extra` bytes (capped).
    #[inline]
    fn begin_arena_text<const BUILD_DOM: bool>(
        &mut self,
        extra: usize,
    ) -> Result<bool, CryptoError> {
        if !self.ensure_pending_text::<BUILD_DOM>()? {
            return Ok(false);
        }
        let max_arena = self.input.len();
        assert!(self.arena.len() <= i32::MAX as usize);
        match self.pending_text {
            PendingText::None => {
                let start = self.arena.len() as u32;
                reserve_str_capped(&mut self.arena, extra, 64, max_arena);
                self.pending_text = PendingText::Arena { start };
            }
            PendingText::Borrowed { start, len } => {
                let arena_start = self.arena.len() as u32;
                let prev = &self.input[start as usize..start as usize + len as usize];
                reserve_str_capped(&mut self.arena, prev.len() + extra, 64, max_arena);
                self.arena.push_str(prev);
                self.pending_text = PendingText::Arena { start: arena_start };
            }
            PendingText::Arena { .. } => {
                reserve_str_capped(&mut self.arena, extra, 64, max_arena);
            }
        }
        Ok(true)
    }

    fn append_text_slice<const BUILD_DOM: bool>(
        &mut self,
        raw_bytes: &[u8],
    ) -> Result<(), CryptoError> {
        if raw_bytes.is_empty() {
            return Ok(());
        }
        if !BUILD_DOM {
            self.ensure_pending_text::<false>()?;
            return Ok(());
        }
        let raw = borrow_input_bytes(self.input, raw_bytes)
            .ok_or_else(|| CryptoError::InvalidXml("invalid UTF-8 in XML text".to_owned()))?;
        let first_cr = raw_bytes.iter().position(|&b| b == b'\r');
        if matches!(self.pending_text, PendingText::None) && first_cr.is_none() {
            self.bump_node_count()?;
            self.pending_text = PendingText::Borrowed {
                start: input_offset(self.input, raw) as u32,
                len: raw.len() as u32,
            };
            return Ok(());
        }
        if self.begin_arena_text::<BUILD_DOM>(raw.len())? {
            push_text_with_cr(&mut self.arena, raw, first_cr);
            assert!(self.arena.len() <= self.input.len());
        }
        Ok(())
    }

    fn append_text_char<const BUILD_DOM: bool>(&mut self, ch: char) -> Result<(), CryptoError> {
        if self.begin_arena_text::<BUILD_DOM>(ch.len_utf8())? {
            self.arena.push(ch);
            assert!(self.arena.len() <= self.input.len());
        }
        Ok(())
    }

    fn push_misc<const BUILD_DOM: bool>(
        &mut self,
        raw: &[u8],
        start: usize,
        end: usize,
        kind: impl FnOnce(Span) -> NodeKind,
    ) -> Result<(), CryptoError> {
        self.bump_node_count()?;
        if BUILD_DOM {
            debug_assert_eq!(raw, &self.input.as_bytes()[start..end]);
            self.push_child(kind(Span {
                start: start as u32,
                end: end as u32,
            }));
        }
        Ok(())
    }

    #[inline]
    fn close_scope<const BUILD_DOM: bool>(
        &mut self,
        ns_cp: usize,
        ns_uris_cp: usize,
        arena_cp: usize,
    ) {
        self.ns_scope.rollback(ns_cp);
        if !BUILD_DOM {
            self.uri_intern.truncate_to(
                self.input,
                &mut self.ns_uris,
                &mut self.arena,
                ns_uris_cp,
                arena_cp,
            );
        }
    }

    fn handle_start_tag<const BUILD_DOM: bool>(
        &mut self,
        tag: &BytesStart<'_>,
        prev_pos: usize,
        end_pos: usize,
        is_empty: bool,
    ) -> Result<(), CryptoError> {
        if self.root_seen && self.open_stack.is_empty() {
            return Err(CryptoError::InvalidXml(
                "multiple root elements in XML document".to_owned(),
            ));
        }
        if self.open_stack.len() >= self.max_xml_depth {
            return Err(CryptoError::XmlDepthExceeded {
                max: self.max_xml_depth,
            });
        }
        self.bump_node_count()?;

        let input = self.input;
        let max_total_attrs = self.max_total_attrs;
        debug_assert_eq!(input.as_bytes().get(prev_pos), Some(&b'<'));
        debug_assert_eq!(input.as_bytes().get(end_pos.wrapping_sub(1)), Some(&b'>'));

        let attrs_start = self.attrs.len();
        let mut non_xml_prefixed_count = 0usize;
        let total_attrs_cell = Cell::new(self.total_attrs);
        let attr_cap = if BUILD_DOM {
            max_total_attrs
        } else {
            max_total_attrs.min(MAX_XML_ATTRS_PER_ELEMENT)
        };

        let Self {
            arena,
            attrs,
            attr_scratch,
            tag_xmlns,
            in_scope_xmlns,
            ..
        } = self;
        let ((elem_prefix, elem_local), own_xmlns) = visit_valid_start_tag_attrs(
            tag,
            *in_scope_xmlns,
            attr_scratch,
            |xmlns_prefix, uri| {
                bump_total_attrs(&total_attrs_cell, max_total_attrs)?;
                if !uri.is_empty() && !has_uri_scheme(&uri) {
                    return Err(ParseError::InvalidValue(
                        "relative namespace URI".to_owned(),
                    ));
                }
                let (prefix_start, prefix_len) = match xmlns_prefix {
                    Some("xml") => return Ok(()),
                    None => (0, 0),
                    Some(p) => (input_offset(input, p) as u32, p.len() as u32),
                };
                let uri = match uri {
                    Cow::Borrowed(s) => Cow::Borrowed(borrow_input_str(input, s)),
                    Cow::Owned(s) => Cow::Owned(s),
                };
                tag_xmlns.push(PendingXmlns {
                    prefix_start,
                    prefix_len,
                    uri,
                });
                Ok(())
            },
            |aprefix, alocal, attr| {
                bump_total_attrs(&total_attrs_cell, max_total_attrs)?;
                let (ns_id, is_non_xml_prefixed) = match aprefix {
                    None => (NS_NONE, false),
                    Some("xml") => (NS_XML, false),
                    Some(_) => {
                        non_xml_prefixed_count += 1;
                        (NS_NONE, true)
                    }
                };
                if !BUILD_DOM && !is_non_xml_prefixed {
                    return Ok(());
                }
                let (qname_start, qname_len, prefix_len) = match aprefix {
                    None => (input_offset(input, alocal) as u32, alocal.len() as u32, 0),
                    Some(p) => (
                        input_offset(input, p) as u32,
                        (p.len() + 1 + alocal.len()) as u32,
                        p.len() as u32,
                    ),
                };
                let value = if BUILD_DOM {
                    match normalize_xml_attr(&attr)? {
                        Cow::Borrowed(s) => XmlStr::borrowed(input, s),
                        Cow::Owned(s) => push_arena_str(arena, &s, input.len()),
                    }
                } else {
                    XmlStr::EMPTY
                };
                push_capped(
                    attrs,
                    AttrData {
                        qname_start,
                        qname_len,
                        prefix_len,
                        ns_id,
                        value,
                    },
                    attr_cap,
                );
                Ok(())
            },
        )
        .map_err(map_parse_error)?;
        self.total_attrs = total_attrs_cell.get();

        debug_assert_eq!(
            input_offset(input, elem_prefix.unwrap_or(elem_local)),
            prev_pos + 1
        );
        let elem_prefix_len = elem_prefix.map_or(0, |p| p.len() as u32);
        let elem_qname_len =
            elem_prefix.map_or(elem_local.len(), |p| p.len() + 1 + elem_local.len()) as u32;

        let ns_cp = self.ns_scope.checkpoint();
        let ns_uris_cp = self.ns_uris.len();
        let arena_cp = self.arena.len();
        let ns_start = self.ns_decls.len();
        let uri_cap = if BUILD_DOM {
            max_total_attrs
        } else {
            max_total_attrs.min(MAX_XML_NS_IN_SCOPE)
        };
        for decl in self.tag_xmlns.drain(..) {
            let uri_id = if decl.uri.is_empty() {
                NS_NONE
            } else {
                self.uri_intern
                    .intern(decl.uri, input, &mut self.arena, &mut self.ns_uris, uri_cap)
            };
            let prefix = slice_prefix(input, decl.prefix_start, decl.prefix_len);
            self.ns_scope
                .set(prefix, (uri_id != NS_NONE).then_some(uri_id));
            if BUILD_DOM {
                push_capped(
                    &mut self.ns_decls,
                    NsDecl {
                        prefix_start: decl.prefix_start,
                        prefix_len: decl.prefix_len,
                        uri_id,
                    },
                    max_total_attrs,
                );
            }
        }

        let elem_ns_id = match elem_prefix {
            Some("xml") => NS_XML,
            Some(p) => self.ns_scope.get(p).ok_or_else(|| {
                CryptoError::InvalidXml(format!("unbound namespace prefix '{p}'"))
            })?,
            None => self.ns_scope.get("").unwrap_or(NS_NONE),
        };

        if non_xml_prefixed_count > 0 {
            let check_dups = non_xml_prefixed_count >= 2;
            if check_dups {
                self.attr_scratch.clear();
            }
            for attr_data in &mut self.attrs[attrs_start..] {
                if attr_data.prefix_len == 0 || attr_data.ns_id == NS_XML {
                    continue;
                }
                let (_, prefix, local) = split_qname_at(
                    input,
                    attr_data.qname_start as usize,
                    attr_data.qname_len,
                    attr_data.prefix_len,
                );
                let Some(ns_id) = self.ns_scope.get(prefix) else {
                    return Err(CryptoError::InvalidXml(format!(
                        "unbound attribute namespace prefix '{prefix}'"
                    )));
                };
                attr_data.ns_id = ns_id;
                if check_dups && !self.attr_scratch.insert_pair(ns_id, local.as_bytes()) {
                    let uri =
                        resolve_xml_str(input, &self.arena, self.ns_uris[(ns_id - 1) as usize]);
                    return Err(CryptoError::InvalidXml(format!(
                        "duplicate expanded XML attribute '{{{uri}}}{local}'"
                    )));
                }
            }
        }

        let elem_id = if BUILD_DOM {
            let attrs_len = (self.attrs.len() - attrs_start) as u16;
            let ns_len = (self.ns_decls.len() - ns_start) as u16;
            let kind = NodeKind::Element {
                first_child: NodeId::NONE,
                range_start: prev_pos as u32,
                range_end: end_pos as u32,
                qname_len: elem_qname_len,
                prefix_len: elem_prefix_len,
                ns_id: elem_ns_id,
                attrs_start: if attrs_len == 0 {
                    0
                } else {
                    attrs_start as u16
                },
                attrs_len,
                ns_start: if ns_len == 0 { 0 } else { ns_start as u16 },
                ns_len,
            };
            self.push_child(kind)
        } else {
            self.attrs.truncate(attrs_start);
            NodeId::NONE
        };

        if !self.root_seen {
            self.root_seen = true;
            self.root_elem = elem_id;
        }
        if is_empty {
            self.close_scope::<BUILD_DOM>(ns_cp, ns_uris_cp, arena_cp);
        } else {
            self.in_scope_xmlns += own_xmlns;
            push_capped(
                &mut self.open_stack,
                OpenFrame {
                    id: elem_id,
                    last_child: NodeId::NONE,
                    ns_cp: ns_cp as u16,
                    own_xmlns: own_xmlns as u16,
                    ns_uris_cp: ns_uris_cp as u32,
                    arena_cp: arena_cp as u32,
                },
                self.max_xml_depth,
            );
        }
        Ok(())
    }

    fn into_doc(self) -> XmlDoc<'a> {
        assert!(self.arena.len() <= self.input.len());
        XmlDoc {
            input: self.input,
            arena: self.arena,
            nodes: self.nodes,
            attrs: self.attrs,
            ns_decls: self.ns_decls,
            ns_uris: self.ns_uris,
            root_elem: self.root_elem,
        }
    }
}

#[inline]
fn has_attr_token_at(raw: &[u8], i: usize, name: &[u8]) -> bool {
    i > 0
        && is_xml_ws_byte(raw[i - 1])
        && raw[i..].starts_with(name)
        && raw
            .get(i + name.len())
            .is_some_and(|&b| b == b'=' || is_xml_ws_byte(b))
}

fn may_need_dom(xml: &str, allow_encrypted: bool, check_ids: bool) -> bool {
    let raw = xml.as_bytes();
    for (i, &b) in raw.iter().enumerate() {
        let matched = match b {
            b'S' => raw[i..].starts_with(b"Signature"),
            b'E' => allow_encrypted && raw[i..].starts_with(b"EncryptedAssertion"),
            b'I' => check_ids && has_attr_token_at(raw, i, b"ID"),
            b'x' => check_ids && has_attr_token_at(raw, i, b"xml:id"),
            _ => false,
        };
        if matched {
            return true;
        }
    }
    false
}

/// Strictly parses `xml` into a flat-arena [`XmlDoc`], enforcing XML 1.0, Namespaces 1.0,
/// DTD rejection, single-BOM stripping, and byte/node/depth/attribute bounds.
pub(crate) fn parse_xml(
    xml: &str,
    max_xml_bytes: usize,
    max_xml_nodes: u32,
    max_xml_depth: usize,
) -> Result<XmlDoc<'_>, CryptoError> {
    check_xml_len(xml, max_xml_bytes)?;
    parse_xml_inner::<true>(xml, max_xml_nodes, max_xml_depth)
}

/// Strictly parses `xml`, avoiding DOM arena allocation when no `Signature` (nor
/// `EncryptedAssertion` when `allow_encrypted`, nor `ID`/`xml:id` attribute token when
/// `check_ids`) is present — still performing full XML 1.0, namespace, depth, node-count, and
/// attribute validation before returning [`CryptoError::MissingSignature`].
pub(crate) fn parse_xml_or_missing_signature(
    xml: &str,
    max_xml_bytes: usize,
    max_xml_nodes: u32,
    max_xml_depth: usize,
    allow_encrypted: bool,
    check_ids: bool,
) -> Result<XmlDoc<'_>, CryptoError> {
    check_xml_len(xml, max_xml_bytes)?;
    if may_need_dom(xml, allow_encrypted, check_ids) {
        parse_xml_inner::<true>(xml, max_xml_nodes, max_xml_depth)
    } else {
        let _ = parse_xml_inner::<false>(xml, max_xml_nodes, max_xml_depth)?;
        Err(CryptoError::MissingSignature)
    }
}

#[cfg(test)]
pub(crate) fn parse_xml_validate_only(
    xml: &str,
    max_xml_bytes: usize,
    max_xml_nodes: u32,
    max_xml_depth: usize,
) -> Result<(), CryptoError> {
    check_xml_len(xml, max_xml_bytes)?;
    parse_xml_inner::<false>(xml, max_xml_nodes, max_xml_depth).map(|_| ())
}

fn parse_xml_inner<const BUILD_DOM: bool>(
    xml: &str,
    max_xml_nodes: u32,
    max_xml_depth: usize,
) -> Result<XmlDoc<'_>, CryptoError> {
    // Strip at most one leading UTF-8 BOM (and reject a second BOM, disallowed XML 1.0 §2.2
    // characters, and invalid prologs) before constructing `Reader::from_str`, because
    // `quick-xml`'s internal BOM skip does not advance `buffer_position()`.
    let input = prepare_xml_str(xml).map_err(map_parse_error)?;

    let mut reader = Reader::from_str(input);
    let cfg = reader.config_mut();
    cfg.expand_empty_elements = false;
    cfg.check_end_names = true;
    cfg.trim_markup_names_in_closing_tags = true;
    cfg.trim_text_start = false;
    cfg.trim_text_end = false;
    cfg.allow_dangling_amp = false;
    cfg.allow_unmatched_ends = false;

    let mut builder = DomBuilder::new::<BUILD_DOM>(input, max_xml_nodes, max_xml_depth);
    let mut saw_any_event = false;

    loop {
        let prev_pos = reader.buffer_position() as usize;
        let event = reader.read_event().map_err(|err| {
            if is_doctype_read_error(input, prev_pos, &err) {
                CryptoError::DtdNotAllowed
            } else {
                CryptoError::InvalidXml(err.to_string())
            }
        })?;
        let end_pos = reader.buffer_position() as usize;
        let was_any_event = saw_any_event;
        saw_any_event = true;

        if !matches!(
            event,
            Event::Text(_) | Event::CData(_) | Event::GeneralRef(_)
        ) {
            builder.flush_pending_text::<BUILD_DOM>();
        }

        let is_empty = matches!(event, Event::Empty(_));
        match event {
            Event::Start(tag) | Event::Empty(tag) => {
                builder.handle_start_tag::<BUILD_DOM>(&tag, prev_pos, end_pos, is_empty)?;
            }
            Event::End(_) => {
                let Some(frame) = builder.open_stack.pop() else {
                    return Err(CryptoError::InvalidXml(
                        "unmatched XML closing tag".to_owned(),
                    ));
                };
                builder.in_scope_xmlns -= usize::from(frame.own_xmlns);
                builder.close_scope::<BUILD_DOM>(
                    usize::from(frame.ns_cp),
                    frame.ns_uris_cp as usize,
                    frame.arena_cp as usize,
                );
                if BUILD_DOM {
                    debug_assert_eq!(input.as_bytes().get(end_pos.wrapping_sub(1)), Some(&b'>'));
                    if let NodeKind::Element { range_end, .. } =
                        &mut builder.nodes[frame.id.0 as usize].kind
                    {
                        *range_end = end_pos as u32;
                    }
                }
            }
            Event::Text(text) => {
                let raw: &[u8] = &text;
                if builder.open_stack.is_empty() {
                    if !is_xml_whitespace(raw) {
                        return Err(CryptoError::InvalidXml(
                            "unexpected text outside XML root element".to_owned(),
                        ));
                    }
                    continue;
                }
                if find_subslice(raw, b"]]>").is_some() {
                    return Err(CryptoError::InvalidXml(
                        "']]>' is not allowed in XML character data".to_owned(),
                    ));
                }
                builder.append_text_slice::<BUILD_DOM>(raw)?;
            }
            Event::CData(cdata) => {
                if builder.open_stack.is_empty() {
                    return Err(CryptoError::InvalidXml(
                        "unexpected CDATA section outside XML root element".to_owned(),
                    ));
                }
                builder.append_text_slice::<BUILD_DOM>(&cdata)?;
            }
            Event::GeneralRef(entity) => {
                if builder.open_stack.is_empty() {
                    return Err(CryptoError::InvalidXml(
                        "unexpected entity/character reference outside XML root element".to_owned(),
                    ));
                }
                let ch = resolve_xml_general_ref(&entity).map_err(map_parse_error)?;
                builder.append_text_char::<BUILD_DOM>(ch)?;
            }
            Event::Comment(comment) => {
                let raw: &[u8] = &comment;
                if is_invalid_xml_comment(raw) {
                    return Err(CryptoError::InvalidXml(
                        "invalid '--' or trailing '-' in XML comment".to_owned(),
                    ));
                }
                builder.push_misc::<BUILD_DOM>(
                    raw,
                    prev_pos + 4,
                    end_pos - 3,
                    NodeKind::Comment,
                )?;
            }
            Event::PI(pi) => {
                let raw: &[u8] = &pi;
                validate_xml_pi(raw).map_err(map_parse_error)?;
                builder.push_misc::<BUILD_DOM>(raw, prev_pos + 2, end_pos - 2, NodeKind::Pi)?;
            }
            Event::Decl(_) => {
                if was_any_event {
                    return Err(CryptoError::InvalidXml(
                        "XML declaration is only allowed at the start of the document".to_owned(),
                    ));
                }
            }
            Event::DocType(_) => return Err(CryptoError::DtdNotAllowed),
            Event::Eof => {
                if !builder.open_stack.is_empty() {
                    return Err(CryptoError::InvalidXml("unclosed XML element".to_owned()));
                }
                if !builder.root_seen {
                    return Err(CryptoError::XmlMissingRootElement);
                }
                break;
            }
        }
    }

    Ok(builder.into_doc())
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::collections::BTreeMap;
    use std::fmt::Write as _;
    use std::hash::BuildHasher as _;

    use hegel::TestCase;
    use hegel::generators as gs;

    use crate::error::CryptoError;

    use super::{
        SMALL_URI_LIMIT, ScopedNsMap, UriHashIndex, UriInterner, XmlStr, may_need_dom,
        parse_xml_inner, parse_xml_or_missing_signature, push_arena_str, resolve_xml_str,
    };

    #[test]
    fn validate_only_rolls_back_sibling_xmlns_and_skips_non_attr_id_substrings() {
        let mut xml = String::with_capacity(10_000 * 24 + 8);
        xml.push_str("<r>");
        for i in 0..10_000 {
            let _ = write!(xml, "<e xmlns=\"urn:\r{i}\"/>");
        }
        xml.push_str("</r>");

        let doc = parse_xml_inner::<false>(&xml, 131_072, 64).unwrap();
        assert!(doc.ns_uris.is_empty());
        assert!(doc.arena.is_empty());
        assert!(doc.nodes.is_empty());
        assert!(doc.attrs.is_empty());
        assert!(doc.ns_decls.is_empty());

        // Non-empty sibling crossing the 16-entry `UriInterner` promotion threshold also rolls back.
        let mut wide = String::from("<r><e");
        for i in 0..20 {
            let _ = write!(wide, " xmlns:p{i}=\"urn:\r{i}\"");
        }
        wide.push_str("><c xmlns=\"urn:child\"/></e></r>");
        let wide_doc = parse_xml_inner::<false>(&wide, 1024, 64).unwrap();
        assert!(wide_doc.ns_uris.is_empty());
        assert!(wide_doc.arena.is_empty());

        for fast in [
            "<NameID>foo</NameID>",
            "<r><NameIDFormat>u</NameIDFormat><e OID=\"1\" INVALID=\"2\" foo:ID=\"3\" myxml:id=\"4\"/></r>",
            "<r ID=\"1\" xml:id=\"2\"/>",
            "<r><EncryptedAssertion/></r>",
            "ID",
            " ID",
            " xml:id",
        ] {
            let check_ids = fast != "<r ID=\"1\" xml:id=\"2\"/>";
            let allow_enc = fast != "<r><EncryptedAssertion/></r>";
            assert!(
                !may_need_dom(fast, allow_enc, check_ids),
                "expected fast path for {fast:?}"
            );
        }
        assert!(matches!(
            parse_xml_or_missing_signature("<NameID>foo</NameID>", 1024, 64, 16, true, true),
            Err(CryptoError::MissingSignature)
        ));

        for slow in [
            "<r ID=\"1\"/>",
            "<r\tID =\"1\"/>",
            "<r\nxml:id=\"1\"/>",
            "<r\rxml:id\t=\"1\"/>",
            "<ds:Signature/>",
            "<Signature/>",
            "<saml:EncryptedAssertion/>",
        ] {
            assert!(
                may_need_dom(slow, true, true),
                "expected DOM path for {slow:?}"
            );
        }
    }

    #[test]
    fn uri_interner_forced_hash_collision_and_promotion_rollback() {
        let input = "urn:alpha urn:beta urn:gamma_placeholder_padding";
        let mut arena = String::new();
        let ns_uris = [
            XmlStr::borrowed(input, &input[0..9]),
            push_arena_str(&mut arena, "urn:beta", input.len()),
            XmlStr::borrowed(input, &input[19..28]),
        ];
        let mut index = UriHashIndex::new();
        const HASH: u64 = 0xCAFE_BABE_1234_5678;
        for idx in 0..3u32 {
            index.insert_hashed(HASH, idx, 16);
        }
        assert_eq!(index.buckets.len(), 1);
        assert_eq!(
            index.lookup_hashed(HASH, "urn:alpha", input, &arena, &ns_uris),
            Some(1)
        );
        assert_eq!(
            index.lookup_hashed(HASH, "urn:beta", input, &arena, &ns_uris),
            Some(2)
        );
        assert_eq!(
            index.lookup_hashed(HASH, "urn:gamma", input, &arena, &ns_uris),
            Some(3)
        );
        assert_eq!(
            index.lookup_hashed(HASH, "urn:miss", input, &arena, &ns_uris),
            None
        );

        index.pop_hashed(HASH, 2);
        index.next.truncate(2);
        assert_eq!(
            index.lookup_hashed(HASH, "urn:gamma", input, &arena, &ns_uris[..2]),
            None
        );
        assert_eq!(
            index.lookup_hashed(HASH, "urn:beta", input, &arena, &ns_uris[..2]),
            Some(2)
        );
        assert_eq!(
            index.lookup_hashed(HASH, "urn:alpha", input, &arena, &ns_uris[..2]),
            Some(1)
        );

        index.pop_hashed(HASH, 1);
        index.pop_hashed(HASH, 0);
        assert!(index.buckets.is_empty());

        // Verify linear-to-hash promotion threshold and `truncate_to`.
        let mut pool = String::new();
        for i in 0..20 {
            let _ = write!(pool, "u{i:02}");
        }
        let mut interner = UriInterner::default();
        let mut uris = Vec::new();
        let mut owned_arena = String::new();
        for i in 0..SMALL_URI_LIMIT {
            let id = interner.intern(
                Cow::Borrowed(&pool[i * 3..i * 3 + 3]),
                &pool,
                &mut owned_arena,
                &mut uris,
                32,
            );
            assert_eq!(id, i as u32 + 1);
        }
        assert!(interner.index.is_none());
        let id_17 = interner.intern(
            Cow::Owned("u16".to_owned()),
            &pool,
            &mut owned_arena,
            &mut uris,
            32,
        );
        assert_eq!(id_17, 17);
        assert!(interner.index.is_some());
        interner.truncate_to(&pool, &mut uris, &mut owned_arena, SMALL_URI_LIMIT, 0);
        assert_eq!(uris.len(), SMALL_URI_LIMIT);
        assert!(owned_arena.is_empty());
        interner.truncate_to(&pool, &mut uris, &mut owned_arena, 0, 0);
        assert!(uris.is_empty());
        let idx = interner.index.as_ref().unwrap();
        assert!(idx.buckets.is_empty());
        assert!(idx.next.is_empty());
    }

    const URI_COUNT: usize = 41;
    const PREFIX_POOL: &[&str] = &[
        "", "p0", "p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9", "p10", "p11", "p12", "p13",
        "p14", "p15", "p16", "p17", "p18", "p19", "p20", "p21", "p22", "p23", "p24", "p25", "p26",
        "p27", "p28", "p29", "p30", "p31", "p32", "p33", "p34", "p35", "p36", "p37", "p38", "p39",
    ];

    #[derive(Clone)]
    struct ScopeCheckpoint {
        ns_cp: usize,
        ns_uris_cp: usize,
        arena_cp: usize,
        model_uris: Vec<String>,
        model_scope: BTreeMap<&'static str, u32>,
    }

    struct InternAndScopeMachine {
        input: String,
        arena: String,
        ns_uris: Vec<XmlStr>,
        interner: UriInterner,
        scope: ScopedNsMap<'static, u32>,
        model_uris: Vec<String>,
        model_scope: BTreeMap<&'static str, u32>,
        checkpoints: Vec<ScopeCheckpoint>,
    }

    impl Default for InternAndScopeMachine {
        fn default() -> Self {
            let mut input = String::with_capacity(URI_COUNT * 3 + 1024);
            for i in 0..URI_COUNT {
                let _ = write!(input, "u{i:02}");
            }
            input.extend(std::iter::repeat_n(' ', 1024));
            Self {
                input,
                arena: String::new(),
                ns_uris: Vec::new(),
                interner: UriInterner::default(),
                scope: ScopedNsMap::new(),
                model_uris: Vec::new(),
                model_scope: BTreeMap::new(),
                checkpoints: Vec::new(),
            }
        }
    }

    impl InternAndScopeMachine {
        fn intern_uri_idx(&mut self, uri_idx: usize, owned: bool) -> u32 {
            let start = uri_idx * 3;
            let slice = &self.input[start..start + 3];
            let uri = if owned {
                Cow::Owned(slice.to_owned())
            } else {
                Cow::Borrowed(slice)
            };
            let expected = match self.model_uris.iter().position(|u| u == slice) {
                Some(pos) => pos as u32 + 1,
                None => {
                    self.model_uris.push(slice.to_owned());
                    self.model_uris.len() as u32
                }
            };
            let actual = self.interner.intern(
                uri,
                &self.input,
                &mut self.arena,
                &mut self.ns_uris,
                URI_COUNT,
            );
            assert_eq!(actual, expected);
            actual
        }
    }

    #[hegel::state_machine]
    impl InternAndScopeMachine {
        #[rule]
        fn intern_uri(&mut self, tc: TestCase) {
            let uri_idx = tc.draw(
                gs::integers::<usize>()
                    .min_value(0)
                    .max_value(URI_COUNT - 1),
            );
            let owned = tc.draw(gs::booleans());
            let _ = self.intern_uri_idx(uri_idx, owned);
        }

        #[rule]
        fn bind_prefix(&mut self, tc: TestCase) {
            let prefix = tc.draw(gs::sampled_from(PREFIX_POOL));
            let next = if tc.draw(gs::booleans()) {
                let uri_idx = tc.draw(
                    gs::integers::<usize>()
                        .min_value(0)
                        .max_value(URI_COUNT - 1),
                );
                let owned = tc.draw(gs::booleans());
                Some(self.intern_uri_idx(uri_idx, owned))
            } else {
                None
            };
            let prev = match next {
                Some(id) => self.model_scope.insert(prefix, id),
                None => self.model_scope.remove(prefix),
            };
            assert_eq!(self.scope.set(prefix, next), prev != next);
        }

        #[rule]
        fn checkpoint(&mut self, _: TestCase) {
            self.checkpoints.push(ScopeCheckpoint {
                ns_cp: self.scope.checkpoint(),
                ns_uris_cp: self.ns_uris.len(),
                arena_cp: self.arena.len(),
                model_uris: self.model_uris.clone(),
                model_scope: self.model_scope.clone(),
            });
        }

        #[rule]
        fn rollback(&mut self, tc: TestCase) {
            tc.assume(!self.checkpoints.is_empty());
            let idx = tc.draw(
                gs::integers::<usize>()
                    .min_value(0)
                    .max_value(self.checkpoints.len() - 1),
            );
            let cp = self.checkpoints[idx].clone();
            self.checkpoints.truncate(idx);
            self.scope.rollback(cp.ns_cp);
            assert_eq!(self.scope.undo_len(), cp.ns_cp);
            self.interner.truncate_to(
                &self.input,
                &mut self.ns_uris,
                &mut self.arena,
                cp.ns_uris_cp,
                cp.arena_cp,
            );
            self.model_uris = cp.model_uris;
            self.model_scope = cp.model_scope;
        }

        #[invariant(always_run)]
        fn matches_model(&self, _: TestCase) {
            assert_eq!(self.ns_uris.len(), self.model_uris.len());
            for (i, expected) in self.model_uris.iter().enumerate() {
                assert_eq!(
                    resolve_xml_str(&self.input, &self.arena, self.ns_uris[i]),
                    expected.as_str()
                );
            }
            if let Some(index) = &self.interner.index {
                assert_eq!(index.next.len(), self.ns_uris.len());
                let mut chain_total = 0usize;
                for &head in index.buckets.values() {
                    assert_ne!(head, u32::MAX);
                    let mut cur = head;
                    let mut prev = u32::MAX;
                    while cur != u32::MAX {
                        assert!(cur < prev, "bucket chain must be strictly decreasing");
                        assert!((cur as usize) < self.ns_uris.len());
                        prev = cur;
                        cur = index.next[cur as usize];
                        chain_total += 1;
                    }
                }
                assert_eq!(chain_total, self.ns_uris.len());
                for (i, expected) in self.model_uris.iter().enumerate() {
                    let hash = index.state.hash_one(expected.as_bytes());
                    assert_eq!(
                        index.lookup_hashed(
                            hash,
                            expected,
                            &self.input,
                            &self.arena,
                            &self.ns_uris
                        ),
                        Some(i as u32 + 1)
                    );
                }
            } else {
                assert!(self.ns_uris.len() <= SMALL_URI_LIMIT);
            }
            for &prefix in PREFIX_POOL {
                assert_eq!(
                    self.scope.get(prefix),
                    self.model_scope.get(prefix).copied()
                );
            }
            assert_eq!(self.scope.len(), self.model_scope.len());
            assert!(
                self.model_scope
                    .values()
                    .all(|&id| id >= 1 && (id as usize) <= self.ns_uris.len())
            );
        }
    }

    #[hegel::test]
    fn uri_interner_and_scoped_ns_map_match_model(tc: TestCase) {
        hegel::stateful::machine(InternAndScopeMachine::default())
            .steps(80)
            .run(tc);
    }
}
