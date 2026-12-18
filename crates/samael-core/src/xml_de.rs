//! Single-pass `quick_xml::Reader`-backed `serde::Deserializer` for XML 1.0 documents.
//!
//! Avoids `quick-xml`'s `NsReader`, `overlapped-lists` event replay buffer, and `has_nil`
//! linear scans while enforcing depth, node count, attribute, namespace, DTD, PI, comment,
//! entity, QName, and `xsi:nil` constraints inline in a single pass (including inside ignored
//! subtrees).

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::ops::Range;
use std::rc::Rc;

use quick_xml::events::attributes::Attribute;
use quick_xml::events::{BytesCData, BytesRef, BytesStart, BytesText, Event};
use quick_xml::{Reader, XmlVersion};
use serde::de::{self, DeserializeOwned, DeserializeSeed, IntoDeserializer};

use crate::ns::{
    DEFAULT_MAX_XML_DEPTH, DEFAULT_MAX_XML_NODES, MDUI_NAMESPACE, REMD_NAMESPACE,
    SAML_ASSERTION_NS, SAML_METADATA_NS, SAML_PROTOCOL_NS, XML_DSIG_NS, XML_ENC_NS, XML_ENC11_NS,
    XML_EXC_C14N_NS, XML_NAMESPACE, XML_XS_NS, XML_XSI_NS, XMLNS_NAMESPACE,
};
use crate::traits::{
    AttrScratch, ParseError, find_subslice, is_doctype_read_error, is_invalid_xml_comment,
    is_xml_whitespace, resolve_xml_general_ref, validate_xml_pi, visit_valid_start_tag_attrs,
};

const SMALL_NS_LIMIT: usize = 16;
const _: () = assert!(DEFAULT_MAX_XML_DEPTH <= u128::BITS as usize);

#[derive(Debug, thiserror::Error)]
#[error(transparent)]
struct DeErr(#[from] ParseError);

impl de::Error for DeErr {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(ParseError::Xml(msg.to_string()))
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum NsKind {
    Empty,
    Xml,
    Xmlns,
    Xsi,
    Remd,
    SamlAssertion,
    KnownSaml,
    Other,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct NsBinding {
    id: u32,
    kind: NsKind,
}

const STATIC_NS: &[(NsKind, &str)] = &[
    (NsKind::Empty, ""),
    (NsKind::Xml, XML_NAMESPACE),
    (NsKind::Xmlns, XMLNS_NAMESPACE),
    (NsKind::Xsi, XML_XSI_NS),
    (NsKind::Remd, REMD_NAMESPACE),
    (NsKind::SamlAssertion, SAML_ASSERTION_NS),
    (NsKind::KnownSaml, SAML_PROTOCOL_NS),
    (NsKind::KnownSaml, SAML_METADATA_NS),
    (NsKind::KnownSaml, XML_DSIG_NS),
    (NsKind::KnownSaml, XML_ENC_NS),
    (NsKind::KnownSaml, XML_ENC11_NS),
    (NsKind::KnownSaml, XML_EXC_C14N_NS),
    (NsKind::KnownSaml, MDUI_NAMESPACE),
    (NsKind::Other, XML_XS_NS),
];
const XML_BINDING: NsBinding = NsBinding {
    id: 1,
    kind: NsKind::Xml,
};
const XMLNS_BINDING: NsBinding = NsBinding {
    id: 2,
    kind: NsKind::Xmlns,
};
const FIRST_DYNAMIC_NS_ID: u32 = STATIC_NS.len() as u32;

/// Bounded, scoped XML namespace map with O(1) amortized push/pop and URI interning.
///
/// The empty string `""` represents the default namespace (`xmlns="..."`).
/// Reserved `xml` and `xmlns` bindings are handled inline without allocating.
struct NsScope<'de> {
    small: Vec<(&'de str, NsBinding)>,
    map: Option<HashMap<&'de str, NsBinding>>,
    undo: Vec<(&'de str, Option<NsBinding>)>,
    frame_counts: Vec<usize>,
    uri_to_id: HashMap<Rc<str>, u32>,
    id_to_uri: HashMap<u32, (Rc<str>, usize)>,
    next_uri_id: u32,
}

impl<'de> NsScope<'de> {
    fn new() -> Self {
        Self {
            small: Vec::new(),
            map: None,
            undo: Vec::new(),
            frame_counts: Vec::new(),
            uri_to_id: HashMap::new(),
            id_to_uri: HashMap::new(),
            next_uri_id: FIRST_DYNAMIC_NS_ID,
        }
    }

    #[inline]
    fn in_scope_len(&self) -> usize {
        self.undo.len()
    }

    #[inline]
    fn push_frame(&mut self, count: usize) {
        self.frame_counts.push(count);
    }

    fn intern_uri(&mut self, uri: &str) -> Result<NsBinding, ParseError> {
        for (idx, &(kind, known)) in STATIC_NS.iter().enumerate() {
            if uri == known {
                return Ok(NsBinding {
                    id: idx as u32,
                    kind,
                });
            }
        }
        if let Some(&id) = self.uri_to_id.get(uri) {
            if let Some((_, count)) = self.id_to_uri.get_mut(&id) {
                *count += 1;
            }
            return Ok(NsBinding {
                id,
                kind: NsKind::Other,
            });
        }
        let id = self.next_uri_id;
        self.next_uri_id = id.checked_add(1).ok_or_else(|| {
            ParseError::InvalidValue("XML namespace URI table exhausted".to_owned())
        })?;
        let shared: Rc<str> = Rc::from(uri);
        self.uri_to_id.insert(Rc::clone(&shared), id);
        self.id_to_uri.insert(id, (shared, 1));
        Ok(NsBinding {
            id,
            kind: NsKind::Other,
        })
    }

    fn release_uri(&mut self, id: u32) {
        if id < FIRST_DYNAMIC_NS_ID {
            return;
        }
        let remove = if let Some((_, count)) = self.id_to_uri.get_mut(&id) {
            *count -= 1;
            *count == 0
        } else {
            false
        };
        if remove && let Some((uri, _)) = self.id_to_uri.remove(&id) {
            self.uri_to_id.remove(&uri);
            if self.id_to_uri.is_empty() {
                self.next_uri_id = FIRST_DYNAMIC_NS_ID;
            }
        }
    }

    fn bind(&mut self, prefix: &'de str, uri: &str) -> Result<(), ParseError> {
        let binding = self.intern_uri(uri)?;
        if let Some(map) = &mut self.map {
            let prev = map.insert(prefix, binding);
            self.undo.push((prefix, prev));
            return Ok(());
        }
        if let Some((_, existing)) = self.small.iter_mut().find(|(p, _)| *p == prefix) {
            let prev = std::mem::replace(existing, binding);
            self.undo.push((prefix, Some(prev)));
            return Ok(());
        }
        if self.small.len() >= SMALL_NS_LIMIT {
            let mut map: HashMap<_, _> = self.small.drain(..).collect();
            map.insert(prefix, binding);
            self.map = Some(map);
        } else {
            self.small.push((prefix, binding));
        }
        self.undo.push((prefix, None));
        Ok(())
    }

    fn pop(&mut self) {
        let Some(count) = self.frame_counts.pop() else {
            return;
        };
        for _ in 0..count {
            let Some((prefix, prev)) = self.undo.pop() else {
                break;
            };
            let removed = if let Some(map) = &mut self.map {
                match prev {
                    Some(old) => map.insert(prefix, old),
                    None => map.remove(prefix),
                }
            } else if let Some(idx) = self.small.iter().position(|(p, _)| *p == prefix) {
                match prev {
                    Some(old) => Some(std::mem::replace(&mut self.small[idx].1, old)),
                    None => Some(self.small.swap_remove(idx).1),
                }
            } else {
                None
            };
            if let Some(binding) = removed {
                self.release_uri(binding.id);
            }
        }
    }

    fn get(&self, prefix: &str) -> Option<NsBinding> {
        match prefix {
            "xml" => return Some(XML_BINDING),
            "xmlns" => return Some(XMLNS_BINDING),
            _ => {}
        }
        if let Some(map) = &self.map {
            map.get(prefix).copied()
        } else {
            self.small
                .iter()
                .find(|(p, _)| *p == prefix)
                .map(|(_, b)| *b)
        }
    }

    fn uri_of(&self, id: u32) -> &str {
        STATIC_NS
            .get(id as usize)
            .map(|&(_, uri)| uri)
            .or_else(|| self.id_to_uri.get(&id).map(|(uri, _)| uri.as_ref()))
            .unwrap_or("")
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ElemNs {
    None,
    Empty,
    UnboundPrefix,
    SamlAssertion,
    KnownOther,
    Foreign,
}

impl ElemNs {
    const fn is_bound(self) -> bool {
        !matches!(self, Self::None | Self::UnboundPrefix)
    }

    const fn from_kind(kind: NsKind) -> Self {
        match kind {
            NsKind::SamlAssertion => Self::SamlAssertion,
            NsKind::KnownSaml | NsKind::Remd => Self::KnownOther,
            NsKind::Empty | NsKind::Xml | NsKind::Xmlns | NsKind::Xsi | NsKind::Other => {
                Self::Foreign
            }
        }
    }
}

#[derive(Copy, Clone, Default)]
struct ElemCtx {
    parent_is_conditions: bool,
    parent_has_bound_ns: bool,
    foreign: bool,
    as_value_field: bool,
    allow_siblings: bool,
}

enum AttrKey {
    Arena(Range<usize>),
    Static(&'static str),
}

struct ParsedAttr {
    key: AttrKey,
    value: Range<usize>,
}

struct StartInfo<'de> {
    local: &'de str,
    ns: ElemNs,
    attrs_start: usize,
    attrs_end: usize,
    arena_start: usize,
    is_nil: bool,
}

enum RawEvent<'de> {
    Start(BytesStart<'de>),
    Empty(BytesStart<'de>),
    End,
    Text(BytesText<'de>),
    CData(BytesCData<'de>),
    GeneralRef(BytesRef<'de>),
    Eof,
}

enum PendingRaw<'de> {
    Start(StartInfo<'de>),
    Empty(StartInfo<'de>),
    End,
    Eof,
}

enum Token<'de> {
    Start(StartInfo<'de>),
    End,
    Text { whitespace_only: bool },
    Eof,
}

struct XmlDeserializer<'de> {
    input: &'de str,
    reader: Reader<&'de [u8]>,
    saw_any_event: bool,
    reject_unbound_prefixes: bool,
    depth: usize,
    max_depth: usize,
    bound_ns_mask: u128,
    elem_count: u32,
    ns_scope: NsScope<'de>,
    attr_scratch: AttrScratch,
    attrs_pool: Vec<ParsedAttr>,
    attr_arena: String,
    pending_raw: Option<PendingRaw<'de>>,
    peeked_token: Option<Token<'de>>,
    text_cow: Cow<'de, str>,
    text_buf: String,
}

#[inline]
fn borrow_input_str<'de>(input: &'de str, sub: &str) -> &'de str {
    if sub.is_empty() {
        return "";
    }
    let start = (sub.as_ptr() as usize)
        .checked_sub(input.as_ptr() as usize)
        .expect("borrowed XML slice lies within input");
    let borrowed = &input[start..start + sub.len()];
    debug_assert_eq!(borrowed, sub);
    borrowed
}

fn push_normalized_attr(
    arena: &mut String,
    attr: &Attribute<'_>,
) -> Result<Range<usize>, ParseError> {
    let value = attr
        .normalized_value(XmlVersion::Implicit1_0)
        .map_err(|err| ParseError::InvalidValue(err.to_string()))?;
    let start = arena.len();
    arena.push_str(&value);
    Ok(start..arena.len())
}

fn trim_xml_ws(s: &str) -> &str {
    s.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'))
}

const fn is_foreign_element(
    ns: ElemNs,
    parent_is_conditions: bool,
    parent_has_bound_ns: bool,
) -> bool {
    if parent_is_conditions {
        matches!(ns, ElemNs::KnownOther | ElemNs::Foreign | ElemNs::Empty)
            || (parent_has_bound_ns && matches!(ns, ElemNs::None | ElemNs::UnboundPrefix))
    } else {
        matches!(ns, ElemNs::Foreign | ElemNs::Empty)
    }
}

fn check_xml_comment(body: &[u8]) -> Result<(), ParseError> {
    if is_invalid_xml_comment(body) {
        Err(ParseError::InvalidValue(
            "invalid '--' or trailing '-' in XML comment".to_owned(),
        ))
    } else {
        Ok(())
    }
}

fn check_no_cdata_end(bytes: &[u8]) -> Result<(), ParseError> {
    if find_subslice(bytes, b"]]>").is_some() {
        Err(ParseError::InvalidValue(
            "literal ']]>' is not allowed in XML text".to_owned(),
        ))
    } else {
        Ok(())
    }
}

fn xsi_nil_error() -> ParseError {
    ParseError::InvalidValue("element with xsi:nil=\"true\" must be empty".to_owned())
}

fn parse_xml_bool(raw: &str) -> Result<bool, DeErr> {
    match trim_xml_ws(raw) {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        other => Err(DeErr(ParseError::InvalidValue(format!(
            "invalid XML boolean value: {other:?}"
        )))),
    }
}

fn parse_single_char(raw: &str) -> Result<char, DeErr> {
    let mut chars = raw.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) => Ok(c),
        _ => Err(DeErr(ParseError::InvalidValue(
            "expected a single character".to_owned(),
        ))),
    }
}

impl<'de> XmlDeserializer<'de> {
    fn new(input: &'de str) -> Self {
        let mut reader = Reader::from_str(input);
        let cfg = reader.config_mut();
        cfg.expand_empty_elements = false;
        cfg.check_end_names = true;
        Self {
            input,
            reader,
            saw_any_event: false,
            reject_unbound_prefixes: false,
            depth: 0,
            max_depth: 0,
            bound_ns_mask: 0,
            elem_count: 0,
            ns_scope: NsScope::new(),
            attr_scratch: AttrScratch::new(),
            attrs_pool: Vec::new(),
            attr_arena: String::new(),
            pending_raw: None,
            peeked_token: None,
            text_cow: Cow::Borrowed(""),
            text_buf: String::new(),
        }
    }

    #[inline]
    fn count_element(&mut self) -> Result<(), ParseError> {
        if self.elem_count >= DEFAULT_MAX_XML_NODES {
            return Err(ParseError::MaxNodesExceeded {
                max: DEFAULT_MAX_XML_NODES,
            });
        }
        self.elem_count += 1;
        Ok(())
    }

    #[inline]
    fn truncate_attrs(&mut self, attrs_start: usize, arena_start: usize) {
        self.attrs_pool.truncate(attrs_start);
        self.attr_arena.truncate(arena_start);
    }

    #[inline]
    fn recycle_text_cow(&mut self) {
        if let Cow::Owned(buf) = std::mem::replace(&mut self.text_cow, Cow::Borrowed(""))
            && buf.capacity() > self.text_buf.capacity()
        {
            self.text_buf = buf;
        }
    }

    fn prepare_text_buf(&mut self, in_text: &mut bool, using_buf: &mut bool) {
        if !*in_text {
            self.recycle_text_cow();
            self.text_buf.clear();
            *in_text = true;
            *using_buf = true;
        } else if !*using_buf {
            self.text_buf.clear();
            self.text_buf.push_str(&self.text_cow);
            self.text_cow = Cow::Borrowed("");
            *using_buf = true;
        }
    }

    fn append_text_chunk(
        &mut self,
        in_text: &mut bool,
        using_buf: &mut bool,
        chunk: Cow<'de, str>,
    ) {
        if chunk.is_empty() {
            return;
        }
        if !*in_text {
            self.recycle_text_cow();
            *in_text = true;
            match chunk {
                Cow::Borrowed(s) => self.text_cow = Cow::Borrowed(s),
                Cow::Owned(s) => {
                    if s.capacity() >= self.text_buf.capacity() {
                        self.text_buf = s;
                    } else {
                        self.text_buf.clear();
                        self.text_buf.push_str(&s);
                    }
                    *using_buf = true;
                }
            }
            return;
        }
        self.prepare_text_buf(in_text, using_buf);
        self.text_buf.push_str(&chunk);
    }

    fn map_read_error(&self, prev_pos: usize, err: quick_xml::Error) -> ParseError {
        if is_doctype_read_error(self.input, prev_pos, &err) {
            ParseError::DtdNotAllowed
        } else {
            ParseError::Xml(err.to_string())
        }
    }

    #[inline]
    fn leave_element(&mut self) {
        self.ns_scope.pop();
        self.depth = self.depth.saturating_sub(1);
        self.bound_ns_mask &= !(1u128 << self.depth);
    }

    fn enter_start_tag(
        &mut self,
        tag: &BytesStart<'de>,
        collect_attrs: bool,
    ) -> Result<StartInfo<'de>, ParseError> {
        self.enter_start_tag_with_ns(tag, collect_attrs)
            .map(|(info, _)| info)
    }

    fn enter_start_tag_with_ns(
        &mut self,
        tag: &BytesStart<'de>,
        collect_attrs: bool,
    ) -> Result<(StartInfo<'de>, Option<u32>), ParseError> {
        if self.depth >= DEFAULT_MAX_XML_DEPTH {
            return Err(ParseError::MaxDepthExceeded {
                max: DEFAULT_MAX_XML_DEPTH,
            });
        }
        let attrs_start = self.attrs_pool.len();
        let arena_start = self.attr_arena.len();
        let input = self.input;
        let ns_scope = &mut self.ns_scope;
        let attrs_pool = &mut self.attrs_pool;
        let attr_arena = &mut self.attr_arena;
        let in_scope_xmlns = ns_scope.in_scope_len();
        let mut bound = 0usize;
        let mut first_prefixed = None;
        let mut extra_prefixed = Vec::new();

        let ((elem_prefix, elem_local), _own_xmlns) = visit_valid_start_tag_attrs(
            tag,
            in_scope_xmlns,
            &mut self.attr_scratch,
            |xmlns_prefix, uri| {
                let prefix = match xmlns_prefix {
                    Some("xml") => return Ok(()),
                    None => "",
                    Some(p) => borrow_input_str(input, p),
                };
                ns_scope.bind(prefix, uri)?;
                bound += 1;
                Ok(())
            },
            |aprefix, alocal, attr| {
                match aprefix {
                    None | Some("xml") if collect_attrs => {
                        let key_start = attr_arena.len();
                        attr_arena.push_str(if aprefix.is_some() { "@xml:" } else { "@" });
                        attr_arena.push_str(alocal);
                        let key = AttrKey::Arena(key_start..attr_arena.len());
                        let value = push_normalized_attr(attr_arena, &attr)?;
                        attrs_pool.push(ParsedAttr { key, value });
                    }
                    None | Some("xml") => {}
                    Some(p) => {
                        if first_prefixed.is_none() {
                            first_prefixed = Some((p, alocal, attr));
                        } else {
                            extra_prefixed.push((p, alocal, attr));
                        }
                    }
                }
                Ok(())
            },
        )?;

        self.ns_scope.push_frame(bound);
        let (elem_ns, elem_ns_id) = match elem_prefix {
            Some(prefix) => match self.ns_scope.get(prefix) {
                Some(b) => (ElemNs::from_kind(b.kind), Some(b.id)),
                None => {
                    if self.reject_unbound_prefixes {
                        return Err(ParseError::InvalidValue(format!(
                            "unbound namespace prefix `{prefix}`"
                        )));
                    }
                    (ElemNs::UnboundPrefix, None)
                }
            },
            None => match self.ns_scope.get("") {
                None => (ElemNs::None, None),
                Some(b) if b.kind == NsKind::Empty => (ElemNs::Empty, Some(b.id)),
                Some(b) => (ElemNs::from_kind(b.kind), Some(b.id)),
            },
        };
        let local = borrow_input_str(self.input, elem_local);

        let mut is_nil = false;
        let check_expanded_dups = !extra_prefixed.is_empty();
        if check_expanded_dups {
            self.attr_scratch.clear();
        }
        for (aprefix, alocal, attr) in first_prefixed.into_iter().chain(extra_prefixed) {
            let binding = self.ns_scope.get(aprefix);
            if binding.is_none() && self.reject_unbound_prefixes {
                return Err(ParseError::InvalidValue(format!(
                    "unbound attribute namespace prefix `{aprefix}`"
                )));
            }
            if check_expanded_dups
                && let Some(b) = binding
                && !self.attr_scratch.insert_pair(b.id, alocal.as_bytes())
            {
                let uri = self.ns_scope.uri_of(b.id);
                return Err(ParseError::InvalidValue(format!(
                    "duplicate expanded XML attribute '{{{uri}}}{alocal}'"
                )));
            }
            let ans_kind = binding.map(|b| b.kind);
            let mapped_key = match ans_kind {
                Some(NsKind::Remd) if alocal == "contactType" => "@remd:contactType",
                Some(NsKind::Xsi) if alocal == "type" => "@xsi:type",
                _ => "@{}",
            };
            if ans_kind == Some(NsKind::Xsi) && alocal == "nil" {
                let value = attr
                    .normalized_value(XmlVersion::Implicit1_0)
                    .map_err(|err| ParseError::InvalidValue(err.to_string()))?;
                is_nil = parse_xml_bool(&value).map_err(|e| e.0)?;
            }
            if collect_attrs {
                let value = if mapped_key == "@{}" {
                    0..0
                } else {
                    push_normalized_attr(&mut self.attr_arena, &attr)?
                };
                self.attrs_pool.push(ParsedAttr {
                    key: AttrKey::Static(mapped_key),
                    value,
                });
            }
        }

        if elem_ns.is_bound() {
            self.bound_ns_mask |= 1u128 << self.depth;
        }
        let attrs_end = self.attrs_pool.len();
        self.depth += 1;
        self.max_depth = self.max_depth.max(self.depth);
        Ok((
            StartInfo {
                local,
                ns: elem_ns,
                attrs_start,
                attrs_end,
                arena_start,
                is_nil,
            },
            elem_ns_id,
        ))
    }

    fn read_root_start(
        &mut self,
        expected_root: Option<(&[&str], &str, bool)>,
    ) -> Result<StartInfo<'de>, ParseError> {
        let (tag, is_empty) = loop {
            match self.read_content_event()? {
                RawEvent::Start(tag) => break (tag, false),
                RawEvent::Empty(tag) => break (tag, true),
                RawEvent::Text(text) => {
                    let content = text
                        .xml_content(XmlVersion::Implicit1_0)
                        .map_err(|err| ParseError::InvalidValue(err.to_string()))?;
                    if !is_xml_whitespace(content.as_bytes()) {
                        return Err(ParseError::InvalidXmlDeclaration(
                            "unexpected content in XML prolog".to_owned(),
                        ));
                    }
                }
                RawEvent::Eof => {
                    return Err(ParseError::Xml(
                        "unexpected EOF before XML root element".to_owned(),
                    ));
                }
                RawEvent::CData(_) | RawEvent::GeneralRef(_) | RawEvent::End => {
                    return Err(ParseError::InvalidXmlDeclaration(
                        "unexpected content in XML prolog".to_owned(),
                    ));
                }
            }
        };
        let (info, bound_ns_id) = self.enter_start_tag_with_ns(&tag, true)?;
        if let Some((expected_locals, expected_ns, require_ns)) = expected_root {
            if !expected_locals.contains(&info.local) {
                return Err(ParseError::InvalidValue(format!(
                    "unexpected root element `{}`",
                    info.local
                )));
            }
            // Resolve while the root's namespace frame is still active (before leaving an
            // empty root element releases any dynamic URI entry).
            let bound_ns = bound_ns_id.map(|id| self.ns_scope.uri_of(id));
            let ns_mismatch = if require_ns {
                bound_ns != Some(expected_ns)
            } else {
                bound_ns.is_some_and(|uri| uri != expected_ns)
            };
            if ns_mismatch {
                return Err(ParseError::InvalidValue(format!(
                    "unexpected root namespace for `{}`",
                    info.local
                )));
            }
        }
        if is_empty {
            self.leave_element();
            self.pending_raw = Some(PendingRaw::End);
        }
        Ok(info)
    }

    fn read_content_event(&mut self) -> Result<RawEvent<'de>, ParseError> {
        loop {
            let prev_pos = self.reader.buffer_position() as usize;
            let event = self
                .reader
                .read_event()
                .map_err(|err| self.map_read_error(prev_pos, err))?;
            let was_any = self.saw_any_event;
            self.saw_any_event = true;
            match event {
                Event::DocType(_) => return Err(ParseError::DtdNotAllowed),
                Event::Decl(_) if was_any => {
                    return Err(ParseError::InvalidXmlDeclaration(
                        "XML declaration is only allowed at the start of the document".to_owned(),
                    ));
                }
                Event::Decl(_) => {}
                Event::PI(pi) => validate_xml_pi(pi.as_ref())?,
                Event::Comment(comment) => check_xml_comment(comment.as_ref())?,
                Event::Start(tag) => {
                    self.count_element()?;
                    return Ok(RawEvent::Start(tag));
                }
                Event::Empty(tag) => {
                    self.count_element()?;
                    return Ok(RawEvent::Empty(tag));
                }
                Event::End(_) => return Ok(RawEvent::End),
                Event::Text(text) => {
                    check_no_cdata_end(text.as_ref())?;
                    return Ok(RawEvent::Text(text));
                }
                Event::CData(cdata) => return Ok(RawEvent::CData(cdata)),
                Event::GeneralRef(entity) => return Ok(RawEvent::GeneralRef(entity)),
                Event::Eof => return Ok(RawEvent::Eof),
            }
        }
    }

    fn emit_pending_raw(&mut self, raw: PendingRaw<'de>) -> Token<'de> {
        match raw {
            PendingRaw::Start(info) => Token::Start(info),
            PendingRaw::Empty(info) => {
                self.pending_raw = Some(PendingRaw::End);
                Token::Start(info)
            }
            PendingRaw::End => Token::End,
            PendingRaw::Eof => Token::Eof,
        }
    }

    fn next_token(&mut self) -> Result<Token<'de>, ParseError> {
        if let Some(tok) = self.peeked_token.take() {
            return Ok(tok);
        }
        if let Some(raw) = self.pending_raw.take() {
            return Ok(self.emit_pending_raw(raw));
        }
        let mut in_text = false;
        let mut using_buf = false;
        loop {
            let raw = match self.read_content_event()? {
                RawEvent::Text(text) => {
                    let content = text
                        .xml_content(XmlVersion::Implicit1_0)
                        .map_err(|err| ParseError::InvalidValue(err.to_string()))?;
                    self.append_text_chunk(&mut in_text, &mut using_buf, content);
                    continue;
                }
                RawEvent::CData(cdata) => {
                    let content = cdata
                        .xml_content(XmlVersion::Implicit1_0)
                        .map_err(|err| ParseError::InvalidValue(err.to_string()))?;
                    self.append_text_chunk(&mut in_text, &mut using_buf, content);
                    continue;
                }
                RawEvent::GeneralRef(entity) => {
                    let ch = resolve_xml_general_ref(entity.as_ref())?;
                    self.prepare_text_buf(&mut in_text, &mut using_buf);
                    self.text_buf.push(ch);
                    continue;
                }
                RawEvent::Start(tag) => PendingRaw::Start(self.enter_start_tag(&tag, true)?),
                RawEvent::Empty(tag) => {
                    let info = self.enter_start_tag(&tag, true)?;
                    self.leave_element();
                    PendingRaw::Empty(info)
                }
                RawEvent::End => {
                    self.leave_element();
                    PendingRaw::End
                }
                RawEvent::Eof => PendingRaw::Eof,
            };
            if in_text {
                if using_buf {
                    self.text_cow = Cow::Owned(std::mem::take(&mut self.text_buf));
                }
                self.pending_raw = Some(raw);
                return Ok(Token::Text {
                    whitespace_only: is_xml_whitespace(self.text_cow.as_bytes()),
                });
            }
            return Ok(self.emit_pending_raw(raw));
        }
    }

    fn skip_current_element(
        &mut self,
        attrs_start: usize,
        arena_start: usize,
        is_nil: bool,
    ) -> Result<(), ParseError> {
        self.skip_current_element_from(attrs_start, arena_start, 1, u128::from(is_nil))
    }

    fn skip_current_element_from(
        &mut self,
        attrs_start: usize,
        arena_start: usize,
        mut rel_depth: usize,
        mut nil_mask: u128,
    ) -> Result<(), ParseError> {
        debug_assert!((1..=DEFAULT_MAX_XML_DEPTH).contains(&rel_depth));
        while rel_depth > 0 {
            let current_nil = (nil_mask & (1u128 << (rel_depth - 1))) != 0;
            let (child_nil, is_end, has_content, is_eof) =
                if let Some(tok) = self.peeked_token.take() {
                    match tok {
                        Token::Start(info) => (Some(info.is_nil), false, false, false),
                        Token::Text { .. } => (None, false, true, false),
                        Token::End => (None, true, false, false),
                        Token::Eof => (None, false, false, true),
                    }
                } else if let Some(raw) = self.pending_raw.take() {
                    match raw {
                        PendingRaw::Start(info) => (Some(info.is_nil), false, false, false),
                        PendingRaw::Empty(_) => (None, false, true, false),
                        PendingRaw::End => (None, true, false, false),
                        PendingRaw::Eof => (None, false, false, true),
                    }
                } else {
                    match self.read_content_event()? {
                        RawEvent::Start(tag) => {
                            let info = self.enter_start_tag(&tag, false)?;
                            (Some(info.is_nil), false, false, false)
                        }
                        RawEvent::Empty(tag) => {
                            let _ = self.enter_start_tag(&tag, false)?;
                            self.leave_element();
                            (None, false, true, false)
                        }
                        RawEvent::End => {
                            self.leave_element();
                            (None, true, false, false)
                        }
                        RawEvent::Text(text) => (None, false, !text.as_ref().is_empty(), false),
                        RawEvent::CData(cdata) => (None, false, !cdata.as_ref().is_empty(), false),
                        RawEvent::GeneralRef(entity) => {
                            let _ = resolve_xml_general_ref(entity.as_ref())?;
                            (None, false, true, false)
                        }
                        RawEvent::Eof => (None, false, false, true),
                    }
                };
            if is_eof {
                return Err(ParseError::Xml(
                    "unexpected EOF while skipping XML element".to_owned(),
                ));
            }
            if is_end {
                nil_mask &= !(1u128 << (rel_depth - 1));
                rel_depth -= 1;
            } else if let Some(nil) = child_nil {
                if current_nil {
                    return Err(xsi_nil_error());
                }
                rel_depth += 1;
                if nil {
                    nil_mask |= 1u128 << (rel_depth - 1);
                }
            } else if has_content && current_nil {
                return Err(xsi_nil_error());
            }
        }
        self.truncate_attrs(attrs_start, arena_start);
        Ok(())
    }

    fn read_element_text(
        &mut self,
        attrs_start: usize,
        arena_start: usize,
        is_nil: bool,
        child_err: impl FnOnce() -> ParseError,
    ) -> Result<(), ParseError> {
        self.truncate_attrs(attrs_start, arena_start);
        match self.next_token()? {
            Token::End => {
                self.recycle_text_cow();
                Ok(())
            }
            Token::Text { .. } => {
                if is_nil {
                    return Err(xsi_nil_error());
                }
                match self.next_token()? {
                    Token::End => Ok(()),
                    Token::Start(_) => Err(child_err()),
                    Token::Eof => Err(ParseError::Xml(
                        "unexpected EOF while reading XML element text".to_owned(),
                    )),
                    Token::Text { .. } => Err(ParseError::Xml(
                        "unexpected adjacent XML text token".to_owned(),
                    )),
                }
            }
            Token::Start(_) => Err(if is_nil { xsi_nil_error() } else { child_err() }),
            Token::Eof => Err(ParseError::Xml(
                "unexpected EOF while reading XML element text".to_owned(),
            )),
        }
    }

    fn finish_epilogue(&mut self) -> Result<(), ParseError> {
        let mut saw_trailing = false;
        let mut trailing_depth = self.depth;
        debug_assert!(self.peeked_token.is_none());
        if let Some(raw) = self.pending_raw.take() {
            match raw {
                PendingRaw::Start(_) | PendingRaw::Empty(_) | PendingRaw::End => {
                    saw_trailing = true;
                }
                PendingRaw::Eof => return Ok(()),
            }
        }
        loop {
            match self.read_content_event() {
                Ok(RawEvent::Start(_)) => {
                    trailing_depth += 1;
                    if trailing_depth > DEFAULT_MAX_XML_DEPTH {
                        return Err(ParseError::MaxDepthExceeded {
                            max: DEFAULT_MAX_XML_DEPTH,
                        });
                    }
                    saw_trailing = true;
                }
                Ok(RawEvent::Empty(_)) => {
                    if trailing_depth + 1 > DEFAULT_MAX_XML_DEPTH {
                        return Err(ParseError::MaxDepthExceeded {
                            max: DEFAULT_MAX_XML_DEPTH,
                        });
                    }
                    saw_trailing = true;
                }
                Ok(RawEvent::End) => {
                    trailing_depth = trailing_depth.saturating_sub(1);
                    saw_trailing = true;
                }
                Ok(RawEvent::Text(text)) => {
                    if !is_xml_whitespace(text.as_ref()) {
                        saw_trailing = true;
                    }
                }
                Ok(RawEvent::CData(_) | RawEvent::GeneralRef(_)) => saw_trailing = true,
                Ok(RawEvent::Eof) => break,
                Err(ParseError::Xml(_)) if saw_trailing => break,
                Err(err) => return Err(err),
            }
        }
        if saw_trailing {
            Err(ParseError::TrailingContent)
        } else {
            Ok(())
        }
    }
}

struct ElementDeserializer<'a, 'de> {
    de: &'a mut XmlDeserializer<'de>,
    start: StartInfo<'de>,
    ctx: ElemCtx,
}

impl<'a, 'de> ElementDeserializer<'a, 'de> {
    #[inline]
    fn mapped_key(&self) -> &'de str {
        if self.ctx.foreign {
            "{}"
        } else {
            self.start.local
        }
    }

    fn reject_if_value_field(&self) -> Result<(), DeErr> {
        if self.ctx.as_value_field {
            Err(DeErr(ParseError::InvalidValue(
                "unexpected child element in text content".to_owned(),
            )))
        } else {
            Ok(())
        }
    }

    fn load_scalar_text(&mut self) -> Result<(), DeErr> {
        self.reject_if_value_field()?;
        self.de
            .read_element_text(
                self.start.attrs_start,
                self.start.arena_start,
                self.start.is_nil,
                || ParseError::InvalidValue("unexpected child element in text content".to_owned()),
            )
            .map_err(DeErr)
    }

    fn read_scalar_text(mut self) -> Result<&'a str, DeErr> {
        self.load_scalar_text()?;
        Ok(&self.de.text_cow)
    }
}

macro_rules! impl_scalar_de {
    ($get:expr) => {
        fn deserialize_bool<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            visitor.visit_bool(parse_xml_bool(($get)(self)?)?)
        }

        fn deserialize_char<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            visitor.visit_char(parse_single_char(($get)(self)?)?)
        }

        fn deserialize_bytes<V: de::Visitor<'de>>(
            self,
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            visitor.visit_bytes(($get)(self)?.as_bytes())
        }

        fn deserialize_option<V: de::Visitor<'de>>(
            self,
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            // Never turn `xsi:nil="true"` on a present element into `None`.
            visitor.visit_some(self)
        }

        fn deserialize_newtype_struct<V: de::Visitor<'de>>(
            self,
            _name: &'static str,
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            visitor.visit_newtype_struct(self)
        }

        impl_scalar_de!(
            @num $get,
            (deserialize_i8, visit_i8, i8),
            (deserialize_i16, visit_i16, i16),
            (deserialize_i32, visit_i32, i32),
            (deserialize_i64, visit_i64, i64),
            (deserialize_u8, visit_u8, u8),
            (deserialize_u16, visit_u16, u16),
            (deserialize_u32, visit_u32, u32),
            (deserialize_u64, visit_u64, u64),
            (deserialize_f32, visit_f32, f32),
            (deserialize_f64, visit_f64, f64),
        );
    };
    (@num $get:expr, $(($method:ident, $visit:ident, $ty:ty)),+ $(,)?) => {
        $(
            fn $method<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
                let parsed = trim_xml_ws(($get)(self)?)
                    .parse::<$ty>()
                    .map_err(|err| DeErr(ParseError::InvalidValue(err.to_string())))?;
                visitor.$visit(parsed)
            }
        )+
    };
}

macro_rules! forward_de_methods {
    ($(fn $method:ident($($arg:ident: $ty:ty),*) -> $target:ident;)+) => {
        $(
            fn $method<V: de::Visitor<'de>>(self, $($arg: $ty,)* visitor: V) -> Result<V::Value, Self::Error> {
                $(let _ = $arg;)*
                self.$target(visitor)
            }
        )+
    };
}

impl<'de> de::Deserializer<'de> for ElementDeserializer<'_, 'de> {
    type Error = DeErr;

    fn deserialize_any<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_struct("", &[], visitor)
    }

    impl_scalar_de!(ElementDeserializer::read_scalar_text);

    fn deserialize_string<V: de::Visitor<'de>>(
        mut self,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.load_scalar_text()?;
        match std::mem::replace(&mut self.de.text_cow, Cow::Borrowed("")) {
            Cow::Borrowed(s) => visitor.visit_borrowed_str(s),
            Cow::Owned(s) => {
                if s.capacity() <= s.len().saturating_mul(2).max(256) {
                    visitor.visit_string(s)
                } else {
                    let res = visitor.visit_str(&s);
                    if s.capacity() > self.de.text_buf.capacity() {
                        self.de.text_buf = s;
                    }
                    res
                }
            }
        }
    }

    fn deserialize_unit<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.reject_if_value_field()?;
        self.de.skip_current_element(
            self.start.attrs_start,
            self.start.arena_start,
            self.start.is_nil,
        )?;
        visitor.visit_unit()
    }

    fn deserialize_seq<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let expected_key = self.mapped_key();
        let mut seq = ConsecutiveElemSeqAccess {
            de: self.de,
            first: Some(self.start),
            expected_key,
            ctx: self.ctx,
        };
        let res = visitor.visit_seq(&mut seq);
        if let Some(start) = seq.first.take() {
            self.de.truncate_attrs(start.attrs_start, start.arena_start);
            if res.is_ok() {
                self.de
                    .skip_current_element(start.attrs_start, start.arena_start, start.is_nil)?;
            }
        }
        res
    }

    serde::forward_to_deserialize_any! { map }

    forward_de_methods! {
        fn deserialize_str() -> deserialize_string;
        fn deserialize_identifier() -> deserialize_string;
        fn deserialize_byte_buf() -> deserialize_bytes;
        fn deserialize_unit_struct(name: &'static str) -> deserialize_unit;
        fn deserialize_tuple(len: usize) -> deserialize_seq;
        fn deserialize_tuple_struct(name: &'static str, len: usize) -> deserialize_seq;
    }

    fn deserialize_struct<V: de::Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        let attrs_start = self.start.attrs_start;
        let arena_start = self.start.arena_start;
        let has_bound_ns = self.de.bound_ns_mask != 0 || self.start.ns.is_bound();
        let mut access = ElementMapAccess {
            de: self.de,
            fields,
            has_value_field: fields.contains(&"$value"),
            is_conditions: self.start.local == "Conditions" || name == "Conditions",
            has_bound_ns,
            attrs_start,
            attrs_cursor: attrs_start,
            attrs_end: self.start.attrs_end,
            arena_start,
            is_nil: self.start.is_nil,
            pending_value: None,
            finished: false,
        };
        let res = visitor.visit_map(&mut access);
        let finished = access.finished;
        let is_nil = access.is_nil;
        let pending_child_nil = match access.pending_value {
            Some(PendingValue::Child { start, .. }) => Some(start.is_nil),
            _ => None,
        };
        self.de.truncate_attrs(attrs_start, arena_start);
        let value = res?;
        if !finished {
            let (rel_depth, nil_mask) = match pending_child_nil {
                Some(child_nil) => (2, u128::from(is_nil) | (u128::from(child_nil) << 1)),
                None => (1, u128::from(is_nil)),
            };
            self.de
                .skip_current_element_from(attrs_start, arena_start, rel_depth, nil_mask)?;
        }
        Ok(value)
    }

    fn deserialize_enum<V: de::Visitor<'de>>(
        self,
        _name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        let mapped_key = self.mapped_key();
        if variants.contains(&mapped_key) {
            return visitor.visit_enum(self);
        }
        self.reject_if_value_field()?;
        let de = self.de;
        de.read_element_text(
            self.start.attrs_start,
            self.start.arena_start,
            self.start.is_nil,
            || ParseError::Xml(format!("unknown variant `{mapped_key}`")),
        )?;
        let trimmed = trim_xml_ws(&de.text_cow);
        let variant = if trimmed.is_empty() {
            mapped_key
        } else {
            trimmed
        };
        visitor.visit_enum(variant.into_deserializer())
    }

    fn deserialize_ignored_any<V: de::Visitor<'de>>(
        self,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.de.skip_current_element(
            self.start.attrs_start,
            self.start.arena_start,
            self.start.is_nil,
        )?;
        visitor.visit_unit()
    }
}

impl<'a, 'de> de::EnumAccess<'de> for ElementDeserializer<'a, 'de> {
    type Error = DeErr;
    type Variant = Self;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let variant = seed.deserialize(IntoDeserializer::<DeErr>::into_deserializer(
            self.mapped_key(),
        ))?;
        Ok((variant, self))
    }
}

impl<'de> de::VariantAccess<'de> for ElementDeserializer<'_, 'de> {
    type Error = DeErr;

    fn unit_variant(self) -> Result<(), Self::Error> {
        self.reject_if_value_field()?;
        self.de.skip_current_element(
            self.start.attrs_start,
            self.start.arena_start,
            self.start.is_nil,
        )?;
        Ok(())
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        seed.deserialize(self)
    }

    fn tuple_variant<V: de::Visitor<'de>>(
        self,
        _len: usize,
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(DeErr(ParseError::Xml(
            "tuple enum variants are not supported".to_owned(),
        )))
    }

    fn struct_variant<V: de::Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        de::Deserializer::deserialize_struct(self, "", fields, visitor)
    }
}

enum PendingValue<'de> {
    Attr(usize),
    Text,
    Child {
        start: StartInfo<'de>,
        foreign: bool,
        as_value_field: bool,
    },
}

struct ElementMapAccess<'a, 'de> {
    de: &'a mut XmlDeserializer<'de>,
    fields: &'static [&'static str],
    has_value_field: bool,
    is_conditions: bool,
    has_bound_ns: bool,
    attrs_start: usize,
    attrs_cursor: usize,
    attrs_end: usize,
    arena_start: usize,
    is_nil: bool,
    pending_value: Option<PendingValue<'de>>,
    finished: bool,
}

impl<'de> de::MapAccess<'de> for ElementMapAccess<'_, 'de> {
    type Error = DeErr;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        if self.finished {
            return Ok(None);
        }
        if self.attrs_cursor < self.attrs_end {
            let idx = self.attrs_cursor;
            self.attrs_cursor += 1;
            self.pending_value = Some(PendingValue::Attr(idx));
            let key = match &self.de.attrs_pool[idx].key {
                AttrKey::Arena(range) => &self.de.attr_arena[range.clone()],
                AttrKey::Static(s) => s,
            };
            return seed.deserialize(key.into_deserializer()).map(Some);
        }
        if self.attrs_end > self.attrs_start {
            self.de.truncate_attrs(self.attrs_start, self.arena_start);
            self.attrs_end = self.attrs_start;
            self.attrs_cursor = self.attrs_start;
            self.pending_value = None;
        }
        loop {
            match self.de.next_token()? {
                Token::Text { whitespace_only } => {
                    if self.is_nil {
                        return Err(DeErr(xsi_nil_error()));
                    }
                    if whitespace_only {
                        continue;
                    }
                    let key = if self.has_value_field {
                        "$value"
                    } else {
                        "$text"
                    };
                    self.pending_value = Some(PendingValue::Text);
                    return seed.deserialize(key.into_deserializer()).map(Some);
                }
                Token::Start(child) => {
                    if self.is_nil {
                        return Err(DeErr(xsi_nil_error()));
                    }
                    let foreign =
                        is_foreign_element(child.ns, self.is_conditions, self.has_bound_ns);
                    let mapped_key = if foreign { "{}" } else { child.local };
                    let as_value_field = self.has_value_field && !self.fields.contains(&mapped_key);
                    let emitted = if as_value_field { "$value" } else { mapped_key };
                    let key =
                        seed.deserialize(IntoDeserializer::<DeErr>::into_deserializer(emitted))?;
                    self.pending_value = Some(PendingValue::Child {
                        start: child,
                        foreign,
                        as_value_field,
                    });
                    return Ok(Some(key));
                }
                Token::End => {
                    self.finished = true;
                    return Ok(None);
                }
                Token::Eof => {
                    self.finished = true;
                    return Err(DeErr(ParseError::Xml(
                        "unexpected EOF inside XML element".to_owned(),
                    )));
                }
            }
        }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        match self.pending_value.take() {
            Some(PendingValue::Attr(idx)) => seed.deserialize(ScalarDeserializer {
                value: &self.de.attr_arena[self.de.attrs_pool[idx].value.clone()],
            }),
            Some(PendingValue::Text) => seed.deserialize(ScalarDeserializer {
                value: &self.de.text_cow,
            }),
            Some(PendingValue::Child {
                start,
                foreign,
                as_value_field,
            }) => seed.deserialize(ElementDeserializer {
                de: self.de,
                start,
                ctx: ElemCtx {
                    parent_is_conditions: self.is_conditions,
                    parent_has_bound_ns: self.has_bound_ns,
                    foreign,
                    as_value_field,
                    allow_siblings: true,
                },
            }),
            None => Err(DeErr(ParseError::Xml(
                "MapAccess::next_value called before next_key".to_owned(),
            ))),
        }
    }
}

struct ConsecutiveElemSeqAccess<'a, 'de> {
    de: &'a mut XmlDeserializer<'de>,
    first: Option<StartInfo<'de>>,
    expected_key: &'de str,
    ctx: ElemCtx,
}

impl<'de> de::SeqAccess<'de> for ConsecutiveElemSeqAccess<'_, 'de> {
    type Error = DeErr;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        if let Some(start) = self.first.take() {
            return seed
                .deserialize(ElementDeserializer {
                    de: self.de,
                    start,
                    ctx: self.ctx,
                })
                .map(Some);
        }
        if !self.ctx.allow_siblings || self.ctx.as_value_field {
            return Ok(None);
        }
        loop {
            match self.de.next_token()? {
                Token::Text {
                    whitespace_only: true,
                } => {}
                tok @ (Token::Text {
                    whitespace_only: false,
                }
                | Token::End
                | Token::Eof) => {
                    self.de.peeked_token = Some(tok);
                    return Ok(None);
                }
                Token::Start(next) => {
                    let foreign = is_foreign_element(
                        next.ns,
                        self.ctx.parent_is_conditions,
                        self.ctx.parent_has_bound_ns,
                    );
                    let mapped_key = if foreign { "{}" } else { next.local };
                    if mapped_key == self.expected_key {
                        return seed
                            .deserialize(ElementDeserializer {
                                de: self.de,
                                start: next,
                                ctx: ElemCtx {
                                    foreign,
                                    as_value_field: false,
                                    ..self.ctx
                                },
                            })
                            .map(Some);
                    }
                    self.de.peeked_token = Some(Token::Start(next));
                    return Ok(None);
                }
            }
        }
    }
}

struct ScalarDeserializer<'a> {
    value: &'a str,
}

impl<'de> de::Deserializer<'de> for ScalarDeserializer<'_> {
    type Error = DeErr;

    serde::forward_to_deserialize_any! {
        str string seq tuple tuple_struct map struct identifier ignored_any
    }

    fn deserialize_any<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_str(self.value)
    }

    impl_scalar_de!(|this: Self| Ok::<_, DeErr>(this.value));

    fn deserialize_unit<V: de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_unit()
    }

    forward_de_methods! {
        fn deserialize_byte_buf() -> deserialize_bytes;
        fn deserialize_unit_struct(name: &'static str) -> deserialize_unit;
    }

    fn deserialize_enum<V: de::Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_enum(self.value.into_deserializer())
    }
}

/// Deserializes a single XML root element from `input`, assuming the caller has already
/// run `prepare_xml_str`.
pub(crate) fn deserialize_xml_str<T: DeserializeOwned>(input: &str) -> Result<T, ParseError> {
    deserialize_xml_str_inner(input, None).map(|(v, _, _)| v)
}

/// Like [`deserialize_xml_str`], additionally verifying the root element's local name
/// against `expected_locals` and, when bound, its namespace URI against `expected_ns`.
pub(crate) fn deserialize_xml_str_with_root<T: DeserializeOwned>(
    input: &str,
    expected_locals: &[&str],
    expected_ns: &str,
) -> Result<T, ParseError> {
    deserialize_xml_str_inner(input, Some((expected_locals, expected_ns, false))).map(|(v, _, _)| v)
}

/// Like [`deserialize_xml_str_with_root`], requiring the root element's namespace to be
/// explicitly bound to `expected_ns` and rejecting unbound namespace prefixes on any element
/// (including descendants) or prefixed attribute.
///
/// Returns `(value, node_count, max_depth)`, where `node_count` is `elem_count.saturating_add(1)`
/// and `max_depth` is the peak element nesting depth.
pub(crate) fn deserialize_xml_str_strict_root<T: DeserializeOwned>(
    input: &str,
    expected_locals: &[&str],
    expected_ns: &str,
) -> Result<(T, u32, usize), ParseError> {
    deserialize_xml_str_inner(input, Some((expected_locals, expected_ns, true)))
}

fn deserialize_xml_str_inner<T: DeserializeOwned>(
    input: &str,
    expected_root: Option<(&[&str], &str, bool)>,
) -> Result<(T, u32, usize), ParseError> {
    let mut de = XmlDeserializer::new(input);
    de.reject_unbound_prefixes = expected_root.is_some_and(|(_, _, require_ns)| require_ns);
    let root = de.read_root_start(expected_root)?;
    let foreign = is_foreign_element(root.ns, false, false);
    let value = T::deserialize(ElementDeserializer {
        de: &mut de,
        start: root,
        ctx: ElemCtx {
            foreign,
            allow_siblings: false,
            ..ElemCtx::default()
        },
    })
    .map_err(|err| err.0)?;
    de.finish_epilogue()?;
    Ok((value, de.elem_count.saturating_add(1), de.max_depth))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::deserialize_xml;
    use serde::Deserialize;

    #[test]
    fn ns_scope_promotion_shadowing_and_refcount_release() {
        let mut scope = NsScope::new();
        let prefixes: Vec<String> = (0..=SMALL_NS_LIMIT).map(|i| format!("p{i}")).collect();
        for p in &prefixes[..SMALL_NS_LIMIT] {
            scope.bind(p, "urn:shared").unwrap();
        }
        assert!(scope.map.is_none());
        let shared_id = scope.get("p0").unwrap().id;
        assert_eq!(shared_id, FIRST_DYNAMIC_NS_ID);
        assert_eq!(scope.id_to_uri.get(&shared_id).unwrap().1, SMALL_NS_LIMIT);

        // 17th binding promotes small vec into HashMap.
        scope.bind(&prefixes[SMALL_NS_LIMIT], "urn:shared").unwrap();
        assert!(scope.map.is_some());
        scope.push_frame(SMALL_NS_LIMIT + 1);

        // Static XML_XS_NS does not allocate a dynamic URI id.
        let xs = scope.intern_uri(XML_XS_NS).unwrap();
        assert!(xs.id < FIRST_DYNAMIC_NS_ID);
        assert_eq!(xs.kind, NsKind::Other);

        // Shadow p0 and bind a second prefix to the same dynamic URI (refcount 1 -> 2 -> 1 -> 0).
        scope.bind("p0", "urn:two").unwrap();
        scope.bind("alias", "urn:two").unwrap();
        scope.push_frame(2);
        let two_id = scope.get("p0").unwrap().id;
        assert_eq!(scope.get("alias").unwrap().id, two_id);
        assert_eq!(scope.id_to_uri.get(&two_id).unwrap().1, 2);

        // Binding and popping an unrelated prefix/URI leaves `urn:two`'s refcount unchanged at 2.
        scope.bind("extra", "urn:three").unwrap();
        scope.push_frame(1);
        scope.pop();
        assert_eq!(scope.id_to_uri.get(&two_id).unwrap().1, 2);

        // Test exact 2 -> 1 -> 0 across nested frames.
        scope.bind("x1", "urn:rc").unwrap();
        scope.push_frame(1);
        let rc_id = scope.get("x1").unwrap().id;
        assert_eq!(scope.id_to_uri.get(&rc_id).unwrap().1, 1);
        scope.bind("x2", "urn:rc").unwrap();
        scope.push_frame(1);
        assert_eq!(scope.id_to_uri.get(&rc_id).unwrap().1, 2);
        scope.pop();
        assert_eq!(scope.id_to_uri.get(&rc_id).unwrap().1, 1);
        scope.pop();
        assert!(!scope.id_to_uri.contains_key(&rc_id));
        assert!(!scope.uri_to_id.contains_key("urn:rc"));

        // Popping shadowed frame restores `p0` to `urn:shared` and releases `urn:two`.
        scope.pop();
        assert_eq!(scope.get("p0").unwrap().id, shared_id);
        assert!(scope.get("alias").is_none());
        assert!(!scope.id_to_uri.contains_key(&two_id));

        // Popping initial frame empties dynamic URI table and resets `next_uri_id`.
        scope.pop();
        assert!(scope.id_to_uri.is_empty());
        assert!(scope.uri_to_id.is_empty());
        assert_eq!(scope.next_uri_id, FIRST_DYNAMIC_NS_ID);
    }

    #[test]
    fn entity_escaped_xmlns_duplicate_expanded_attr_rejected() {
        #[derive(Debug, Deserialize)]
        struct Empty {}

        let xml = r#"<Empty xmlns:a="urn:a&amp;b" xmlns:b="urn:a&#x26;b" a:k="1" b:k="2"/>"#;
        assert!(matches!(
            deserialize_xml::<Empty>(xml),
            Err(ParseError::InvalidValue(_))
        ));
    }

    #[test]
    fn empty_xmlns_child_is_foreign_while_empty_root_succeeds() {
        #[derive(Debug, Default, Deserialize, PartialEq, Eq)]
        struct Req {
            #[serde(rename = "Issuer")]
            issuer: Option<String>,
        }

        let spoofed =
            format!(r#"<Req xmlns="{SAML_PROTOCOL_NS}"><Issuer xmlns="">spoof</Issuer></Req>"#);
        assert_eq!(deserialize_xml::<Req>(&spoofed).unwrap(), Req::default());

        let valid = format!(r#"<Req xmlns="{SAML_PROTOCOL_NS}"><Issuer>real</Issuer></Req>"#);
        assert_eq!(
            deserialize_xml::<Req>(&valid).unwrap().issuer.as_deref(),
            Some("real")
        );

        let (root, _, _) = crate::traits::deserialize_xml_bounded_strict_root::<Req>(
            r#"<Req xmlns=""/>"#,
            64,
            &["Req"],
            "",
        )
        .unwrap();
        assert_eq!(root, Req::default());
    }
}
