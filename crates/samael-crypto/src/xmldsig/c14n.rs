//! Iterative Exclusive and Inclusive XML Canonicalization 1.0 with `O(1)` namespace rollback,
//! `O(P + N)` `PrefixList` handling, and cumulative canonical-output budgeting.

use std::collections::HashMap;

use samael_core::algorithms::C14nAlgorithm;
use samael_core::ns::XML_NAMESPACE;
use samael_core::traits::reserve_str_capped;

use crate::error::CryptoError;
use crate::signing::{DigestBytes, Hasher};

use super::dom::{Node, NodeId, XmlDoc};

/// Maximum number of whitespace-separated tokens accepted in `PrefixList` (counted before dedup).
const MAX_PREFIX_LIST: usize = 256;

/// Maximum live entries stored inline before [`ScopedNsMap`] promotes to a `HashMap`.
const SMALL_NS_LIMIT: usize = 16;

/// Buffer threshold in bytes before flushing canonicalized output into a streaming [`Hasher`].
const HASH_BUF_LEN: usize = 4096;

/// Canonicalization mode (comments are tracked separately because same-document references strip
/// comments before transforms per XMLDSig §4.3.3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum C14nMode {
    Exclusive,
    Inclusive,
}

impl From<C14nAlgorithm> for C14nMode {
    fn from(alg: C14nAlgorithm) -> Self {
        if alg.is_exclusive() {
            Self::Exclusive
        } else {
            Self::Inclusive
        }
    }
}

/// Parsed, sorted, deduplicated `<ec:InclusiveNamespaces PrefixList="...">`.
///
/// `#default` is normalized to `""`, and `"xml"` is omitted.
#[derive(Debug, Clone, Default)]
pub(crate) struct PrefixList<'a>(Vec<&'a str>);

impl<'a> PrefixList<'a> {
    pub(crate) const fn empty() -> Self {
        Self(Vec::new())
    }

    pub(crate) fn parse(raw: &'a str) -> Result<Self, CryptoError> {
        let mut token_count = 0usize;
        let mut prefixes = Vec::new();
        for tok in raw.split([' ', '\t', '\r', '\n']) {
            if tok.is_empty() {
                continue;
            }
            token_count += 1;
            if token_count > MAX_PREFIX_LIST {
                return Err(CryptoError::InvalidSignature);
            }
            if tok == "xml" {
                continue;
            }
            prefixes.push(if tok == "#default" { "" } else { tok });
        }
        prefixes.sort_unstable();
        prefixes.dedup();
        Ok(Self(prefixes))
    }

    pub(crate) fn as_slice(&self) -> &[&'a str] {
        &self.0
    }
}

/// Options controlling a single [`canonicalize`] invocation.
pub(crate) struct C14nOptions<'a> {
    pub(crate) mode: C14nMode,
    pub(crate) with_comments: bool,
    pub(crate) inclusive_prefixes: &'a PrefixList<'a>,
    pub(crate) excluded: Option<NodeId>,
    pub(crate) include_doc_root_misc: bool,
    pub(crate) max_depth: usize,
    pub(crate) inject_text: Option<(NodeId, &'a str)>,
}

/// Shared cumulative byte budget across all canonicalizations in a single verify/sign call.
pub(crate) struct C14nBudget {
    remaining: usize,
    max: usize,
}

impl C14nBudget {
    pub(crate) fn new(max: usize) -> Self {
        Self {
            remaining: max,
            max,
        }
    }

    #[inline]
    fn consume(&mut self, len: usize) -> Result<(), CryptoError> {
        match self.remaining.checked_sub(len) {
            Some(rem) => {
                self.remaining = rem;
                Ok(())
            }
            None => Err(CryptoError::CanonicalOutputTooLarge { max: self.max }),
        }
    }
}

/// Streaming UTF-8 sink for canonicalized XML output.
pub(crate) trait C14nSink {
    fn write(&mut self, s: &str) -> Result<(), CryptoError>;
}

/// Stack-buffered, zero-allocation sink that feeds canonicalized bytes into a streaming [`Hasher`].
pub(crate) struct BoundedDigestSink<'b> {
    hasher: Hasher,
    buf: [u8; HASH_BUF_LEN],
    len: usize,
    budget: &'b mut C14nBudget,
}

impl<'b> BoundedDigestSink<'b> {
    pub(crate) fn new(hasher: Hasher, budget: &'b mut C14nBudget) -> Self {
        Self {
            hasher,
            buf: [0u8; HASH_BUF_LEN],
            len: 0,
            budget,
        }
    }

    pub(crate) fn finalize(mut self) -> DigestBytes {
        if self.len > 0 {
            self.hasher.update(&self.buf[..self.len]);
        }
        self.hasher.finalize()
    }
}

impl C14nSink for BoundedDigestSink<'_> {
    #[inline]
    fn write(&mut self, s: &str) -> Result<(), CryptoError> {
        let bytes = s.as_bytes();
        self.budget.consume(bytes.len())?;
        if bytes.len() > HASH_BUF_LEN - self.len {
            if self.len > 0 {
                self.hasher.update(&self.buf[..self.len]);
                self.len = 0;
            }
            if bytes.len() >= HASH_BUF_LEN {
                self.hasher.update(bytes);
                return Ok(());
            }
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

/// Single-pass sink that both hashes and buffers canonicalized UTF-8 XML (for primary references).
pub(crate) struct BoundedTeeSink<'b> {
    hasher: Hasher,
    buf: String,
    hashed_len: usize,
    budget: &'b mut C14nBudget,
}

impl<'b> BoundedTeeSink<'b> {
    pub(crate) fn new(hasher: Hasher, capacity_hint: usize, budget: &'b mut C14nBudget) -> Self {
        let cap = capacity_hint.min(budget.remaining);
        Self {
            hasher,
            buf: String::with_capacity(cap),
            hashed_len: 0,
            budget,
        }
    }

    pub(crate) fn finalize(mut self) -> (DigestBytes, String) {
        if self.buf.len() > self.hashed_len {
            self.hasher.update(&self.buf.as_bytes()[self.hashed_len..]);
        }
        (self.hasher.finalize(), self.buf)
    }
}

impl C14nSink for BoundedTeeSink<'_> {
    #[inline]
    fn write(&mut self, s: &str) -> Result<(), CryptoError> {
        self.budget.consume(s.len())?;
        let max_total = self
            .buf
            .len()
            .saturating_add(s.len())
            .saturating_add(self.budget.remaining);
        reserve_str_capped(&mut self.buf, s.len(), 256, max_total);
        self.buf.push_str(s);
        if self.buf.len() - self.hashed_len >= HASH_BUF_LEN {
            self.hasher.update(&self.buf.as_bytes()[self.hashed_len..]);
            self.hashed_len = self.buf.len();
        }
        Ok(())
    }
}

/// Buffered sink used by canonicalization unit tests.
#[cfg(test)]
pub(crate) struct BoundedVecSink<'b> {
    buf: Vec<u8>,
    budget: &'b mut C14nBudget,
}

#[cfg(test)]
impl<'b> BoundedVecSink<'b> {
    pub(crate) fn new(capacity_hint: usize, budget: &'b mut C14nBudget) -> Self {
        let cap = capacity_hint.min(budget.remaining);
        Self {
            buf: Vec::with_capacity(cap),
            budget,
        }
    }

    pub(crate) fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

#[cfg(test)]
impl C14nSink for BoundedVecSink<'_> {
    #[inline]
    fn write(&mut self, s: &str) -> Result<(), CryptoError> {
        self.budget.consume(s.len())?;
        self.buf.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// Namespace map supporting `O(1)`-per-mutation rollback without cloning the underlying map.
///
/// Uses a flat linear scan while at most [`SMALL_NS_LIMIT`] entries are live, promoting to a
/// `HashMap` on the 17th distinct entry. `""` represents the default namespace.
pub(super) struct ScopedNsMap<'d, V> {
    small: Vec<(&'d str, V)>,
    map: Option<HashMap<&'d str, V>>,
    undo: Vec<(&'d str, Option<V>)>,
}

impl<V> Default for ScopedNsMap<'_, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> ScopedNsMap<'_, V> {
    pub(super) const fn new() -> Self {
        Self {
            small: Vec::new(),
            map: None,
            undo: Vec::new(),
        }
    }

    pub(super) fn clear(&mut self) {
        self.small.clear();
        if let Some(map) = &mut self.map {
            map.clear();
        }
        self.undo.clear();
    }

    #[inline]
    pub(super) fn checkpoint(&self) -> usize {
        self.undo.len()
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn len(&self) -> usize {
        match &self.map {
            Some(map) => map.len(),
            None => self.small.len(),
        }
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn undo_len(&self) -> usize {
        self.undo.len()
    }
}

impl<'d, V: Copy + Eq> ScopedNsMap<'d, V> {
    #[inline]
    fn get_entry(&self, prefix: &str) -> Option<(&'d str, V)> {
        match &self.map {
            Some(map) => map.get_key_value(prefix).map(|(&k, &v)| (k, v)),
            None => self.small.iter().find(|&&(p, _)| p == prefix).copied(),
        }
    }

    #[inline]
    pub(super) fn get(&self, prefix: &str) -> Option<V> {
        self.get_entry(prefix).map(|(_, v)| v)
    }

    #[inline]
    fn apply(&mut self, prefix: &'d str, value: Option<V>) -> Option<V> {
        if let Some(map) = &mut self.map {
            return match value {
                Some(v) => map.insert(prefix, v),
                None => map.remove(prefix),
            };
        }
        match value {
            Some(v) => {
                if let Some((_, existing)) = self.small.iter_mut().find(|(p, _)| *p == prefix) {
                    return Some(std::mem::replace(existing, v));
                }
                if self.small.len() >= SMALL_NS_LIMIT {
                    let mut map = HashMap::with_capacity(SMALL_NS_LIMIT * 2);
                    map.extend(self.small.drain(..));
                    map.insert(prefix, v);
                    self.map = Some(map);
                } else {
                    self.small.push((prefix, v));
                }
                None
            }
            None => self
                .small
                .iter()
                .position(|(p, _)| *p == prefix)
                .map(|idx| self.small.swap_remove(idx).1),
        }
    }

    #[inline]
    pub(super) fn set(&mut self, prefix: &'d str, value: Option<V>) -> bool {
        let prev = self.apply(prefix, value);
        if prev != value {
            self.undo.push((prefix, prev));
            true
        } else {
            false
        }
    }

    #[inline]
    pub(super) fn rollback(&mut self, cp: usize) {
        while self.undo.len() > cp {
            if let Some((prefix, prev)) = self.undo.pop() {
                let _ = self.apply(prefix, prev);
            }
        }
    }

    #[inline]
    pub(super) fn for_each_current(&self, mut f: impl FnMut(&'d str, V)) {
        match &self.map {
            Some(map) => {
                for (&prefix, &value) in map {
                    f(prefix, value);
                }
            }
            None => {
                for &(prefix, value) in &self.small {
                    f(prefix, value);
                }
            }
        }
    }
}

impl<'d> ScopedNsMap<'d, &'d str> {
    #[inline]
    pub(super) fn set_str(&mut self, prefix: &'d str, uri: Option<&'d str>) -> bool {
        self.set(prefix, uri.filter(|u| !u.is_empty()))
    }
}

#[derive(Default)]
struct Scratch<'d> {
    local_prefixes: Vec<&'d str>,
    ns_to_emit: Vec<(&'d str, &'d str)>,
    /// `(ns_uri, local_name, prefix, value)`
    attrs: Vec<(&'d str, &'d str, &'d str, &'d str)>,
}

enum Frame<'d> {
    Visit {
        node: Node<'d>,
        is_apex: bool,
        depth: usize,
    },
    Exit {
        qname: &'d str,
        in_scope_cp: usize,
        rendered_cp: usize,
    },
}

/// Reusable allocations shared across multiple [`canonicalize`] calls over the same document.
pub(crate) struct C14nWorkspace<'d> {
    in_scope: ScopedNsMap<'d, &'d str>,
    rendered: ScopedNsMap<'d, &'d str>,
    inherited_xml_attrs: HashMap<&'d str, &'d str>,
    ancestors: Vec<NodeId>,
    scratch: Scratch<'d>,
    stack: Vec<Frame<'d>>,
}

impl C14nWorkspace<'_> {
    pub(crate) fn new() -> Self {
        Self {
            in_scope: ScopedNsMap::new(),
            rendered: ScopedNsMap::new(),
            inherited_xml_attrs: HashMap::new(),
            ancestors: Vec::new(),
            scratch: Scratch::default(),
            stack: Vec::with_capacity(32),
        }
    }

    fn clear(&mut self) {
        self.in_scope.clear();
        self.rendered.clear();
        self.inherited_xml_attrs.clear();
        self.ancestors.clear();
        self.scratch.local_prefixes.clear();
        self.scratch.ns_to_emit.clear();
        self.scratch.attrs.clear();
        self.stack.clear();
    }
}

/// Canonicalizes `apex` (or the whole document including outside-root PIs/comments when
/// `opts.include_doc_root_misc` is `true`) into `sink`, reusing buffers in `ws`.
pub(crate) fn canonicalize<'d, S: C14nSink>(
    doc: &'d XmlDoc<'d>,
    apex: Node<'d>,
    opts: &C14nOptions<'_>,
    sink: &mut S,
    ws: &mut C14nWorkspace<'d>,
) -> Result<(), CryptoError> {
    ws.clear();
    if opts.max_depth == 0 {
        return Err(CryptoError::XmlDepthExceeded { max: 0 });
    }

    // Walk omitted ancestors inner-to-outer so the innermost ancestor wins for inherited `xml:*`
    // attributes (Inclusive C14N 1.0), then replay literal `xmlns` declarations outer-to-inner to
    // preserve `xmlns=""` undeclarations.
    let mut ancestor_count = 0usize;
    let mut cur = apex.parent();
    while let Some(p) = cur {
        if p.is_element() {
            ancestor_count += 1;
            if ancestor_count >= opts.max_depth {
                return Err(CryptoError::XmlDepthExceeded {
                    max: opts.max_depth,
                });
            }
            ws.ancestors.push(p.id());
            if opts.mode == C14nMode::Inclusive {
                for attr in p.attributes() {
                    if attr.namespace() == Some(XML_NAMESPACE) {
                        ws.inherited_xml_attrs
                            .entry(attr.name())
                            .or_insert(attr.value());
                    }
                }
            }
        }
        cur = p.parent();
    }
    for &aid in ws.ancestors.iter().rev() {
        for (prefix, uri) in doc.node(aid).own_namespaces() {
            let _ = ws.in_scope.apply(prefix, (!uri.is_empty()).then_some(uri));
        }
    }

    if opts.include_doc_root_misc {
        let mut saw_root = false;
        for child in doc.root().children() {
            if child.is_element() {
                saw_root = true;
                canonicalize_subtree(child, 1, opts, sink, ws)?;
            } else if let Some(pi) = child.pi() {
                if saw_root {
                    sink.write("\n")?;
                }
                write_pi(sink, pi.target, pi.value)?;
                if !saw_root {
                    sink.write("\n")?;
                }
            } else if child.is_comment() && opts.with_comments {
                if saw_root {
                    sink.write("\n")?;
                }
                write_comment(sink, child.text().unwrap_or(""))?;
                if !saw_root {
                    sink.write("\n")?;
                }
            }
        }
    } else {
        canonicalize_subtree(apex, ancestor_count + 1, opts, sink, ws)?;
    }

    Ok(())
}

fn canonicalize_subtree<'d, S: C14nSink>(
    apex: Node<'d>,
    apex_depth: usize,
    opts: &C14nOptions<'_>,
    sink: &mut S,
    ws: &mut C14nWorkspace<'d>,
) -> Result<(), CryptoError> {
    let C14nWorkspace {
        in_scope,
        rendered,
        inherited_xml_attrs,
        ancestors: _,
        scratch,
        stack,
    } = ws;
    stack.clear();
    stack.push(Frame::Visit {
        node: apex,
        is_apex: true,
        depth: apex_depth,
    });

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Exit {
                qname,
                in_scope_cp,
                rendered_cp,
            } => {
                sink.write("</")?;
                sink.write(qname)?;
                sink.write(">")?;
                in_scope.rollback(in_scope_cp);
                rendered.rollback(rendered_cp);
            }
            Frame::Visit {
                node,
                is_apex,
                depth,
            } => {
                if node.is_element() {
                    if depth > opts.max_depth {
                        return Err(CryptoError::XmlDepthExceeded {
                            max: opts.max_depth,
                        });
                    }
                    if opts.excluded == Some(node.id()) {
                        continue;
                    }

                    let in_scope_cp = in_scope.checkpoint();
                    let rendered_cp = rendered.checkpoint();
                    scratch.local_prefixes.clear();
                    scratch.ns_to_emit.clear();
                    scratch.attrs.clear();

                    let qname = node.qname();
                    let elem_prefix = node.prefix();
                    for (prefix, uri) in node.own_namespaces() {
                        if in_scope.set_str(prefix, Some(uri)) {
                            scratch.local_prefixes.push(prefix);
                        }
                    }

                    for attr in node.attributes() {
                        scratch.attrs.push((
                            attr.namespace().unwrap_or(""),
                            attr.name(),
                            attr.prefix(),
                            attr.value(),
                        ));
                    }

                    match opts.mode {
                        C14nMode::Exclusive => {
                            consider_prefix(
                                elem_prefix,
                                in_scope,
                                rendered,
                                &mut scratch.ns_to_emit,
                            );
                            for &(_, _, attr_prefix, _) in &scratch.attrs {
                                if !attr_prefix.is_empty() && attr_prefix != "xml" {
                                    consider_prefix(
                                        attr_prefix,
                                        in_scope,
                                        rendered,
                                        &mut scratch.ns_to_emit,
                                    );
                                }
                            }
                            if is_apex {
                                for &p in opts.inclusive_prefixes.as_slice() {
                                    if let Some((key, uri)) = in_scope.get_entry(p)
                                        && rendered.set_str(key, Some(uri))
                                    {
                                        scratch.ns_to_emit.push((key, uri));
                                    }
                                }
                            } else {
                                let inclusive = opts.inclusive_prefixes.as_slice();
                                for &p in &scratch.local_prefixes {
                                    if inclusive.binary_search(&p).is_ok() {
                                        consider_prefix(
                                            p,
                                            in_scope,
                                            rendered,
                                            &mut scratch.ns_to_emit,
                                        );
                                    }
                                }
                            }
                        }
                        C14nMode::Inclusive => {
                            if is_apex {
                                in_scope.for_each_current(|p, uri| {
                                    if rendered.set_str(p, Some(uri)) {
                                        scratch.ns_to_emit.push((p, uri));
                                    }
                                });
                            } else {
                                for &p in &scratch.local_prefixes {
                                    consider_prefix(p, in_scope, rendered, &mut scratch.ns_to_emit);
                                }
                            }
                        }
                    }

                    sink.write("<")?;
                    sink.write(qname)?;

                    scratch.ns_to_emit.sort_unstable_by(|a, b| a.0.cmp(b.0));
                    for &(prefix, uri) in &scratch.ns_to_emit {
                        if prefix.is_empty() {
                            sink.write(" xmlns=\"")?;
                        } else {
                            sink.write(" xmlns:")?;
                            sink.write(prefix)?;
                            sink.write("=\"")?;
                        }
                        write_escaped_attr(sink, uri)?;
                        sink.write("\"")?;
                    }

                    if is_apex
                        && opts.mode == C14nMode::Inclusive
                        && !inherited_xml_attrs.is_empty()
                    {
                        for &(ns_uri, local, _, _) in &scratch.attrs {
                            if ns_uri == XML_NAMESPACE {
                                inherited_xml_attrs.remove(local);
                            }
                        }
                        scratch.attrs.reserve(inherited_xml_attrs.len());
                        for (local, val) in inherited_xml_attrs.drain() {
                            scratch.attrs.push((XML_NAMESPACE, local, "xml", val));
                        }
                    }
                    scratch
                        .attrs
                        .sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));
                    for &(_, local, prefix, val) in &scratch.attrs {
                        sink.write(" ")?;
                        if !prefix.is_empty() {
                            sink.write(prefix)?;
                            sink.write(":")?;
                        }
                        sink.write(local)?;
                        sink.write("=\"")?;
                        write_escaped_attr(sink, val)?;
                        sink.write("\"")?;
                    }
                    sink.write(">")?;

                    stack.push(Frame::Exit {
                        qname,
                        in_scope_cp,
                        rendered_cp,
                    });

                    if let Some((inject_id, text)) = opts.inject_text
                        && inject_id == node.id()
                    {
                        write_escaped_text(sink, text)?;
                    } else {
                        let next_depth = depth.saturating_add(1);
                        let base = stack.len();
                        for c in node.children() {
                            stack.push(Frame::Visit {
                                node: c,
                                is_apex: false,
                                depth: next_depth,
                            });
                        }
                        stack[base..].reverse();
                    }
                } else if node.is_text() {
                    write_escaped_text(sink, node.text().unwrap_or(""))?;
                } else if node.is_comment() {
                    if opts.with_comments {
                        write_comment(sink, node.text().unwrap_or(""))?;
                    }
                } else if let Some(pi) = node.pi() {
                    write_pi(sink, pi.target, pi.value)?;
                }
            }
        }
    }

    Ok(())
}

#[inline]
fn consider_prefix<'d>(
    p: &'d str,
    in_scope: &ScopedNsMap<'d, &'d str>,
    rendered: &mut ScopedNsMap<'d, &'d str>,
    out: &mut Vec<(&'d str, &'d str)>,
) {
    if p == "xml" {
        return;
    }
    match in_scope.get(p) {
        Some(uri) => {
            if rendered.set_str(p, Some(uri)) {
                out.push((p, uri));
            }
        }
        None if p.is_empty() && rendered.set_str("", None) => {
            out.push(("", ""));
        }
        None => {}
    }
}

#[inline]
fn write_escaped<S: C14nSink>(
    sink: &mut S,
    text: &str,
    escape: impl Fn(u8) -> Option<&'static str>,
) -> Result<(), CryptoError> {
    let mut start = 0;
    for (i, &b) in text.as_bytes().iter().enumerate() {
        let Some(esc) = escape(b) else {
            continue;
        };
        if i > start {
            sink.write(&text[start..i])?;
        }
        sink.write(esc)?;
        start = i + 1;
    }
    if start < text.len() {
        sink.write(&text[start..])?;
    }
    Ok(())
}

fn write_escaped_text<S: C14nSink>(sink: &mut S, text: &str) -> Result<(), CryptoError> {
    write_escaped(sink, text, |b| match b {
        b'&' => Some("&amp;"),
        b'<' => Some("&lt;"),
        b'>' => Some("&gt;"),
        b'\r' => Some("&#xD;"),
        _ => None,
    })
}

fn write_escaped_attr<S: C14nSink>(sink: &mut S, val: &str) -> Result<(), CryptoError> {
    write_escaped(sink, val, |b| match b {
        b'&' => Some("&amp;"),
        b'<' => Some("&lt;"),
        b'"' => Some("&quot;"),
        b'\t' => Some("&#x9;"),
        b'\n' => Some("&#xA;"),
        b'\r' => Some("&#xD;"),
        _ => None,
    })
}

/// Invokes `emit` for each slice of `text` after XML 1.0 §2.11 end-of-line normalization
/// (`"\r\n"` and bare `'\r'` become `"\n"`).
#[inline]
pub(super) fn for_each_eol_normalized<E>(
    text: &str,
    mut emit: impl FnMut(&str) -> Result<(), E>,
) -> Result<(), E> {
    let bytes = text.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            if i > start {
                emit(&text[start..i])?;
            }
            emit("\n")?;
            i += if bytes.get(i + 1) == Some(&b'\n') {
                2
            } else {
                1
            };
            start = i;
        } else {
            i += 1;
        }
    }
    if start < text.len() {
        emit(&text[start..])?;
    }
    Ok(())
}

fn write_eol_normalized<S: C14nSink>(sink: &mut S, text: &str) -> Result<(), CryptoError> {
    for_each_eol_normalized(text, |chunk| sink.write(chunk))
}

fn write_comment<S: C14nSink>(sink: &mut S, body: &str) -> Result<(), CryptoError> {
    sink.write("<!--")?;
    write_eol_normalized(sink, body)?;
    sink.write("-->")
}

fn write_pi<S: C14nSink>(
    sink: &mut S,
    target: &str,
    value: Option<&str>,
) -> Result<(), CryptoError> {
    sink.write("<?")?;
    sink.write(target)?;
    if let Some(data) = value
        && !data.is_empty()
    {
        sink.write(" ")?;
        write_eol_normalized(sink, data)?;
    }
    sink.write("?>")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use hegel::TestCase;
    use hegel::generators as gs;

    use super::{SMALL_NS_LIMIT, ScopedNsMap};

    const PREFIXES: &[&str] = &[
        "", "p0", "p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9", "p10", "p11", "p12", "p13",
        "p14", "p15", "p16", "p17", "p18",
    ];
    const URIS: &[&str] = &["", "urn:1", "urn:2", "urn:3"];

    #[derive(Default)]
    struct ScopedNsMapMachine {
        subject: ScopedNsMap<'static, &'static str>,
        model: BTreeMap<&'static str, &'static str>,
        checkpoints: Vec<(usize, BTreeMap<&'static str, &'static str>)>,
    }

    #[hegel::state_machine]
    impl ScopedNsMapMachine {
        #[rule]
        fn set(&mut self, tc: TestCase) {
            let prefix = tc.draw(gs::sampled_from(PREFIXES));
            let uri = tc.draw(gs::optional(gs::sampled_from(URIS)));
            let normalized = uri.filter(|u| !u.is_empty());
            let prev = match normalized {
                Some(u) => self.model.insert(prefix, u),
                None => self.model.remove(prefix),
            };
            assert_eq!(self.subject.set_str(prefix, uri), prev != normalized);
        }

        #[rule]
        fn checkpoint(&mut self, _: TestCase) {
            let cp = self.subject.checkpoint();
            self.checkpoints.push((cp, self.model.clone()));
        }

        #[rule]
        fn rollback_to(&mut self, tc: TestCase) {
            tc.assume(!self.checkpoints.is_empty());
            let idx = tc.draw(
                gs::integers::<usize>()
                    .min_value(0)
                    .max_value(self.checkpoints.len() - 1),
            );
            let (cp, snapshot) = self.checkpoints[idx].clone();
            self.checkpoints.truncate(idx);
            self.subject.rollback(cp);
            assert_eq!(self.subject.undo_len(), cp);
            self.model = snapshot;
        }

        #[rule]
        fn clear(&mut self, _: TestCase) {
            self.subject.clear();
            self.model.clear();
            self.checkpoints.clear();
        }

        #[invariant(always_run)]
        fn matches_model(&self, _: TestCase) {
            for &prefix in PREFIXES {
                assert_eq!(self.subject.get(prefix), self.model.get(prefix).copied());
            }
            assert_eq!(self.subject.len(), self.model.len());
            let mut seen = BTreeMap::new();
            self.subject.for_each_current(|prefix, uri| {
                assert!(!uri.is_empty());
                assert!(seen.insert(prefix, uri).is_none());
            });
            assert_eq!(seen, self.model);
        }
    }

    #[hegel::test]
    fn scoped_ns_map_matches_model(tc: TestCase) {
        hegel::stateful::machine(ScopedNsMapMachine::default())
            .steps(80)
            .run(tc);
    }

    #[test]
    fn scoped_ns_map_promotes_above_small_limit_and_rolls_back() {
        let mut map = ScopedNsMap::new();
        for &prefix in &PREFIXES[..SMALL_NS_LIMIT] {
            assert!(map.set_str(prefix, Some("urn:1")));
        }
        assert!(map.map.is_none());
        let cp = map.checkpoint();
        assert!(map.set_str(PREFIXES[SMALL_NS_LIMIT], Some("urn:2")));
        assert!(map.map.is_some());
        map.rollback(cp);
        assert_eq!(map.undo_len(), cp);
        assert_eq!(map.len(), SMALL_NS_LIMIT);
        assert_eq!(map.get(PREFIXES[SMALL_NS_LIMIT]), None);
    }
}
