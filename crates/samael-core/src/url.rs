//! Minimal, allocation-light HTTP(S) URL validation and RFC 3986 / form encoding helpers.
//!
//! Avoids WHATWG URL normalization, which can rewrite percent-encoding in ways that
//! interfere with SAML 2.0 HTTP-Redirect signature verification.

use std::borrow::Cow;
use std::net::Ipv6Addr;

use thiserror::Error;

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Returns `true` if `b` is an RFC 3986 §2.3 unreserved byte (`A-Za-z0-9-._~`).
#[doc(hidden)]
#[must_use]
#[inline]
pub const fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Returns `true` if `uri` begins with a syntactically valid RFC 3986 §3.1 URI scheme
/// (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"`).
#[doc(hidden)]
#[must_use]
pub fn has_uri_scheme(uri: &str) -> bool {
    let Some((scheme, _)) = uri.split_once(':') else {
        return false;
    };
    let mut bytes = scheme.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

/// Checks RFC 3986 absolute URI reference syntax (scheme, authority when present, path,
/// optional query/fragment, and complete percent escapes).
#[doc(hidden)]
#[must_use]
pub fn is_valid_absolute_uri(uri: &str) -> bool {
    let Some((_, rest)) = uri.split_once(':') else {
        return false;
    };
    if !has_uri_scheme(uri)
        || rest.is_empty()
        || !rest.bytes().all(is_valid_uri_byte)
        || !has_valid_percent_encoding(rest)
    {
        return false;
    }
    let (before_query, query, fragment) = split_uri_query_fragment(rest);
    if fragment.is_some_and(|frag| frag.contains('#') || contains_bracket(frag))
        || query.is_some_and(contains_bracket)
    {
        return false;
    }
    if let Some(after_slashes) = before_query.strip_prefix("//") {
        let (authority, path) = after_slashes
            .split_once('/')
            .map_or((after_slashes, ""), |(auth, p)| (auth, p));
        !contains_bracket(path) && is_valid_uri_authority(authority)
    } else {
        !contains_bracket(before_query)
    }
}

fn contains_bracket(s: &str) -> bool {
    s.as_bytes().iter().any(|&b| matches!(b, b'[' | b']'))
}

fn is_valid_uri_authority(authority: &str) -> bool {
    let hostport = match authority.split_once('@') {
        Some((userinfo, rest)) => {
            if contains_bracket(userinfo) || rest.contains('@') {
                return false;
            }
            rest
        }
        None => authority,
    };
    if let Some(ip_rest) = hostport.strip_prefix('[') {
        let Some((ip_lit, after_bracket)) = ip_rest.split_once(']') else {
            return false;
        };
        let valid_ip = ip_lit.parse::<Ipv6Addr>().is_ok() || is_valid_ipvfuture(ip_lit);
        let valid_port = after_bracket.is_empty()
            || after_bracket
                .strip_prefix(':')
                .is_some_and(|port| port.bytes().all(|b| b.is_ascii_digit()));
        valid_ip && valid_port
    } else {
        if contains_bracket(hostport) {
            return false;
        }
        match hostport.split_once(':') {
            Some((_, port)) => port.bytes().all(|b| b.is_ascii_digit()),
            None => true,
        }
    }
}

fn is_valid_ipvfuture(s: &str) -> bool {
    let Some((ver, rest)) = s.strip_prefix(['v', 'V']).and_then(|r| r.split_once('.')) else {
        return false;
    };
    !ver.is_empty()
        && ver.bytes().all(|b| b.is_ascii_hexdigit())
        && !rest.is_empty()
        && rest.bytes().all(|b| {
            is_rfc3986_unreserved(b)
                || matches!(
                    b,
                    b'!' | b'$'
                        | b'&'
                        | b'\''
                        | b'('
                        | b')'
                        | b'*'
                        | b'+'
                        | b','
                        | b';'
                        | b'='
                        | b':'
                )
        })
}

fn is_valid_uri_byte(b: u8) -> bool {
    b.is_ascii_graphic()
        && !matches!(
            b,
            b'<' | b'>' | b'"' | b'`' | b'{' | b'}' | b'|' | b'^' | b'\\'
        )
}

/// Returns the exact byte length of [`rfc3986_percent_encode`]`(input)`, saturating on overflow.
#[doc(hidden)]
#[must_use]
pub fn rfc3986_encoded_len(input: &str) -> usize {
    input
        .bytes()
        .map(|b| if is_rfc3986_unreserved(b) { 1 } else { 3 })
        .fold(0usize, usize::saturating_add)
}

/// Borrowed components returned by [`validate_http_url`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ParsedHttpUrl<'a> {
    /// Scheme, authority, and path prefix before any `?` query or `#` fragment.
    pub before_query: &'a str,
    /// Raw query slice after `?` and before `#`, without the leading `?`.
    pub query: Option<&'a str>,
    /// Raw fragment slice after `#`, without the leading `#`.
    pub fragment: Option<&'a str>,
}

/// Error returned by URL validation or strict percent-decoding helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
#[non_exhaustive]
pub enum UrlError {
    /// Input does not start with an `http://` or `https://` scheme (ASCII case-insensitive).
    #[error("URL must use the http:// or https:// scheme")]
    InvalidScheme,
    /// Input contains an ASCII or Unicode control or whitespace character.
    #[error("URL contains control or whitespace characters")]
    ControlOrWhitespace,
    /// Authority or path contains a backslash (`\`).
    #[error("URL authority or path must not contain backslashes")]
    BackslashNotAllowed,
    /// Authority contains an `@` userinfo component.
    #[error("URL must not contain userinfo")]
    UserinfoNotAllowed,
    /// Authority or host portion is empty.
    #[error("URL host must not be empty")]
    EmptyHost,
    /// Bracketed IPv6 literal host is malformed or followed by unexpected characters.
    #[error("URL contains an invalid IPv6 host")]
    InvalidIpv6,
    /// Port is empty, has a leading zero, contains non-digits, or overflows `u16`.
    #[error("URL contains an invalid port")]
    InvalidPort,
    /// Host, path, query, or fragment contains a non-ASCII or otherwise disallowed character
    /// (also returned for leading or consecutive dots in a host name).
    #[error("URL contains a disallowed character")]
    InvalidCharacter,
    /// A `%` escape is truncated or not followed by two ASCII hexadecimal digits.
    #[error("invalid percent-encoding")]
    InvalidPercentEncoding,
    /// Percent-decoded bytes are not valid UTF-8.
    #[error("percent-decoded value is not valid UTF-8")]
    InvalidUtf8,
    /// Endpoint URL contains a `#` fragment where fragments are disallowed.
    #[error("URL must not contain a fragment")]
    FragmentNotAllowed,
}

/// Validates an `http://` or `https://` URL without normalizing existing percent-encoding.
pub fn validate_http_url(input: &str) -> Result<ParsedHttpUrl<'_>, UrlError> {
    let bytes = input.as_bytes();
    if bytes.iter().any(|&b| b <= 0x20 || b == 0x7f)
        || (!input.is_ascii() && input.chars().any(|c| c.is_control() || c.is_whitespace()))
    {
        return Err(UrlError::ControlOrWhitespace);
    }

    let scheme_len = if bytes.len() >= 8 && bytes[..8].eq_ignore_ascii_case(b"https://") {
        8
    } else if bytes.len() >= 7 && bytes[..7].eq_ignore_ascii_case(b"http://") {
        7
    } else {
        return Err(UrlError::InvalidScheme);
    };

    let (before_query, query, fragment) = split_uri_query_fragment(input);
    let after_scheme = &before_query[scheme_len..];
    if after_scheme.contains('\\') {
        return Err(UrlError::BackslashNotAllowed);
    }

    let authority = after_scheme
        .split_once('/')
        .map_or(after_scheme, |(auth, _)| auth);
    if authority.contains('@') {
        return Err(UrlError::UserinfoNotAllowed);
    }

    let port_str = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, after_bracket)) = rest.split_once(']') else {
            return Err(UrlError::InvalidIpv6);
        };
        if ipv6.parse::<Ipv6Addr>().is_err() {
            return Err(UrlError::InvalidIpv6);
        }
        if after_bracket.is_empty() {
            None
        } else if let Some(port) = after_bracket.strip_prefix(':') {
            Some(port)
        } else {
            return Err(UrlError::InvalidIpv6);
        }
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if host.is_empty() {
            return Err(UrlError::EmptyHost);
        }
        if host.starts_with('.')
            || host.contains("..")
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        {
            return Err(UrlError::InvalidCharacter);
        }
        port
    };

    if let Some(port) = port_str
        && (port.starts_with('0')
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err())
    {
        return Err(UrlError::InvalidPort);
    }

    let tail = &input[scheme_len + authority.len()..];
    if !tail.bytes().all(is_valid_uri_byte) || fragment.is_some_and(|frag| frag.contains('#')) {
        return Err(UrlError::InvalidCharacter);
    }
    if !has_valid_percent_encoding(tail) {
        return Err(UrlError::InvalidPercentEncoding);
    }

    Ok(ParsedHttpUrl {
        before_query,
        query,
        fragment,
    })
}

fn has_valid_percent_encoding(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while let Some(rel) = bytes[i..].iter().position(|&b| b == b'%') {
        let idx = i + rel;
        if !bytes
            .get(idx + 1..idx + 3)
            .is_some_and(|pair| pair[0].is_ascii_hexdigit() && pair[1].is_ascii_hexdigit())
        {
            return false;
        }
        i = idx + 3;
    }
    true
}

/// Validates an `http://` or `https://` endpoint URL via [`validate_http_url`] and rejects any
/// `#fragment`.
pub fn validate_http_endpoint_url(input: &str) -> Result<ParsedHttpUrl<'_>, UrlError> {
    let parsed = validate_http_url(input)?;
    if parsed.fragment.is_some() {
        return Err(UrlError::FragmentNotAllowed);
    }
    Ok(parsed)
}

/// Splits any URI (including hostless URNs and relative URIs) into `(before_query, query, fragment)`.
#[must_use]
pub fn split_uri_query_fragment(uri: &str) -> (&str, Option<&str>, Option<&str>) {
    let (before_fragment, fragment) = match uri.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (uri, None),
    };
    let (before_query, query) = match before_fragment.split_once('?') {
        Some((before, q)) => (before, Some(q)),
        None => (before_fragment, None),
    };
    (before_query, query, fragment)
}

/// Appends query parameters written by `write_params` to `url` before any `#fragment`,
/// reserving `params_cap` extra bytes and preserving existing percent-encoding without
/// doubling trailing `?`/`&`. If `write_params` appends nothing, no separator is inserted.
#[doc(hidden)]
#[must_use]
pub fn append_query_params_with(
    url: &str,
    params_cap: usize,
    write_params: impl FnOnce(&mut String),
) -> String {
    let (before_fragment, fragment) = match url.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (url, None),
    };
    let sep = if let Some((_, query)) = before_fragment.split_once('?') {
        if query.is_empty() || query.ends_with('&') {
            ""
        } else {
            "&"
        }
    } else {
        "?"
    };
    let mut out = String::with_capacity(
        url.len()
            .saturating_add(sep.len())
            .saturating_add(params_cap),
    );
    out.push_str(before_fragment);
    let sep_start = out.len();
    out.push_str(sep);
    let params_start = out.len();
    write_params(&mut out);
    if out.len() == params_start {
        out.truncate(sep_start);
    }
    if let Some(frag) = fragment {
        out.push('#');
        out.push_str(frag);
    }
    out
}

/// Appends pre-encoded query parameters `params` to `url` before any `#fragment`,
/// without modifying existing percent-encoding or doubling trailing `?`/`&`.
#[must_use]
pub fn append_query_params(url: &str, params: &str) -> String {
    if params.is_empty() {
        return url.to_owned();
    }
    append_query_params_with(url, params.len(), |out| out.push_str(params))
}

/// Appends `input` percent-encoded per RFC 3986 with uppercase hex to `out`, leaving unreserved
/// characters (`A-Za-z0-9-._~`) unchanged.
#[doc(hidden)]
pub fn rfc3986_percent_encode_into(input: &str, out: &mut String) {
    for byte in input.bytes() {
        if is_rfc3986_unreserved(byte) {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX_UPPER[(byte >> 4) as usize] as char);
            out.push(HEX_UPPER[(byte & 0x0f) as usize] as char);
        }
    }
}

/// Percent-encodes `input` per RFC 3986 with uppercase hex, leaving unreserved characters
/// (`A-Za-z0-9-._~`) unchanged.
#[must_use]
pub fn rfc3986_percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(rfc3986_encoded_len(input));
    rfc3986_percent_encode_into(input, &mut out);
    out
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_form_cow(raw: &str) -> Result<Cow<'_, str>, UrlError> {
    let bytes = raw.as_bytes();
    if !bytes.iter().any(|&b| b == b'+' || b == b'%') {
        return Ok(Cow::Borrowed(raw));
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        match bytes[idx] {
            b'+' => {
                out.push(b' ');
                idx += 1;
            }
            b'%' => {
                let Some(&hi) = bytes.get(idx + 1) else {
                    return Err(UrlError::InvalidPercentEncoding);
                };
                let Some(&lo) = bytes.get(idx + 2) else {
                    return Err(UrlError::InvalidPercentEncoding);
                };
                let hi = decode_hex_nibble(hi).ok_or(UrlError::InvalidPercentEncoding)?;
                let lo = decode_hex_nibble(lo).ok_or(UrlError::InvalidPercentEncoding)?;
                out.push((hi << 4) | lo);
                idx += 3;
            }
            b => {
                out.push(b);
                idx += 1;
            }
        }
    }
    String::from_utf8(out)
        .map(Cow::Owned)
        .map_err(|_| UrlError::InvalidUtf8)
}

/// Strictly decodes an `application/x-www-form-urlencoded` component (`+` -> space,
/// `%HH` -> byte), rejecting malformed `%` escapes and invalid UTF-8 sequences.
pub fn percent_decode_form_strict(raw: &str) -> Result<String, UrlError> {
    percent_decode_form_cow(raw).map(Cow::into_owned)
}

const RESERVED_SAML_PARAMS: [&str; 6] = [
    "SAMLRequest",
    "SAMLResponse",
    "RelayState",
    "SigAlg",
    "Signature",
    "SAMLEncoding",
];

/// Returns `true` if `name` is one of the six reserved SAML 2.0 HTTP-Redirect query parameter names.
#[doc(hidden)]
#[must_use]
pub fn is_reserved_saml_param(name: &str) -> bool {
    RESERVED_SAML_PARAMS.contains(&name)
}

/// Returns `true` if `name` matches one of the six reserved SAML 2.0 HTTP-Redirect query
/// parameter names ignoring ASCII case.
#[doc(hidden)]
#[must_use]
pub fn is_reserved_saml_param_ignore_ascii_case(name: &str) -> bool {
    RESERVED_SAML_PARAMS
        .iter()
        .any(|reserved| name.eq_ignore_ascii_case(reserved))
}

/// Error returned by [`for_each_decoded_query_param`].
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Error)]
pub enum QueryParamError<E> {
    #[error("query string must not contain ';'")]
    Semicolon,
    #[error(transparent)]
    Decode(#[from] UrlError),
    #[error(transparent)]
    Callback(E),
}

/// Iterates non-empty `&`-delimited segments of `query`, rejecting `;` and strictly decoding
/// each parameter key before invoking `f(raw_key, decoded_key, raw_value)`.
#[doc(hidden)]
pub fn for_each_decoded_query_param<'a, E>(
    query: &'a str,
    mut f: impl FnMut(&'a str, &str, Option<&'a str>) -> Result<(), E>,
) -> Result<(), QueryParamError<E>> {
    if query.contains(';') {
        return Err(QueryParamError::Semicolon);
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_key, value) = match pair.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (pair, None),
        };
        let decoded_key = percent_decode_form_cow(raw_key)?;
        f(raw_key, &decoded_key, value).map_err(QueryParamError::Callback)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_uri_accepts_schemes_fragments_and_escapes() {
        for uri in [
            "urn:oasis:names:tc:SAML:2.0:status:Success",
            "http://example.org/",
            "https://[2001:db8::1]:443/path?q=one&b=two#frag",
            "https://[v1.fe80::a+en1]/path",
            "https://user:pass@example.org:/path",
            "https://example.org/a%2Fb#%23",
            "urn:example:%c3%a9",
            "a+B-1.2:!$&'()*+,;=~#",
        ] {
            assert!(is_valid_absolute_uri(uri), "{uri:?}");
        }
    }

    #[test]
    fn absolute_uri_rejects_invalid_schemes_characters_and_escapes() {
        for uri in [
            "",
            "urn:",
            "relative/path",
            ":missing-scheme",
            "1bad:example",
            "not_valid:example",
            "https://example.org:abc/class",
            "https://example.org:443:80/class",
            "https://user@host@other/class",
            "https://[not-ipv6]/class",
            "https://[::1]:abc/class",
            "https://[::1]extra/class",
            "https://example.org/bad[bracket]",
            "https://example.org/?q=[1]",
            "https://example.org/#[1]",
            "urn:example:[bad]",
            "urn:example:%GG",
            "urn:example:%ZZ",
            "urn:example:%2",
            "urn:example:%",
            "urn:example:a b",
            "urn:example:<x>",
            "urn:example:a#b#c",
            "urn:example:é",
        ] {
            assert!(!is_valid_absolute_uri(uri), "{uri:?}");
        }
        for ch in "\0\t\n\r\x7f<>\"{}|\\^`".chars() {
            assert!(
                !is_valid_absolute_uri(&format!("urn:example:{ch}")),
                "{ch:?}"
            );
        }
    }

    #[test]
    fn validate_http_url_accepts_valid_inputs() {
        let parsed = validate_http_url("https://idp.example.com/sso?foo=1&bar#frag").unwrap();
        assert_eq!(
            parsed,
            ParsedHttpUrl {
                before_query: "https://idp.example.com/sso",
                query: Some("foo=1&bar"),
                fragment: Some("frag"),
            }
        );

        assert!(validate_http_url("HTTP://EXAMPLE.COM:8080/path").is_ok());
        assert!(validate_http_url("https://example.com:1").is_ok());
        assert!(validate_http_url("https://example.com:65535").is_ok());
        assert!(validate_http_url("https://[::1]/sso").is_ok());
        assert!(validate_http_url("https://[::1]:8443/sso?a=b").is_ok());
        assert!(validate_http_url("https://example.com/a%2fb?x='1'").is_ok());
        assert!(validate_http_url("https://example.com.").is_ok());
        assert!(validate_http_url("https://example.com./sso").is_ok());
    }

    #[test]
    fn validate_http_url_rejects_invalid_inputs() {
        assert_eq!(validate_http_url(""), Err(UrlError::InvalidScheme));
        assert_eq!(
            validate_http_url("ftp://example.com"),
            Err(UrlError::InvalidScheme)
        );
        assert_eq!(
            validate_http_url("javascript:alert(1)"),
            Err(UrlError::InvalidScheme)
        );
        // Multi-byte UTF-8 within first 8 bytes must not panic.
        assert_eq!(validate_http_url("éééé"), Err(UrlError::InvalidScheme));

        for bad in [
            "https://example.com/a b",
            "https://example.com/\t",
            "https://example.com/\r",
            "https://example.com/\n",
            "https://example.com/\x00",
            "https://example.com/\x7f",
            "https://example.com/\u{0080}",
            "https://example.com/\u{0085}",
            "https://example.com/\u{009F}",
            "https://example.com/\u{00A0}",
            "https://example.com/\u{2028}",
        ] {
            assert_eq!(validate_http_url(bad), Err(UrlError::ControlOrWhitespace));
        }

        assert_eq!(
            validate_http_url("https://example.com\\@evil.com"),
            Err(UrlError::BackslashNotAllowed)
        );
        assert_eq!(
            validate_http_url("https://example.com/a\\b"),
            Err(UrlError::BackslashNotAllowed)
        );
        assert_eq!(
            validate_http_url("https://user@example.com"),
            Err(UrlError::UserinfoNotAllowed)
        );
        assert_eq!(validate_http_url("https://"), Err(UrlError::EmptyHost));
        assert_eq!(validate_http_url("https:///path"), Err(UrlError::EmptyHost));
        assert_eq!(validate_http_url("https://:8080"), Err(UrlError::EmptyHost));
        assert_eq!(validate_http_url("https://?a=b"), Err(UrlError::EmptyHost));
        assert_eq!(validate_http_url("https://#f"), Err(UrlError::EmptyHost));

        for bad_ipv6 in [
            "https://[::1",
            "https://[]",
            "https://[fe80::1%25eth0]",
            "https://[not-an-ip]",
            "https://[::1]extra",
            "https://[::1]8080",
        ] {
            assert_eq!(validate_http_url(bad_ipv6), Err(UrlError::InvalidIpv6));
        }

        for bad_port in [
            "https://example.com:",
            "https://example.com:0",
            "https://example.com:0080",
            "https://example.com:65536",
            "https://example.com:abc",
            "https://example.com:80:81",
            "https://[::1]:",
            "https://[::1]:0",
            "https://[::1]:0443",
        ] {
            assert_eq!(validate_http_url(bad_port), Err(UrlError::InvalidPort));
        }

        for bad_pct in [
            "https://example.com/%",
            "https://example.com/%2",
            "https://example.com/%ZZ",
            "https://example.com/%%20",
            "https://example.com?a=%2",
            "https://example.com?a=%ZZ",
            "https://example.com#%2",
            "https://example.com#%ZZ",
        ] {
            assert_eq!(
                validate_http_url(bad_pct),
                Err(UrlError::InvalidPercentEncoding),
                "expected InvalidPercentEncoding for {bad_pct}"
            );
        }

        for bad_char in [
            "https://example.com?a=b\\c",
            "https://example.com#d\\e",
            "https://~host.example/sso",
            "https://exämple.com",
            "https://example.com/café",
            "https://example.com?q=café",
            "https://example.com#café",
            "https://.",
            "https://..",
            "https://.example.com",
            "https://example..com",
            "https://example.com]",
            "https://example.com/<tag>",
            "https://example.com/\"q\"",
            "https://example.com/`x`",
            "https://example.com/{a}",
            "https://example.com/a|b",
            "https://example.com?a=^",
            "https://example.com#a>b",
            "https://example.com/a#b#c",
            "https://example.com/a##",
        ] {
            assert_eq!(validate_http_url(bad_char), Err(UrlError::InvalidCharacter));
        }
    }

    #[test]
    fn split_and_append_query_params() {
        assert_eq!(
            split_uri_query_fragment("urn:example:saml?SAMLRequest=abc#frag"),
            ("urn:example:saml", Some("SAMLRequest=abc"), Some("frag"))
        );
        assert_eq!(
            split_uri_query_fragment("/sso?a=1#b?c"),
            ("/sso", Some("a=1"), Some("b?c"))
        );

        assert_eq!(
            append_query_params("https://idp.example/sso", "a=1"),
            "https://idp.example/sso?a=1"
        );
        assert_eq!(
            append_query_params("https://idp.example/sso?", "a=1"),
            "https://idp.example/sso?a=1"
        );
        assert_eq!(
            append_query_params("https://idp.example/sso?x=0", "a=1"),
            "https://idp.example/sso?x=0&a=1"
        );
        assert_eq!(
            append_query_params("https://idp.example/sso?x=0&", "a=1"),
            "https://idp.example/sso?x=0&a=1"
        );
        assert_eq!(
            append_query_params(
                "https://idp.example.com/sso?SAMLRequest=a&foo=?",
                "SigAlg=x"
            ),
            "https://idp.example.com/sso?SAMLRequest=a&foo=?&SigAlg=x"
        );
        assert_eq!(
            append_query_params("https://idp.example/sso#top", "a=1"),
            "https://idp.example/sso?a=1#top"
        );
        assert_eq!(
            append_query_params("https://idp.example/sso?x=%2f#top", "a=1"),
            "https://idp.example/sso?x=%2f&a=1#top"
        );
        assert_eq!(
            append_query_params("https://idp.example/sso#top", ""),
            "https://idp.example/sso#top"
        );
        assert_eq!(
            append_query_params_with("https://idp.example/sso#top", 8, |_| {}),
            "https://idp.example/sso#top"
        );
        assert_eq!(
            append_query_params_with("https://idp.example/sso?x=1", 8, |_| {}),
            "https://idp.example/sso?x=1"
        );
    }

    #[test]
    fn percent_encode_and_strict_decode() {
        assert_eq!(
            rfc3986_percent_encode("Az09-._~ /'é"),
            "Az09-._~%20%2F%27%C3%A9"
        );
        let mut buf = String::from("k=");
        rfc3986_percent_encode_into("a b/c", &mut buf);
        assert_eq!(buf, "k=a%20b%2Fc");
        assert_eq!(percent_decode_form_strict("plain").unwrap(), "plain");
        assert_eq!(
            percent_decode_form_strict("hello+world%21%2f%c3%A9").unwrap(),
            "hello world!/é"
        );
        for bad in ["%", "%2", "%ZZ", "a%1"] {
            assert_eq!(
                percent_decode_form_strict(bad),
                Err(UrlError::InvalidPercentEncoding)
            );
        }
        assert_eq!(
            percent_decode_form_strict("%FF"),
            Err(UrlError::InvalidUtf8)
        );
        assert_eq!(
            percent_decode_form_strict("%C3%28"),
            Err(UrlError::InvalidUtf8)
        );
    }

    #[test]
    fn endpoint_url_and_query_param_helpers() {
        assert!(validate_http_endpoint_url("https://idp.example.com/sso?a=1").is_ok());
        assert_eq!(
            validate_http_endpoint_url("https://idp.example.com/sso#frag"),
            Err(UrlError::FragmentNotAllowed)
        );
        assert_eq!(
            validate_http_endpoint_url("https://idp.example.com/sso#"),
            Err(UrlError::FragmentNotAllowed)
        );

        assert!(is_reserved_saml_param("SAMLRequest"));
        assert!(!is_reserved_saml_param("samlrequest"));
        assert!(is_reserved_saml_param_ignore_ascii_case("samlrequest"));
        assert!(is_reserved_saml_param_ignore_ascii_case("RELAYSTATE"));
        assert!(!is_reserved_saml_param_ignore_ascii_case("other"));

        let mut seen = Vec::new();
        for_each_decoded_query_param::<()>("&a=1&&b%20c=2&flag&", |raw, dec, val| {
            seen.push((raw.to_owned(), dec.to_owned(), val.map(str::to_owned)));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            seen,
            vec![
                ("a".to_owned(), "a".to_owned(), Some("1".to_owned())),
                ("b%20c".to_owned(), "b c".to_owned(), Some("2".to_owned())),
                ("flag".to_owned(), "flag".to_owned(), None),
            ]
        );
        assert_eq!(
            for_each_decoded_query_param::<()>("a=1;b=2", |_, _, _| Ok(())),
            Err(QueryParamError::Semicolon)
        );
        assert_eq!(
            for_each_decoded_query_param::<()>("a%ZZ=1", |_, _, _| Ok(())),
            Err(QueryParamError::Decode(UrlError::InvalidPercentEncoding))
        );
        assert_eq!(
            for_each_decoded_query_param("a=1", |_, _, _| Err("stop")),
            Err(QueryParamError::Callback("stop"))
        );
    }

    mod props {
        use hegel::generators as gs;
        use hegel::{TestCase, tuples};

        use super::*;

        fn draw_url_like(tc: &TestCase) -> String {
            const SCHEMES: &[&str] = &["http://", "https://", "HTTP://", "ftp://", ""];
            const HOSTS: &[&str] = &[
                "example.com",
                "[::1]",
                "[::1",
                "a..b",
                ".a",
                "user@example.com",
                "localhost",
                "",
            ];
            const PORTS: &[&str] = &["", ":80", ":443", ":0", ":080", ":65536", ":"];
            const TOKENS: &[&str] = &[
                "a", "0", "F", "z", "/", "\\", "?", "#", "&", "=", ";", "%", "%20", "%2f", "%ZZ",
                "+", "-", ".", "_", "~", ":", "@", "[", "]", "<", ">", "\"", " ", "\t", "\n", "\r",
                "\0", "é",
            ];
            let scheme = tc.draw(gs::sampled_from(SCHEMES));
            let host = tc.draw(gs::sampled_from(HOSTS));
            let port = tc.draw(gs::sampled_from(PORTS));
            let tail = tc.draw(gs::vecs(gs::sampled_from(TOKENS)).max_size(40));
            let mut s = format!("{scheme}{host}{port}");
            for tok in tail {
                s.push_str(tok);
            }
            s
        }

        fn draw_valid_fragmentless_http_url(tc: &TestCase) -> String {
            const SCHEMES: &[&str] = &["http://", "https://", "HTTPS://"];
            const HOSTS: &[&str] = &["example.com", "idp.example.", "[::1]", "a-1_b~2"];
            const PORTS: &[&str] = &["", ":1", ":8443", ":65535"];
            const SEG_TOKENS: &[&str] =
                &["a", "b", "0", "-", ".", "_", "~", "/", "%20", "%2F", "="];
            const Q_TOKENS: &[&str] = &["a", "1", "&", "=", "%20", "+", "?", "\\", ";"];
            let scheme = tc.draw(gs::sampled_from(SCHEMES));
            let host = tc.draw(gs::sampled_from(HOSTS));
            let port = tc.draw(gs::sampled_from(PORTS));
            let path = tc.draw(gs::vecs(gs::sampled_from(SEG_TOKENS)).max_size(12));
            let query = tc.draw(gs::optional(
                gs::vecs(gs::sampled_from(Q_TOKENS)).max_size(12),
            ));
            let mut s = format!("{scheme}{host}{port}");
            if !path.is_empty() {
                s.push('/');
                for tok in path {
                    s.push_str(tok);
                }
            }
            if let Some(q) = query {
                s.push('?');
                for tok in q {
                    s.push_str(tok);
                }
            }
            s
        }

        fn draw_valid_like_http_url(tc: &TestCase) -> String {
            const QF_TOKENS: &[&str] = &["a", "1", "&", "=", "%20", "+", "?", "\\", ";", "#"];
            let mut s = draw_valid_fragmentless_http_url(tc);
            if let Some(f) = tc.draw(gs::optional(
                gs::vecs(gs::sampled_from(QF_TOKENS)).max_size(8),
            )) {
                s.push('#');
                for tok in f {
                    s.push_str(tok);
                }
            }
            s
        }

        fn draw_text_or_url_like(tc: &TestCase) -> String {
            if tc.draw(gs::booleans()) {
                tc.draw(gs::text())
            } else {
                draw_url_like(tc)
            }
        }

        #[hegel::test]
        fn helpers_never_panic(tc: TestCase) {
            let s = draw_text_or_url_like(&tc);
            let params = draw_text_or_url_like(&tc);
            let _ = validate_http_url(&s);
            let _ = validate_http_endpoint_url(&s);
            let _ = percent_decode_form_strict(&s);
            let _ = rfc3986_percent_encode(&s);
            let _ = append_query_params(&s, &params);
            let _ = for_each_decoded_query_param::<()>(&s, |_, _, _| Ok(()));
        }

        #[hegel::test]
        fn rfc3986_percent_encode_format_and_round_trip(tc: TestCase) {
            let s = tc.draw(gs::text());
            let encoded = rfc3986_percent_encode(&s);
            assert_eq!(encoded.len(), rfc3986_encoded_len(&s));
            let bytes = encoded.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'%' {
                    assert!(i + 2 < bytes.len(), "truncated escape in {encoded:?}");
                    let is_upper_hex = |x: u8| x.is_ascii_digit() || matches!(x, b'A'..=b'F');
                    assert!(
                        is_upper_hex(bytes[i + 1]) && is_upper_hex(bytes[i + 2]),
                        "non-uppercase-hex escape in {encoded:?}"
                    );
                    i += 3;
                } else {
                    assert!(
                        is_rfc3986_unreserved(b),
                        "non-unreserved byte {b:#x} in {encoded:?}"
                    );
                    i += 1;
                }
            }
            assert_eq!(percent_decode_form_strict(&encoded), Ok(s));
        }

        #[hegel::test]
        fn endpoint_url_fragment_contract(tc: TestCase) {
            let s = match tc.draw_silent(gs::integers::<u8>().max_value(2)) {
                0 => tc.draw(gs::text()),
                1 => draw_url_like(&tc),
                _ => draw_valid_like_http_url(&tc),
            };
            if let Ok(parsed) = validate_http_url(&s) {
                if s.contains('#') {
                    assert_eq!(
                        validate_http_endpoint_url(&s),
                        Err(UrlError::FragmentNotAllowed)
                    );
                } else {
                    assert_eq!(validate_http_endpoint_url(&s), Ok(parsed));
                }
            } else {
                assert!(validate_http_endpoint_url(&s).is_err());
            }
        }

        #[hegel::test]
        fn query_param_rejects_semicolon(tc: TestCase) {
            let prefix = draw_text_or_url_like(&tc);
            let suffix = draw_text_or_url_like(&tc);
            let query = format!("{prefix};{suffix}");
            assert_eq!(
                for_each_decoded_query_param::<()>(&query, |_, _, _| Err(())),
                Err(QueryParamError::Semicolon)
            );
        }

        #[hegel::test]
        fn rfc3986_percent_encode_into_appends_to_prefix(tc: TestCase) {
            let prefix = tc.draw(gs::text());
            let input = tc.draw(gs::text());
            let mut buf = prefix.clone();
            rfc3986_percent_encode_into(&input, &mut buf);
            assert_eq!(buf, format!("{prefix}{}", rfc3986_percent_encode(&input)));
        }

        #[hegel::test]
        fn validate_http_url_rejects_extra_fragment_hash(tc: TestCase) {
            const FRAG_ALPHABET: &str =
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~:/?@!$&'()*+,;=";
            let url = draw_valid_fragmentless_http_url(&tc);
            let f1 = tc.draw(gs::text().alphabet(FRAG_ALPHABET).max_size(16));
            let f2 = tc.draw(gs::text().alphabet(FRAG_ALPHABET).max_size(16));
            assert_eq!(
                validate_http_url(&format!("{url}#{f1}#{f2}")),
                Err(UrlError::InvalidCharacter)
            );
        }

        #[hegel::test]
        fn append_query_params_preserves_fragment_and_matches_split(tc: TestCase) {
            let url = if tc.draw(gs::booleans()) {
                tc.draw(gs::text())
            } else {
                draw_valid_like_http_url(&tc)
            };
            let params = tc.draw(gs::text().exclude_characters("#"));
            let appended = append_query_params(&url, &params);
            if params.is_empty() {
                assert_eq!(appended, url);
                return;
            }
            let (before_query, query, fragment) = split_uri_query_fragment(&url);
            let expected_query = match query {
                None => params,
                Some(q) if q.is_empty() || q.ends_with('&') => format!("{q}{params}"),
                Some(q) => format!("{q}&{params}"),
            };
            assert_eq!(
                split_uri_query_fragment(&appended),
                (before_query, Some(expected_query.as_str()), fragment)
            );
        }

        #[hegel::test]
        fn for_each_decoded_query_param_round_trips_encoded_pairs(tc: TestCase) {
            let pairs = tc.draw(
                gs::vecs(tuples!(
                    gs::text().min_size(1).max_size(24),
                    gs::optional(gs::text().exclude_characters("&;").max_size(24)),
                ))
                .max_size(12),
            );
            let leading = tc.draw(gs::integers::<usize>().max_value(3));
            let mut query = "&".repeat(leading);
            let mut expected = Vec::with_capacity(pairs.len());
            for (idx, (key, val)) in pairs.into_iter().enumerate() {
                if idx > 0 {
                    let seps = tc.draw(gs::integers::<usize>().min_value(1).max_value(3));
                    for _ in 0..seps {
                        query.push('&');
                    }
                }
                let raw_key = rfc3986_percent_encode(&key);
                query.push_str(&raw_key);
                if let Some(ref v) = val {
                    query.push('=');
                    query.push_str(v);
                }
                expected.push((raw_key, key, val));
            }
            let trailing = tc.draw(gs::integers::<usize>().max_value(3));
            for _ in 0..trailing {
                query.push('&');
            }
            let mut actual = Vec::new();
            for_each_decoded_query_param::<()>(&query, |raw_key, decoded_key, raw_val| {
                actual.push((
                    raw_key.to_owned(),
                    decoded_key.to_owned(),
                    raw_val.map(str::to_owned),
                ));
                Ok(())
            })
            .unwrap();
            assert_eq!(actual, expected);
        }
    }
}
