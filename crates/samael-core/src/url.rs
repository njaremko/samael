//! Minimal, allocation-light HTTP(S) URL validation and RFC 3986 / form encoding helpers.
//!
//! Avoids WHATWG URL normalization, which can rewrite percent-encoding in ways that
//! interfere with SAML 2.0 HTTP-Redirect signature verification.

use std::borrow::Cow;
use std::net::Ipv6Addr;

use thiserror::Error;

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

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
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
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
    if tail
        .bytes()
        .any(|b| b >= 0x80 || matches!(b, b'<' | b'>' | b'"' | b'`' | b'{' | b'}' | b'|' | b'^'))
        || fragment.is_some_and(|frag| frag.contains('#'))
    {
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

/// Appends pre-encoded query parameters `params` to `url` before any `#fragment`,
/// without modifying existing percent-encoding or doubling trailing `?`/`&`.
#[must_use]
pub fn append_query_params(url: &str, params: &str) -> String {
    if params.is_empty() {
        return url.to_owned();
    }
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
    let extra = sep.len() + params.len() + fragment.map_or(0, |f| 1 + f.len());
    let mut out = String::with_capacity(before_fragment.len() + extra);
    out.push_str(before_fragment);
    out.push_str(sep);
    out.push_str(params);
    if let Some(frag) = fragment {
        out.push('#');
        out.push_str(frag);
    }
    out
}

/// Appends `input` percent-encoded per RFC 3986 with uppercase hex to `out`, leaving unreserved
/// characters (`A-Za-z0-9-._~`) unchanged.
#[doc(hidden)]
pub fn rfc3986_percent_encode_into(input: &str, out: &mut String) {
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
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
    let mut out = String::with_capacity(input.len());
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

const RESERVED_SAML_PARAMS: [&str; 5] = [
    "SAMLRequest",
    "SAMLResponse",
    "RelayState",
    "SigAlg",
    "Signature",
];

/// Returns `true` if `name` is one of the five reserved SAML 2.0 HTTP-Redirect query parameter names.
#[doc(hidden)]
#[must_use]
pub fn is_reserved_saml_param(name: &str) -> bool {
    RESERVED_SAML_PARAMS.contains(&name)
}

/// Returns `true` if `name` matches one of the five reserved SAML 2.0 HTTP-Redirect query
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
        assert!(validate_http_url("https://example.com?a=b\\c#d\\e").is_ok());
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
        use super::*;
        use proptest::prelude::*;

        fn url_like_string() -> impl Strategy<Value = String> {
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
            (
                prop::sample::select(SCHEMES),
                prop::sample::select(HOSTS),
                prop::sample::select(PORTS),
                prop::collection::vec(prop::sample::select(TOKENS), 0..=40),
            )
                .prop_map(|(scheme, host, port, tail)| {
                    let mut s = format!("{scheme}{host}{port}");
                    for tok in tail {
                        s.push_str(tok);
                    }
                    s
                })
        }

        fn valid_like_http_url() -> impl Strategy<Value = String> {
            const SCHEMES: &[&str] = &["http://", "https://", "HTTPS://"];
            const HOSTS: &[&str] = &["example.com", "idp.example.", "[::1]", "a-1_b~2"];
            const PORTS: &[&str] = &["", ":1", ":8443", ":65535"];
            const SEG_TOKENS: &[&str] =
                &["a", "b", "0", "-", ".", "_", "~", "/", "%20", "%2F", "="];
            const QF_TOKENS: &[&str] = &["a", "1", "&", "=", "%20", "+", "?", "\\", ";", "#"];
            (
                prop::sample::select(SCHEMES),
                prop::sample::select(HOSTS),
                prop::sample::select(PORTS),
                prop::collection::vec(prop::sample::select(SEG_TOKENS), 0..=12),
                prop::option::of(prop::collection::vec(
                    prop::sample::select(QF_TOKENS),
                    0..=12,
                )),
                prop::option::of(prop::collection::vec(
                    prop::sample::select(QF_TOKENS),
                    0..=8,
                )),
            )
                .prop_map(|(scheme, host, port, path, query, fragment)| {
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
                    if let Some(f) = fragment {
                        s.push('#');
                        for tok in f {
                            s.push_str(tok);
                        }
                    }
                    s
                })
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            #[test]
            fn helpers_never_panic(
                s in prop_oneof![any::<String>(), url_like_string()],
                params in prop_oneof![any::<String>(), url_like_string()],
            ) {
                let _ = validate_http_url(&s);
                let _ = validate_http_endpoint_url(&s);
                let _ = percent_decode_form_strict(&s);
                let _ = rfc3986_percent_encode(&s);
                let _ = append_query_params(&s, &params);
                let _ = for_each_decoded_query_param::<()>(&s, |_, _, _| Ok(()));
            }

            #[test]
            fn rfc3986_percent_encode_format_and_round_trip(s in any::<String>()) {
                let encoded = rfc3986_percent_encode(&s);
                let bytes = encoded.as_bytes();
                let mut i = 0;
                while i < bytes.len() {
                    let b = bytes[i];
                    if b == b'%' {
                        prop_assert!(i + 2 < bytes.len(), "truncated escape in {encoded:?}");
                        let is_upper_hex = |x: u8| x.is_ascii_digit() || matches!(x, b'A'..=b'F');
                        prop_assert!(
                            is_upper_hex(bytes[i + 1]) && is_upper_hex(bytes[i + 2]),
                            "non-uppercase-hex escape in {encoded:?}"
                        );
                        i += 3;
                    } else {
                        prop_assert!(
                            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'),
                            "non-unreserved byte {b:#x} in {encoded:?}"
                        );
                        i += 1;
                    }
                }
                prop_assert_eq!(percent_decode_form_strict(&encoded), Ok(s));
            }

            #[test]
            fn endpoint_url_fragment_contract(
                s in prop_oneof![any::<String>(), url_like_string(), valid_like_http_url()],
            ) {
                if let Ok(parsed) = validate_http_url(&s) {
                    if s.contains('#') {
                        prop_assert_eq!(
                            validate_http_endpoint_url(&s),
                            Err(UrlError::FragmentNotAllowed)
                        );
                    } else {
                        prop_assert_eq!(validate_http_endpoint_url(&s), Ok(parsed));
                    }
                }
            }

            #[test]
            fn query_param_rejects_semicolon(
                prefix in prop_oneof![any::<String>(), url_like_string()],
                suffix in prop_oneof![any::<String>(), url_like_string()],
            ) {
                let query = format!("{prefix};{suffix}");
                prop_assert_eq!(
                    for_each_decoded_query_param::<()>(&query, |_, _, _| Err(())),
                    Err(QueryParamError::Semicolon)
                );
            }
        }
    }
}
