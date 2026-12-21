//! SAML 2.0 HTTP-POST and HTTP-Redirect binding helpers for [`AuthnRequest`].

use std::io::Write;

use flate2::{Compression, write::DeflateEncoder};
use samael_core::algorithms::SignatureAlgorithm;
use samael_core::cert_encoding::encode_base64_compact;
use samael_core::traits::{ToXmlDocument, XmlWriteError, XmlWriter};
use samael_core::url::{
    ParsedHttpUrl, QueryParamError, append_query_params_with, for_each_decoded_query_param,
    is_reserved_saml_param_ignore_ascii_case, rfc3986_encoded_len, rfc3986_percent_encode,
    rfc3986_percent_encode_into, validate_http_url,
};
use samael_crypto::{
    CryptoError, EntropySource, PrivateKey, SignaturePolicy, SigningCredentials, SystemRng,
    UrlVerifierError, default_policy, sign_redirect_request_params_with_alg_policy_and_rng,
};
use samael_schema::AuthnRequest;

use super::Error;

/// Maximum outbound `RelayState` length in UTF-8 octets (SAML 2.0 Bindings §3.4.3 / §3.5.3).
const MAX_RELAY_STATE_BYTES: usize = 80;

/// Maximum framing overhead allowed beyond `SignaturePolicy::max_xml_bytes` for signed
/// HTTP-Redirect URLs (16 KiB raw `Signature` + 512 B raw `SigAlg` + 4 KiB URL framing).
const MAX_REDIRECT_URL_OVERHEAD_BYTES: usize = 16 * 1024 + 512 + 4096;

mod sealed {
    pub trait Sealed {}

    impl Sealed for super::AuthnRequest {}
}

/// Encoded form fields for submitting a SAML 2.0 [`AuthnRequest`] via the HTTP-POST binding.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PostBinding {
    /// Validated IdP SSO destination URL (`action` attribute of the HTML `<form>`).
    pub action: String,
    /// Single-line standard Base64-encoded `AuthnRequest` XML document (including the leading
    /// `<?xml ...?>` declaration).
    pub saml_request: String,
    /// Optional `RelayState` form field (`None` when an empty string was passed).
    pub relay_state: Option<String>,
}

impl PostBinding {
    /// Renders an auto-submitting HTML `<form>` carrying this request via HTTP-POST.
    ///
    /// Escapes `&`, `<`, `>`, `"`, `'`, `\r`, and `\n` in `action`, `saml_request`, and any
    /// non-empty `relay_state`. Omits the `RelayState` hidden input when `relay_state` is `None`
    /// or empty (per SAML 2.0 Bindings §3.5.3).
    #[must_use]
    pub fn to_html_form(&self) -> String {
        const PREFIX: &str = "\n            <form method=\"post\" action=\"";
        const MID: &str = "\" id=\"SAMLRequestForm\">\n                <input type=\"hidden\" name=\"SAMLRequest\" value=\"";
        const RELAY_PREFIX: &str =
            "\" />\n                <input type=\"hidden\" name=\"RelayState\" value=\"";
        const SUFFIX: &str = "\" />\n                <input id=\"SAMLSubmitButton\" type=\"submit\" value=\"Submit\" />\n            </form>\n            <script>\n                document.getElementById('SAMLSubmitButton').style.visibility=\"hidden\";\n                document.getElementById('SAMLRequestForm').submit();\n            </script>\n        ";

        let relay = self.relay_state.as_deref().filter(|s| !s.is_empty());
        let relay_len = relay.map_or(0, |rs| RELAY_PREFIX.len() + rs.len());
        let mut out = String::with_capacity(
            PREFIX.len()
                + self.action.len()
                + MID.len()
                + self.saml_request.len()
                + relay_len
                + SUFFIX.len(),
        );
        out.push_str(PREFIX);
        push_html_escaped(&self.action, &mut out);
        out.push_str(MID);
        push_html_escaped(&self.saml_request, &mut out);
        if let Some(relay_state) = relay {
            out.push_str(RELAY_PREFIX);
            push_html_escaped(relay_state, &mut out);
        }
        out.push_str(SUFFIX);
        out
    }
}

fn require_destination(req: &AuthnRequest) -> Result<(&str, ParsedHttpUrl<'_>), Error> {
    let dest = req
        .destination
        .as_deref()
        .ok_or(Error::MissingDestination)?;
    let parsed = validate_http_url(dest).map_err(Error::InvalidDestinationUrl)?;
    Ok((dest, parsed))
}

fn validate_relay_state(relay_state: &str) -> Result<(), Error> {
    let actual = relay_state.len();
    if actual > MAX_RELAY_STATE_BYTES {
        return Err(Error::RelayStateTooLong { actual });
    }
    Ok(())
}

fn has_disallowed_post_relay_byte(bytes: &[u8]) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                if bytes.get(i + 1) != Some(&b'\n') {
                    return true;
                }
                i += 2;
            }
            b'\n' | b'\0' => return true,
            _ => i += 1,
        }
    }
    false
}

fn validate_post_relay_state(relay_state: &str) -> Result<(), Error> {
    validate_relay_state(relay_state)?;
    assert!(relay_state.len() <= MAX_RELAY_STATE_BYTES);
    if has_disallowed_post_relay_byte(relay_state.as_bytes()) {
        return Err(Error::InvalidPostRelayState);
    }
    Ok(())
}

fn check_redirect_url_len(len: usize, max_bytes: usize) -> Result<(), Error> {
    let max_len = max_bytes.saturating_add(MAX_REDIRECT_URL_OVERHEAD_BYTES);
    if len > max_len {
        return Err(Error::UrlSign(UrlVerifierError::InvalidRedirectUrl(
            "HTTP-Redirect URL or query exceeds maximum allowed length".to_owned(),
        )));
    }
    Ok(())
}

fn reject_existing_saml_params(query: &str) -> Result<(), Error> {
    for_each_decoded_query_param(query, |_raw_name, decoded_name, _| {
        if is_reserved_saml_param_ignore_ascii_case(decoded_name) {
            return Err(decoded_name.to_owned());
        }
        Ok(())
    })
    .map_err(|err| match err {
        QueryParamError::Semicolon => Error::DestinationContainsReservedParams(";".to_owned()),
        QueryParamError::Decode(url_err) => Error::InvalidDestinationUrl(url_err),
        QueryParamError::Callback(name) => Error::DestinationContainsReservedParams(name),
    })
}

fn push_html_escaped(input: &str, out: &mut String) {
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            '\r' => out.push_str("&#x0D;"),
            '\n' => out.push_str("&#x0A;"),
            _ => out.push(ch),
        }
    }
}

#[cfg(test)]
pub(super) fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    push_html_escaped(input, &mut out);
    out
}

fn build_post_payload(dest: &str, xml: &str, relay_state: &str) -> PostBinding {
    PostBinding {
        action: dest.to_owned(),
        saml_request: encode_base64_compact(xml.as_bytes()),
        relay_state: (!relay_state.is_empty()).then(|| relay_state.to_owned()),
    }
}

struct BoundedWriter<W> {
    inner: W,
    written: usize,
    max: usize,
    exceeded: Option<usize>,
}

impl<W> BoundedWriter<W> {
    fn new(inner: W, max: usize) -> Self {
        Self {
            inner,
            written: 0,
            max,
            exceeded: None,
        }
    }
}

impl<W: Write> Write for BoundedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        assert!(self.written <= self.max);
        let Some(next) = self.written.checked_add(buf.len()) else {
            self.exceeded = Some(usize::MAX);
            return Err(std::io::Error::other(
                "XML output exceeds maximum byte limit",
            ));
        };
        if next > self.max {
            self.exceeded = Some(next);
            return Err(std::io::Error::other(
                "XML output exceeds maximum byte limit",
            ));
        }
        let n = self.inner.write(buf)?;
        assert!(
            n <= buf.len(),
            "Write::write returned count larger than input slice"
        );
        self.written += n;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn encode_redirect_request(
    req: &AuthnRequest,
    max_xml_bytes: Option<usize>,
) -> Result<String, Error> {
    // SAML2 Bindings §3.4.4.1: remove any enveloped <ds:Signature> before DEFLATE
    // compression and Base64 encoding for the HTTP-Redirect binding.
    let encoder = DeflateEncoder::new(Vec::with_capacity(256), Compression::default());
    let mut writer = XmlWriter::new(BoundedWriter::new(
        encoder,
        max_xml_bytes.unwrap_or(usize::MAX),
    ));
    let write_res = req.write_xml_with_signature(&mut writer, None);
    let bounded = writer.into_inner();
    if let Err(err) = write_res {
        if let (Some(actual), Some(max)) = (bounded.exceeded, max_xml_bytes) {
            return Err(Error::Crypto(CryptoError::InputTooLarge { actual, max }));
        }
        return Err(err.into());
    }
    let compressed = bounded.inner.finish().map_err(XmlWriteError::from)?;
    Ok(encode_base64_compact(&compressed))
}

/// Extension methods for encoding an [`AuthnRequest`] using SAML 2.0 HTTP-POST or
/// HTTP-Redirect bindings.
///
/// Outbound `RelayState` MUST NOT exceed 80 UTF-8 octets per SAML 2.0 Bindings §3.4.3 / §3.5.3;
/// longer values are rejected with [`Error::RelayStateTooLong`].
pub trait AuthnRequestBindingExt: sealed::Sealed {
    /// Builds the structured HTTP-POST form payload for this request (serialized with a leading
    /// `<?xml ...?>` declaration).
    ///
    /// Call [`PostBinding::to_html_form`] to render an auto-submitting HTML `<form>`. An empty
    /// `relay_state` yields `relay_state: None`. Returns [`Error::MissingDestination`] if
    /// `self.destination` is `None`, [`Error::RelayStateTooLong`] if `relay_state.len() > 80`, or
    /// [`Error::InvalidPostRelayState`] if `relay_state` contains a NUL (`\0`) or an unpaired `\r`
    /// or `\n`.
    fn post(&self, relay_state: &str) -> Result<PostBinding, Error>;

    /// Enveloped-signs this request with `credentials` under [`SignaturePolicy::default`]
    /// (serialized with a leading `<?xml ...?>` declaration) and returns the structured
    /// HTTP-POST form payload.
    ///
    /// Call [`PostBinding::to_html_form`] to render an auto-submitting HTML `<form>`. An empty
    /// `relay_state` yields `relay_state: None`. See [`Self::signed_post_with_policy`] for
    /// signature-template handling, [`Error::MissingDestination`], [`Error::RelayStateTooLong`],
    /// and [`Error::InvalidPostRelayState`] (NUL or unpaired `\r`/`\n`).
    fn signed_post(
        &self,
        relay_state: &str,
        credentials: &SigningCredentials,
    ) -> Result<PostBinding, Error>;

    /// Like [`Self::signed_post`], validating the signature template and key against `policy`.
    ///
    /// If `self.signature` is `Some`, serializes `self` as-is (expecting an empty
    /// `<ds:Signature>` template; already-signed templates fail) and signs it, preserving
    /// any caller-supplied `<ds:KeyInfo>`. If `self.signature` is `None`, inserts a
    /// template built from `credentials` referencing `self.id` without modifying `self`.
    /// An empty `relay_state` yields `relay_state: None`. Returns [`Error::MissingDestination`]
    /// if `self.destination` is `None`, [`Error::RelayStateTooLong`] if `relay_state.len() > 80`,
    /// or [`Error::InvalidPostRelayState`] if `relay_state` contains a NUL (`\0`) or an unpaired
    /// `\r` or `\n`.
    fn signed_post_with_policy(
        &self,
        relay_state: &str,
        credentials: &SigningCredentials,
        policy: &SignaturePolicy,
    ) -> Result<PostBinding, Error>;

    /// Like [`Self::signed_post_with_policy`], drawing any required signing randomness from
    /// `rng` instead of [`SystemRng`].
    ///
    /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    fn signed_post_with_policy_and_rng<R: EntropySource + ?Sized>(
        &self,
        relay_state: &str,
        credentials: &SigningCredentials,
        policy: &SignaturePolicy,
        rng: &mut R,
    ) -> Result<PostBinding, Error>
    where
        Self: Sized;

    /// Builds a SAML 2.0 HTTP-Redirect URL by stripping any embedded `<ds:Signature>`,
    /// DEFLATE-compressing, Base64-encoding, and RFC 3986 percent-encoding the request.
    ///
    /// Preserves any existing non-SAML query parameters and `#fragment`, and rejects `;` in the
    /// query string as well as pre-existing reserved SAML parameter names (`SAMLRequest`,
    /// `SAMLResponse`, `RelayState`, `SigAlg`, `Signature`, `SAMLEncoding`) matched ASCII
    /// case-insensitively (both raw and after single form percent-decoding) with
    /// [`Error::DestinationContainsReservedParams`]. Returns [`Error::MissingDestination`] if
    /// `self.destination` is `None`, or [`Error::RelayStateTooLong`] if
    /// `relay_state.len() > 80`.
    fn redirect(&self, relay_state: &str) -> Result<String, Error>;

    /// Like [`Self::redirect`], additionally signing the redirect query string per SAML
    /// Bindings 2.0 §3.4.4.1 using `private_key`'s default signature algorithm and
    /// [`SignaturePolicy::default`] (including the 2048-bit minimum RSA key size).
    ///
    /// ECDSA signatures use IEEE P1363 raw `r || s` encoding (RFC 9231 §2.3.6). Use
    /// [`Self::signed_redirect_with_policy`] to select a different signature algorithm or policy.
    /// Returns [`Error::MissingDestination`] if `self.destination` is `None`, or
    /// [`Error::RelayStateTooLong`] if `relay_state.len() > 80`.
    fn signed_redirect(&self, relay_state: &str, private_key: &PrivateKey)
    -> Result<String, Error>;

    /// Like [`Self::signed_redirect`], signing with `alg` and enforcing `policy` (including
    /// `policy.max_xml_bytes` on the uncompressed serialized XML, returning
    /// [`Error::Crypto`]`(`[`CryptoError::InputTooLarge`]`)` if exceeded).
    ///
    /// The streaming encoder stops at the first chunk that overflows `policy.max_xml_bytes`, so
    /// `CryptoError::InputTooLarge.actual` is a lower bound (`>= max + 1`) rather than the full
    /// uncompressed XML length.
    fn signed_redirect_with_policy(
        &self,
        relay_state: &str,
        private_key: &PrivateKey,
        alg: SignatureAlgorithm,
        policy: &SignaturePolicy,
    ) -> Result<String, Error>;

    /// Like [`Self::signed_redirect_with_policy`], signing with explicit `alg` and `policy`
    /// while drawing any required signing randomness from `rng` instead of [`SystemRng`].
    ///
    /// As with [`Self::signed_redirect_with_policy`], the streaming encoder stops at the first
    /// overflowing chunk so `CryptoError::InputTooLarge.actual` is a lower bound (`>= max + 1`).
    /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    fn signed_redirect_with_policy_and_rng<R: EntropySource + ?Sized>(
        &self,
        relay_state: &str,
        private_key: &PrivateKey,
        alg: SignatureAlgorithm,
        policy: &SignaturePolicy,
        rng: &mut R,
    ) -> Result<String, Error>
    where
        Self: Sized;
}

impl AuthnRequestBindingExt for AuthnRequest {
    fn post(&self, relay_state: &str) -> Result<PostBinding, Error> {
        let (dest, _) = require_destination(self)?;
        validate_post_relay_state(relay_state)?;
        let xml = self.to_xml_document()?;
        Ok(build_post_payload(dest, &xml, relay_state))
    }

    fn signed_post(
        &self,
        relay_state: &str,
        credentials: &SigningCredentials,
    ) -> Result<PostBinding, Error> {
        self.signed_post_with_policy(relay_state, credentials, default_policy())
    }

    fn signed_post_with_policy(
        &self,
        relay_state: &str,
        credentials: &SigningCredentials,
        policy: &SignaturePolicy,
    ) -> Result<PostBinding, Error> {
        self.signed_post_with_policy_and_rng(relay_state, credentials, policy, &mut SystemRng)
    }

    fn signed_post_with_policy_and_rng<R: EntropySource + ?Sized>(
        &self,
        relay_state: &str,
        credentials: &SigningCredentials,
        policy: &SignaturePolicy,
        rng: &mut R,
    ) -> Result<PostBinding, Error> {
        let (dest, _) = require_destination(self)?;
        validate_post_relay_state(relay_state)?;
        let mut rng = rng;
        let signed = crate::ext::sign_authn_request_xml(self, credentials, policy, true, &mut rng)?;
        Ok(build_post_payload(dest, &signed, relay_state))
    }

    fn redirect(&self, relay_state: &str) -> Result<String, Error> {
        let (dest, parsed) = require_destination(self)?;
        validate_relay_state(relay_state)?;
        if let Some(query) = parsed.query {
            reject_existing_saml_params(query)?;
        }

        let encoded = encode_redirect_request(self, None)?;
        let relay_len = if relay_state.is_empty() {
            0
        } else {
            "&RelayState=".len() + rfc3986_encoded_len(relay_state)
        };
        let params_cap = "SAMLRequest=".len() + rfc3986_encoded_len(&encoded) + relay_len;
        Ok(append_query_params_with(dest, params_cap, |out| {
            out.push_str("SAMLRequest=");
            rfc3986_percent_encode_into(&encoded, out);
            if !relay_state.is_empty() {
                out.push_str("&RelayState=");
                rfc3986_percent_encode_into(relay_state, out);
            }
        }))
    }

    fn signed_redirect(
        &self,
        relay_state: &str,
        private_key: &PrivateKey,
    ) -> Result<String, Error> {
        self.signed_redirect_with_policy(
            relay_state,
            private_key,
            private_key.default_signature_algorithm(),
            default_policy(),
        )
    }

    fn signed_redirect_with_policy(
        &self,
        relay_state: &str,
        private_key: &PrivateKey,
        alg: SignatureAlgorithm,
        policy: &SignaturePolicy,
    ) -> Result<String, Error> {
        self.signed_redirect_with_policy_and_rng(
            relay_state,
            private_key,
            alg,
            policy,
            &mut SystemRng,
        )
    }

    fn signed_redirect_with_policy_and_rng<R: EntropySource + ?Sized>(
        &self,
        relay_state: &str,
        private_key: &PrivateKey,
        alg: SignatureAlgorithm,
        policy: &SignaturePolicy,
        rng: &mut R,
    ) -> Result<String, Error> {
        let (dest, parsed) = require_destination(self)?;
        validate_relay_state(relay_state)?;
        if let Some(query) = parsed.query {
            reject_existing_saml_params(query)?;
        }

        let relay_len = if relay_state.is_empty() {
            0
        } else {
            "&RelayState=".len() + rfc3986_encoded_len(relay_state)
        };
        let base_url_len = dest
            .len()
            .saturating_add(1)
            .saturating_add("SAMLRequest=".len())
            .saturating_add(relay_len)
            .saturating_add("&SigAlg=".len())
            .saturating_add(alg.encoded_uri().len())
            .saturating_add("&Signature=".len());
        check_redirect_url_len(base_url_len, policy.max_xml_bytes)?;

        let encoded = encode_redirect_request(self, Some(policy.max_xml_bytes))?;
        let raw_payload = rfc3986_percent_encode(&encoded);
        check_redirect_url_len(
            base_url_len.saturating_add(raw_payload.len()),
            policy.max_xml_bytes,
        )?;

        let raw_relay_state =
            (!relay_state.is_empty()).then(|| rfc3986_percent_encode(relay_state));
        if let Some(rs) = raw_relay_state.as_deref() {
            assert_eq!("&RelayState=".len() + rs.len(), relay_len);
        }

        let (encoded_sig_alg, encoded_signature) =
            sign_redirect_request_params_with_alg_policy_and_rng(
                &raw_payload,
                raw_relay_state.as_deref(),
                private_key,
                alg,
                policy,
                rng,
            )?;

        let params_cap = "SAMLRequest=".len()
            + raw_payload.len()
            + relay_len
            + "&SigAlg=".len()
            + encoded_sig_alg.len()
            + "&Signature=".len()
            + encoded_signature.len();
        let url = append_query_params_with(dest, params_cap, |out| {
            out.push_str("SAMLRequest=");
            out.push_str(&raw_payload);
            if let Some(rs) = raw_relay_state.as_deref() {
                out.push_str("&RelayState=");
                out.push_str(rs);
            }
            out.push_str("&SigAlg=");
            out.push_str(encoded_sig_alg);
            out.push_str("&Signature=");
            out.push_str(&encoded_signature);
        });
        check_redirect_url_len(url.len(), policy.max_xml_bytes)?;
        Ok(url)
    }
}
