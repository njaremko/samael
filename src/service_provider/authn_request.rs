//! SAML 2.0 HTTP-POST and HTTP-Redirect binding helpers for [`AuthnRequest`].

use std::io::Write;

use flate2::{Compression, write::DeflateEncoder};
use samael_core::algorithms::SignatureAlgorithm;
use samael_core::cert_encoding::encode_base64_compact;
use samael_core::traits::{ToXml, XmlWriter};
use samael_core::url::{
    ParsedHttpUrl, QueryParamError, append_query_params, for_each_decoded_query_param,
    is_reserved_saml_param_ignore_ascii_case, rfc3986_percent_encode_into, validate_http_url,
};
use samael_crypto::{
    EntropySource, PrivateKey, SignaturePolicy, SigningCredentials, SystemRng, default_policy,
    sign_url, sign_url_with_alg_policy_and_rng,
};
use samael_schema::AuthnRequest;

use super::Error;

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

fn require_destination(req: &AuthnRequest) -> Result<(&str, ParsedHttpUrl<'_>), Error> {
    let dest = req
        .destination
        .as_deref()
        .ok_or(Error::MissingDestination)?;
    let parsed = validate_http_url(dest).map_err(Error::InvalidDestinationUrl)?;
    Ok((dest, parsed))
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

fn render_post_form(action: &str, saml_request: &str, relay_state: Option<&str>) -> String {
    const PREFIX: &str = "\n            <form method=\"post\" action=\"";
    const MID: &str = "\" id=\"SAMLRequestForm\">\n                <input type=\"hidden\" name=\"SAMLRequest\" value=\"";
    const RELAY_PREFIX: &str =
        "\" />\n                <input type=\"hidden\" name=\"RelayState\" value=\"";
    const SUFFIX: &str = "\" />\n                <input id=\"SAMLSubmitButton\" type=\"submit\" value=\"Submit\" />\n            </form>\n            <script>\n                document.getElementById('SAMLSubmitButton').style.visibility=\"hidden\";\n                document.getElementById('SAMLRequestForm').submit();\n            </script>\n        ";

    let relay_len = relay_state.map_or(0, |rs| RELAY_PREFIX.len() + rs.len());
    let mut out = String::with_capacity(
        PREFIX.len() + action.len() + MID.len() + saml_request.len() + relay_len + SUFFIX.len(),
    );
    out.push_str(PREFIX);
    push_html_escaped(action, &mut out);
    out.push_str(MID);
    out.push_str(saml_request);
    if let Some(relay_state) = relay_state {
        out.push_str(RELAY_PREFIX);
        push_html_escaped(relay_state, &mut out);
    }
    out.push_str(SUFFIX);
    out
}

/// Extension methods for encoding an [`AuthnRequest`] using SAML 2.0 HTTP-POST or
/// HTTP-Redirect bindings.
///
/// Note that `RelayState` is not capped to the SAML 2.0 Bindings §3.4.3 / §3.5.3 80-byte
/// recommendation; callers that require strict interoperability with size-limited peers should
/// validate its length before encoding.
pub trait AuthnRequestBindingExt: sealed::Sealed {
    /// Builds the structured HTTP-POST form payload for this request (serialized with a leading
    /// `<?xml ...?>` declaration).
    ///
    /// An empty `relay_state` yields `relay_state: None`. Returns [`Error::MissingDestination`]
    /// if `self.destination` is `None`.
    fn post_payload(&self, relay_state: &str) -> Result<PostBinding, Error>;

    /// Enveloped-signs this request with `credentials` under [`SignaturePolicy::default`]
    /// (serialized with a leading `<?xml ...?>` declaration) and returns the structured
    /// HTTP-POST form payload.
    ///
    /// An empty `relay_state` yields `relay_state: None`. See
    /// [`Self::signed_post_payload_with_policy`] for signature-template handling and
    /// [`Error::MissingDestination`].
    fn signed_post_payload(
        &self,
        relay_state: &str,
        credentials: &SigningCredentials,
    ) -> Result<PostBinding, Error>;

    /// Like [`Self::signed_post_payload`], validating the signature template and key against
    /// `policy`.
    ///
    /// If `self.signature` is `Some`, serializes `self` as-is (expecting an empty
    /// `<ds:Signature>` template; already-signed templates fail) and signs it, preserving
    /// any caller-supplied `<ds:KeyInfo>`. If `self.signature` is `None`, inserts a
    /// template built from `credentials` referencing `self.id` without modifying `self`.
    /// An empty `relay_state` yields `relay_state: None`. Returns [`Error::MissingDestination`]
    /// if `self.destination` is `None`.
    fn signed_post_payload_with_policy(
        &self,
        relay_state: &str,
        credentials: &SigningCredentials,
        policy: &SignaturePolicy,
    ) -> Result<PostBinding, Error>;

    /// Like [`Self::signed_post_payload_with_policy`], drawing any required signing randomness
    /// from `rng` instead of [`SystemRng`].
    ///
    /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    fn signed_post_payload_with_policy_and_rng<R: EntropySource + ?Sized>(
        &self,
        relay_state: &str,
        credentials: &SigningCredentials,
        policy: &SignaturePolicy,
        rng: &mut R,
    ) -> Result<PostBinding, Error>
    where
        Self: Sized;

    /// Renders an auto-submitting HTML `<form>` carrying this request via HTTP-POST (serialized
    /// with a leading `<?xml ...?>` declaration).
    ///
    /// An empty `relay_state` omits the `RelayState` hidden input. Returns
    /// [`Error::MissingDestination`] if `self.destination` is `None`.
    fn post(&self, relay_state: &str) -> Result<String, Error>;

    /// Enveloped-signs this request with `creds` under [`SignaturePolicy::default`] (serialized
    /// with a leading `<?xml ...?>` declaration) and renders an auto-submitting HTML `<form>`
    /// carrying it via HTTP-POST.
    ///
    /// If `self.signature` is `Some`, serializes `self` as-is (expecting an empty
    /// `<ds:Signature>` template; already-signed templates fail) and signs it, preserving
    /// any caller-supplied `<ds:KeyInfo>`. If `self.signature` is `None`, inserts a
    /// template built from `creds` referencing `self.id` without modifying `self`.
    /// An empty `relay_state` omits the `RelayState` hidden input. Returns
    /// [`Error::MissingDestination`] if `self.destination` is `None`.
    fn signed_post(&self, relay_state: &str, creds: &SigningCredentials) -> Result<String, Error>;

    /// Like [`Self::signed_post`], validating the signature template and key against
    /// `policy`.
    fn signed_post_with_policy(
        &self,
        relay_state: &str,
        creds: &SigningCredentials,
        policy: &SignaturePolicy,
    ) -> Result<String, Error>;

    /// Like [`Self::signed_post_with_policy`], drawing any required signing randomness from
    /// `rng` instead of [`SystemRng`].
    ///
    /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    fn signed_post_with_policy_and_rng<R: EntropySource + ?Sized>(
        &self,
        relay_state: &str,
        creds: &SigningCredentials,
        policy: &SignaturePolicy,
        rng: &mut R,
    ) -> Result<String, Error>
    where
        Self: Sized;

    /// Builds a SAML 2.0 HTTP-Redirect URL by stripping any embedded `<ds:Signature>`,
    /// DEFLATE-compressing, Base64-encoding, and RFC 3986 percent-encoding the request.
    ///
    /// Preserves any existing non-SAML query parameters and `#fragment`, and rejects `;` in the
    /// query string as well as pre-existing SAML parameter names (`SAMLRequest`, `SAMLResponse`,
    /// `RelayState`, `SigAlg`, `Signature`) matched ASCII case-insensitively (both raw and after
    /// single form percent-decoding) with [`Error::DestinationContainsReservedParams`]. Returns
    /// [`Error::MissingDestination`] if `self.destination` is `None`.
    fn redirect(&self, relay_state: &str) -> Result<String, Error>;

    /// Like [`Self::redirect`], additionally signing the redirect query string per SAML
    /// Bindings 2.0 §3.4.4.1 using `key`'s default signature algorithm and
    /// [`SignaturePolicy::default`] (including the 2048-bit minimum RSA key size).
    ///
    /// ECDSA signatures use IEEE P1363 raw `r || s` encoding (RFC 9231 §2.3.6). Use
    /// [`Self::signed_redirect_with`] to select a different signature algorithm or policy.
    /// Returns [`Error::MissingDestination`] if `self.destination` is `None`.
    fn signed_redirect(&self, relay_state: &str, key: &PrivateKey) -> Result<String, Error>;

    /// Like [`Self::signed_redirect`], signing with `alg` and enforcing `policy`.
    fn signed_redirect_with(
        &self,
        relay_state: &str,
        private_key: &PrivateKey,
        alg: SignatureAlgorithm,
        policy: &SignaturePolicy,
    ) -> Result<String, Error>;

    /// Like [`Self::signed_redirect_with`], signing with explicit `alg` and `policy` while
    /// drawing any required signing randomness from `rng` instead of [`SystemRng`].
    ///
    /// Production callers must pass a CSPRNG such as [`SystemRng`]; see [`EntropySource`].
    fn signed_redirect_with_alg_policy_and_rng<R: EntropySource + ?Sized>(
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
    fn post_payload(&self, relay_state: &str) -> Result<PostBinding, Error> {
        let (dest, _) = require_destination(self)?;
        let xml = self.to_xml_document()?;
        Ok(build_post_payload(dest, &xml, relay_state))
    }

    fn signed_post_payload(
        &self,
        relay_state: &str,
        credentials: &SigningCredentials,
    ) -> Result<PostBinding, Error> {
        self.signed_post_payload_with_policy(relay_state, credentials, default_policy())
    }

    fn signed_post_payload_with_policy(
        &self,
        relay_state: &str,
        credentials: &SigningCredentials,
        policy: &SignaturePolicy,
    ) -> Result<PostBinding, Error> {
        self.signed_post_payload_with_policy_and_rng(
            relay_state,
            credentials,
            policy,
            &mut SystemRng,
        )
    }

    fn signed_post_payload_with_policy_and_rng<R: EntropySource + ?Sized>(
        &self,
        relay_state: &str,
        credentials: &SigningCredentials,
        policy: &SignaturePolicy,
        rng: &mut R,
    ) -> Result<PostBinding, Error> {
        let (dest, _) = require_destination(self)?;
        let mut rng = rng;
        let signed = crate::ext::sign_authn_request_xml(self, credentials, policy, true, &mut rng)?;
        Ok(build_post_payload(dest, &signed, relay_state))
    }

    fn post(&self, relay_state: &str) -> Result<String, Error> {
        let (dest, _) = require_destination(self)?;
        let xml = self.to_xml_document()?;
        let encoded = encode_base64_compact(xml.as_bytes());
        let relay = (!relay_state.is_empty()).then_some(relay_state);
        Ok(render_post_form(dest, &encoded, relay))
    }

    fn signed_post(&self, relay_state: &str, creds: &SigningCredentials) -> Result<String, Error> {
        self.signed_post_with_policy(relay_state, creds, default_policy())
    }

    fn signed_post_with_policy(
        &self,
        relay_state: &str,
        creds: &SigningCredentials,
        policy: &SignaturePolicy,
    ) -> Result<String, Error> {
        self.signed_post_with_policy_and_rng(relay_state, creds, policy, &mut SystemRng)
    }

    fn signed_post_with_policy_and_rng<R: EntropySource + ?Sized>(
        &self,
        relay_state: &str,
        creds: &SigningCredentials,
        policy: &SignaturePolicy,
        rng: &mut R,
    ) -> Result<String, Error> {
        let (dest, _) = require_destination(self)?;
        let mut rng = rng;
        let signed = crate::ext::sign_authn_request_xml(self, creds, policy, true, &mut rng)?;
        let encoded = encode_base64_compact(signed.as_bytes());
        let relay = (!relay_state.is_empty()).then_some(relay_state);
        Ok(render_post_form(dest, &encoded, relay))
    }

    fn redirect(&self, relay_state: &str) -> Result<String, Error> {
        let (dest, parsed) = require_destination(self)?;
        if let Some(query) = parsed.query {
            reject_existing_saml_params(query)?;
        }

        // SAML2 Bindings §3.4.4.1: remove any enveloped <ds:Signature> before DEFLATE
        // compression and Base64 encoding for the HTTP-Redirect binding.
        let mut xml_buf = Vec::with_capacity(512);
        let mut writer = XmlWriter::new(&mut xml_buf);
        self.write_xml_with_signature(&mut writer, None)?;

        let mut encoder =
            DeflateEncoder::new(Vec::with_capacity(xml_buf.len()), Compression::default());
        encoder.write_all(&xml_buf)?;
        let compressed = encoder.finish()?;
        let encoded = encode_base64_compact(&compressed);

        let relay_len = if relay_state.is_empty() {
            0
        } else {
            "&RelayState=".len() + relay_state.len()
        };
        let mut params = String::with_capacity("SAMLRequest=".len() + encoded.len() + relay_len);
        params.push_str("SAMLRequest=");
        rfc3986_percent_encode_into(&encoded, &mut params);
        if !relay_state.is_empty() {
            params.push_str("&RelayState=");
            rfc3986_percent_encode_into(relay_state, &mut params);
        }

        Ok(append_query_params(dest, &params))
    }

    fn signed_redirect(&self, relay_state: &str, key: &PrivateKey) -> Result<String, Error> {
        let unsigned = self.redirect(relay_state)?;
        Ok(sign_url(&unsigned, key)?)
    }

    fn signed_redirect_with(
        &self,
        relay_state: &str,
        private_key: &PrivateKey,
        alg: SignatureAlgorithm,
        policy: &SignaturePolicy,
    ) -> Result<String, Error> {
        self.signed_redirect_with_alg_policy_and_rng(
            relay_state,
            private_key,
            alg,
            policy,
            &mut SystemRng,
        )
    }

    fn signed_redirect_with_alg_policy_and_rng<R: EntropySource + ?Sized>(
        &self,
        relay_state: &str,
        private_key: &PrivateKey,
        alg: SignatureAlgorithm,
        policy: &SignaturePolicy,
        rng: &mut R,
    ) -> Result<String, Error> {
        let unsigned = self.redirect(relay_state)?;
        Ok(sign_url_with_alg_policy_and_rng(
            &unsigned,
            private_key,
            alg,
            policy,
            rng,
        )?)
    }
}
