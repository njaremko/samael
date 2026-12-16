use super::Error;
use crate::crypto::{rfc3986_percent_encode, sign_url};
use crate::schema::AuthnRequest;
use crate::traits::ToXml;
use base64::{engine::general_purpose, Engine as _};
use flate2::{write::DeflateEncoder, Compression};
use openssl::pkey::{PKey, Private};
use std::io::Write;
use url::Url;

fn validate_destination_url(dest: &str) -> Result<Url, Error> {
    let url: Url = dest.parse()?;
    if !matches!(url.scheme(), "https" | "http") {
        return Err(Error::InvalidDestinationUrl(format!(
            "unsupported destination URL scheme: {}",
            url.scheme()
        )));
    }
    Ok(url)
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

impl AuthnRequest {
    pub fn post(&self, relay_state: &str) -> Result<Option<String>, Error> {
        let Some(dest) = self.destination.as_deref() else {
            return Ok(None);
        };
        validate_destination_url(dest)?;

        let encoded = general_purpose::STANDARD.encode(self.to_xml_document()?.as_bytes());
        let escaped_dest = html_escape(dest);
        let relay_state_input = if relay_state.is_empty() {
            String::new()
        } else {
            format!(
                "\n                <input type=\"hidden\" name=\"RelayState\" value=\"{}\" />",
                html_escape(relay_state)
            )
        };

        Ok(Some(format!(
            r#"
            <form method="post" action="{escaped_dest}" id="SAMLRequestForm">
                <input type="hidden" name="SAMLRequest" value="{encoded}" />{relay_state_input}
                <input id="SAMLSubmitButton" type="submit" value="Submit" />
            </form>
            <script>
                document.getElementById('SAMLSubmitButton').style.visibility="hidden";
                document.getElementById('SAMLRequestForm').submit();
            </script>
        "#
        )))
    }

    pub fn redirect(&self, relay_state: &str) -> Result<Option<Url>, Error> {
        let Some(destination) = self.destination.as_deref() else {
            return Ok(None);
        };
        let mut url = validate_destination_url(destination)?;

        // SAML2 Bindings §3.4.4.1: remove any enveloped <ds:Signature> before DEFLATE
        // compression and Base64 encoding for the HTTP-Redirect binding.
        let xml = if self.signature.is_some() {
            let mut unsigned = self.clone();
            unsigned.signature = None;
            unsigned.to_xml()?
        } else {
            self.to_xml()?
        };

        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(xml.as_bytes())?;
        let compressed = encoder.finish()?;
        let encoded = general_purpose::STANDARD.encode(&compressed);

        let mut query = url.query().unwrap_or_default().to_string();
        if !query.is_empty() {
            query.push('&');
        }
        query.push_str("SAMLRequest=");
        query.push_str(&rfc3986_percent_encode(&encoded));
        if !relay_state.is_empty() {
            query.push_str("&RelayState=");
            query.push_str(&rfc3986_percent_encode(relay_state));
        }
        url.set_query(Some(&query));

        Ok(Some(url))
    }

    pub fn signed_redirect(
        &self,
        relay_state: &str,
        private_key: &PKey<Private>,
    ) -> Result<Option<Url>, Error> {
        let Some(url) = self.redirect(relay_state)? else {
            return Ok(None);
        };
        Ok(Some(sign_url(url, private_key)?))
    }
}
