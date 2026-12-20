//! Shared XML-Enc 1.0/1.1 `EncryptionMethod` and `MGF` AST types.
//!
//! Per SAML 2.0 Metadata §2.4.1.1, `<md:EncryptionMethod>` uses XML-Enc's
//! `xenc:EncryptionMethodType`, the same complex type used by `<xenc:EncryptionMethod>`
//! inside encrypted SAML assertions. Sharing one representation lets both metadata and
//! schema crates preserve optional `<xenc:KeySize>`, `<xenc:OAEPparams>`,
//! `<ds:DigestMethod>`, and `<xenc11:MGF>` parameters losslessly.

use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, Event};
use serde::Deserialize;

use crate::algorithms::{AlgorithmUri, DigestAlgorithm, MgfAlgorithm};
use crate::impl_xml_struct_deserialize;
use crate::ns::{SAML_METADATA_NS, XML_DSIG_NS, XML_ENC_NS, XML_ENC11_NS, XMLENC_RSA_OAEP};
use crate::signature::DigestMethod;
use crate::traits::{
    ToXml, XmlWriteError, XmlWriter, push_xml_attr, write_opt, write_text_element,
};

const MGF_NAME: &str = "xenc11:MGF";
const XENC_METHOD_NAME: &str = "xenc:EncryptionMethod";
const MD_METHOD_NAME: &str = "md:EncryptionMethod";
const KEY_SIZE_NAME: &str = "xenc:KeySize";
const OAEP_PARAMS_NAME: &str = "xenc:OAEPparams";

/// XML-Enc 1.1 `<xenc11:MGF>` element specifying the RSA-OAEP mask generation function.
#[derive(Clone, Debug, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Mgf {
    /// Mask generation function algorithm URI (`Algorithm`, known or preserved verbatim).
    #[serde(rename = "@Algorithm")]
    pub algorithm: AlgorithmUri<MgfAlgorithm>,
}

impl Mgf {
    /// Creates a new `<xenc11:MGF>` element from a known or custom algorithm URI.
    #[must_use]
    pub fn new(algorithm: impl Into<AlgorithmUri<MgfAlgorithm>>) -> Self {
        Self {
            algorithm: algorithm.into(),
        }
    }
}

impl ToXml for Mgf {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let mut root = BytesStart::new(MGF_NAME);
        root.push_attribute(("xmlns:xenc11", XML_ENC11_NS));
        push_xml_attr(&mut root, "Algorithm", self.algorithm.uri());
        writer.write_event(Event::Empty(root))
    }
}

/// XML-Enc `EncryptionMethodType` describing an encryption algorithm and optional parameters.
///
/// Serializes as `<xenc:EncryptionMethod>` via [`ToXml`]; SAML 2.0 metadata writers emit
/// it as `<md:EncryptionMethod>`.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct EncryptionMethod {
    /// Encryption algorithm URI (`Algorithm`, required by XML-Enc §3.2).
    pub algorithm: String,
    /// Optional key length in bits (`<xenc:KeySize>`).
    pub key_size: Option<u32>,
    /// Optional base64-encoded RSA-OAEP encoding parameters (`<xenc:OAEPparams>`).
    pub oaep_params: Option<String>,
    /// Optional digest algorithm used with RSA-OAEP key transport (`<ds:DigestMethod>`).
    pub digest_method: Option<DigestMethod>,
    /// Optional XML-Enc 1.1 mask generation function for RSA-OAEP (`<xenc11:MGF>`).
    pub mgf: Option<Mgf>,
}

impl EncryptionMethod {
    /// Creates a parameterless `EncryptionMethod` for `algorithm`.
    #[must_use]
    pub fn new(algorithm: impl Into<String>) -> Self {
        Self {
            algorithm: algorithm.into(),
            key_size: None,
            oaep_params: None,
            digest_method: None,
            mgf: None,
        }
    }

    /// Creates an XML-Enc 1.1 RSA-OAEP key transport entry with explicit SHA-256 digest
    /// and MGF1-SHA256 parameters (recommended by SAML2Int and compatible without `sha1`).
    #[must_use]
    pub fn rsa_oaep_sha256() -> Self {
        Self {
            algorithm: XMLENC_RSA_OAEP.to_owned(),
            key_size: None,
            oaep_params: None,
            digest_method: Some(DigestMethod {
                algorithm: AlgorithmUri::Known(DigestAlgorithm::Sha256),
            }),
            mgf: Some(Mgf::new(MgfAlgorithm::Mgf1Sha256)),
        }
    }

    fn write_with_tag<W: Write>(
        &self,
        writer: &mut XmlWriter<W>,
        tag: &str,
        ns_decl: (&str, &str),
        need_xenc_ns: bool,
    ) -> Result<(), XmlWriteError> {
        let has_children = self.key_size.is_some()
            || self.oaep_params.is_some()
            || self.digest_method.is_some()
            || self.mgf.is_some();

        let mut root = BytesStart::new(tag);
        root.push_attribute(ns_decl);
        if need_xenc_ns && (self.key_size.is_some() || self.oaep_params.is_some()) {
            root.push_attribute(("xmlns:xenc", XML_ENC_NS));
        }
        if self.digest_method.is_some() {
            root.push_attribute(("xmlns:ds", XML_DSIG_NS));
        }
        push_xml_attr(&mut root, "Algorithm", self.algorithm.as_str());

        if !has_children {
            return writer.write_event(Event::Empty(root));
        }

        writer.write_event(Event::Start(root))?;
        // XML-Enc XSD EncryptionMethodType order: KeySize?, OAEPparams?, ##other*.
        if let Some(key_size) = self.key_size {
            write_text_element(writer, KEY_SIZE_NAME, &key_size.to_string())?;
        }
        if let Some(oaep_params) = &self.oaep_params {
            write_text_element(writer, OAEP_PARAMS_NAME, oaep_params)?;
        }
        write_opt(writer, self.digest_method.as_ref())?;
        write_opt(writer, self.mgf.as_ref())?;
        writer.write_event(Event::End(BytesEnd::new(tag)))
    }

    /// Serializes this entry as `<md:EncryptionMethod>` inside a SAML 2.0 metadata
    /// `<md:KeyDescriptor>` element.
    #[doc(hidden)]
    pub fn write_metadata_xml<W: Write>(
        &self,
        writer: &mut XmlWriter<W>,
    ) -> Result<(), XmlWriteError> {
        self.write_with_tag(writer, MD_METHOD_NAME, ("xmlns:md", SAML_METADATA_NS), true)
    }
}

impl_xml_struct_deserialize! {
    for EncryptionMethod (
        "an EncryptionMethod attribute or child element",
        "an XML-Enc EncryptionMethod element"
    ) {
        req {
            "@Algorithm" => algorithm,
        }
        opt {
            "KeySize" => key_size,
            "OAEPparams" => oaep_params,
            "DigestMethod" => digest_method,
            "MGF" => mgf,
        }
    }
}

impl ToXml for EncryptionMethod {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        self.write_with_tag(writer, XENC_METHOD_NAME, ("xmlns:xenc", XML_ENC_NS), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ns::XMLENC_AES256_GCM;
    use crate::traits::{assert_strict_namespaces, deserialize_xml};

    #[test]
    fn rsa_oaep_sha256_round_trips_as_xenc_and_metadata() {
        let oaep = EncryptionMethod::rsa_oaep_sha256();
        let xenc_xml = oaep.to_xml().unwrap();
        assert_strict_namespaces(&xenc_xml);
        assert_eq!(
            deserialize_xml::<EncryptionMethod>(&xenc_xml).unwrap(),
            oaep
        );

        let mut md_buf = Vec::new();
        let mut writer = XmlWriter::new(&mut md_buf);
        oaep.write_metadata_xml(&mut writer).unwrap();
        let md_xml = String::from_utf8(md_buf).unwrap();
        assert!(md_xml.starts_with("<md:EncryptionMethod "));
        assert_strict_namespaces(&md_xml);
        assert_eq!(deserialize_xml::<EncryptionMethod>(&md_xml).unwrap(), oaep);

        let gcm = EncryptionMethod::new(XMLENC_AES256_GCM);
        let mut gcm_buf = Vec::new();
        gcm.write_metadata_xml(&mut XmlWriter::new(&mut gcm_buf))
            .unwrap();
        let gcm_xml = String::from_utf8(gcm_buf).unwrap();
        assert!(gcm_xml.ends_with("/>"));
        assert_strict_namespaces(&gcm_xml);
        assert_eq!(deserialize_xml::<EncryptionMethod>(&gcm_xml).unwrap(), gcm);
    }
}
