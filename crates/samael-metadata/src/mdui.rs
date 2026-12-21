use std::io::Write;

use quick_xml::events::{BytesEnd, BytesStart, Event};
use samael_core::impl_xml_struct_deserialize;
use samael_core::ns::MDUI_NAMESPACE;
use samael_core::traits::{ToXml, XmlWriteError, XmlWriter, push_xml_attr, write_all};
use serde::Deserialize;

use crate::localized::{
    check_unique_languages, required_lang, write_localized_text, write_unique_localized_names,
};
use crate::{LocalizedName, LocalizedUri};

/// OASIS SAML V2.0 Metadata Extensions for Login and Discovery UI (`mdui:Keywords`).
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Keywords {
    /// Language tag for the keyword list (`xml:lang`), required when serializing.
    #[serde(rename = "@xml:lang")]
    #[serde(alias = "@lang")]
    pub lang: Option<String>,
    /// Space-delimited list of search keywords (multi-word terms use `+`).
    #[serde(rename = "$value", default)]
    pub value: String,
}

impl ToXml for Keywords {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        write_localized_text(
            writer,
            BytesStart::new("mdui:Keywords"),
            Some(required_lang(self.lang.as_deref())?),
            &self.value,
        )
    }
}

/// OASIS SAML V2.0 Metadata Extensions for Login and Discovery UI (`mdui:Logo`).
///
/// [`ToXml`] requires positive `width` and `height`.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Logo {
    /// Rendered logo height in pixels (`height`).
    #[serde(rename = "@height")]
    pub height: u32,
    /// Rendered logo width in pixels (`width`).
    #[serde(rename = "@width")]
    pub width: u32,
    /// Optional language tag for this logo (`xml:lang`).
    #[serde(rename = "@xml:lang")]
    #[serde(alias = "@lang")]
    pub lang: Option<String>,
    /// URI pointing to the logo image.
    #[serde(rename = "$value", default)]
    pub value: String,
}

impl ToXml for Logo {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if self.width == 0 || self.height == 0 {
            return Err(XmlWriteError::UnsupportedContent(
                "mdui:Logo requires positive width and height",
            ));
        }
        let mut root = BytesStart::new("mdui:Logo");
        push_xml_attr(&mut root, "height", &self.height.to_string());
        push_xml_attr(&mut root, "width", &self.width.to_string());
        write_localized_text(writer, root, self.lang.as_deref(), &self.value)
    }
}

/// OASIS SAML V2.0 Metadata Extensions for Login and Discovery UI (`mdui:UIInfo`).
///
/// [`ToXml`] requires at least one child. Except for logos, each child must have a nonblank
/// `xml:lang`, unique within its element type after trimming XML whitespace and ignoring
/// ASCII case.
#[derive(Clone, Debug, Default, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct UiInfo {
    /// Localized display names for the entity (`<mdui:DisplayName>`).
    pub display_names: Vec<LocalizedName>,
    /// Localized descriptions of the entity (`<mdui:Description>`).
    pub descriptions: Vec<LocalizedName>,
    /// Localized search keyword lists (`<mdui:Keywords>`).
    pub keywords: Vec<Keywords>,
    /// Logos representing the entity (`<mdui:Logo>`).
    pub logos: Vec<Logo>,
    /// Localized URLs with informational content (`<mdui:InformationURL>`).
    pub information_urls: Vec<LocalizedUri>,
    /// Localized URLs linking to privacy statements (`<mdui:PrivacyStatementURL>`).
    pub privacy_statement_urls: Vec<LocalizedUri>,
}

impl_xml_struct_deserialize! {
    for UiInfo ("a UIInfo child element", "an MDUI UIInfo element") {
        vec {
            "DisplayName" => display_names,
            "Description" => descriptions,
            "Keywords" => keywords,
            "Logo" => logos,
            "InformationURL" => information_urls,
            "PrivacyStatementURL" => privacy_statement_urls,
        }
    }
}

impl ToXml for UiInfo {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        if self.display_names.is_empty()
            && self.descriptions.is_empty()
            && self.keywords.is_empty()
            && self.logos.is_empty()
            && self.information_urls.is_empty()
            && self.privacy_statement_urls.is_empty()
        {
            return Err(XmlWriteError::UnsupportedContent(
                "mdui:UIInfo requires at least one child element",
            ));
        }
        let mut root = BytesStart::new("mdui:UIInfo");
        root.push_attribute(("xmlns:mdui", MDUI_NAMESPACE));
        writer.write_event(Event::Start(root))?;
        write_unique_localized_names(writer, "mdui:DisplayName", &self.display_names)?;
        write_unique_localized_names(writer, "mdui:Description", &self.descriptions)?;
        check_unique_languages(
            self.keywords
                .iter()
                .map(|keywords| keywords.lang.as_deref()),
        )?;
        write_all(writer, &self.keywords)?;
        write_all(writer, &self.logos)?;
        write_unique_localized_names(writer, "mdui:InformationURL", &self.information_urls)?;
        write_unique_localized_names(
            writer,
            "mdui:PrivacyStatementURL",
            &self.privacy_statement_urls,
        )?;
        writer.write_event(Event::End(BytesEnd::new("mdui:UIInfo")))
    }
}

/// Role-descriptor `<md:Extensions>` container. Unknown children are ignored.
/// Serialization omits the container when there is no `<mdui:UIInfo>`.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct RoleExtensions {
    /// Optional `<mdui:UIInfo>` extension element for login and discovery UI metadata.
    #[serde(rename = "UIInfo")]
    pub ui_info: Option<UiInfo>,
}

impl ToXml for RoleExtensions {
    fn write_xml<W: Write>(&self, writer: &mut XmlWriter<W>) -> Result<(), XmlWriteError> {
        let Some(ui_info) = &self.ui_info else {
            return Ok(());
        };
        writer.write_event(Event::Start(BytesStart::new("md:Extensions")))?;
        ui_info.write_xml(writer)?;
        writer.write_event(Event::End(BytesEnd::new("md:Extensions")))
    }
}

#[cfg(test)]
mod tests {
    use samael_core::ns::{MDUI_NAMESPACE, XML_XSI_NS};
    use samael_core::traits::{ParseError, deserialize_xml};

    use super::{Keywords, Logo, UiInfo};
    use crate::{LocalizedName, ToXml, assert_unsupported};

    #[test]
    fn ui_info_requires_content_and_positive_logo_dimensions() {
        assert_unsupported(&UiInfo::default());
        let logo = Logo {
            width: 1,
            height: 1,
            lang: None,
            value: "https://example.org/logo".to_owned(),
        };
        assert_unsupported(&Logo {
            width: 0,
            ..logo.clone()
        });
        assert_unsupported(&Logo {
            height: 0,
            ..logo.clone()
        });
        let ui = UiInfo {
            logos: vec![logo],
            ..UiInfo::default()
        };
        let xml = ui.to_xml().unwrap();
        assert!(!xml.contains("xml:lang"));
        assert_eq!(deserialize_xml::<UiInfo>(&xml).unwrap(), ui);
    }

    #[test]
    fn localized_names_and_keywords_require_language() {
        for lang in [None, Some(""), Some(" \t\n\r")] {
            assert_unsupported(&Keywords {
                lang: lang.map(str::to_owned),
                value: "search".to_owned(),
            });
            assert_unsupported(&UiInfo {
                display_names: vec![LocalizedName {
                    lang: lang.map(str::to_owned),
                    value: "example".to_owned(),
                }],
                ..UiInfo::default()
            });
        }
    }

    #[test]
    fn ui_info_rejects_duplicate_languages_per_element() {
        for name in [
            "DisplayName",
            "Description",
            "Keywords",
            "InformationURL",
            "PrivacyStatementURL",
        ] {
            let xml = format!(
                r#"<mdui:UIInfo xmlns:mdui="{MDUI_NAMESPACE}">
                    <mdui:{name} xml:lang="en-US">one</mdui:{name}>
                    <mdui:{name} xml:lang="fr">two</mdui:{name}>
                    <mdui:{name} xml:lang="&#x9;EN-us ">three</mdui:{name}>
                </mdui:UIInfo>"#
            );
            assert_unsupported(&deserialize_xml::<UiInfo>(&xml).unwrap());
        }
    }

    #[test]
    fn keywords_and_logo_reject_child_elements_and_enforce_xsi_nil() {
        let nil_kw: Keywords = deserialize_xml(&format!(
            r#"<mdui:Keywords xmlns:mdui="{MDUI_NAMESPACE}" xmlns:xsi="{XML_XSI_NS}" xsi:nil="true"/>"#
        ))
        .expect("empty xsi:nil Keywords should deserialize");
        assert_eq!(nil_kw.value, "");

        for bad in [
            format!(r#"<mdui:Keywords xmlns:mdui="{MDUI_NAMESPACE}"><child/></mdui:Keywords>"#),
            format!(
                r#"<mdui:Keywords xmlns:mdui="{MDUI_NAMESPACE}" xmlns:xsi="{XML_XSI_NS}" xsi:nil="true"> </mdui:Keywords>"#
            ),
        ] {
            let res = deserialize_xml::<Keywords>(&bad);
            assert!(
                matches!(res, Err(ParseError::InvalidValue(_))),
                "expected InvalidValue for {bad}, got {res:?}"
            );
        }

        let nil_logo: Logo = deserialize_xml(&format!(
            r#"<mdui:Logo xmlns:mdui="{MDUI_NAMESPACE}" xmlns:xsi="{XML_XSI_NS}" height="16" width="16" xsi:nil="true"/>"#
        ))
        .expect("empty xsi:nil Logo should deserialize");
        assert_eq!(nil_logo.value, "");

        for bad in [
            format!(
                r#"<mdui:Logo xmlns:mdui="{MDUI_NAMESPACE}" height="16" width="16"><child/></mdui:Logo>"#
            ),
            format!(
                r#"<mdui:Logo xmlns:mdui="{MDUI_NAMESPACE}" xmlns:xsi="{XML_XSI_NS}" height="16" width="16" xsi:nil="true"> </mdui:Logo>"#
            ),
        ] {
            let res = deserialize_xml::<Logo>(&bad);
            assert!(
                matches!(res, Err(ParseError::InvalidValue(_))),
                "expected InvalidValue for {bad}, got {res:?}"
            );
        }
    }
}
