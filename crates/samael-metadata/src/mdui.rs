use samael_core::impl_xml_struct_deserialize;
use serde::Deserialize;

use crate::{LocalizedName, LocalizedUri};

/// OASIS SAML V2.0 Metadata Extensions for Login and Discovery UI (`mdui:Keywords`).
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Keywords {
    /// Optional language tag for the keyword list (`xml:lang`).
    #[serde(rename = "@xml:lang")]
    #[serde(alias = "@lang")]
    pub lang: Option<String>,
    /// Space-delimited list of search keywords (multi-word terms use `+`).
    #[serde(rename = "$value", default)]
    pub value: String,
}

/// OASIS SAML V2.0 Metadata Extensions for Login and Discovery UI (`mdui:Logo`).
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

/// OASIS SAML V2.0 Metadata Extensions for Login and Discovery UI (`mdui:UIInfo`).
///
/// Read-only deserialization; `mdui:UIInfo` is omitted when serializing via
/// [`ToXml`](samael_core::traits::ToXml).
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

/// Role-descriptor `<md:Extensions>` container (read-only deserialization;
/// unknown extension children are ignored, and `<md:Extensions>` is omitted when
/// serializing via [`ToXml`](samael_core::traits::ToXml)).
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct RoleExtensions {
    /// Optional `<mdui:UIInfo>` extension element for login and discovery UI metadata.
    #[serde(rename = "UIInfo")]
    pub ui_info: Option<UiInfo>,
}

#[cfg(test)]
mod tests {
    use samael_core::ns::{MDUI_NAMESPACE, XML_XSI_NS};
    use samael_core::traits::{ParseError, deserialize_xml};

    use super::{Keywords, Logo};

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
