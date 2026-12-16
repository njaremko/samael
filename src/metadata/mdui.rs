use crate::metadata::{LocalizedName, LocalizedUri};
use serde::Deserialize;

/// OASIS SAML V2.0 Metadata Extensions for Login and Discovery UI (`mdui:Keywords`).
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Keywords {
    #[serde(rename = "@xml:lang")]
    #[serde(alias = "@lang")]
    pub lang: Option<String>,
    #[serde(rename = "$text", default)]
    pub value: String,
}

/// OASIS SAML V2.0 Metadata Extensions for Login and Discovery UI (`mdui:Logo`).
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct Logo {
    #[serde(rename = "@height")]
    pub height: u32,
    #[serde(rename = "@width")]
    pub width: u32,
    #[serde(rename = "@xml:lang")]
    #[serde(alias = "@lang")]
    pub lang: Option<String>,
    #[serde(rename = "$text", default)]
    pub value: String,
}

/// OASIS SAML V2.0 Metadata Extensions for Login and Discovery UI (`mdui:UIInfo`).
///
/// Read-only deserialization; `mdui:UIInfo` is omitted when serializing via
/// [`ToXml`](crate::traits::ToXml).
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct UiInfo {
    #[serde(rename = "DisplayName", default)]
    pub display_names: Vec<LocalizedName>,
    #[serde(rename = "Description", default)]
    pub descriptions: Vec<LocalizedName>,
    #[serde(rename = "Keywords", default)]
    pub keywords: Vec<Keywords>,
    #[serde(rename = "Logo", default)]
    pub logos: Vec<Logo>,
    #[serde(rename = "InformationURL", default)]
    pub information_urls: Vec<LocalizedUri>,
    #[serde(rename = "PrivacyStatementURL", default)]
    pub privacy_statement_urls: Vec<LocalizedUri>,
}

/// Role-descriptor `<md:Extensions>` container (read-only deserialization;
/// unknown extension children are ignored, and `<md:Extensions>` is omitted when
/// serializing via [`ToXml`](crate::traits::ToXml)).
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct RoleExtensions {
    #[serde(rename = "UIInfo")]
    pub ui_info: Option<UiInfo>,
}
