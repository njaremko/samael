use std::collections::HashSet;
use std::io::Write;

use quick_xml::events::{BytesStart, Event};
use samael_core::traits::{XmlWriteError, XmlWriter, push_opt_attr, trim_xml_ws, write_xml_text};
use serde::Deserialize;

/// SAML 2.0 metadata `localizedNameType` pairing text with a language tag.
#[derive(Clone, Debug, Default, Deserialize, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct LocalizedName {
    /// Language tag (`xml:lang`), required when serializing.
    #[serde(rename = "@xml:lang")]
    #[serde(alias = "@lang")]
    pub lang: Option<String>,
    /// Localized string value.
    #[serde(rename = "$value", default)]
    pub value: String,
}

impl LocalizedName {
    pub(crate) fn write_xml_as<W: Write>(
        &self,
        writer: &mut XmlWriter<W>,
        element_name: &str,
    ) -> Result<(), XmlWriteError> {
        write_localized_text(
            writer,
            BytesStart::new(element_name),
            Some(required_lang(self.lang.as_deref())?),
            &self.value,
        )
    }
}

pub(crate) fn required_lang(lang: Option<&str>) -> Result<&str, XmlWriteError> {
    lang.filter(|tag| !trim_xml_ws(tag).is_empty())
        .ok_or(XmlWriteError::UnsupportedContent(
            "localized metadata requires a non-empty xml:lang",
        ))
}

pub(crate) fn check_unique_languages<'a>(
    languages: impl ExactSizeIterator<Item = Option<&'a str>>,
) -> Result<(), XmlWriteError> {
    if languages.len() < 2 {
        return Ok(());
    }
    let mut seen = HashSet::with_capacity(languages.len());
    for tag in languages.flatten() {
        if !seen.insert(trim_xml_ws(tag).to_ascii_lowercase()) {
            return Err(XmlWriteError::UnsupportedContent(
                "duplicate xml:lang for the same localized metadata element",
            ));
        }
    }
    Ok(())
}

pub(crate) fn write_unique_localized_names<W: Write>(
    writer: &mut XmlWriter<W>,
    element_name: &str,
    names: &[LocalizedName],
) -> Result<(), XmlWriteError> {
    check_unique_languages(names.iter().map(|name| name.lang.as_deref()))?;
    write_localized_names(writer, element_name, names)
}

pub(crate) fn write_localized_names<W: Write>(
    writer: &mut XmlWriter<W>,
    element_name: &str,
    names: &[LocalizedName],
) -> Result<(), XmlWriteError> {
    for name in names {
        name.write_xml_as(writer, element_name)?;
    }
    Ok(())
}

pub(crate) fn write_localized_text<W: Write>(
    writer: &mut XmlWriter<W>,
    mut root: BytesStart<'_>,
    lang: Option<&str>,
    value: &str,
) -> Result<(), XmlWriteError> {
    push_opt_attr(&mut root, "xml:lang", lang);
    writer.write_event(Event::Start(root.borrow()))?;
    write_xml_text(writer, value)?;
    writer.write_event(Event::End(root.to_end()))
}

/// SAML 2.0 metadata `localizedURIType` pairing a URI with a language tag.
pub type LocalizedUri = LocalizedName;
