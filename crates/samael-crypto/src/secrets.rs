//! Opaque zeroizing secret wrappers with redacted `Debug` and constant-time equality.

use std::fmt;
use std::ops::Deref;

use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Byte buffer whose contents are zeroized on drop and redacted in [`fmt::Debug`].
///
/// The inner buffer is intentionally private so callers cannot move the underlying
/// `Vec<u8>` out without zeroization.
#[derive(Clone, Default)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    pub(crate) fn from_zeroizing(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }

    /// Returns the secret bytes as a slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Returns the length of the buffer in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }
}

impl Eq for SecretBytes {}

impl ZeroizeOnDrop for SecretBytes {}

impl Deref for SecretBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

impl From<&[u8]> for SecretBytes {
    fn from(bytes: &[u8]) -> Self {
        Self(Zeroizing::new(bytes.to_vec()))
    }
}

/// UTF-8 string whose contents are zeroized on drop and redacted in [`fmt::Debug`].
///
/// The inner string is intentionally private so callers cannot move the underlying
/// `String` out without zeroization.
#[derive(Clone, Default)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Converts `bytes` into a `SecretString` without copying if it contains valid UTF-8.
    ///
    /// On success, ownership of the underlying buffer moves into the returned `SecretString`
    /// so it remains zeroized on drop. On failure, the original `SecretBytes` buffer is
    /// returned intact and continues to be zeroized on drop.
    pub fn try_from_bytes(mut bytes: SecretBytes) -> Result<Self, SecretBytes> {
        let raw = std::mem::take(&mut *bytes.0);
        match String::from_utf8(raw) {
            Ok(s) => Ok(Self(Zeroizing::new(s))),
            Err(err) => Err(SecretBytes(Zeroizing::new(err.into_bytes()))),
        }
    }

    /// Returns the secret string as a slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the length of the string in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the string is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.as_bytes().ct_eq(other.0.as_bytes()))
    }
}

impl Eq for SecretString {}

impl ZeroizeOnDrop for SecretString {}

impl Deref for SecretString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for SecretString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(Zeroizing::new(value.to_owned()))
    }
}

impl TryFrom<SecretBytes> for SecretString {
    type Error = SecretBytes;

    fn try_from(bytes: SecretBytes) -> Result<Self, Self::Error> {
        Self::try_from_bytes(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn secret_wrappers_redact_debug_and_compare_in_constant_time() {
        assert_zeroize_on_drop::<SecretBytes>();
        assert_zeroize_on_drop::<SecretString>();
        let bytes = SecretBytes::from(b"super-secret".to_vec());
        assert_eq!(format!("{bytes:?}"), "SecretBytes(<redacted>)");
        assert_eq!(&*bytes, b"super-secret");
        assert_eq!(bytes.as_ref(), b"super-secret");
        assert_eq!(bytes.as_slice(), b"super-secret");
        assert_eq!(bytes.len(), 12);
        assert!(!bytes.is_empty());
        assert_eq!(bytes, SecretBytes::from(b"super-secret".as_slice()));
        assert_ne!(bytes, SecretBytes::from(b"other-secret".as_slice()));
        assert_ne!(bytes, SecretBytes::from(b"short".as_slice()));

        let text = SecretString::from("super-secret".to_owned());
        assert_eq!(format!("{text:?}"), "SecretString(<redacted>)");
        assert_eq!(&*text, "super-secret");
        assert_eq!(text.as_ref(), "super-secret");
        assert_eq!(text.as_str(), "super-secret");
        assert_eq!(text.len(), 12);
        assert!(!text.is_empty());
        assert_eq!(text, SecretString::from("super-secret"));
        assert_ne!(text, SecretString::from("other-secret"));

        let converted = SecretString::try_from_bytes(SecretBytes::from(&b"hello"[..])).unwrap();
        assert_eq!(&*converted, "hello");

        let invalid = SecretBytes::from(&[0xff, 0xfe][..]);
        let returned = SecretString::try_from_bytes(invalid).unwrap_err();
        assert_eq!(&*returned, &[0xff, 0xfe]);

        let via_try_from = SecretString::try_from(SecretBytes::from(&b"world"[..])).unwrap();
        assert_eq!(&*via_try_from, "world");

        let invalid_try_from = SecretString::try_from(SecretBytes::from(&[0x80][..])).unwrap_err();
        assert_eq!(&*invalid_try_from, &[0x80]);
    }
}
