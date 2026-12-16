//!
//! Wrapper for XmlSec Key and Certificate management
//!
use crate::crypto::xmlsec::wrapper::bindings;

use super::error::{XmlSecError, XmlSecResult};
use super::xmlsec_internal;

use std::ptr::{null, null_mut, NonNull};

/// X.509 certificate or private key encoding format accepted by xmlsec1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XmlSecKeyFormat {
    /// DER-encoded private key.
    Der,
    /// DER-encoded X.509 certificate.
    CertDer,
}

impl XmlSecKeyFormat {
    fn to_raw(self) -> bindings::xmlSecKeyDataFormat {
        match self {
            Self::Der => bindings::xmlSecKeyDataFormat_xmlSecKeyDataFormatDer,
            Self::CertDer => bindings::xmlSecKeyDataFormat_xmlSecKeyDataFormatCertDer,
        }
    }
}

/// Key with which we sign or verify signatures. Used by [`XmlSecSignatureContext`].
///
/// [`XmlSecSignatureContext`]: super::XmlSecSignatureContext
#[derive(Debug)]
pub struct XmlSecKey(NonNull<bindings::xmlSecKey>);

impl XmlSecKey {
    /// Loads a key or certificate from a memory buffer in the given format.
    pub fn from_memory(buffer: &[u8], format: XmlSecKeyFormat) -> XmlSecResult<Self> {
        if buffer.is_empty() {
            return Err(XmlSecError::KeyLoadError);
        }
        let len =
            bindings::xmlSecSize::try_from(buffer.len()).map_err(|_| XmlSecError::KeyLoadError)?;

        xmlsec_internal::guarantee_xmlsec_init()?;

        // SAFETY: xmlsec is initialized and `buffer` is valid for `len` bytes.
        let key = unsafe {
            bindings::xmlSecOpenSSLAppKeyLoadMemory(
                buffer.as_ptr(),
                len,
                format.to_raw(),
                null(),
                null_mut(),
                null_mut(),
            )
        };

        NonNull::new(key).map(Self).ok_or(XmlSecError::KeyLoadError)
    }

    /// Takes ownership of a non-null raw `xmlSecKey` pointer.
    ///
    /// # Safety
    /// `ptr` must point to a valid, exclusively owned `xmlSecKey` allocated by xmlsec1
    /// that can be freed with `xmlSecKeyDestroy`.
    pub unsafe fn from_ptr(ptr: NonNull<bindings::xmlSecKey>) -> Self {
        Self(ptr)
    }

    /// Transfers ownership of the underlying `xmlSecKey` pointer to xmlsec1 without destroying it.
    ///
    /// # Safety
    /// The caller must ensure the returned pointer is eventually destroyed by xmlsec1
    /// (for example by storing it in `xmlSecDSigCtx::signKey`).
    pub unsafe fn leak(key: Self) -> *mut bindings::xmlSecKey {
        let ptr = key.0.as_ptr();
        std::mem::forget(key);
        ptr
    }
}

impl Drop for XmlSecKey {
    fn drop(&mut self) {
        // SAFETY: `self.0` is owned exclusively by `self`.
        unsafe { bindings::xmlSecKeyDestroy(self.0.as_ptr()) };
    }
}
