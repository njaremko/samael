//!
//! Central XmlSec1 Context initialization
//!
use crate::crypto::xmlsec::wrapper::bindings;

use super::error::XmlSecError;
use super::XmlSecResult;
use std::os::raw::c_int;
use std::ptr::null;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

static INITIALIZED: AtomicBool = AtomicBool::new(false);
static INIT_LOCK: Mutex<bool> = Mutex::new(false);

/// Initializes libxml2, xmlsec1, and its OpenSSL crypto backend once per process.
///
/// Partial initialization is rolled back on failure so callers may retry cleanly.
pub fn guarantee_xmlsec_init() -> XmlSecResult<()> {
    if INITIALIZED.load(Ordering::Acquire) {
        return Ok(());
    }

    let mut initialized = INIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if *initialized {
        return Ok(());
    }

    libxml::init_parser();

    init_xmlsec()?;
    if let Err(err) = init_crypto_app() {
        cleanup_xmlsec();
        return Err(err);
    }
    if let Err(err) = init_crypto() {
        cleanup_crypto_app();
        cleanup_xmlsec();
        return Err(err);
    }

    // Silence xmlsec1's default stderr error printer; callers inspect returned errors.
    // SAFETY: xmlsec1 has been initialized under `INIT_LOCK`.
    unsafe {
        bindings::xmlSecErrorsDefaultCallbackEnableOutput(0);
    }

    *initialized = true;
    INITIALIZED.store(true, Ordering::Release);
    Ok(())
}

/// Checks xmlsec1 ABI compatibility and initializes the core xmlsec1 library.
fn init_xmlsec() -> XmlSecResult<()> {
    let major = c_int::try_from(bindings::XMLSEC_VERSION_MAJOR)
        .map_err(|_| XmlSecError::XmlSecAbiMismatch)?;
    let minor = c_int::try_from(bindings::XMLSEC_VERSION_MINOR)
        .map_err(|_| XmlSecError::XmlSecAbiMismatch)?;
    let subminor = c_int::try_from(bindings::XMLSEC_VERSION_SUBMINOR)
        .map_err(|_| XmlSecError::XmlSecAbiMismatch)?;

    // `xmlSecCheckVersionExt` returns 1 if compatible, 0 if not, or negative on error.
    let rc = unsafe {
        bindings::xmlSecCheckVersionExt(
            major,
            minor,
            subminor,
            bindings::xmlSecCheckVersionMode_xmlSecCheckVersionABICompatible,
        )
    };

    if rc != 1 {
        return Err(XmlSecError::XmlSecAbiMismatch);
    }

    let rc = unsafe { bindings::xmlSecInit() };

    if rc < 0 {
        Err(XmlSecError::XmlSecInitError)
    } else {
        Ok(())
    }
}

/// Initializes the OpenSSL xmlsec1 crypto app subsystem.
fn init_crypto_app() -> XmlSecResult<()> {
    let rc = unsafe { bindings::xmlSecOpenSSLAppInit(null()) };

    if rc < 0 {
        Err(XmlSecError::CryptoInitOpenSSLAppError)
    } else {
        Ok(())
    }
}

/// Initializes the OpenSSL xmlsec1 crypto engine and registers its transforms.
fn init_crypto() -> XmlSecResult<()> {
    let rc = unsafe { bindings::xmlSecOpenSSLInit() };

    if rc < 0 {
        Err(XmlSecError::CryptoInitOpenSSLError)
    } else {
        Ok(())
    }
}

fn cleanup_crypto_app() {
    unsafe { bindings::xmlSecOpenSSLAppShutdown() };
}

fn cleanup_xmlsec() {
    unsafe { bindings::xmlSecShutdown() };
}
