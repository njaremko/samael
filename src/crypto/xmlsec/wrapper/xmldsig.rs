//!
//! Wrapper for XmlSec Signature Context
//!
use crate::crypto::xmlsec::wrapper::bindings;

use super::{XmlDocument, XmlSecError, XmlSecKey, XmlSecResult};

use std::ffi::{c_char, CStr, CString};
use std::os::raw::c_uchar;
use std::ptr::{addr_of, addr_of_mut, null_mut, NonNull};

const XML_DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";

/// Pre-resolved xmlsec1 transform identifiers for a signature policy.
#[derive(Debug, Clone)]
pub struct ResolvedVerificationTransforms {
    signature_ids: Vec<bindings::xmlSecTransformId>,
    digest_ids: Vec<bindings::xmlSecTransformId>,
}

/// Resolves allowed signature and digest algorithm URIs against the linked xmlsec1 registry.
///
/// Optional URIs not compiled into the linked xmlsec1 build (for example DSA-SHA256) are
/// skipped. Returns [`XmlSecError::TransformEnableError`] if either input slice is empty or
/// if none of the requested signature or digest algorithms are available.
pub fn resolve_verification_transforms(
    signature_uris: &[&str],
    digest_uris: &[&str],
) -> XmlSecResult<ResolvedVerificationTransforms> {
    if signature_uris.is_empty() || digest_uris.is_empty() {
        return Err(XmlSecError::TransformEnableError);
    }
    super::xmlsec_internal::guarantee_xmlsec_init()?;

    let mut signature_ids = Vec::with_capacity(signature_uris.len());
    for uri in signature_uris {
        if let Some(id) =
            find_optional_transform_id_by_href(uri, bindings::xmlSecTransformUsageSignatureMethod)?
        {
            signature_ids.push(id);
        }
    }

    let mut digest_ids = Vec::with_capacity(digest_uris.len());
    for uri in digest_uris {
        if let Some(id) =
            find_optional_transform_id_by_href(uri, bindings::xmlSecTransformUsageDigestMethod)?
        {
            digest_ids.push(id);
        }
    }

    if signature_ids.is_empty() || digest_ids.is_empty() {
        return Err(XmlSecError::TransformEnableError);
    }

    Ok(ResolvedVerificationTransforms {
        signature_ids,
        digest_ids,
    })
}

/// The verified data for a single `<ds:Reference>`.
pub struct VerifiedReference {
    /// The reference URI attribute, if present.
    pub uri: Option<String>,
    /// The canonicalized XML that xmlsec verified for this reference.
    pub predigest_xml: String,
}

/// Single-use XML digital signature signing/verifying context.
pub struct XmlSecSignatureContext {
    ctx: NonNull<bindings::xmlSecDSigCtx>,
    configured: bool,
    used: bool,
}

impl XmlSecSignatureContext {
    /// Builds a fresh single-use context, ensuring xmlsec1 is initialized.
    pub fn new() -> XmlSecResult<Self> {
        super::xmlsec_internal::guarantee_xmlsec_init()?;

        let ctx = unsafe { bindings::xmlSecDSigCtxCreate(null_mut()) };
        let ctx = NonNull::new(ctx).ok_or(XmlSecError::ContextInitError)?;

        Ok(Self {
            ctx,
            configured: false,
            used: false,
        })
    }

    /// Configures strict SAML-profile verification restrictions using algorithm URIs.
    ///
    /// Both `signature_uris` and `digest_uris` must yield at least one available transform so
    /// xmlsec1's allowlists are never left empty (which xmlsec1 treats as unrestricted).
    #[cfg(test)]
    pub fn configure_verification(
        &mut self,
        signature_uris: &[&str],
        digest_uris: &[&str],
    ) -> XmlSecResult<()> {
        if self.used {
            return Err(XmlSecError::ContextAlreadyUsed);
        }
        if self.configured {
            return Err(XmlSecError::ContextAlreadyConfigured);
        }
        let resolved = resolve_verification_transforms(signature_uris, digest_uris)?;
        self.configure_verification_with_resolved(&resolved)
    }

    /// Configures strict SAML-profile verification restrictions using pre-resolved transforms.
    ///
    /// Calling this on an already-configured context returns
    /// [`XmlSecError::ContextAlreadyConfigured`]. If populating any allowlist fails mid-way,
    /// the lists are cleared and the context is marked used so it cannot later run with an
    /// empty (unrestricted) allowlist.
    pub fn configure_verification_with_resolved(
        &mut self,
        transforms: &ResolvedVerificationTransforms,
    ) -> XmlSecResult<()> {
        self.apply_transforms(
            bindings::XMLSEC_DSIG_FLAGS_STORE_SIGNEDINFO_REFERENCES
                | bindings::XMLSEC_DSIG_FLAGS_IGNORE_MANIFESTS,
            transforms,
        )
    }

    /// Configures SAML-profile signing restrictions (same-document/empty reference URIs,
    /// enveloped-signature and exclusive C14N reference transforms, and allowed algorithms).
    pub fn configure_signing(
        &mut self,
        signature_uris: &[&str],
        digest_uris: &[&str],
    ) -> XmlSecResult<()> {
        if self.used {
            return Err(XmlSecError::ContextAlreadyUsed);
        }
        if self.configured {
            return Err(XmlSecError::ContextAlreadyConfigured);
        }
        let resolved = resolve_verification_transforms(signature_uris, digest_uris)?;
        self.apply_transforms(bindings::XMLSEC_DSIG_FLAGS_IGNORE_MANIFESTS, &resolved)
    }

    fn apply_transforms(
        &mut self,
        flags: u32,
        transforms: &ResolvedVerificationTransforms,
    ) -> XmlSecResult<()> {
        if self.used {
            return Err(XmlSecError::ContextAlreadyUsed);
        }
        if self.configured {
            return Err(XmlSecError::ContextAlreadyConfigured);
        }
        if transforms.signature_ids.is_empty() || transforms.digest_ids.is_empty() {
            return Err(XmlSecError::TransformEnableError);
        }

        let result = (|| -> XmlSecResult<()> {
            // SAFETY: `self.ctx` is uniquely owned by `&mut self` and has not been used yet.
            unsafe {
                let ctx = self.ctx.as_mut();
                clear_transform_lists(ctx);
                ctx.flags |= flags;
                ctx.enabledReferenceUris = bindings::xmlSecTransformUriTypeEmpty
                    | bindings::xmlSecTransformUriTypeSameDocument;
                ctx.transformCtx.enabledUris = bindings::xmlSecTransformUriTypeNone;
                harden_key_info_read_ctx(ctx)?;
            }

            // Allow only SAML-profile reference transforms (enveloped + exclusive C14N) and
            // permitted digest algorithms (xmlsec1 enforces both via
            // `enabledReferenceTransforms`).
            self.enable_reference_transform(unsafe {
                bindings::xmlSecTransformEnvelopedGetKlass()
            })?;
            self.enable_reference_transform(unsafe {
                bindings::xmlSecTransformExclC14NGetKlass()
            })?;
            self.enable_reference_transform(unsafe {
                bindings::xmlSecTransformExclC14NWithCommentsGetKlass()
            })?;
            for &id in &transforms.digest_ids {
                self.enable_reference_transform(id)?;
            }

            // Allow only exclusive C14N and permitted signature algorithms for `<ds:SignedInfo>`.
            self.enable_signature_transform(unsafe {
                bindings::xmlSecTransformExclC14NGetKlass()
            })?;
            self.enable_signature_transform(unsafe {
                bindings::xmlSecTransformExclC14NWithCommentsGetKlass()
            })?;
            for &id in &transforms.signature_ids {
                self.enable_signature_transform(id)?;
            }

            Ok(())
        })();

        if let Err(err) = result {
            // SAFETY: `self.ctx` is uniquely owned by `&mut self`.
            unsafe { clear_transform_lists(self.ctx.as_mut()) };
            self.used = true;
            return Err(err);
        }

        self.configured = true;
        Ok(())
    }

    /// Retrieves the verified references from `<ds:SignedInfo>` after a successful verification.
    pub fn get_verified_references(&mut self) -> XmlSecResult<Vec<VerifiedReference>> {
        let mut result = Vec::new();

        unsafe {
            let ctx_ptr = self.ctx.as_ptr();
            if (*ctx_ptr).status != bindings::xmlSecDSigStatus_xmlSecDSigStatusSucceeded {
                return Err(XmlSecError::VerifyError);
            }

            let list_ptr = addr_of_mut!((*ctx_ptr).signedInfoReferences);
            let count = bindings::xmlSecPtrListGetSize(list_ptr);

            for i in 0..count {
                let ref_ctx_ptr = bindings::xmlSecPtrListGetItem(list_ptr, i);
                if ref_ctx_ptr.is_null() {
                    return Err(XmlSecError::VerifyError);
                }

                let ref_ctx_ptr = ref_ctx_ptr as bindings::xmlSecDSigReferenceCtxPtr;
                let ref_ctx = &*ref_ctx_ptr;

                if ref_ctx.status != bindings::xmlSecDSigStatus_xmlSecDSigStatusSucceeded {
                    return Err(XmlSecError::VerifyError);
                }

                let uri = if ref_ctx.uri.is_null() {
                    None
                } else {
                    let uri_cstr = CStr::from_ptr(ref_ctx.uri.cast::<c_char>());
                    Some(
                        uri_cstr
                            .to_str()
                            .map_err(|_| XmlSecError::InvalidInputString)?
                            .to_string(),
                    )
                };

                let predigest_buf = bindings::xmlSecDSigReferenceCtxGetPreDigestBuffer(ref_ctx_ptr);
                if predigest_buf.is_null() {
                    return Err(XmlSecError::VerifyError);
                }

                let data_ptr = bindings::xmlSecBufferGetData(predigest_buf);
                #[allow(clippy::useless_conversion)]
                let data_size = usize::try_from(bindings::xmlSecBufferGetSize(predigest_buf))
                    .map_err(|_| XmlSecError::VerifyError)?;
                let predigest_xml = predigest_xml_from_raw_buffer(data_ptr, data_size)?;

                result.push(VerifiedReference { uri, predigest_xml });
            }
        }

        Ok(result)
    }

    /// Sets the key to use for signature or verification, returning any previously set key.
    pub fn insert_key(&mut self, key: XmlSecKey) -> Option<XmlSecKey> {
        // SAFETY: `self.ctx` is uniquely owned by `&mut self`.
        unsafe {
            let ctx = self.ctx.as_mut();
            let old = NonNull::new(ctx.signKey).map(|ptr| XmlSecKey::from_ptr(ptr));
            ctx.signKey = XmlSecKey::leak(key);
            old
        }
    }

    /// Removes and returns the key currently stored in this context, if any.
    pub fn take_key(&mut self) -> Option<XmlSecKey> {
        // SAFETY: `self.ctx` is uniquely owned by `&mut self`; clearing `signKey` transfers
        // exclusive ownership of the non-null `xmlSecKey` back to Rust.
        unsafe {
            let ctx = self.ctx.as_mut();
            let key = NonNull::new(ctx.signKey).map(|ptr| XmlSecKey::from_ptr(ptr));
            ctx.signKey = null_mut();
            key
        }
    }

    /// Returns `true` when the last verification failed due to a reference digest mismatch
    /// (which does not depend on the verification key).
    pub fn failed_on_reference(&self) -> bool {
        // SAFETY: `self.ctx` is a valid `xmlSecDSigCtx` owned by `self`.
        unsafe {
            let ctx = self.ctx.as_ref();
            ctx.status != bindings::xmlSecDSigStatus_xmlSecDSigStatusSucceeded
                && ctx.failureReason
                    == bindings::xmlSecDSigFailureReason_xmlSecDSigFailureReasonReference
        }
    }

    /// Signs the first `<ds:Signature>` template in `doc` using the previously inserted key.
    ///
    /// Callers must validate and register any `ID` attributes on `doc` before calling this.
    pub fn sign_document(&mut self, doc: &mut XmlDocument) -> XmlSecResult<()> {
        if self.used {
            return Err(XmlSecError::ContextAlreadyUsed);
        }
        self.key_is_set()?;

        let root = doc.get_root_element().ok_or(XmlSecError::RootNotFound)?;
        let root_ptr = root.node_ptr() as *mut bindings::xmlNode;
        let signode = find_signode(root_ptr)?;

        self.used = true;
        self.sign_node_raw(signode)
    }

    /// Verifies a single `<ds:Signature>` element node using the previously inserted key.
    #[cfg(test)]
    pub fn verify_node(&mut self, sig_node: &libxml::tree::Node) -> XmlSecResult<bool> {
        // SAFETY: `sig_node` refers to a live libxml2 node within its owning document.
        unsafe { self.verify_node_ptr(sig_node.node_ptr()) }
    }

    /// Verifies a single raw `<ds:Signature>` element node using the previously inserted key.
    ///
    /// # Safety
    /// `sig_node` must be null or a valid pointer to an `xmlNode` belonging to a live `xmlDoc`
    /// that remains alive and unmutated for the duration of this call.
    pub unsafe fn verify_node_ptr(
        &mut self,
        sig_node: *mut libxml::bindings::xmlNode,
    ) -> XmlSecResult<bool> {
        if self.used {
            return Err(XmlSecError::ContextAlreadyUsed);
        }
        self.key_is_set()?;

        if sig_node.is_null() || !is_raw_signature_node(sig_node) {
            return Err(XmlSecError::NotASignatureNode);
        }

        self.used = true;
        self.verify_node_raw(sig_node.cast::<bindings::xmlNode>())
    }
}

unsafe fn harden_key_info_read_ctx(ctx: &mut bindings::xmlSecDSigCtx) -> XmlSecResult<()> {
    ctx.keyInfoReadCtx.retrievalMethodCtx.enabledUris = bindings::xmlSecTransformUriTypeNone;
    ctx.keyInfoReadCtx.keyInfoReferenceCtx.enabledUris = bindings::xmlSecTransformUriTypeNone;
    ctx.keyInfoReadCtx.maxRetrievalMethodLevel = 0;
    ctx.keyInfoReadCtx.maxKeyInfoReferenceLevel = 0;
    ctx.keyInfoReadCtx.maxEncryptedKeyLevel = 0;

    // An empty `enabledKeyData` list enables all key-data readers in xmlsec1. Populate it
    // with only `KeyName` so even if `keyInfoReadCtx` were consulted, `RetrievalMethod`,
    // `KeyInfoReference`, `EncryptedKey`, `X509Data`, and `KeyValue` remain disabled.
    let name_klass = bindings::xmlSecKeyDataNameGetKlass();
    if name_klass.is_null() {
        return Err(XmlSecError::TransformEnableError);
    }
    let rc = bindings::xmlSecPtrListAdd(
        addr_of_mut!(ctx.keyInfoReadCtx.enabledKeyData),
        name_klass.cast_mut().cast(),
    );
    if rc < 0 {
        return Err(XmlSecError::TransformEnableError);
    }
    Ok(())
}

unsafe fn clear_transform_lists(ctx: &mut bindings::xmlSecDSigCtx) {
    if !ctx.enabledReferenceTransforms.is_null() {
        bindings::xmlSecPtrListEmpty(ctx.enabledReferenceTransforms);
    }
    bindings::xmlSecPtrListEmpty(addr_of_mut!(ctx.transformCtx.enabledTransforms));
    bindings::xmlSecPtrListEmpty(addr_of_mut!(ctx.keyInfoReadCtx.enabledKeyData));
}

unsafe fn is_raw_signature_node(node: *mut libxml::bindings::xmlNode) -> bool {
    if (*node).type_ != libxml::bindings::xmlElementType_XML_ELEMENT_NODE {
        return false;
    }
    if (*node).name.is_null() || (*node).ns.is_null() || (*(*node).ns).href.is_null() {
        return false;
    }
    let name = CStr::from_ptr((*node).name.cast::<c_char>()).to_bytes();
    let href = CStr::from_ptr((*(*node).ns).href.cast::<c_char>()).to_bytes();
    name == b"Signature" && href == XML_DSIG_NS.as_bytes()
}

/// Converts a raw xmlsec1 pre-digest buffer into a UTF-8 `String`.
///
/// # Safety
/// If `data_size > 0`, `data_ptr` must be valid for reads of `data_size` contiguous bytes
/// for the duration of this call.
unsafe fn predigest_xml_from_raw_buffer(
    data_ptr: *const c_uchar,
    data_size: usize,
) -> XmlSecResult<String> {
    if data_size == 0 {
        return Ok(String::new());
    }

    if data_ptr.is_null() {
        return Err(XmlSecError::VerifyError);
    }

    let data_slice = std::slice::from_raw_parts(data_ptr, data_size);
    let predigest_xml = std::str::from_utf8(data_slice)
        .map_err(|_| XmlSecError::InvalidInputString)?
        .to_string();
    Ok(predigest_xml)
}

fn find_optional_transform_id_by_href(
    uri: &str,
    usage: bindings::xmlSecTransformUsage,
) -> XmlSecResult<Option<bindings::xmlSecTransformId>> {
    let uri_cstr = CString::new(uri).map_err(|_| XmlSecError::TransformEnableError)?;
    let id = unsafe {
        let list = bindings::xmlSecTransformIdsGet();
        if list.is_null() {
            return Err(XmlSecError::TransformEnableError);
        }
        bindings::xmlSecTransformIdListFindByHref(
            list,
            uri_cstr.as_bytes_with_nul().as_ptr(),
            usage,
        )
    };
    if id.is_null() {
        Ok(None)
    } else {
        Ok(Some(id))
    }
}

impl XmlSecSignatureContext {
    fn key_is_set(&self) -> XmlSecResult<()> {
        unsafe {
            if !self.ctx.as_ref().signKey.is_null() {
                Ok(())
            } else {
                Err(XmlSecError::KeyNotLoaded)
            }
        }
    }

    fn enable_reference_transform(&mut self, id: bindings::xmlSecTransformId) -> XmlSecResult<()> {
        if id.is_null() {
            return Err(XmlSecError::TransformEnableError);
        }
        let rc = unsafe { bindings::xmlSecDSigCtxEnableReferenceTransform(self.ctx.as_ptr(), id) };
        if rc < 0 {
            Err(XmlSecError::TransformEnableError)
        } else {
            Ok(())
        }
    }

    fn enable_signature_transform(&mut self, id: bindings::xmlSecTransformId) -> XmlSecResult<()> {
        if id.is_null() {
            return Err(XmlSecError::TransformEnableError);
        }
        let rc = unsafe { bindings::xmlSecDSigCtxEnableSignatureTransform(self.ctx.as_ptr(), id) };
        if rc < 0 {
            Err(XmlSecError::TransformEnableError)
        } else {
            Ok(())
        }
    }

    fn sign_node_raw(&mut self, node: *mut bindings::xmlNode) -> XmlSecResult<()> {
        let rc = unsafe { bindings::xmlSecDSigCtxSign(self.ctx.as_ptr(), node) };

        if rc < 0 {
            Err(XmlSecError::SigningError)
        } else {
            Ok(())
        }
    }

    fn verify_node_raw(&mut self, node: *mut bindings::xmlNode) -> XmlSecResult<bool> {
        let rc = unsafe { bindings::xmlSecDSigCtxVerify(self.ctx.as_ptr(), node) };

        if rc < 0 {
            return Err(XmlSecError::VerifyError);
        }

        match unsafe { (*self.ctx.as_ptr()).status } {
            bindings::xmlSecDSigStatus_xmlSecDSigStatusSucceeded => Ok(true),
            _ => Ok(false),
        }
    }
}

impl Drop for XmlSecSignatureContext {
    fn drop(&mut self) {
        unsafe { bindings::xmlSecDSigCtxDestroy(self.ctx.as_ptr()) };
    }
}

fn find_signode(tree: *mut bindings::xmlNode) -> XmlSecResult<*mut bindings::xmlNode> {
    let signode = unsafe {
        bindings::xmlSecFindNode(
            tree,
            addr_of!(bindings::xmlSecNodeSignature).cast::<c_uchar>(),
            addr_of!(bindings::xmlSecDSigNs).cast::<c_uchar>(),
        )
    };

    if signode.is_null() {
        return Err(XmlSecError::NodeNotFound);
    }

    Ok(signode)
}

#[cfg(test)]
mod tests {
    use super::super::XmlSecKeyFormat;
    use super::*;
    use crate::crypto::{CryptoProvider, XmlSec};

    const RSA_KEY_DER: &[u8] = include_bytes!("../../../../test_vectors/idp_private_key.der");
    const RSA_CERT_DER: &[u8] = include_bytes!("../../../../test_vectors/idp_cert.der");
    const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
    const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
    const SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";

    #[test]
    fn predigest_xml_from_raw_buffer_accepts_empty_buffers() {
        let predigest_xml = unsafe { predigest_xml_from_raw_buffer(std::ptr::null(), 0) }
            .expect("zero-length pre-digest buffers should be accepted");

        assert!(predigest_xml.is_empty());
    }

    #[test]
    fn predigest_xml_from_raw_buffer_rejects_invalid_utf8() {
        let bytes = [0xff];
        let error = unsafe { predigest_xml_from_raw_buffer(bytes.as_ptr(), bytes.len()) }
            .expect_err("non-utf8 pre-digest buffers should be rejected");

        assert!(matches!(error, XmlSecError::InvalidInputString));
    }

    #[test]
    fn configure_verification_rejects_empty_allowlists_and_double_configuration() {
        let mut ctx = XmlSecSignatureContext::new().unwrap();
        assert!(matches!(
            ctx.configure_verification(&[], &[SHA256]),
            Err(XmlSecError::TransformEnableError)
        ));
        assert!(matches!(
            ctx.configure_verification(&[RSA_SHA256], &[]),
            Err(XmlSecError::TransformEnableError)
        ));

        // Unknown optional URI is skipped when at least one valid URI remains.
        assert!(ctx
            .configure_verification(&["http://example.invalid/unknown", RSA_SHA256], &[SHA256])
            .is_ok());
        // Double-configuration is rejected so allowlists can never be unioned.
        assert!(matches!(
            ctx.configure_verification(&[ECDSA_SHA256], &[SHA256]),
            Err(XmlSecError::ContextAlreadyConfigured)
        ));

        // Failing when all requested algorithms are unavailable.
        let mut ctx2 = XmlSecSignatureContext::new().unwrap();
        assert!(matches!(
            ctx2.configure_verification(&["http://example.invalid/unknown"], &[SHA256]),
            Err(XmlSecError::TransformEnableError)
        ));
        assert!(matches!(
            ctx2.configure_verification(&[RSA_SHA256], &["http://example.invalid/unknown"]),
            Err(XmlSecError::TransformEnableError)
        ));
    }

    #[test]
    fn configure_verification_enforces_algorithm_allowlists_in_xmlsec() {
        let template = r##"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="resp1"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#resp1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/></ds:Signature></samlp:Response>"##;
        let signed = XmlSec::sign_xml(template, RSA_KEY_DER).unwrap();
        let mut doc = super::super::super::parse_xml_strict(&signed).unwrap();
        let _ = super::super::super::scan_document(&mut doc).unwrap();
        let sig_node = doc
            .get_root_element()
            .unwrap()
            .get_child_elements()
            .into_iter()
            .find(|n| n.get_name() == "Signature")
            .unwrap();

        let key = XmlSecKey::from_memory(RSA_CERT_DER, XmlSecKeyFormat::CertDer).unwrap();

        // Disallowed signature algorithm is rejected at xmlsec layer.
        let mut ctx_bad_sig = XmlSecSignatureContext::new().unwrap();
        ctx_bad_sig
            .configure_verification(&[ECDSA_SHA256], &[SHA256])
            .unwrap();
        ctx_bad_sig.insert_key(key);
        assert!(!matches!(ctx_bad_sig.verify_node(&sig_node), Ok(true)));
        let key = ctx_bad_sig.take_key().expect("key should be reclaimed");

        // Disallowed digest algorithm is rejected at xmlsec layer.
        let mut ctx_bad_digest = XmlSecSignatureContext::new().unwrap();
        ctx_bad_digest
            .configure_verification(&[RSA_SHA256], &[SHA384])
            .unwrap();
        ctx_bad_digest.insert_key(key);
        assert!(!matches!(ctx_bad_digest.verify_node(&sig_node), Ok(true)));
        let key = ctx_bad_digest.take_key().expect("key should be reclaimed");

        // Positive control with the reclaimed key (no `try_clone`).
        let mut ctx_ok = XmlSecSignatureContext::new().unwrap();
        ctx_ok
            .configure_verification(&[RSA_SHA256], &[SHA256])
            .unwrap();
        ctx_ok.insert_key(key);
        assert!(ctx_ok.verify_node(&sig_node).unwrap());
    }
}
