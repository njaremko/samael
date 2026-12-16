use crate::crypto::{CertificateDer, CryptoError};
use base64::{engine::general_purpose, Engine as _};

/// 57 raw bytes encode to exactly 76 base64 characters (3 * 19 -> 4 * 19) with no padding.
const MIME_CHUNK_BYTES: usize = 57;

/// Strips all ASCII whitespace from `input` and decodes it with standard base64.
pub fn decode_base64_xml(input: &str) -> Result<Vec<u8>, CryptoError> {
    let bytes = input.as_bytes();
    let Some(first_ws) = bytes.iter().position(u8::is_ascii_whitespace) else {
        return Ok(general_purpose::STANDARD.decode(bytes)?);
    };

    let mut stripped = Vec::with_capacity(bytes.len() - 1);
    stripped.extend_from_slice(&bytes[..first_ws]);
    stripped.extend(
        bytes[first_ws + 1..]
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace()),
    );
    Ok(general_purpose::STANDARD.decode(&stripped)?)
}

/// Strips ASCII whitespace and decodes standard base64 while rejecting payloads whose
/// decoded length would exceed `max_decoded_bytes`.
#[cfg(any(feature = "xmlsec", test))]
pub(crate) fn decode_base64_xml_bounded(
    input: &str,
    max_decoded_bytes: usize,
) -> Result<Vec<u8>, CryptoError> {
    let max_encoded = max_decoded_bytes.div_ceil(3).saturating_mul(4);
    let bytes = input.as_bytes();
    let decoded = match bytes.iter().position(u8::is_ascii_whitespace) {
        None => {
            if bytes.len() > max_encoded {
                return Err(CryptoError::DecryptionFailed);
            }
            general_purpose::STANDARD.decode(bytes)?
        }
        Some(first_ws) => {
            if first_ws > max_encoded {
                return Err(CryptoError::DecryptionFailed);
            }
            let mut stripped = Vec::with_capacity((bytes.len() - 1).min(max_encoded));
            stripped.extend_from_slice(&bytes[..first_ws]);
            for &b in &bytes[first_ws + 1..] {
                if !b.is_ascii_whitespace() {
                    if stripped.len() == max_encoded {
                        return Err(CryptoError::DecryptionFailed);
                    }
                    stripped.push(b);
                }
            }
            general_purpose::STANDARD.decode(&stripped)?
        }
    };
    if decoded.len() > max_decoded_bytes {
        return Err(CryptoError::DecryptionFailed);
    }
    Ok(decoded)
}

/// Decodes a base64-encoded X.509 certificate, stripping ASCII whitespace.
pub fn decode_x509_cert(input: &str) -> Result<CertificateDer, CryptoError> {
    decode_base64_xml(input).map(CertificateDer::from)
}

/// Encodes a DER X.509 certificate as standard base64 wrapped at 76 columns with CRLF
/// line separators and no trailing CRLF.
pub fn mime_encode_x509_cert(x509_cert_der: &CertificateDer) -> String {
    let data = x509_cert_der.der_data();
    if data.is_empty() {
        return String::new();
    }

    let encoded_len = data.len().div_ceil(3) * 4;
    let line_breaks = (data.len() - 1) / MIME_CHUNK_BYTES;
    let mut out = String::with_capacity(encoded_len + line_breaks * 2);
    for (idx, chunk) in data.chunks(MIME_CHUNK_BYTES).enumerate() {
        if idx > 0 {
            out.push_str("\r\n");
        }
        general_purpose::STANDARD.encode_string(chunk, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_base64_xml_strips_ascii_whitespace() {
        let encoded = " \tSGVs\r\nbG8s\x0c IHdvcmxkIQ==\n ";
        assert_eq!(decode_base64_xml(encoded).unwrap(), b"Hello, world!");
        assert_eq!(
            decode_base64_xml("SGVsbG8sIHdvcmxkIQ==").unwrap(),
            b"Hello, world!"
        );
    }

    #[test]
    fn decode_base64_xml_rejects_invalid_input() {
        assert!(matches!(
            decode_base64_xml("not!valid!base64"),
            Err(CryptoError::Base64Error { .. })
        ));
    }

    #[test]
    fn decode_base64_xml_bounded_enforces_limit() {
        assert_eq!(decode_base64_xml_bounded("", 0).unwrap(), b"");
        assert_eq!(decode_base64_xml_bounded(" \n\t ", 0).unwrap(), b"");
        assert!(matches!(
            decode_base64_xml_bounded("AA==", 0),
            Err(CryptoError::DecryptionFailed)
        ));
        assert_eq!(decode_base64_xml_bounded("AA==", 1).unwrap(), [0u8]);
        assert_eq!(decode_base64_xml_bounded(" A\nA== ", 1).unwrap(), [0u8]);
        assert!(matches!(
            decode_base64_xml_bounded("AAAA", 1),
            Err(CryptoError::DecryptionFailed)
        ));
        assert!(matches!(
            decode_base64_xml_bounded("AA\nAA", 2),
            Err(CryptoError::DecryptionFailed)
        ));
        assert!(matches!(
            decode_base64_xml_bounded("AAAAAAAA", 3),
            Err(CryptoError::DecryptionFailed)
        ));
        assert!(matches!(
            decode_base64_xml_bounded("AAAA AAAA", 3),
            Err(CryptoError::DecryptionFailed)
        ));
        assert_eq!(decode_base64_xml_bounded("AAAA", 3).unwrap(), [0u8; 3]);
    }

    #[test]
    fn mime_encode_handles_empty_short_76_and_longer_outputs() {
        // Empty input -> empty string.
        assert_eq!(mime_encode_x509_cert(&CertificateDer::from(Vec::new())), "");

        // Short input -> single line without CRLF.
        let short = CertificateDer::from(b"Hello".to_vec());
        assert_eq!(mime_encode_x509_cert(&short), "SGVsbG8=");

        // 57 bytes -> exactly 76 base64 chars, no CRLF.
        let exact_57 = CertificateDer::from(vec![0u8; 57]);
        let encoded_57 = mime_encode_x509_cert(&exact_57);
        assert_eq!(encoded_57.len(), 76);
        assert!(!encoded_57.contains('\r'));
        assert!(!encoded_57.contains('\n'));
        assert_eq!(decode_x509_cert(&encoded_57).unwrap(), exact_57);

        // 58 bytes -> 80 base64 chars -> 76 + "\r\n" + 4, no trailing CRLF.
        let bytes_58 = CertificateDer::from(vec![0u8; 58]);
        let encoded_58 = mime_encode_x509_cert(&bytes_58);
        assert_eq!(encoded_58.len(), 76 + 2 + 4);
        assert_eq!(&encoded_58[76..78], "\r\n");
        assert!(!encoded_58.ends_with("\r\n"));
        assert_eq!(decode_x509_cert(&encoded_58).unwrap(), bytes_58);

        // 114 bytes -> 152 base64 chars -> 76 + "\r\n" + 76, no trailing CRLF.
        let bytes_114 = CertificateDer::from(vec![0xab; 114]);
        let encoded_114 = mime_encode_x509_cert(&bytes_114);
        assert_eq!(encoded_114.len(), 76 + 2 + 76);
        assert_eq!(&encoded_114[76..78], "\r\n");
        assert!(!encoded_114.ends_with("\r\n"));
        assert_eq!(decode_x509_cert(&encoded_114).unwrap(), bytes_114);

        // 115 bytes -> 156 base64 chars -> 76 + "\r\n" + 76 + "\r\n" + 4, exact allocation.
        let bytes_115 = CertificateDer::from(vec![0xcd; 115]);
        let encoded_115 = mime_encode_x509_cert(&bytes_115);
        assert_eq!(encoded_115.len(), 76 + 2 + 76 + 2 + 4);
        assert_eq!(encoded_115.capacity(), encoded_115.len());
        assert_eq!(&encoded_115[76..78], "\r\n");
        assert_eq!(&encoded_115[154..156], "\r\n");
        assert_eq!(decode_x509_cert(&encoded_115).unwrap(), bytes_115);
    }
}
