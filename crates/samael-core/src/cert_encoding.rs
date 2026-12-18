//! Base64 helpers for XML payloads and X.509 DER certificates.

use base64::{Engine as _, engine::general_purpose};
use thiserror::Error;

use crate::traits::is_xml_ws_byte;

/// 57 raw bytes encode to exactly 76 base64 characters (`3 * 19 -> 4 * 19`) with no padding.
const MIME_CHUNK_BYTES: usize = 57;

/// Minimum raw byte ceiling used by [`decode_base64_xml_bounded`] before rejecting
/// excessive whitespace in small payloads.
const MIN_RAW_BASE64_LIMIT: usize = 256;

/// Stack buffer size (multiple of 4) for streaming whitespace-stripped base64 decoding.
const STREAM_CHUNK_BYTES: usize = 4096;

/// Error returned by [`decode_base64_xml`] and [`decode_base64_xml_bounded`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Error)]
#[non_exhaustive]
pub enum Base64DecodeError {
    /// Input was not valid canonical standard base64 (for example, bad alphabet or padding).
    #[error("invalid base64: {0}")]
    Invalid(String),
    /// Input exceeded the size bound configured on [`decode_base64_xml_bounded`].
    ///
    /// The units of `actual` and `max` depend on which limit tripped first:
    /// - raw input bytes (including whitespace) against `max(max_decoded_bytes * 2, 256)`,
    /// - non-whitespace encoded base64 characters against `ceil(max_decoded_bytes / 3) * 4`, or
    /// - decoded output bytes against `max_decoded_bytes`.
    #[error("base64 input too large: {actual} bytes exceeds maximum {max} bytes")]
    TooLarge {
        /// Observed length that exceeded the limit (in the units described above).
        actual: usize,
        /// Configured maximum length (in the units described above).
        max: usize,
    },
}

fn flush_chunk(
    chunk: &[u8],
    decoded: &mut Vec<u8>,
    saw_padding: &mut bool,
) -> Result<(), Base64DecodeError> {
    if *saw_padding {
        return Err(Base64DecodeError::Invalid(
            "unexpected data after base64 padding".to_owned(),
        ));
    }
    let old_len = decoded.len();
    general_purpose::STANDARD
        .decode_vec(chunk, decoded)
        .map_err(|err| Base64DecodeError::Invalid(err.to_string()))?;
    if decoded.len() - old_len < (chunk.len() / 4) * 3 {
        *saw_padding = true;
    }
    Ok(())
}

/// Strips XML 1.0 whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`) from `input` and decodes it
/// with standard base64.
///
/// Prefer [`decode_base64_xml_bounded`] when decoding untrusted input.
pub fn decode_base64_xml(input: &str) -> Result<Vec<u8>, Base64DecodeError> {
    decode_base64_xml_bounded(input, usize::MAX)
}

/// Strips XML 1.0 whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`) and decodes standard base64
/// while rejecting payloads whose raw length or decoded length exceeds the configured bound.
pub fn decode_base64_xml_bounded(
    input: &str,
    max_decoded_bytes: usize,
) -> Result<Vec<u8>, Base64DecodeError> {
    let bytes = input.as_bytes();
    let max_raw = max_decoded_bytes
        .saturating_mul(2)
        .max(MIN_RAW_BASE64_LIMIT);
    if bytes.len() > max_raw {
        return Err(Base64DecodeError::TooLarge {
            actual: bytes.len(),
            max: max_raw,
        });
    }

    let max_encoded = max_decoded_bytes.div_ceil(3).saturating_mul(4);
    let decoded = match bytes.iter().copied().position(is_xml_ws_byte) {
        None => {
            if bytes.len() > max_encoded {
                return Err(Base64DecodeError::TooLarge {
                    actual: bytes.len(),
                    max: max_encoded,
                });
            }
            general_purpose::STANDARD
                .decode(bytes)
                .map_err(|err| Base64DecodeError::Invalid(err.to_string()))?
        }
        Some(first_ws) => {
            let mut non_ws = first_ws;
            if non_ws > max_encoded {
                return Err(Base64DecodeError::TooLarge {
                    actual: non_ws,
                    max: max_encoded,
                });
            }
            for &b in &bytes[first_ws + 1..] {
                if !is_xml_ws_byte(b) {
                    non_ws += 1;
                    if non_ws > max_encoded {
                        return Err(Base64DecodeError::TooLarge {
                            actual: non_ws,
                            max: max_encoded,
                        });
                    }
                }
            }
            if non_ws == 0 {
                return Ok(Vec::new());
            }
            if !non_ws.is_multiple_of(4) {
                return Err(Base64DecodeError::Invalid(
                    "invalid base64 length".to_owned(),
                ));
            }

            let mut decoded = Vec::with_capacity(base64::decoded_len_estimate(non_ws));
            let mut chunk = [0u8; STREAM_CHUNK_BYTES];
            let mut saw_padding = false;

            let mut prefix = &bytes[..first_ws];
            while prefix.len() >= STREAM_CHUNK_BYTES {
                flush_chunk(
                    &prefix[..STREAM_CHUNK_BYTES],
                    &mut decoded,
                    &mut saw_padding,
                )?;
                prefix = &prefix[STREAM_CHUNK_BYTES..];
            }
            chunk[..prefix.len()].copy_from_slice(prefix);
            let mut chunk_len = prefix.len();

            for &b in &bytes[first_ws + 1..] {
                if !is_xml_ws_byte(b) {
                    chunk[chunk_len] = b;
                    chunk_len += 1;
                    if chunk_len == STREAM_CHUNK_BYTES {
                        flush_chunk(&chunk, &mut decoded, &mut saw_padding)?;
                        chunk_len = 0;
                    }
                }
            }
            if chunk_len > 0 {
                flush_chunk(&chunk[..chunk_len], &mut decoded, &mut saw_padding)?;
            }
            decoded
        }
    };
    if decoded.len() > max_decoded_bytes {
        return Err(Base64DecodeError::TooLarge {
            actual: decoded.len(),
            max: max_decoded_bytes,
        });
    }
    Ok(decoded)
}

/// Encodes a DER X.509 certificate as standard base64 wrapped at 76 columns with CRLF
/// line separators and no trailing CRLF.
#[must_use]
pub fn mime_encode_x509_cert(cert_der: &[u8]) -> String {
    if cert_der.is_empty() {
        return String::new();
    }

    let encoded_len = cert_der.len().div_ceil(3).saturating_mul(4);
    let line_breaks = (cert_der.len() - 1) / MIME_CHUNK_BYTES;
    let capacity = encoded_len.saturating_add(line_breaks.saturating_mul(2));
    let mut out = String::with_capacity(capacity);
    for (idx, chunk) in cert_der.chunks(MIME_CHUNK_BYTES).enumerate() {
        if idx > 0 {
            out.push_str("\r\n");
        }
        general_purpose::STANDARD.encode_string(chunk, &mut out);
    }
    out
}

/// Encodes `bytes` as single-line standard base64 without whitespace.
#[must_use]
pub fn encode_base64_compact(bytes: &[u8]) -> String {
    general_purpose::STANDARD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_base64_xml_strips_xml_whitespace_and_rejects_form_feed() {
        let encoded = " \tSGVs\r\nbG8s IHdvcmxkIQ==\n ";
        assert_eq!(decode_base64_xml(encoded).unwrap(), b"Hello, world!");
        assert!(matches!(
            decode_base64_xml("SGVs\x0cbG8="),
            Err(Base64DecodeError::Invalid(_))
        ));
        assert!(matches!(
            decode_base64_xml_bounded(" SGVs\x0cbG8= ", 64),
            Err(Base64DecodeError::Invalid(_))
        ));
        assert_eq!(
            decode_base64_xml("SGVsbG8sIHdvcmxkIQ==").unwrap(),
            b"Hello, world!"
        );
        assert_eq!(
            encode_base64_compact(b"Hello, world!"),
            "SGVsbG8sIHdvcmxkIQ=="
        );
    }

    #[test]
    fn decode_base64_xml_rejects_invalid_input() {
        assert!(matches!(
            decode_base64_xml("not!valid!base64"),
            Err(Base64DecodeError::Invalid(_))
        ));
        assert!(matches!(
            decode_base64_xml_bounded("not!valid!base64", 64),
            Err(Base64DecodeError::Invalid(_))
        ));
    }

    #[test]
    fn decode_base64_xml_streams_multiple_chunks_and_checks_padding() {
        let payload: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
        let wrapped = mime_encode_x509_cert(&payload);
        assert_eq!(
            decode_base64_xml_bounded(&wrapped, payload.len()).unwrap(),
            payload
        );
        assert_eq!(decode_base64_xml(&wrapped).unwrap(), payload);

        // Long whitespace-free prefix spanning multiple 4096-byte chunks before whitespace.
        let mut prefix_heavy = encode_base64_compact(&payload);
        prefix_heavy.push_str("\n  ");
        assert_eq!(
            decode_base64_xml_bounded(&prefix_heavy, payload.len()).unwrap(),
            payload
        );

        // Padding landing right at a 4096-byte chunk boundary followed only by whitespace succeeds.
        let mut boundary_ok = "A".repeat(STREAM_CHUNK_BYTES - 4);
        boundary_ok.push_str("AA==\n");
        let decoded = decode_base64_xml_bounded(&boundary_ok, 4096).unwrap();
        assert_eq!(decoded.len(), (STREAM_CHUNK_BYTES / 4) * 3 - 2);

        // Padding at the 4096-byte boundary followed by more base64 data must be rejected.
        let mut boundary_bad = boundary_ok;
        boundary_bad.push_str("AAAA");
        assert!(matches!(
            decode_base64_xml_bounded(&boundary_bad, 8192),
            Err(Base64DecodeError::Invalid(_))
        ));

        // Unaligned final chunk with whitespace must be rejected.
        let mut unaligned = "A".repeat(STREAM_CHUNK_BYTES);
        unaligned.push_str(" AA");
        assert!(matches!(
            decode_base64_xml_bounded(&unaligned, 8192),
            Err(Base64DecodeError::Invalid(_))
        ));
    }

    #[test]
    fn decode_base64_xml_bounded_enforces_limit() {
        assert_eq!(decode_base64_xml_bounded("", 0).unwrap(), b"");
        assert_eq!(decode_base64_xml_bounded(" \n\t ", 0).unwrap(), b"");
        assert_eq!(
            decode_base64_xml_bounded("AA==", 0),
            Err(Base64DecodeError::TooLarge { actual: 4, max: 0 })
        );
        assert_eq!(decode_base64_xml_bounded("AA==", 1).unwrap(), [0u8]);
        assert_eq!(decode_base64_xml_bounded(" A\nA== ", 1).unwrap(), [0u8]);
        assert_eq!(
            decode_base64_xml_bounded("AAAA", 1),
            Err(Base64DecodeError::TooLarge { actual: 3, max: 1 })
        );
        assert_eq!(
            decode_base64_xml_bounded("AA\nAA", 2),
            Err(Base64DecodeError::TooLarge { actual: 3, max: 2 })
        );
        assert_eq!(
            decode_base64_xml_bounded("AAAAAAAA", 3),
            Err(Base64DecodeError::TooLarge { actual: 8, max: 4 })
        );
        assert_eq!(
            decode_base64_xml_bounded("AAAA AAAA", 3),
            Err(Base64DecodeError::TooLarge { actual: 5, max: 4 })
        );
        assert_eq!(
            decode_base64_xml_bounded("AAAAAAAA ", 3),
            Err(Base64DecodeError::TooLarge { actual: 8, max: 4 })
        );
        assert_eq!(decode_base64_xml_bounded("AAAA", 3).unwrap(), [0u8; 3]);

        let max_raw_small = MIN_RAW_BASE64_LIMIT;
        let leading_ws_oversized = format!(" {}", "A".repeat(max_raw_small - 1));
        assert_eq!(
            decode_base64_xml_bounded(&leading_ws_oversized, 3),
            Err(Base64DecodeError::TooLarge { actual: 5, max: 4 })
        );
        assert_eq!(
            decode_base64_xml_bounded(&" ".repeat(max_raw_small), 3).unwrap(),
            b""
        );

        let huge_ws = " ".repeat(MIN_RAW_BASE64_LIMIT + 1);
        assert_eq!(
            decode_base64_xml_bounded(&huge_ws, 3),
            Err(Base64DecodeError::TooLarge {
                actual: MIN_RAW_BASE64_LIMIT + 1,
                max: MIN_RAW_BASE64_LIMIT,
            })
        );

        assert_eq!(
            decode_base64_xml_bounded("AA==", usize::MAX).unwrap(),
            [0u8]
        );
        assert_eq!(
            decode_base64_xml_bounded(" AA== ", usize::MAX).unwrap(),
            [0u8]
        );

        for non_canonical in ["AB==", "AAB=", "AA"] {
            assert!(
                matches!(
                    decode_base64_xml(non_canonical),
                    Err(Base64DecodeError::Invalid(_))
                ),
                "expected Invalid for {non_canonical:?}"
            );
            assert!(
                matches!(
                    decode_base64_xml_bounded(non_canonical, 64),
                    Err(Base64DecodeError::Invalid(_))
                ),
                "expected Invalid for {non_canonical:?}"
            );
        }
    }

    #[test]
    fn mime_encode_handles_empty_short_76_and_longer_outputs() {
        assert_eq!(mime_encode_x509_cert(&[]), "");
        assert_eq!(mime_encode_x509_cert(b"Hello"), "SGVsbG8=");

        let exact_57 = vec![0u8; 57];
        let encoded_57 = mime_encode_x509_cert(&exact_57);
        assert_eq!(encoded_57.len(), 76);
        assert!(!encoded_57.contains('\r'));
        assert!(!encoded_57.contains('\n'));
        assert_eq!(decode_base64_xml(&encoded_57).unwrap(), exact_57);

        let bytes_58 = vec![0u8; 58];
        let encoded_58 = mime_encode_x509_cert(&bytes_58);
        assert_eq!(encoded_58.len(), 76 + 2 + 4);
        assert_eq!(&encoded_58[76..78], "\r\n");
        assert!(!encoded_58.ends_with("\r\n"));
        assert_eq!(decode_base64_xml(&encoded_58).unwrap(), bytes_58);

        let bytes_114 = vec![0xab; 114];
        let encoded_114 = mime_encode_x509_cert(&bytes_114);
        assert_eq!(encoded_114.len(), 76 + 2 + 76);
        assert_eq!(&encoded_114[76..78], "\r\n");
        assert!(!encoded_114.ends_with("\r\n"));
        assert_eq!(decode_base64_xml(&encoded_114).unwrap(), bytes_114);

        let bytes_115 = vec![0xcd; 115];
        let encoded_115 = mime_encode_x509_cert(&bytes_115);
        assert_eq!(encoded_115.len(), 76 + 2 + 76 + 2 + 4);
        assert_eq!(encoded_115.capacity(), encoded_115.len());
        assert_eq!(&encoded_115[76..78], "\r\n");
        assert_eq!(&encoded_115[154..156], "\r\n");
        assert_eq!(decode_base64_xml(&encoded_115).unwrap(), bytes_115);
    }

    mod props {
        use super::*;
        use proptest::prelude::*;

        fn base64_like_string() -> impl Strategy<Value = String> {
            const ALPHABET: &[char] = &[
                'A', 'B', 'Z', 'a', 'z', '0', '9', '+', '/', '=', ' ', '\t', '\r', '\n', '!', '-',
                '_', '\x0c', '\0',
            ];
            prop::collection::vec(prop::sample::select(ALPHABET), 0..=300)
                .prop_map(|chars| chars.into_iter().collect())
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            #[test]
            fn compact_and_xml_whitespace_round_trip(
                bytes in prop::collection::vec(any::<u8>(), 0..=512),
                ws_inserts in prop::collection::vec(
                    (any::<usize>(), prop::sample::select(&b" \t\r\n"[..])),
                    0..=256,
                ),
            ) {
                let encoded = encode_base64_compact(&bytes);
                prop_assert_eq!(
                    decode_base64_xml_bounded(&encoded, bytes.len()),
                    Ok(bytes.clone())
                );

                let max_raw = bytes.len().saturating_mul(2).max(MIN_RAW_BASE64_LIMIT);
                let ws_budget = max_raw.saturating_sub(encoded.len());
                let mut with_ws = encoded.into_bytes();
                for (pos, ws) in ws_inserts.into_iter().take(ws_budget) {
                    let idx = pos % (with_ws.len() + 1);
                    with_ws.insert(idx, ws);
                }
                let with_ws = String::from_utf8(with_ws).unwrap();
                prop_assert_eq!(decode_base64_xml_bounded(&with_ws, bytes.len()), Ok(bytes));
            }

            #[test]
            fn decode_bounded_never_panics(
                input in prop_oneof![any::<String>(), base64_like_string()],
                max_bytes in 0usize..=256,
            ) {
                let _ = decode_base64_xml_bounded(&input, max_bytes);
            }
        }
    }
}
