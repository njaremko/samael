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

/// Decoded byte length of a full unpadded [`STREAM_CHUNK_BYTES`] block.
const STREAM_CHUNK_OUT_BYTES: usize = (STREAM_CHUNK_BYTES / 4) * 3;

const _: () = assert!(STREAM_CHUNK_BYTES.is_multiple_of(4));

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

/// Streaming standard base64 decoder that ignores XML 1.0 whitespace (`' '`, `'\t'`, `'\r'`,
/// `'\n'`), buffers into a fixed 4 KiB stack block, rejects mid-stream padding, and enforces a
/// decoded byte ceiling.
#[doc(hidden)]
#[derive(Debug)]
pub struct XmlBase64Decoder {
    chunk: [u8; STREAM_CHUNK_BYTES],
    chunk_len: usize,
    out: Vec<u8>,
    max_decoded_bytes: usize,
}

impl XmlBase64Decoder {
    /// Creates a new decoder pre-allocating `initial_cap` bytes for output and rejecting decoded
    /// payloads larger than `max_decoded_bytes`.
    #[must_use]
    pub fn new(initial_cap: usize, max_decoded_bytes: usize) -> Self {
        Self {
            chunk: [0u8; STREAM_CHUNK_BYTES],
            chunk_len: 0,
            out: Vec::with_capacity(
                initial_cap.min(max_decoded_bytes.div_ceil(3).saturating_mul(3)),
            ),
            max_decoded_bytes,
        }
    }

    fn flush(&mut self, require_full: bool) -> Result<(), Base64DecodeError> {
        let old_len = self.out.len();
        general_purpose::STANDARD
            .decode_vec(&self.chunk[..self.chunk_len], &mut self.out)
            .map_err(|err| Base64DecodeError::Invalid(err.to_string()))?;
        let written = self.out.len() - old_len;
        if self.out.len() > self.max_decoded_bytes {
            return Err(Base64DecodeError::TooLarge {
                actual: self.out.len(),
                max: self.max_decoded_bytes,
            });
        }
        if require_full && written < STREAM_CHUNK_OUT_BYTES {
            return Err(Base64DecodeError::Invalid(
                "unexpected data after base64 padding".to_owned(),
            ));
        }
        self.chunk_len = 0;
        Ok(())
    }

    /// Feeds raw bytes into the decoder, ignoring XML 1.0 whitespace (`' '`, `'\t'`, `'\r'`,
    /// `'\n'`).
    pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<(), Base64DecodeError> {
        for &b in bytes {
            if is_xml_ws_byte(b) {
                continue;
            }
            if self.chunk_len == STREAM_CHUNK_BYTES {
                self.flush(true)?;
            }
            self.chunk[self.chunk_len] = b;
            self.chunk_len += 1;
        }
        Ok(())
    }

    /// Flushes any remaining buffered bytes, checks padding alignment and the decoded size limit,
    /// and returns the decoded output.
    pub fn finish(mut self) -> Result<Vec<u8>, Base64DecodeError> {
        if self.chunk_len > 0 {
            if !self.chunk_len.is_multiple_of(4) {
                return Err(Base64DecodeError::Invalid(
                    "invalid base64 length".to_owned(),
                ));
            }
            self.flush(false)?;
        }
        Ok(self.out)
    }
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

            let mut decoder =
                XmlBase64Decoder::new(base64::decoded_len_estimate(non_ws), max_decoded_bytes);
            decoder.push_bytes(&bytes[..first_ws])?;
            decoder.push_bytes(&bytes[first_ws + 1..])?;
            return decoder.finish();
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

/// Appends `bytes` encoded as single-line standard base64 without whitespace to `out`.
#[doc(hidden)]
pub fn encode_base64_compact_into(bytes: &[u8], out: &mut String) {
    general_purpose::STANDARD.encode_string(bytes, out);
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

        let mut appended = String::from("prefix:");
        encode_base64_compact_into(b"Hello, world!", &mut appended);
        assert_eq!(appended, "prefix:SGVsbG8sIHdvcmxkIQ==");

        // XmlBase64Decoder enforces max_decoded_bytes on flush and alignment on finish.
        let mut dec = XmlBase64Decoder::new(0, 2);
        dec.push_bytes(b"AA A").unwrap();
        assert!(matches!(dec.finish(), Err(Base64DecodeError::Invalid(_))));
        let mut dec_big = XmlBase64Decoder::new(0, 2);
        dec_big.push_bytes(b"AAAA").unwrap();
        assert_eq!(
            dec_big.finish(),
            Err(Base64DecodeError::TooLarge { actual: 3, max: 2 })
        );
    }

    mod props {
        use hegel::generators as gs;
        use hegel::{Generator, TestCase, one_of, tuples};

        use super::*;

        #[hegel::test]
        fn compact_and_xml_whitespace_round_trip(tc: TestCase) {
            let bytes = tc.draw(gs::binary().max_size(512));
            let ws_inserts = tc.draw(
                gs::vecs(tuples!(
                    gs::integers::<usize>(),
                    gs::sampled_from(&b" \t\r\n"[..]),
                ))
                .max_size(256),
            );
            let encoded = encode_base64_compact(&bytes);
            assert_eq!(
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
            assert_eq!(decode_base64_xml_bounded(&with_ws, bytes.len()), Ok(bytes));
        }

        #[hegel::test]
        fn decode_bounded_never_panics(tc: TestCase) {
            let input = tc.draw(one_of!(
                gs::text(),
                gs::text()
                    .alphabet("ABZa z09+/=\t\r\n!-_\x0c\0")
                    .max_size(300),
            ));
            let max_bytes = tc.draw(one_of!(
                gs::integers::<usize>().max_value(512),
                gs::integers::<usize>(),
            ));
            let _ = decode_base64_xml_bounded(&input, max_bytes);
        }

        #[hegel::test(test_cases = 40)]
        fn decode_base64_xml_bounded_streaming_boundary_round_trip(tc: TestCase) {
            let len = tc.draw(one_of!(
                gs::integers::<usize>().max_value(16),
                gs::integers::<usize>().min_value(3060).max_value(3090),
                gs::integers::<usize>().min_value(6130).max_value(6160),
            ));
            let pattern = tc.draw(gs::binary().min_size(1).max_size(64));
            let tail = tc.draw(gs::binary().max_size(32));
            let mut bytes = Vec::with_capacity(len);
            while bytes.len() < len {
                let take = (len - bytes.len()).min(pattern.len());
                bytes.extend_from_slice(&pattern[..take]);
            }
            let tail_len = tail.len().min(len);
            bytes[len - tail_len..].copy_from_slice(&tail[..tail_len]);

            let encoded = encode_base64_compact(&bytes);
            let max_raw = bytes.len().saturating_mul(2).max(MIN_RAW_BASE64_LIMIT);
            let mut ws_budget = max_raw.saturating_sub(encoded.len());
            let mut with_ws = encoded.into_bytes();
            for pos in [4098usize, 4097, 4096, 4095, 4094] {
                if ws_budget > 0 && pos <= with_ws.len() && tc.draw(gs::booleans()) {
                    let ws = tc.draw(gs::sampled_from(&b" \t\r\n"[..]));
                    with_ws.insert(pos, ws);
                    ws_budget -= 1;
                }
            }
            let ws_inserts = tc.draw(
                gs::vecs(tuples!(
                    gs::integers::<usize>(),
                    gs::sampled_from(&b" \t\r\n"[..]),
                ))
                .max_size(64),
            );
            for (pos, ws) in ws_inserts.into_iter().take(ws_budget) {
                let idx = pos % (with_ws.len() + 1);
                with_ws.insert(idx, ws);
            }
            let with_ws = String::from_utf8(with_ws).unwrap();
            assert_eq!(decode_base64_xml_bounded(&with_ws, len), Ok(bytes.clone()));
            if len > 0 {
                assert!(matches!(
                    decode_base64_xml_bounded(&with_ws, len - 1),
                    Err(Base64DecodeError::TooLarge { .. })
                ));
            }
            let mime = mime_encode_x509_cert(&bytes);
            assert_eq!(decode_base64_xml_bounded(&mime, len), Ok(bytes));
        }

        #[hegel::test]
        fn decode_base64_xml_bounded_rejects_non_canonical_padding(tc: TestCase) {
            const B64: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let blocks = tc.draw(gs::integers::<usize>().max_value(64));
            let rem = if tc.draw(gs::booleans()) { 1 } else { 2 };
            let len = blocks * 3 + rem;
            let bytes = tc.draw(gs::binary().min_size(len).max_size(len));
            let mut encoded = encode_base64_compact(&bytes).into_bytes();
            let (char_idx, max_mask) = if rem == 1 {
                (encoded.len() - 3, 0b1111u8)
            } else {
                (encoded.len() - 2, 0b0011u8)
            };
            let flip = tc.draw(gs::integers::<u8>().min_value(1).max_value(max_mask));
            let val = B64.iter().position(|&b| b == encoded[char_idx]).unwrap() as u8;
            encoded[char_idx] = B64[(val ^ flip) as usize];
            let compact = String::from_utf8(encoded).unwrap();
            assert!(matches!(
                decode_base64_xml_bounded(&compact, len + 4),
                Err(Base64DecodeError::Invalid(_))
            ));
            let with_ws = format!(" {compact}\n");
            assert!(matches!(
                decode_base64_xml_bounded(&with_ws, len + 4),
                Err(Base64DecodeError::Invalid(_))
            ));
        }

        #[hegel::test(test_cases = 40)]
        fn decode_base64_xml_bounded_rejects_midstream_padding(tc: TestCase) {
            let len = tc.draw(one_of!(
                gs::sampled_from(&[1usize, 2, 4, 5, 3070, 3071, 6142, 6143][..]),
                gs::integers::<usize>().max_value(64).map(|b| b * 3 + 1),
                gs::integers::<usize>().max_value(64).map(|b| b * 3 + 2),
            ));
            let fill = tc.draw(gs::integers::<u8>());
            let prefix = encode_base64_compact(&vec![fill; len]);
            let mid_ws = tc.draw(gs::text().alphabet(" \t\r\n").max_size(12));
            let tail_ws = tc.draw(gs::text().alphabet(" \t\r\n").max_size(12));
            let input = format!("{prefix}{mid_ws}AAAA{tail_ws}");
            assert!(matches!(
                decode_base64_xml_bounded(&input, len + 64),
                Err(Base64DecodeError::Invalid(_))
            ));
        }
    }
}
