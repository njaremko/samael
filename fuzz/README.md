# Fuzz Targets

This directory contains a standalone `cargo-fuzz` workspace (`samael-fuzz`) excluded from the root `samael` Cargo workspace, `cargo test`, Nix builds, and crates.io releases.

## Targets

- `xml_de` — SAML XML deserialization (`EntityDescriptor`, `EntitiesDescriptor`, `Response`, `AuthnRequest`, `Assertion`, `LogoutRequest`, `LogoutResponse`) using `DEFAULT_MAX_XML_BYTES`, plus `decode_base64_xml_bounded`.
- `url` — HTTP(S) URL validation (`validate_http_url`, `validate_http_endpoint_url`), strict form percent-decoding (`percent_decode_form_strict`), and the `rfc3986_percent_encode` round-trip invariant.
- `xmldsig` — XMLDSig verification and extraction (`verify_and_extract_signed`, `verify_and_extract_self_signed`, `verify_and_extract_signed_or_unsigned_encrypted`) against `test_vectors/idp_cert.der` with `SignaturePolicy::default()`.
- `url_verify` — SAML 2.0 HTTP-Redirect URL and query verification (`verify_request_url`, `verify_response_url`, `verify_request_query`, `verify_response_query`) against `test_vectors/idp_cert.der`.

## Running

Fuzzing requires a nightly Rust toolchain and `cargo-fuzz`. Run from the repository root:

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run xml_de -- -max_len=65536
```

Replace `xml_de` with `url`, `xmldsig`, or `url_verify` to run the other targets.
