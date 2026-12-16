# Samael

[![Crates.io][crates-badge]][crates-url]
[![MIT licensed][mit-badge]][mit-url]

[crates-badge]: https://img.shields.io/crates/v/samael.svg
[crates-url]: https://crates.io/crates/samael
[mit-badge]: https://img.shields.io/crates/l/samael
[mit-url]: https://github.com/njaremko/samael/blob/master/LICENSE

A SAML 2.0 library for Rust (minimum supported Rust version: `1.88`).

Pull requests are welcome.

## Features

- Serializing and deserializing SAML 2.0 messages and metadata
- SP-initiated SSO Redirect-POST binding
- IdP-initiated SSO (disabled by default; opt in explicitly via `allow_idp_initiated(true)`)
- Validating SAML assertions, including encrypted assertions:
  - **Key transport:**
    - `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`
    - `http://www.w3.org/2009/xmlenc11#rsa-oaep`
    - `http://www.w3.org/2001/04/xmlenc#rsa-1_5` *(disabled by default; explicit opt-in via `allow_rsa_1_5`)*
  - **Content encryption:**
    - `http://www.w3.org/2009/xmlenc11#aes128-gcm`
    - `http://www.w3.org/2009/xmlenc11#aes192-gcm`
    - `http://www.w3.org/2009/xmlenc11#aes256-gcm`
    - `http://www.w3.org/2001/04/xmlenc#aes128-cbc`
    - `http://www.w3.org/2001/04/xmlenc#aes192-cbc`
    - `http://www.w3.org/2001/04/xmlenc#aes256-cbc`

    *(AES-CBC decryption on unsigned `Response` envelopes is disabled by default; explicit opt-in via `allow_unsigned_cbc`.)*
- Verifying `SAMLRequest` (`AuthnRequest`) message signatures (XML and HTTP-Redirect URL signatures)
- Creating signed `SAMLResponse` messages (RSA and ECDSA)

### Feature flags and native dependencies

The `xmlsec` feature is **enabled by default** and adds XML signing, verification, and assertion decryption via bindings to `xmlsec1` (based on a modified copy of [rust-xmlsec](https://github.com/voipir/rust-xmlsec)).

Setting `default-features = false` disables XML signing, verification, and decryption while keeping SAML parsing/serialization, HTTP-Redirect URL signing/verification, and `docs.rs` builds working without `xmlsec1` or `libxml2`.

With the default `xmlsec` feature enabled, the build script uses `pkg-config` to probe `xmlsec1-openssl` directly (`xmlsec1-config` is not required). Install the following development libraries and tools:

- `libiconv` *(macOS only; not needed on Linux)*
- `libtool`
- `libxml2`
- `libxslt`
- `libclang`
- `openssl`
- `pkg-config`
- `xmlsec1` (with the OpenSSL backend / `xmlsec1-openssl.pc`)

## Build instructions

This repository provides a pure [Nix](https://nixos.org) flake with the stable Rust toolchain and the C libraries required by `xmlsec` so you do not need to install them globally.

1. [Install Nix](https://github.com/DeterminateSystems/nix-installer).
2. Build the library:
   ```sh
   nix build
   ```
3. Run all flake checks (build, clippy, rustdoc, rustfmt, cargo-audit, nextest, MSRV, and `--no-default-features` checks):
   ```sh
   nix flake check
   ```
4. Enter the development shell:
   ```sh
   nix develop
   ```

Common Cargo commands (inside `nix develop` or with native libraries installed):

```sh
cargo test
cargo test --no-default-features
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## Usage

Add the dependencies for the example below:

```toml
[dependencies]
samael = "0.1.0"
tokio = { version = "1", features = ["full"] }
warp = "0.3"
reqwest = "0.12"
openssl = "0.10"
```

Example Service Provider (SP-initiated flow):

```rust,no_run
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::x509::X509;
use samael::crypto::CertificateDer;
use samael::metadata::{ContactPerson, EntityDescriptor};
use samael::service_provider::ServiceProviderBuilder;
use samael::traits::ToXml;
use std::collections::HashMap;
use std::fs;
use warp::http::StatusCode;
use warp::Filter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let resp = reqwest::get("https://idp.example.com/metadata")
        .await?
        .text()
        .await?;
    let idp_metadata: EntityDescriptor = resp.parse()?;

    let cert = X509::from_pem(&fs::read("./publickey.cer")?)?;
    let private_key = Rsa::private_key_from_pem(&fs::read("./privatekey.pem")?)?;

    let sp = ServiceProviderBuilder::default()
        .entity_id("https://sp.example.com/metadata")
        .key(PKey::from_rsa(private_key)?)
        .certificate(CertificateDer::from(cert.to_der()?))
        .contact_person(ContactPerson {
            sur_name: Some("Bob".to_string()),
            contact_type: Some("technical".to_string()),
            ..ContactPerson::default()
        })
        .idp_metadata(idp_metadata)
        .acs_url("https://sp.example.com/saml/acs")
        .slo_url("https://sp.example.com/saml/slo")
        .build();

    let metadata = sp.metadata()?.to_xml_document()?;

    let metadata_route = warp::get().and(warp::path("metadata")).map(move || {
        warp::reply::with_header(
            metadata.clone(),
            "content-type",
            "application/samlmetadata+xml",
        )
    });

    let acs_route = warp::post()
        .and(warp::path("acs"))
        .and(warp::body::form())
        .map(move |form: HashMap<String, String>| {
            let Some(encoded_resp) = form.get("SAMLResponse") else {
                return warp::reply::with_status(
                    "missing SAMLResponse".to_string(),
                    StatusCode::BAD_REQUEST,
                );
            };

            match sp.parse_base64_response(encoded_resp, Some(&["a_possible_request_id"])) {
                Ok(assertion) => {
                    // IMPORTANT: Persist seen `assertion.id` values until `NotOnOrAfter`
                    // (plus configured clock skew) and reject duplicates to prevent replay.
                    warp::reply::with_status(
                        format!("Authenticated subject: {:?}", assertion.subject),
                        StatusCode::OK,
                    )
                }
                Err(err) => {
                    eprintln!("SAMLResponse validation failed: {err}");
                    warp::reply::with_status(
                        "invalid SAMLResponse".to_string(),
                        StatusCode::UNAUTHORIZED,
                    )
                }
            }
        });

    let saml_routes = warp::path("saml").and(acs_route.or(metadata_route));
    warp::serve(saml_routes).run(([127, 0, 0, 1], 8080)).await;
    Ok(())
}
```

### Security notes

- **Replay protection:** `samael` is stateless. Callers **MUST** persist every accepted `Assertion.id` value until its `NotOnOrAfter` timestamp (plus any configured clock skew) and reject replayed assertions, and should consume matched `AuthnRequest` IDs after a single use.
- **IdP-initiated SSO:** `allow_idp_initiated` defaults to `false`. Only enable it if your threat model requires unsolicited responses.
- **RSA PKCS#1 v1.5:** `rsa-1_5` key transport is disabled by default due to Bleichenbacher-class attacks. Prefer `rsa-oaep-mgf1p` or `rsa-oaep`, and only set `allow_rsa_1_5` when interoperating with a legacy IdP that requires it.
- **Unsigned AES-CBC responses:** `allow_unsigned_cbc` defaults to `false`. Decrypting AES-CBC assertions inside an unsigned `Response` envelope requires explicit opt-in; prefer AES-GCM or a signed outer `Response`.
