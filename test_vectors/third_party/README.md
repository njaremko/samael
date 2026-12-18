# Third-Party Test Vectors

The files in this directory are copied **verbatim** from permissive open-source SAML 2.0 test suites for offline regression and interoperability testing (excluded from crates.io tarballs via `Cargo.toml`'s `exclude = ["/test_vectors/"]`).

| Directory | Upstream | Pinned Commit | License |
|---|---|---|---|
| `ruby-saml/` | https://github.com/SAML-Toolkits/ruby-saml | `7c7dccd3c18768e54b6fc56522d6d5d8dfb79bd8` | MIT (see `ruby-saml/LICENSE`) |
| `node-saml/` | https://github.com/node-saml/node-saml | `3d083fb2e55765c1e1dcbc853f99ffbb498bb2e4` | MIT (see `node-saml/LICENSE`) |

Larger and W3C-licensed external suites (`lsh123/xmlsec`, W3C `xmlconf` / `xmlts20130923`, `C2SP/wycheproof`, `SAML-Toolkits/python3-saml` OASIS XSDs, and `mattermost/xml-roundtrip-validator`) are pinned as `flake = false` inputs in `flake.nix` (`flake.lock`) rather than vendored here, and are exercised by `tests/conformance_suites.rs` under the `samael-conformance` Nix check.
