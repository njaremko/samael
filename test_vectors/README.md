`idp_cert.der` corresponds to `idp_metadata.xml`:

    $ grep "$(openssl x509 -inform der -in idp_cert.der | grep -v -- '-----' | tr -d '\n')" *
    idp_metadata.xml:                    <ds:X509Certificate>....

TODO: it is unknown which key signed `response_signed.xml` (it is not the certificate in `idp_metadata.xml`). It is used only for parsing tests; signature verification of `response_signed_by_idp_2.xml` and `response_signed_by_idp_ecdsa.xml` is covered in `src/service_provider/tests.rs` and `crates/samael-crypto/src/xmldsig/tests.rs`.

`response_encrypted.xml` is an encrypted response; it is encrypted with the public key in `sp_cert.pem`. `sp_private.pem` is the private key of `sp_cert.pem`. Note that `sp_cert.pem` (`CN=example.com`) and `sp_cert.der` (`CN=sp.example.com`) are distinct certificates, not different encodings of the same cert.

# Generating signed responses for tests

`public.der` and `private.der` correspond to `idp_2_metadata.xml`, and are used to sign `response_signed_by_idp_2.xml`. Update `response_signed_template.xml` and then generate `response_signed_by_idp_2.xml` using:

```bash
xmlsec1 --sign --privkey-der private.der,public.der --output response_signed_by_idp_2.xml --id-attr:ID Response response_signed_template.xml
```

Validate with:

```bash
xmlsec1 --verify --trusted-der public.der --id-attr:ID Response response_signed_by_idp_2.xml
```

Both `response_signed_by_idp_2.xml` and `authn_request_sign_template.xml` are used in unit tests, where `authn_request_sign_template.xml` is signed in the test.

To generate `response_signed_by_idp_ecdsa.xml`:

```bash
xmlsec1 --sign --privkey-der ec_private.der,ec_cert.der --output response_signed_by_idp_ecdsa.xml --id-attr:ID Response response_signed__ecdsa-template.xml
```

How the EC key and certificate were generated (the intermediate `ec_csr.pem` and `ec_cert.pem` files are not checked in):

```bash
# Step 1: Generate ECDSA Private Key
openssl ecparam -genkey -name prime256v1 -out ec_private.pem

# Step 2: Create a Certificate Signing Request (CSR)
openssl req -new -key ec_private.pem -out ec_csr.pem

# Step 3: Self-Sign the CSR to Create an X.509 Certificate
openssl x509 -req -in ec_csr.pem -signkey ec_private.pem -out ec_cert.pem -days 365000

# Step 4: Convert the Private Key and Certificate to DER Format
openssl pkcs8 -topk8 -inform PEM -outform DER -in ec_private.pem -out ec_private.der -nocrypt
openssl x509 -in ec_cert.pem -outform DER -out ec_cert.der

# Step 5: Use the Private Key and Certificate with xmlsec1
xmlsec1 --sign --privkey-der ec_private.der,ec_cert.der --output response_signed_by_idp_ecdsa.xml --id-attr:ID Response response_signed__ecdsa-template.xml
```

# Multi-signature responses (`multi_saml_response.sh`)

`multi_saml_response.sh` generates `cert.pem` from `private.der` (the checked-in `cert.pem` is valid for 1 year, `2026-04-02` to `2027-04-02`; re-running the script passes `-days 3650` for a 10-year self-signed cert), then signs `multi_saml_response_template.xml` in two passes using `xmlsec1` (writing the intermediate PEM key and first-pass XML to a temporary directory that is removed on exit):

1. Signs the nested `Assertion` (temporary intermediate XML).
2. Signs the enclosing `Response` (`multi_saml_response_signed_2.xml`).

Run it from any directory with `bash test_vectors/multi_saml_response.sh`.

# Security / attack fixtures

These fixtures exercise signature verification defenses (`samael_crypto::verify_and_extract_signed` and `ServiceProvider::parse_xml_response_at`) in `crates/samael-crypto/src/xmldsig/tests.rs` and `src/service_provider/tests.rs`:

- `ancestor_attack_signed.xml`: wraps a signed `Response`/`Assertion` inside a malicious outer `Response` `<Issuer>` to verify unsigned ancestor wrapping is rejected.
- `object_attack_response_template.xml` / `object_attack_response.xml`: places an unsigned `<saml:Assertion>` inside `<ds:Object>` under `<ds:Signature>` to verify `<ds:Object>`-wrapping attacks are rejected.
- `xpath_transform_template.xml` / `xpath_transform.xml`: uses an XPath transform excluding a `malicious_assertion` element to verify disallowed XPath transforms are rejected.
- `xpointer_attack_template.xml` / `xpointer_attack_signed.xml`: uses an XPointer `<ds:Reference URI="#element(/1/3)">` instead of a bare-name ID reference to verify XPointer references are rejected.
