#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VECTORS_DIR="${REPO_ROOT}/test_vectors"

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT

openssl req -new -x509 -key "${VECTORS_DIR}/private.der" -inform DER -out "${VECTORS_DIR}/cert.pem" -days 3650 -subj "/CN=Test"
openssl pkey -in "${VECTORS_DIR}/private.der" -inform DER -out "${tmp}/private.pem"
xmlsec1 --sign --privkey-pem:signing "${tmp}/private.pem,${VECTORS_DIR}/cert.pem" \
  --id-attr:ID urn:oasis:names:tc:SAML:2.0:assertion:Assertion \
  --id-attr:ID urn:oasis:names:tc:SAML:2.0:protocol:Response \
  --node-xpath "//*[local-name()='Assertion' and namespace-uri()='urn:oasis:names:tc:SAML:2.0:assertion']/*[local-name()='Signature' and namespace-uri()='http://www.w3.org/2000/09/xmldsig#']" \
  --output "${tmp}/multi_saml_response_signed.xml" \
  --verbose "${VECTORS_DIR}/multi_saml_response_template.xml"
xmlsec1 --sign --privkey-pem:signing "${tmp}/private.pem,${VECTORS_DIR}/cert.pem" \
  --id-attr:ID urn:oasis:names:tc:SAML:2.0:assertion:Assertion \
  --id-attr:ID urn:oasis:names:tc:SAML:2.0:protocol:Response \
  --node-xpath "/*[local-name()='Response' and namespace-uri()='urn:oasis:names:tc:SAML:2.0:protocol']/*[local-name()='Signature' and namespace-uri()='http://www.w3.org/2000/09/xmldsig#']" \
  --output "${VECTORS_DIR}/multi_saml_response_signed_2.xml" \
  --verbose "${tmp}/multi_saml_response_signed.xml"
