# Potential Features

(Maybe move this list into a github wiki?)

## Config file for adding custom claim types

IE parsers will consult the config file for OID mappings, etc.

## Attester can use PKCS#11 signing keys
The AI suggested these things:

- Support for multiple PKCS#11 tokens
- Automatic token discovery and configuration
- Integration with hardware security modules (HSMs)
- Key rotation and management
- Support for different key types (RSA, ECDSA, etc.)

## Attester can use TPM signing keys

Ditto PKCS#11

## Attester can do key lifecycle management of the AK

Basically, the value-add here would be to completely hide the cryptography from a developer who is tasked with adding Attestation to their Widget, but only knows enough to be dangerous.

- Keygen in place and CSR
- Import a key and push it to a PKCS#11 or TPM device
- Initial enrollment and key update (support CMP and EST?)

Not all attesters would want this, so this should be in a separate `keymanagement` module.


## Custom Builds

Contact us for custom builds. For example, requests like the following could be contracted from the maintainers:

- Swap a dependency for an equivalent one. For example, a build of libattest on top of a proprietary or FIPS-certified crypto module. Or a build that uses crypto::formats::der instead of rasn for the ASN.1 layer, which could be advantageous if you are embedding libattest into a Rust application that already uses crypto::formats::der and you don't want to carry both libraries.
- If the release binary is still too large, even after optimizing all exposed cargo modules and features, the maintainers could produce custom builds of the dependencies that remove all but the necessary features -- I wonder if the cargo system is flexible enough that we just do that by default?