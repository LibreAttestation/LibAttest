//! The list of OIDs from draft-ietf-rats-pkix-key-attestation-09, and
//! CMS (RFC 5652).
//!
//! Each evidence identifier is the draft's ASN.1 name, upper-cased with `-` as `_`: e.g. the
//! draft's `id-evidence-claim-key-identifier` is [`ID_EVIDENCE_CLAIM_KEY_IDENTIFIER`]. The doc
//! comment on each gives that ASN.1 name and its arc, so the two can be compared by eye. The CMS
//! OIDs follow the evidence ones; each names the RFC and ASN.1 module that defines it.

use rasn::prelude::{ObjectIdentifier, Oid};
use std::sync::LazyLock;

use crate::formats::pkixevidence::errors::{EvidenceValidationError, PkixEvidenceError};

/// Provisional, non-interoperable placeholder for draft-08's unassigned `id-kp-attestationKey`
/// (`TBDMOD2` in sections 7-8). This private-enterprise arc is not an IANA assignment.
pub const ATTESTATION_KEY_EKU_OID: &str = "1.3.6.1.4.1.32473.100.9999";

/// Local placeholder arc used until IANA assigns the draft's `id-evidence` root.
/// Replace this arc when the draft's TBDMOD3 value is assigned; it is not standardized.
pub const PROVISIONAL_ID_EVIDENCE_ARC: u32 = 99999;

/// `id-evidence` (the root of the evidence arcs)
pub static ID_EVIDENCE: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[1u32, 3u32, 6u32, 1u32, 5u32, 5u32, PROVISIONAL_ID_EVIDENCE_ARC])
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim` ::= `{ id-evidence 1 }`
pub static ID_EVIDENCE_CLAIM: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| Oid::new(&[&***ID_EVIDENCE, &[1u32]].concat()).unwrap().to_owned());
/// `id-evidence-claim-key` ::= `{ id-evidence-claim 2 }`
pub static ID_EVIDENCE_CLAIM_KEY: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM, &[2u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-key-expiry` ::= `{ id-evidence-claim-key 6 }`
pub static ID_EVIDENCE_CLAIM_KEY_EXPIRY: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_KEY, &[6u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-key-extractable` ::= `{ id-evidence-claim-key 2 }`
pub static ID_EVIDENCE_CLAIM_KEY_EXTRACTABLE: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_KEY, &[2u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-key-identifier` ::= `{ id-evidence-claim-key 0 }`
pub static ID_EVIDENCE_CLAIM_KEY_IDENTIFIER: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_KEY, &[0u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-key-local` ::= `{ id-evidence-claim-key 5 }`
pub static ID_EVIDENCE_CLAIM_KEY_LOCAL: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_KEY, &[5u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-key-never-extractable` ::= `{ id-evidence-claim-key 4 }`
pub static ID_EVIDENCE_CLAIM_KEY_NEVER_EXTRACTABLE: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_KEY, &[4u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-key-purpose` ::= `{ id-evidence-claim-key 7 }`
pub static ID_EVIDENCE_CLAIM_KEY_PURPOSE: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_KEY, &[7u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-key-sensitive` ::= `{ id-evidence-claim-key 3 }`
pub static ID_EVIDENCE_CLAIM_KEY_SENSITIVE: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_KEY, &[3u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-key-spki` ::= `{ id-evidence-claim-key 1 }`
pub static ID_EVIDENCE_CLAIM_KEY_SPKI: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_KEY, &[1u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-key-device-bound` ::= `{ id-evidence-claim-key 8 }`
pub static ID_EVIDENCE_CLAIM_KEY_DEVICE_BOUND: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_KEY, &[8u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform` ::= `{ id-evidence-claim 1 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM, &[1u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-bootcount` ::= `{ id-evidence-claim-platform 9 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_BOOTCOUNT: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[9u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-dbgstat` ::= `{ id-evidence-claim-platform 7 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_DBGSTAT: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[7u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-fipsboot` ::= `{ id-evidence-claim-platform 10 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_FIPSBOOT: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[10u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-fipslevel` ::= `{ id-evidence-claim-platform 12 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_FIPSLEVEL: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[12u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-fipsmodule` ::= `{ id-evidence-claim-platform 13 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_FIPSMODULE: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[13u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-fipsver` ::= `{ id-evidence-claim-platform 11 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_FIPSVER: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[11u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-hwmodel` ::= `{ id-evidence-claim-platform 2 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_HWMODEL: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[2u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-hwserial` ::= `{ id-evidence-claim-platform 4 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_HWSERIAL: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[4u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-hwversion` ::= `{ id-evidence-claim-platform 3 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_HWVERSION: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[3u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-oemid` ::= `{ id-evidence-claim-platform 1 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_OEMID: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[1u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-swname` ::= `{ id-evidence-claim-platform 5 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_SWNAME: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[5u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-swversion` ::= `{ id-evidence-claim-platform 6 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_SWVERSION: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[6u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-uptime` ::= `{ id-evidence-claim-platform 8 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_UPTIME: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[8u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-vendor` ::= `{ id-evidence-claim-platform 0 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_VENDOR: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[0u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-ccmoduleid` ::= `{ id-evidence-claim-platform 14 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_CCMODULEID: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[14u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-ccboot` ::= `{ id-evidence-claim-platform 15 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_CCBOOT: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[15u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-ccscheme` ::= `{ id-evidence-claim-platform 16 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_CCSCHEME: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[16u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-ccrequirement` ::= `{ id-evidence-claim-platform 17 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_CCREQUIREMENT: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[17u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-platform-cceallevel` ::= `{ id-evidence-claim-platform 18 }`
pub static ID_EVIDENCE_CLAIM_PLATFORM_CCEALLEVEL: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_PLATFORM, &[18u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-transaction` ::= `{ id-evidence-claim 0 }`
pub static ID_EVIDENCE_CLAIM_TRANSACTION: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM, &[0u32]].concat())
        .unwrap()
        .to_owned()
});
// `{ id-evidence-claim-transaction 2 }` was used by the `ak-spki` claim in earlier drafts and is
// reserved: it must not be reassigned (as in the draft's ASN.1 module).
/// `id-evidence-claim-transaction-nonce` ::= `{ id-evidence-claim-transaction 0 }`
pub static ID_EVIDENCE_CLAIM_TRANSACTION_NONCE: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_TRANSACTION, &[0u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-claim-transaction-timestamp` ::= `{ id-evidence-claim-transaction 1 }`
pub static ID_EVIDENCE_CLAIM_TRANSACTION_TIMESTAMP: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_TRANSACTION, &[1u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-element-key` ::= `{ id-evidence-element 2 }`
pub static ID_EVIDENCE_ELEMENT_KEY: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_ELEMENT, &[2u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-element-platform` ::= `{ id-evidence-element 1 }`
pub static ID_EVIDENCE_ELEMENT_PLATFORM: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_ELEMENT, &[1u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-element-transaction` ::= `{ id-evidence-element 0 }`
pub static ID_EVIDENCE_ELEMENT_TRANSACTION: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_ELEMENT, &[0u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-element` ::= `{ id-evidence 0 }`
pub static ID_EVIDENCE_ELEMENT: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| Oid::new(&[&***ID_EVIDENCE, &[0u32]].concat()).unwrap().to_owned());
/// `id-evidence-key-capability` ::= `{ id-evidence 2 }`
pub static ID_EVIDENCE_KEY_CAPABILITY: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| Oid::new(&[&***ID_EVIDENCE, &[2u32]].concat()).unwrap().to_owned());
/// `id-evidence-key-capability-decrypt` ::= `{ id-evidence-key-capability 1 }`
pub static ID_EVIDENCE_KEY_CAPABILITY_DECRYPT: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_KEY_CAPABILITY, &[1u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-key-capability-derive` ::= `{ id-evidence-key-capability 8 }`
pub static ID_EVIDENCE_KEY_CAPABILITY_DERIVE: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_KEY_CAPABILITY, &[8u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-key-capability-encrypt` ::= `{ id-evidence-key-capability 0 }`
pub static ID_EVIDENCE_KEY_CAPABILITY_ENCRYPT: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_KEY_CAPABILITY, &[0u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-key-capability-sign` ::= `{ id-evidence-key-capability 4 }`
pub static ID_EVIDENCE_KEY_CAPABILITY_SIGN: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_KEY_CAPABILITY, &[4u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-key-capability-sign-recover` ::= `{ id-evidence-key-capability 5 }`
pub static ID_EVIDENCE_KEY_CAPABILITY_SIGN_RECOVER: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_KEY_CAPABILITY, &[5u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-key-capability-unwrap` ::= `{ id-evidence-key-capability 3 }`
pub static ID_EVIDENCE_KEY_CAPABILITY_UNWRAP: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_KEY_CAPABILITY, &[3u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-key-capability-verify` ::= `{ id-evidence-key-capability 6 }`
pub static ID_EVIDENCE_KEY_CAPABILITY_VERIFY: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_KEY_CAPABILITY, &[6u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-key-capability-verify-recover` ::= `{ id-evidence-key-capability 7 }`
pub static ID_EVIDENCE_KEY_CAPABILITY_VERIFY_RECOVER: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_KEY_CAPABILITY, &[7u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-key-capability-wrap` ::= `{ id-evidence-key-capability 2 }`
pub static ID_EVIDENCE_KEY_CAPABILITY_WRAP: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_KEY_CAPABILITY, &[2u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-key-capability-decapsulate` ::= `{ id-evidence-key-capability 9 }`
pub static ID_EVIDENCE_KEY_CAPABILITY_DECAPSULATE: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_KEY_CAPABILITY, &[9u32]].concat())
        .unwrap()
        .to_owned()
});
/// `id-evidence-key-capability-encapsulate` ::= `{ id-evidence-key-capability 10 }`
pub static ID_EVIDENCE_KEY_CAPABILITY_ENCAPSULATE: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_KEY_CAPABILITY, &[10u32]].concat())
        .unwrap()
        .to_owned()
});

// ---- CMS -------------------------------------------------------------------------------------
//
// Object identifiers of the CMS structures that the draft profiles. Each comment names the RFC and
// the ASN.1 module that defines the value. The pkcs-7 arc is { iso(1) member-body(2) us(840)
// rsadsi(113549) pkcs(1) pkcs-7(7) } and the pkcs-9 arc is the same with pkcs-9(9).

/// `id-ct-pkixEvidence`, the content type of the encapsulated Evidence: a **provisional
/// placeholder**.
///
/// The draft's ASN.1 module (`PKIX-Evidence-2025`) defines it as
/// `{ iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs-9(9) smime(16) ct(1) TBD }`, in the
/// IANA registry "SMI Security for S/MIME CMS Content Type" (1.2.840.113549.1.9.16.1). Until IANA
/// assigns the last arc, the draft's IANA section allows prototypes to use
/// `1.3.6.1.4.1.32473.100.9998`, which is on the documentation arc reserved by RFC 5612, next to
/// [`ATTESTATION_KEY_EKU_OID`]. That value is not an IANA assignment and is not suitable for
/// production interoperability; replace it when the final value is assigned.
pub static ID_CT_PKIX_EVIDENCE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| Oid::new(&[1u32, 3, 6, 1, 4, 1, 32473, 100, 9998]).unwrap().to_owned());

/// `id-data` ::= `{ iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs7(7) 1 }`,
/// 1.2.840.113549.1.7.1. RFC 5652 section 4 (ASN.1 module `CryptographicMessageSyntax2004`, RFC
/// 5652 section 12). The draft uses `id-ct-pkixEvidence`, not `id-data`, as the encapsulated
/// content type.
pub static ID_DATA: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| Oid::new(&[1u32, 2, 840, 113549, 1, 7, 1]).unwrap().to_owned());

/// `id-signedData` ::= `{ iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs7(7) 2 }`,
/// 1.2.840.113549.1.7.2. RFC 5652 section 5.1 (ASN.1 module `CryptographicMessageSyntax2004`, RFC
/// 5652 section 12). The only `ContentInfo` content type that the profile allows.
pub static ID_SIGNED_DATA: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| Oid::new(&[1u32, 2, 840, 113549, 1, 7, 2]).unwrap().to_owned());

/// `id-contentType` ::= `{ iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs9(9) 3 }`,
/// 1.2.840.113549.1.9.3. The `content-type` signed attribute, RFC 5652 section 11.1
/// (ASN.1 module `CryptographicMessageSyntax2004`, RFC 5652 section 12).
pub static ID_CONTENT_TYPE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| Oid::new(&[1u32, 2, 840, 113549, 1, 9, 3]).unwrap().to_owned());

/// `id-messageDigest` ::= `{ iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs9(9) 4 }`,
/// 1.2.840.113549.1.9.4. The `message-digest` signed attribute, RFC 5652 section 11.2
/// (ASN.1 module `CryptographicMessageSyntax2004`, RFC 5652 section 12).
pub static ID_MESSAGE_DIGEST: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| Oid::new(&[1u32, 2, 840, 113549, 1, 9, 4]).unwrap().to_owned());

/// `id-signingTime` ::= `{ iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs9(9) 5 }`,
/// 1.2.840.113549.1.9.5. The `signing-time` attribute, RFC 5652 section 11.3
/// (ASN.1 module `CryptographicMessageSyntax2004`, RFC 5652 section 12). The profile forbids it.
pub static ID_SIGNING_TIME: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| Oid::new(&[1u32, 2, 840, 113549, 1, 9, 5]).unwrap().to_owned());

/// `id-countersignature` ::= `{ iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1) pkcs9(9) 6 }`,
/// 1.2.840.113549.1.9.6. The `countersignature` unsigned attribute, RFC 5652 section 11.4
/// (ASN.1 module `CryptographicMessageSyntax2004`, RFC 5652 section 12).
pub static ID_COUNTERSIGNATURE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| Oid::new(&[1u32, 2, 840, 113549, 1, 9, 6]).unwrap().to_owned());

/// `id-aa-signingCertificateV2` ::= `{ iso(1) member-body(2) us(840) rsadsi(113549) pkcs(1)
/// pkcs9(9) smime(16) id-aa(2) 47 }`, 1.2.840.113549.1.9.16.2.47. The `signing-certificate-v2`
/// signed attribute, RFC 5035 section 3 (ASN.1 module `ExtendedSecurityServices-2006`, RFC 5035
/// Appendix A).
pub static ID_AA_SIGNING_CERTIFICATE_V2: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| Oid::new(&[1u32, 2, 840, 113549, 1, 9, 16, 2, 47]).unwrap().to_owned());

/// `id-sha224` ::= `{ joint-iso-itu-t(2) country(16) us(840) organization(1) gov(101) csor(3)
/// nistAlgorithm(4) hashAlgs(2) 4 }`, 2.16.840.1.101.3.4.2.4. RFC 5754 section 2, where it is
/// written in ASN.1 value notation outside any module.
pub static ID_SHA224: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| Oid::new(&[2u32, 16, 840, 1, 101, 3, 4, 2, 4]).unwrap().to_owned());

/// `id-sha256` ::= `{ joint-iso-itu-t(2) country(16) us(840) organization(1) gov(101) csor(3)
/// nistAlgorithm(4) hashAlgs(2) 1 }`, 2.16.840.1.101.3.4.2.1. RFC 5754 section 2, where it is
/// written in ASN.1 value notation outside any module.
pub static ID_SHA256: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| Oid::new(&[2u32, 16, 840, 1, 101, 3, 4, 2, 1]).unwrap().to_owned());

/// `id-sha384` ::= `{ joint-iso-itu-t(2) country(16) us(840) organization(1) gov(101) csor(3)
/// nistAlgorithm(4) hashAlgs(2) 2 }`, 2.16.840.1.101.3.4.2.2. RFC 5754 section 2, where it is
/// written in ASN.1 value notation outside any module.
pub static ID_SHA384: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| Oid::new(&[2u32, 16, 840, 1, 101, 3, 4, 2, 2]).unwrap().to_owned());

/// `id-sha512` ::= `{ joint-iso-itu-t(2) country(16) us(840) organization(1) gov(101) csor(3)
/// nistAlgorithm(4) hashAlgs(2) 3 }`, 2.16.840.1.101.3.4.2.3. RFC 5754 section 2, where it is
/// written in ASN.1 value notation outside any module.
pub static ID_SHA512: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| Oid::new(&[2u32, 16, 840, 1, 101, 3, 4, 2, 3]).unwrap().to_owned());

/// A key capability, from Table 3 of draft-08: something a key can be used for, reported as an OID
/// in the `key_purpose` claim. The names and the PKCS#11 attributes they are based on come from the
/// draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyCapability {
    /// The draft's name for the capability, such as `sign` or `verify-recover`.
    pub name: &'static str,
    pub oid: ObjectIdentifier,
}

/// The prefix of the draft's ASN.1 names for the capabilities, as in
/// `id-evidence-key-capability-sign`.
const KEY_CAPABILITY_ASN1_PREFIX: &str = "id-evidence-key-capability-";

static KEY_CAPABILITIES: LazyLock<Vec<KeyCapability>> = LazyLock::new(|| {
    let capability = |name, oid: &LazyLock<ObjectIdentifier>| KeyCapability { name, oid: (**oid).clone() };
    vec![
        capability("encrypt", &ID_EVIDENCE_KEY_CAPABILITY_ENCRYPT),                // CKA_ENCRYPT
        capability("decrypt", &ID_EVIDENCE_KEY_CAPABILITY_DECRYPT),                // CKA_DECRYPT
        capability("wrap", &ID_EVIDENCE_KEY_CAPABILITY_WRAP),                      // CKA_WRAP
        capability("unwrap", &ID_EVIDENCE_KEY_CAPABILITY_UNWRAP),                  // CKA_UNWRAP
        capability("sign", &ID_EVIDENCE_KEY_CAPABILITY_SIGN),                      // CKA_SIGN
        capability("sign-recover", &ID_EVIDENCE_KEY_CAPABILITY_SIGN_RECOVER),      // CKA_SIGN_RECOVER
        capability("verify", &ID_EVIDENCE_KEY_CAPABILITY_VERIFY),                  // CKA_VERIFY
        capability("verify-recover", &ID_EVIDENCE_KEY_CAPABILITY_VERIFY_RECOVER),  // CKA_VERIFY_RECOVER
        capability("derive", &ID_EVIDENCE_KEY_CAPABILITY_DERIVE),                  // CKA_DERIVE
        capability("decapsulate", &ID_EVIDENCE_KEY_CAPABILITY_DECAPSULATE),        // CKA_DECAPSULATE
        capability("encapsulate", &ID_EVIDENCE_KEY_CAPABILITY_ENCAPSULATE),        // CKA_ENCAPSULATE
    ]
});

/// Every key capability that the draft defines.
pub fn key_capabilities() -> &'static [KeyCapability] {
    &KEY_CAPABILITIES
}

/// The capability with the given name: the draft's short name (`sign`, matched without regard to
/// case) or its ASN.1 name (`id-evidence-key-capability-sign`).
pub fn key_capability_by_name(name: &str) -> Option<&'static KeyCapability> {
    let short = name.strip_prefix(KEY_CAPABILITY_ASN1_PREFIX).unwrap_or(name);
    key_capabilities().iter().find(|capability| capability.name.eq_ignore_ascii_case(short))
}

/// The draft's short name for a capability OID, or `None` for an OID that is not one of the draft's
/// (the draft lets third parties define more).
pub fn key_capability_name(oid: &ObjectIdentifier) -> Option<&'static str> {
    key_capabilities().iter().find(|capability| capability.oid == *oid).map(|capability| capability.name)
}

/// The name of a CMS attribute that this module knows, for display: those of the profile
/// (`content-type`, `message-digest`, `signing-certificate-v2`) and the ones that a lenient decoder
/// may meet (`signing-time`, `countersignature`). `None` for any other.
pub(crate) fn attribute_name(oid: &ObjectIdentifier) -> Option<&'static str> {
    [
        (&*ID_CONTENT_TYPE, "content-type"),
        (&*ID_MESSAGE_DIGEST, "message-digest"),
        (&*ID_AA_SIGNING_CERTIFICATE_V2, "signing-certificate-v2"),
        (&*ID_SIGNING_TIME, "signing-time"),
        (&*ID_COUNTERSIGNATURE, "countersignature"),
    ]
    .into_iter()
    .find(|(known, _)| *known == oid)
    .map(|(_, name)| name)
}

/// The name of a digest algorithm that this module knows, for display.
fn digest_algorithm_name(oid: &ObjectIdentifier) -> Option<&'static str> {
    [(&*ID_SHA224, "SHA-224"), (&*ID_SHA256, "SHA-256"), (&*ID_SHA384, "SHA-384"), (&*ID_SHA512, "SHA-512")]
        .into_iter()
        .find(|(known, _)| *known == oid)
        .map(|(_, name)| name)
}

/// An OID for display in JSON: `name (1.2.3)` if this library knows the name of the attribute,
/// digest algorithm or signature algorithm, otherwise the dotted OID alone. The dotted OID is
/// always there, and is the identity; the name is for the reader.
pub(crate) fn describe_oid(oid: &ObjectIdentifier) -> String {
    let dotted = oid.to_string();
    let name = attribute_name(oid)
        .or_else(|| digest_algorithm_name(oid))
        .or_else(|| crate::crypto::signature_algorithm_name(&dotted));
    match name {
        Some(name) => format!("{name} ({dotted})"),
        None => dotted,
    }
}

/// Parses one value of the `key_purpose` claim: a capability name (see [`key_capability_by_name`])
/// or, for a capability the draft does not define, a dotted OID.
pub(crate) fn parse_key_purpose(value: &str) -> Result<ObjectIdentifier, PkixEvidenceError> {
    match key_capability_by_name(value) {
        Some(capability) => Ok(capability.oid.clone()),
        None => parse_oid(value),
    }
}

pub(crate) fn parse_oid(value: &str) -> Result<ObjectIdentifier, PkixEvidenceError> {
    let arcs = value
        .split('.')
        .map(|arc| arc.parse::<u32>().map_err(|_| PkixEvidenceError::from(EvidenceValidationError::InvalidClaimValue)))
        .collect::<Result<Vec<_>, _>>()?;
    if !valid_oid_arcs(&arcs) {
        return Err(PkixEvidenceError::from(EvidenceValidationError::InvalidClaimValue));
    }
    Oid::new(&arcs)
        .map(|oid| oid.to_owned())
        .ok_or(PkixEvidenceError::from(EvidenceValidationError::InvalidClaimValue))
}

pub(crate) fn valid_oid_arcs(arcs: &[u32]) -> bool {
    arcs.len() >= 2 && arcs[0] <= 2 && (arcs[0] == 2 || arcs[1] < 40)
}

#[cfg(test)]
mod key_capability_tests {
    use super::*;

    #[test]
    fn the_table_matches_the_draft() {
        // Table 3 of draft-08: name, and the arc under id-evidence-key-capability.
        let expected = [
            ("encrypt", 0), ("decrypt", 1), ("wrap", 2), ("unwrap", 3), ("sign", 4), ("sign-recover", 5),
            ("verify", 6), ("verify-recover", 7), ("derive", 8), ("decapsulate", 9), ("encapsulate", 10),
        ];
        assert_eq!(key_capabilities().len(), expected.len());
        for (name, arc) in expected {
            let capability = key_capability_by_name(name).unwrap_or_else(|| panic!("{name} is missing"));
            assert_eq!(capability.oid.to_string(), format!("1.3.6.1.5.5.{PROVISIONAL_ID_EVIDENCE_ARC}.2.{arc}"), "{name}");
        }
    }

    #[test]
    fn capabilities_are_found_by_short_name_or_asn1_name_without_regard_to_case() {
        let sign = key_capability_by_name("sign").unwrap();
        assert_eq!(key_capability_by_name("SIGN"), Some(sign));
        assert_eq!(key_capability_by_name("id-evidence-key-capability-sign"), Some(sign));
        assert_ne!(key_capability_by_name("sign-recover"), Some(sign));
        assert_eq!(key_capability_by_name("CKA_SIGN"), None);
        assert_eq!(key_capability_by_name("1.2.3"), None);
        assert_eq!(key_capability_by_name(""), None);
        // And back from the OID; a custom capability has no name.
        assert_eq!(key_capability_name(&ID_EVIDENCE_KEY_CAPABILITY_VERIFY_RECOVER), Some("verify-recover"));
        assert_eq!(key_capability_name(&parse_oid("1.2.3.4").unwrap()), None);
    }

    #[test]
    fn attributes_are_named_when_known() {
        assert_eq!(attribute_name(&ID_MESSAGE_DIGEST), Some("message-digest"));
        assert_eq!(attribute_name(&ID_AA_SIGNING_CERTIFICATE_V2), Some("signing-certificate-v2"));
        assert_eq!(attribute_name(&parse_oid("1.3.6.1.4.1.32473.7").unwrap()), None);
    }

    #[test]
    fn oids_are_described_by_name_when_known() {
        assert_eq!(describe_oid(&ID_MESSAGE_DIGEST), "message-digest (1.2.840.113549.1.9.4)");
        assert_eq!(describe_oid(&ID_SHA384), "SHA-384 (2.16.840.1.101.3.4.2.2)");
        assert_eq!(describe_oid(&parse_oid("2.16.840.1.101.3.4.3.17").unwrap()), "ML-DSA-44 (2.16.840.1.101.3.4.3.17)");
        assert_eq!(describe_oid(&parse_oid("1.3.6.1.4.1.32473.7").unwrap()), "1.3.6.1.4.1.32473.7");
    }

    #[test]
    fn key_purposes_parse_from_names_and_from_dotted_oids() {
        assert_eq!(parse_key_purpose("sign").unwrap(), *ID_EVIDENCE_KEY_CAPABILITY_SIGN);
        let sign_dotted = ID_EVIDENCE_KEY_CAPABILITY_SIGN.to_string();
        assert_eq!(parse_key_purpose(&sign_dotted).unwrap(), *ID_EVIDENCE_KEY_CAPABILITY_SIGN);
        // A capability the draft does not define, as the draft allows.
        assert_eq!(parse_key_purpose("1.2.3.4").unwrap(), parse_oid("1.2.3.4").unwrap());
        assert!(parse_key_purpose("not-a-capability").is_err());
        assert!(parse_key_purpose("").is_err());
    }
}

#[cfg(test)]
mod cms_oid_tests {
    use super::*;

    /// The CMS OIDs, as dotted strings from their RFCs (and checked against OpenSSL's objects.txt).
    ///
    /// This is a second transcription of the values in the doc comments above, and the only check
    /// on them until the Evidence is parsed by an independent CMS implementation (§6.2 of the
    /// plan). Delete it then.
    // TODO: (§6.2) delete this module when the `cms`-crate interop check exists.
    #[test]
    fn cms_oids_are_the_rfc_values() {
        for (oid, expected) in [
            (&*ID_DATA, "1.2.840.113549.1.7.1"),
            (&*ID_SIGNED_DATA, "1.2.840.113549.1.7.2"),
            (&*ID_CONTENT_TYPE, "1.2.840.113549.1.9.3"),
            (&*ID_MESSAGE_DIGEST, "1.2.840.113549.1.9.4"),
            (&*ID_SIGNING_TIME, "1.2.840.113549.1.9.5"),
            (&*ID_COUNTERSIGNATURE, "1.2.840.113549.1.9.6"),
            (&*ID_AA_SIGNING_CERTIFICATE_V2, "1.2.840.113549.1.9.16.2.47"),
            (&*ID_SHA224, "2.16.840.1.101.3.4.2.4"),
            (&*ID_SHA256, "2.16.840.1.101.3.4.2.1"),
            (&*ID_SHA384, "2.16.840.1.101.3.4.2.2"),
            (&*ID_SHA512, "2.16.840.1.101.3.4.2.3"),
        ] {
            assert_eq!(oid.to_string(), expected);
        }
    }
}
