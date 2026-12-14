//! OIDs of draft-ietf-rats-pkix-key-attestation-08.
//!
//! Each identifier is the draft's ASN.1 name, upper-cased with `-` as `_`: the draft's
//! `id-evidence-claim-key-identifier` is [`ID_EVIDENCE_CLAIM_KEY_IDENTIFIER`]. The doc comment on
//! each gives that ASN.1 name and its arc, so the two can be compared by eye.

use rasn::prelude::{ObjectIdentifier, Oid};
use std::sync::LazyLock;

use crate::formats::pkixattest::PkixAttestError;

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
/// `id-evidence-claim-transaction-ak-spki` ::= `{ id-evidence-claim-transaction 2 }`
pub static ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_EVIDENCE_CLAIM_TRANSACTION, &[2u32]].concat())
        .unwrap()
        .to_owned()
});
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

/// A key capability, from Table 3 of draft-08: something a key can be used for, reported as an OID in
/// the `key_purpose` claim. The names and the PKCS#11 attributes they are based on come from the draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyCapability {
    /// The draft's name for the capability, such as `sign` or `verify-recover`.
    pub name: &'static str,
    pub oid: ObjectIdentifier,
}

/// The prefix of the draft's ASN.1 names for the capabilities, as in `id-evidence-key-capability-sign`.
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

/// Parses one value of the `key_purpose` claim: a capability name (see [`key_capability_by_name`])
/// or, for a capability the draft does not define, a dotted OID.
pub(crate) fn parse_key_purpose(value: &str) -> Result<ObjectIdentifier, PkixAttestError> {
    match key_capability_by_name(value) {
        Some(capability) => Ok(capability.oid.clone()),
        None => parse_oid(value),
    }
}

pub(crate) fn parse_oid(value: &str) -> Result<ObjectIdentifier, PkixAttestError> {
    let arcs = value
        .split('.')
        .map(|arc| arc.parse::<u32>().map_err(|_| PkixAttestError::invalid_claim_value()))
        .collect::<Result<Vec<_>, _>>()?;
    if !valid_oid_arcs(&arcs) {
        return Err(PkixAttestError::invalid_claim_value());
    }
    Oid::new(&arcs)
        .map(|oid| oid.to_owned())
        .ok_or(PkixAttestError::invalid_claim_value())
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
    }

    #[test]
    fn names_are_looked_up_from_oids_and_custom_oids_have_none() {
        assert_eq!(key_capability_name(&ID_EVIDENCE_KEY_CAPABILITY_VERIFY_RECOVER), Some("verify-recover"));
        assert_eq!(key_capability_name(&parse_oid("1.2.3.4").unwrap()), None);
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
