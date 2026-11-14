use crate::formats::pkixattest::{ClaimConfig, ClaimValueType, ElementConfig, oids};
use rasn::prelude::ObjectIdentifier;
use std::sync::LazyLock;

#[derive(Clone, Copy)]
pub(super) struct ClaimNameMetadata {
    pub(super) name: &'static str,
    pub(super) alt_names: &'static [&'static str],
}

const fn names_are_equal(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

pub const fn has_duplicate_names(names: &[&str]) -> bool {
    let mut left = 0;
    while left < names.len() {
        let mut right = left + 1;
        while right < names.len() {
            if names_are_equal(names[left], names[right]) {
                return true;
            }
            right += 1;
        }
        left += 1;
    }
    false
}

macro_rules! define_claim_name_metadata {
    ($(
        $claim:ident => $metadata:ident {
            $name:literal,
            [$($alt_name:expr),* $(,)?]
        }
    ),+ $(,)?) => {
        $(
            const $metadata: ClaimNameMetadata = ClaimNameMetadata {
                name: $name,
                alt_names: &[$($alt_name),*],
            };
        )+

        pub(super) const KNOWN_CLAIM_METADATA: &[ClaimNameMetadata] = &[$($metadata),+];
        const KNOWN_CLAIM_NAMES: &[&str] = &[$($name $(, $alt_name)*),+];
        const _: () = assert!(
            !has_duplicate_names(KNOWN_CLAIM_NAMES),
            "duplicate built-in PKIX claim name or alternate name"
        );

        pub static KNOWN_CLAIMS: LazyLock<Vec<&ClaimConfig>> = LazyLock::new(|| {
            vec![$(&*$claim),+]
        });
    };
}

define_claim_name_metadata! {
    CLAIM_KEY_IDENTIFIER => CLAIM_KEY_IDENTIFIER_NAMES { "key_identifier", [] },
    CLAIM_KEY_EXPIRY => CLAIM_KEY_EXPIRY_NAMES { "key_expiry", [] },
    CLAIM_KEY_EXTRACTABLE => CLAIM_KEY_EXTRACTABLE_NAMES { "key_extractable", [] },
    CLAIM_KEY_LOCAL => CLAIM_KEY_LOCAL_NAMES { "key_local", [] },
    CLAIM_KEY_NEVER_EXTRACTABLE => CLAIM_KEY_NEVER_EXTRACTABLE_NAMES { "key_never_extractable", [] },
    CLAIM_KEY_DEVICE_BOUND => CLAIM_KEY_DEVICE_BOUND_NAMES { "key_device_bound", [] },
    CLAIM_KEY_PURPOSE => CLAIM_KEY_PURPOSE_NAMES { "key_purpose", [] },
    CLAIM_KEY_SENSITIVE => CLAIM_KEY_SENSITIVE_NAMES { "key_sensitive", [] },
    CLAIM_KEY_SPKI => CLAIM_KEY_SPKI_NAMES { "key_spki", [] },
    CLAIM_PLATFORM_VENDOR => CLAIM_PLATFORM_VENDOR_NAMES { "vendor", [] },
    CLAIM_PLATFORM_OEMID => CLAIM_PLATFORM_OEMID_NAMES { "oemid", [] },
    CLAIM_PLATFORM_HWMODEL => CLAIM_PLATFORM_HWMODEL_NAMES { "hwmodel", [] },
    CLAIM_PLATFORM_HWVERSION => CLAIM_PLATFORM_HWVERSION_NAMES { "hwversion", [] },
    CLAIM_PLATFORM_HWSERIAL => CLAIM_PLATFORM_HWSERIAL_NAMES { "hwserial", [] },
    CLAIM_PLATFORM_BOOTCOUNT => CLAIM_PLATFORM_BOOTCOUNT_NAMES { "bootcount", [] },
    CLAIM_PLATFORM_DEBUGSTAT => CLAIM_PLATFORM_DEBUGSTAT_NAMES { "dbgstat", [] },
    CLAIM_PLATFORM_FIPSBOOT => CLAIM_PLATFORM_FIPSBOOT_NAMES { "fipsboot", [] },
    CLAIM_PLATFORM_FIPSLEVEL => CLAIM_PLATFORM_FIPSLEVEL_NAMES { "fipslevel", [] },
    CLAIM_PLATFORM_FIPSMODULE => CLAIM_PLATFORM_FIPSMODULE_NAMES { "fipsmodule", [] },
    CLAIM_PLATFORM_FIPSVER => CLAIM_PLATFORM_FIPSVER_NAMES { "fipsver", [] },
    CLAIM_PLATFORM_CCMODULEID => CLAIM_PLATFORM_CCMODULEID_NAMES { "ccmoduleid", [] },
    CLAIM_PLATFORM_CCBOOT => CLAIM_PLATFORM_CCBOOT_NAMES { "ccboot", [] },
    CLAIM_PLATFORM_CCSCHEME => CLAIM_PLATFORM_CCSCHEME_NAMES { "ccscheme", [] },
    CLAIM_PLATFORM_CCREQUIREMENT => CLAIM_PLATFORM_CCREQUIREMENT_NAMES { "ccrequirement", [] },
    CLAIM_PLATFORM_CCEALLEVEL => CLAIM_PLATFORM_CCEALLEVEL_NAMES { "cceallevel", [] },
    CLAIM_PLATFORM_SWNAME => CLAIM_PLATFORM_SWNAME_NAMES { "swname", [] },
    CLAIM_PLATFORM_SWVERSION => CLAIM_PLATFORM_SWVERSION_NAMES { "swversion", [] },
    CLAIM_PLATFORM_UPTIME => CLAIM_PLATFORM_UPTIME_NAMES { "uptime", [] },
    CLAIM_TRANSACTION_AK_SPKI => CLAIM_TRANSACTION_AK_SPKI_NAMES { "ak-spki", [] },
    CLAIM_TRANSACTION_NONCE => CLAIM_TRANSACTION_NONCE_NAMES { "nonce", [] },
    CLAIM_TRANSACTION_TIMESTAMP => CLAIM_TRANSACTION_TIMESTAMP_NAMES {
        "timestamp",
        [crate::formats::eat::EAT_IAT_NAME]
    },
}

pub fn get_claim_config_by_name(known_claims: &Vec<ClaimConfig>, name: &str) -> Option<ClaimConfig> {
    known_claims
        .iter()
        .find(|claim| claim.name == name)
        .or_else(|| {
            known_claims
                .iter()
                .find(|claim| claim.alt_names.iter().any(|alt_name| alt_name == name))
        })
        .cloned()
}

pub fn claim_config_names_collide(
    known_claims: &[ClaimConfig],
    candidate: &ClaimConfig,
    replacing_index: Option<usize>,
) -> bool {
    let mut names = Vec::new();
    for (index, claim) in known_claims.iter().enumerate() {
        if Some(index) == replacing_index {
            continue;
        }
        names.push(claim.name.as_str());
        names.extend(claim.alt_names.iter().map(String::as_str));
    }
    names.push(candidate.name.as_str());
    names.extend(candidate.alt_names.iter().map(String::as_str));
    has_duplicate_names(&names)
}

pub fn get_claim_config_by_oid(known_claims: &Vec<ClaimConfig>, oid: &ObjectIdentifier) -> Option<ClaimConfig> {
    // This is almost certainly the wrong way to do this, but I have no idea how to
    // turn an Option<&&ClaimConfig> into an Option<&ClaimConfig> the "right" way".
    match known_claims.iter().find(|claim| claim.oid == *oid) {
        Some(claim) => Some(claim.clone()),
        None => None,
    }
}

fn owned_alt_names(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_string()).collect()
}

pub static CLAIM_KEY_IDENTIFIER: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_KEY_IDENTIFIER_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_KEY_IDENTIFIER_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: true,
});

pub static CLAIM_KEY_EXPIRY: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_KEY_EXPIRY_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_KEY_EXPIRY_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_EXPIRY.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Time,
    allow_duplicates: false,
});

pub static CLAIM_KEY_EXTRACTABLE: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_KEY_EXTRACTABLE_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_KEY_EXTRACTABLE_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_EXTRACTABLE.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_KEY_LOCAL: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_KEY_LOCAL_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_KEY_LOCAL_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_LOCAL.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_KEY_NEVER_EXTRACTABLE: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_KEY_NEVER_EXTRACTABLE_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_KEY_NEVER_EXTRACTABLE_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_NEVER_EXTRACTABLE.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_KEY_DEVICE_BOUND: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_KEY_DEVICE_BOUND_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_KEY_DEVICE_BOUND_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_DEVICE_BOUND.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_KEY_PURPOSE: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_KEY_PURPOSE_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_KEY_PURPOSE_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_PURPOSE.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::KeyPurposes,
    allow_duplicates: false,
});

pub static CLAIM_KEY_SENSITIVE: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_KEY_SENSITIVE_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_KEY_SENSITIVE_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_SENSITIVE.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_KEY_SPKI: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_KEY_SPKI_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_KEY_SPKI_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_SPKI.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::SubjectPublicKeyInfo,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_VENDOR: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_VENDOR_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_VENDOR_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_OEMID: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_OEMID_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_OEMID_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_OEMID.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Bytes,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_HWMODEL: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_HWMODEL_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_HWMODEL_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_HWMODEL.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Bytes,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_HWVERSION: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_HWVERSION_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_HWVERSION_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_HWVERSION.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_HWSERIAL: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_HWSERIAL_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_HWSERIAL_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_HWSERIAL.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_BOOTCOUNT: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_BOOTCOUNT_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_BOOTCOUNT_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_BOOTCOUNT.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Int,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_DEBUGSTAT: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_DEBUGSTAT_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_DEBUGSTAT_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_DEBUGSTAT.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Int,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_FIPSBOOT: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_FIPSBOOT_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_FIPSBOOT_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSBOOT.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_FIPSLEVEL: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_FIPSLEVEL_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_FIPSLEVEL_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSLEVEL.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Int,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_FIPSMODULE: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_FIPSMODULE_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_FIPSMODULE_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSMODULE.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_FIPSVER: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_FIPSVER_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_FIPSVER_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSVER.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_CCMODULEID: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_CCMODULEID_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_CCMODULEID_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_CCMODULEID.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_CCBOOT: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_CCBOOT_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_CCBOOT_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_CCBOOT.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_CCSCHEME: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_CCSCHEME_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_CCSCHEME_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_CCSCHEME.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_CCREQUIREMENT: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_CCREQUIREMENT_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_CCREQUIREMENT_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_CCREQUIREMENT.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_CCEALLEVEL: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_CCEALLEVEL_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_CCEALLEVEL_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_CCEALLEVEL.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_SWNAME: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_SWNAME_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_SWNAME_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_SWNAME.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_SWVERSION: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_SWVERSION_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_SWVERSION_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_SWVERSION.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_UPTIME: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_UPTIME_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_UPTIME_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_UPTIME.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Int,
    allow_duplicates: false,
});

pub static CLAIM_TRANSACTION_AK_SPKI: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_TRANSACTION_AK_SPKI_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_TRANSACTION_AK_SPKI_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_TRANSACTION.clone(),
    valuetype: ClaimValueType::SubjectPublicKeyInfo,
    allow_duplicates: true,
});

pub static CLAIM_TRANSACTION_NONCE: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_TRANSACTION_NONCE_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_TRANSACTION_NONCE_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_TRANSACTION_NONCE.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_TRANSACTION.clone(),
    valuetype: ClaimValueType::Bytes,
    allow_duplicates: false,
});

pub static CLAIM_TRANSACTION_TIMESTAMP: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_TRANSACTION_TIMESTAMP_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_TRANSACTION_TIMESTAMP_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_TRANSACTION_TIMESTAMP.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_TRANSACTION.clone(),
    valuetype: ClaimValueType::Time,
    allow_duplicates: false,
});
