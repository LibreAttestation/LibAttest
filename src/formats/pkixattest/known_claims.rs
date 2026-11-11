use crate::formats::pkixattest::known_elements::KNOWN_ELEMENTS;
use crate::formats::pkixattest::{oids, ClaimConfig, ClaimValueType, ElementConfig};
use rasn::prelude::ObjectIdentifier;
use std::sync::LazyLock;

pub static KNOWN_CLAIMS: LazyLock<Vec<&ClaimConfig>> = LazyLock::new(|| {
    vec![
        &*CLAIM_KEY_IDENTIFIER,
        &*CLAIM_KEY_EXPIRY,
        &*CLAIM_KEY_EXTRACTABLE,
        &*CLAIM_KEY_LOCAL,
        &*CLAIM_KEY_NEVER_EXTRACTABLE,
        &*CLAIM_KEY_DEVICE_BOUND,
        &*CLAIM_KEY_PURPOSE,
        &*CLAIM_KEY_SENSITIVE,
        &*CLAIM_KEY_SPKI,
        &*CLAIM_PLATFORM_VENDOR,
        &*CLAIM_PLATFORM_OEMID,
        &*CLAIM_PLATFORM_HWMODEL,
        &*CLAIM_PLATFORM_HWVERSION,
        &*CLAIM_PLATFORM_HWSERIAL,
        &*CLAIM_PLATFORM_BOOTCOUNT,
        &*CLAIM_PLATFORM_DEBUGSTAT,
        &*CLAIM_PLATFORM_FIPSBOOT,
        &*CLAIM_PLATFORM_FIPSLEVEL,
        &*CLAIM_PLATFORM_FIPSMODULE,
        &*CLAIM_PLATFORM_FIPSVER,
        &*CLAIM_PLATFORM_CCMODULEID,
        &*CLAIM_PLATFORM_CCBOOT,
        &*CLAIM_PLATFORM_CCSCHEME,
        &*CLAIM_PLATFORM_CCREQUIREMENT,
        &*CLAIM_PLATFORM_CCEALLEVEL,
        &*CLAIM_PLATFORM_SWNAME,
        &*CLAIM_PLATFORM_SWVERSION,
        &*CLAIM_PLATFORM_UPTIME,
        &*CLAIM_TRANSACTION_AK_SPKI,
        &*CLAIM_TRANSACTION_NONCE,
        &*CLAIM_TRANSACTION_TIMESTAMP,
    ]
});

pub fn get_claim_config_by_name(known_claims: &Vec<ClaimConfig>, name: &str) -> Option<ClaimConfig> {
    known_claims
        .iter()
        .find(|claim| claim.name == name)
        .or_else(|| known_claims.iter().find(|claim| claim.alt_names.iter().any(|alt_name| alt_name == name)))
        .cloned()
}

pub fn get_claim_config_by_oid(known_claims: &Vec<ClaimConfig>, oid: &ObjectIdentifier) -> Option<ClaimConfig> {
    // This is almost certainly the wrong way to do this, but I have no idea how to
    // turn an Option<&&ClaimConfig> into an Option<&ClaimConfig> the "right" way".
    match known_claims.iter().find(|claim| claim.oid == *oid) {
        Some(claim) => Some(claim.clone()),
        None => None,
    }
}

pub static CLAIM_KEY_IDENTIFIER: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "key_identifier".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: true,
});

pub static CLAIM_KEY_EXPIRY: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "key_expiry".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_EXPIRY.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Time,
    allow_duplicates: false,
});

pub static CLAIM_KEY_EXTRACTABLE: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "key_extractable".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_EXTRACTABLE.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_KEY_LOCAL: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "key_local".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_LOCAL.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_KEY_NEVER_EXTRACTABLE: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "key_never_extractable".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_NEVER_EXTRACTABLE.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_KEY_DEVICE_BOUND: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "key_device_bound".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_DEVICE_BOUND.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_KEY_PURPOSE: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "key_purpose".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_PURPOSE.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::KeyPurposes,
    allow_duplicates: false,
});

pub static CLAIM_KEY_SENSITIVE: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "key_sensitive".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_SENSITIVE.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_KEY_SPKI: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "key_spki".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_SPKI.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::SubjectPublicKeyInfo,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_VENDOR: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "vendor".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_OEMID: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "oemid".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_OEMID.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Bytes,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_HWMODEL: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "hwmodel".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_HWMODEL.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Bytes,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_HWVERSION: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "hwversion".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_HWVERSION.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_HWSERIAL: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "hwserial".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_HWSERIAL.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_BOOTCOUNT: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "bootcount".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_BOOTCOUNT.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Int,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_DEBUGSTAT: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "dbgstat".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_DEBUGSTAT.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Int,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_FIPSBOOT: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "fipsboot".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSBOOT.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_FIPSLEVEL: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "fipslevel".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSLEVEL.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Int,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_FIPSMODULE: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "fipsmodule".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSMODULE.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_FIPSVER: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "fipsver".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSVER.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_CCMODULEID: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "ccmoduleid".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_CCMODULEID.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_CCBOOT: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "ccboot".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_CCBOOT.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_CCSCHEME: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "ccscheme".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_CCSCHEME.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_CCREQUIREMENT: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "ccrequirement".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_CCREQUIREMENT.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_CCEALLEVEL: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "cceallevel".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_CCEALLEVEL.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_SWNAME: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "swname".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_SWNAME.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_SWVERSION: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "swversion".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_SWVERSION.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_UPTIME: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "uptime".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_UPTIME.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Int,
    allow_duplicates: false,
});

pub static CLAIM_TRANSACTION_AK_SPKI: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "ak-spki".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_TRANSACTION.clone(),
    valuetype: ClaimValueType::SubjectPublicKeyInfo,
    allow_duplicates: true,
});

pub static CLAIM_TRANSACTION_NONCE: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "nonce".to_string(),
    alt_names: Vec::new(),
    oid: oids::ID_EVIDENCE_CLAIM_TRANSACTION_NONCE.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_TRANSACTION.clone(),
    valuetype: ClaimValueType::Bytes,
    allow_duplicates: false,
});

pub static CLAIM_TRANSACTION_TIMESTAMP: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: "timestamp".to_string(),
    alt_names: vec![crate::formats::eat::EAT_IAT_NAME.to_string()],
    oid: oids::ID_EVIDENCE_CLAIM_TRANSACTION_TIMESTAMP.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_TRANSACTION.clone(),
    valuetype: ClaimValueType::Time,
    allow_duplicates: false,
});
