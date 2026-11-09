use std::sync::LazyLock;
use rasn::prelude::ObjectIdentifier;
use crate::formats::pkixattest::{oids, AttributeConfig, AttributeValueType, EntityConfig};
use crate::formats::pkixattest::known_entities::KNOWN_ENTITIES;

pub static KNOWN_ATTRIBUTES: LazyLock<Vec<&AttributeConfig>> = LazyLock::new(|| {
    vec![
        &*ATTRIBUTE_KEY_IDENTIFIER,
        &*ATTRIBUTE_KEY_EXPIRY,
        &*ATTRIBUTE_KEY_EXTRACTABLE,
        &*ATTRIBUTE_KEY_LOCAL,
        &*ATTRIBUTE_KEY_NEVER_EXTRACTABLE,
        &*ATTRIBUTE_KEY_PROTECTION,
        &*ATTRIBUTE_KEY_PURPOSE,
        &*ATTRIBUTE_KEY_SENSITIVE,
        &*ATTRIBUTE_KEY_SPKI,
        &*ATTRIBUTE_PLATFORM_VENDOR,
        &*ATTRIBUTE_PLATFORM_OEMID,
        &*ATTRIBUTE_PLATFORM_HWMODEL,
        &*ATTRIBUTE_PLATFORM_HWVERSION,
        &*ATTRIBUTE_PLATFORM_HWSERIAL,
        &*ATTRIBUTE_PLATFROM_BOOTCOUNT,
        &*ATTRIBUTE_PLATFORM_DEBUGSTAT,
        &*ATTRIBUTE_PLATFORM_FIPSBOOT,
        &*ATTRIBUTE_PLATFORM_FIPSLEVEL,
        &*ATTRIBUTE_PLATFORM_FIPSMODULE,
        &*ATTRIBUTE_PLATFORM_FIPSVER,
        &*ATTRIBUTE_PLATFORM_SWVERSION,
        &*ATTRIBUTE_PLATFORM_UPTIME,
        &*ATTRIBUTE_PLATFORM_USERMODS,
        &*ATTRIBUTE_TRANSACTION_AK_SPKI,
        &*ATTRIBUTE_TRANSACTION_NONCE,
        &*ATTRIBUTE_TRANSACTION_TIMESTAMP,
    ]
});

pub fn get_attribute_config_by_name(known_attributes: &Vec<AttributeConfig>, name: &str) -> Option<AttributeConfig> {
    // This is almost certainly the wrong way to do this, but I have no idea how to
    // turn an Option<&&EntityConfig> into an Option<&EntityConfig> the "right" way".
    match known_attributes.iter().find(|a| a.name == name) {
        Some(a) => Some(a.clone()),
        None => None,
    }
}

pub fn get_attribute_config_by_oid(known_attributes: &Vec<AttributeConfig>,oid: &ObjectIdentifier) -> Option<AttributeConfig> {
    // This is almost certainly the wrong way to do this, but I have no idea how to
    // turn an Option<&&EntityConfig> into an Option<&EntityConfig> the "right" way".
    match known_attributes.iter().find(|a| a.oid == *oid) {
        Some(a) => Some(a.clone()),
        None => None,
    }
}

pub static ATTRIBUTE_KEY_IDENTIFIER: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "key_identifier".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_IDENTIFIER.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_KEY.clone(),
       valuetype: AttributeValueType::Utf8String,
       allow_duplicates: true,
   }
});

pub static ATTRIBUTE_KEY_EXPIRY: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "key_expiry".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_EXPIRY.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_KEY.clone(),
       valuetype: AttributeValueType::Time,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_KEY_EXTRACTABLE: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "key_extractable".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_EXTRACTABLE.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_KEY.clone(),
       valuetype: AttributeValueType::Bool,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_KEY_LOCAL: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "key_local".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_LOCAL.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_KEY.clone(),
       valuetype: AttributeValueType::Bool,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_KEY_NEVER_EXTRACTABLE: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "key_never_extractable".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_NEVER_EXTRACTABLE.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_KEY.clone(),
       valuetype: AttributeValueType::Bool,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_KEY_PROTECTION: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "key_protection".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_PROTECTION.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_KEY.clone(),
       valuetype: AttributeValueType::Bytes,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_KEY_PURPOSE: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "key_purpose".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_PURPOSE.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_KEY.clone(),
       valuetype: AttributeValueType::Array,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_KEY_SENSITIVE: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "key_sensitive".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_SENSITIVE.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_KEY.clone(),
       valuetype: AttributeValueType::Bool,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_KEY_SPKI: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "key_spki".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_SPKI.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_KEY.clone(),
       valuetype: AttributeValueType::Bytes,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_PLATFORM_VENDOR: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "vendor".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_VENDOR.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_PLATFORM.clone(),
       valuetype: AttributeValueType::Utf8String,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_PLATFORM_OEMID: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "oemid".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_OEMID.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_PLATFORM.clone(),
       valuetype: AttributeValueType::Bytes,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_PLATFORM_HWMODEL: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "hwmodel".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWMODEL.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_PLATFORM.clone(),
       valuetype: AttributeValueType::Utf8String,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_PLATFORM_HWVERSION: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "hwversion".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWVERSION.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_PLATFORM.clone(),
       valuetype: AttributeValueType::Utf8String,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_PLATFORM_HWSERIAL: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "hwserial".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWSERIAL.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_PLATFORM.clone(),
       valuetype: AttributeValueType::Utf8String,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_PLATFROM_BOOTCOUNT: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "bootcount".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_BOOTCOUNT.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_PLATFORM.clone(),
       valuetype: AttributeValueType::Int,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_PLATFORM_DEBUGSTAT: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "debugstat".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_DEBUGSTAT.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_PLATFORM.clone(),
       valuetype: AttributeValueType::Int,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_PLATFORM_FIPSBOOT: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "fipsboot".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSBOOT.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_PLATFORM.clone(),
       valuetype: AttributeValueType::Bool,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_PLATFORM_FIPSLEVEL: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "fipslevel".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSLEVEL.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_PLATFORM.clone(),
       valuetype: AttributeValueType::Int,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_PLATFORM_FIPSMODULE: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "fipsmodule".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSMODULE.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_PLATFORM.clone(),
       valuetype: AttributeValueType::Utf8String,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_PLATFORM_FIPSVER: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "fipsver".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSVER.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_PLATFORM.clone(),
       valuetype: AttributeValueType::Utf8String,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_PLATFORM_SWVERSION: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "swversion".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_SWVERSION.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_PLATFORM.clone(),
       valuetype: AttributeValueType::Utf8String,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_PLATFORM_UPTIME: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "uptime".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_UPTIME.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_PLATFORM.clone(),
       valuetype: AttributeValueType::Int,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_PLATFORM_USERMODS: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "usermods".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_USERMODS.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_PLATFORM.clone(),
       valuetype: AttributeValueType::Utf8String,
       allow_duplicates: true,
   }
});

pub static ATTRIBUTE_TRANSACTION_AK_SPKI: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "ak-spki".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_AK_SPKI.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_TRANSACTION.clone(),
       valuetype: AttributeValueType::Bytes,
       allow_duplicates: true,
   }
});

pub static ATTRIBUTE_TRANSACTION_NONCE: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "nonce".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_NONCE.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_TRANSACTION.clone(),
       valuetype: AttributeValueType::Bytes,
       allow_duplicates: false,
   }
});

pub static ATTRIBUTE_TRANSACTION_TIMESTAMP: LazyLock<AttributeConfig> = LazyLock::new(|| {
   AttributeConfig {
       name: "timestamp".to_string(),
       oid: oids::ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_TIMESTAMP.clone(),
       entity_type: oids::ID_PKIX_EVIDENCE_ENTITY_TRANSACTION.clone(),
       valuetype: AttributeValueType::Time,
       allow_duplicates: false,
   }
});
