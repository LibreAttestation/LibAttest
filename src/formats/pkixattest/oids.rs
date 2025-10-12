use rasn::prelude::{ObjectIdentifier, Oid};
use std::ops::Deref;
use std::sync::LazyLock;
use crate::formats::eat;

// MikeO: There has gotta be a more elegant way to do this with match expressions,
// MikeO: instead of essentially building the list three times.
pub const ID_PKIX_EVIDENCE_NAME: &str = "id-pkix-evidence";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_NAME: &str = "id-pkix-evidence-attribute";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_NAME: &str = "id-pkix-evidence-attribute-key";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_EXPIRY_NAME: &str =
    "id-pkix-evidence-attribute-key-expiry";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_EXTRACTABLE_NAME: &str =
    "id-pkix-evidence-attribute-key-extractable";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_IDENTIFIER_NAME: &str =
    "id-pkix-evidence-attribute-key-identifier";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_LOCAL_NAME: &str = "id-pkix-evidence-attribute-key-local";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_NEVER_EXTRACTABLE_NAME: &str =
    "id-pkix-evidence-attribute-key-never-extractable";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_PURPOSE_NAME: &str =
    "id-pkix-evidence-attribute-key-purpose";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_SENSITIVE_NAME: &str =
    "id-pkix-evidence-attribute-key-sensitive";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_SPKI_NAME: &str = "id-pkix-evidence-attribute-key-spki";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_NAME: &str = "id-pkix-evidence-attribute-platform";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_BOOTCOUNT_NAME: &str =
    "id-pkix-evidence-attribute-platform-bootcount";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_DEBUGSTAT_NAME: &str =
    "id-pkix-evidence-attribute-platform-debugstat";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSBOOT_NAME: &str =
    "id-pkix-evidence-attribute-platform-fipsboot";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSLEVEL_NAME: &str =
    "id-pkix-evidence-attribute-platform-fipslevel";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSMODULE_NAME: &str =
    "id-pkix-evidence-attribute-platform-fipsmodule";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSVER_NAME: &str =
    "id-pkix-evidence-attribute-platform-fipsver";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWMODEL_NAME: &str =
    "id-pkix-evidence-attribute-platform-hwmodel";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWSERIAL_NAME: &str =
    "id-pkix-evidence-attribute-platform-hwserial";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWVERSION_NAME: &str =
    "id-pkix-evidence-attribute-platform-hwversion";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_OEMID_NAME: &str =
    "id-pkix-evidence-attribute-platform-oemid";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_SWNAME_NAME: &str =
    "id-pkix-evidence-attribute-platform-swname";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_SWVERSION_NAME: &str =
    "id-pkix-evidence-attribute-platform-swversion";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_UPTIME_NAME: &str =
    "id-pkix-evidence-attribute-platform-uptime";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_USERMODS_NAME: &str =
    "id-pkix-evidence-attribute-platform-usermods";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_VENDOR_NAME: &str =
    "id-pkix-evidence-attribute-platform-vendor";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_NAME: &str =
    "id-pkix-evidence-attribute-transaction";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_AK_SPKI_NAME: &str =
    "id-pkix-evidence-attribute-transaction-ak-spki";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_NONCE_NAME: &str =
    "id-pkix-evidence-attribute-transaction-nonce";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_TIMESTAMP_NAME: &str =
    "id-pkix-evidence-attribute-transaction-timestamp";
pub const ID_PKIX_EVIDENCE_ENTITY_KEY_NAME: &str = "id-pkix-evidence-entity-key";
pub const ID_PKIX_EVIDENCE_ENTITY_PLATFORM_NAME: &str = "id-pkix-evidence-entity-platform";
pub const ID_PKIX_EVIDENCE_ENTITY_TRANSACTION_NAME: &str = "id-pkix-evidence-entity-transaction";
pub const ID_PKIX_EVIDENCE_ENTITY_NAME: &str = "id-pkix-evidence-entity";
pub const ID_PKIX_EVIDENCE_KEY_CAPABILITY_NAME: &str = "id-pkix-evidence-key-capability";
pub const ID_PKIX_EVIDENCE_KEY_CAPABILITY_DECRYPT_NAME: &str =
    "id-pkix-evidence-key-capability-decrypt";
pub const ID_PKIX_EVIDENCE_KEY_CAPABILITY_DERIVE_NAME: &str =
    "id-pkix-evidence-key-capability-derive";
pub const ID_PKIX_EVIDENCE_KEY_CAPABILITY_ENCRYPT_NAME: &str =
    "id-pkix-evidence-key-capability-encrypt";
pub const ID_PKIX_EVIDENCE_KEY_CAPABILITY_SIGN_NAME: &str = "id-pkix-evidence-key-capability-sign";
pub const ID_PKIX_EVIDENCE_KEY_CAPABILITY_SIGN_RECOVER_NAME: &str =
    "id-pkix-evidence-key-capability-sign-recover";
pub const ID_PKIX_EVIDENCE_KEY_CAPABILITY_UNWRAP_NAME: &str =
    "id-pkix-evidence-key-capability-unwrap";
pub const ID_PKIX_EVIDENCE_KEY_CAPABILITY_VERIFY_NAME: &str =
    "id-pkix-evidence-key-capability-verify";
pub const ID_PKIX_EVIDENCE_KEY_CAPABILITY_VERIFY_RECOVER_NAME: &str =
    "id-pkix-evidence-key-capability-verify-recover";
pub const ID_PKIX_EVIDENCE_KEY_CAPABILITY_WRAP_NAME: &str = "id-pkix-evidence-key-capability-wrap";

pub fn map_name_to_oid(name: &String) -> Option<&ObjectIdentifier> {
    match name.as_str() {
        ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_NAME => Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_KEY),
        ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_EXPIRY_NAME => Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_EXPIRY),
        ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_EXTRACTABLE_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_EXTRACTABLE)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_IDENTIFIER_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_IDENTIFIER)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_LOCAL_NAME => Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_LOCAL),
        ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_NEVER_EXTRACTABLE_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_NEVER_EXTRACTABLE)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_PURPOSE_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_PURPOSE)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_SENSITIVE_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_SENSITIVE)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_SPKI_NAME => Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_SPKI),
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_NAME => Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM),
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_BOOTCOUNT_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_BOOTCOUNT)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_DEBUGSTAT_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_DEBUGSTAT)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSBOOT_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSBOOT)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSLEVEL_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSLEVEL)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSMODULE_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSMODULE)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSVER_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSVER)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWMODEL_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWMODEL)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWSERIAL_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWSERIAL)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWVERSION_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWVERSION)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_OEMID_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_OEMID)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_SWNAME_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_SWNAME)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_SWVERSION_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_SWVERSION)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_UPTIME_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_UPTIME)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_USERMODS_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_USERMODS)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_VENDOR_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_VENDOR)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_AK_SPKI_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_AK_SPKI)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_NONCE_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_NONCE)
        }
        ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_TIMESTAMP_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_TIMESTAMP)
        }
        ID_PKIX_EVIDENCE_ENTITY_KEY_NAME => Some(&*ID_PKIX_EVIDENCE_ENTITY_KEY),
        ID_PKIX_EVIDENCE_KEY_CAPABILITY_NAME => Some(&*ID_PKIX_EVIDENCE_KEY_CAPABILITY),
        ID_PKIX_EVIDENCE_KEY_CAPABILITY_DECRYPT_NAME => {
            Some(&*ID_PKIX_EVIDENCE_KEY_CAPABILITY_DECRYPT)
        }
        ID_PKIX_EVIDENCE_KEY_CAPABILITY_DERIVE_NAME => {
            Some(&*ID_PKIX_EVIDENCE_KEY_CAPABILITY_DERIVE)
        }
        ID_PKIX_EVIDENCE_KEY_CAPABILITY_ENCRYPT_NAME => {
            Some(&*ID_PKIX_EVIDENCE_KEY_CAPABILITY_ENCRYPT)
        }
        ID_PKIX_EVIDENCE_KEY_CAPABILITY_SIGN_NAME => Some(&*ID_PKIX_EVIDENCE_KEY_CAPABILITY_SIGN),
        ID_PKIX_EVIDENCE_KEY_CAPABILITY_SIGN_RECOVER_NAME => {
            Some(&*ID_PKIX_EVIDENCE_KEY_CAPABILITY_SIGN_RECOVER)
        }
        ID_PKIX_EVIDENCE_KEY_CAPABILITY_UNWRAP_NAME => {
            Some(&*ID_PKIX_EVIDENCE_KEY_CAPABILITY_UNWRAP)
        }
        ID_PKIX_EVIDENCE_KEY_CAPABILITY_VERIFY_NAME => {
            Some(&*ID_PKIX_EVIDENCE_KEY_CAPABILITY_VERIFY)
        }
        ID_PKIX_EVIDENCE_KEY_CAPABILITY_VERIFY_RECOVER_NAME => {
            Some(&*ID_PKIX_EVIDENCE_KEY_CAPABILITY_VERIFY_RECOVER)
        }
        ID_PKIX_EVIDENCE_KEY_CAPABILITY_WRAP_NAME => Some(&*ID_PKIX_EVIDENCE_KEY_CAPABILITY_WRAP),
        _ => None,
    }
}

/// Take a the name of a standard EAT claim and return the corresponding
/// PkixAttestation OID, if one exists.
pub fn map_eat_name_to_oid(name: &String) -> Option<&ObjectIdentifier> {
    match name.as_str() {
        eat::EAT_BOOTCOUNT_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_BOOTCOUNT)
        }
        eat::EAT_DBGSTAT_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_DEBUGSTAT)
        }
        eat::EAT_HWMODEL_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWMODEL)
        }
        eat::EAT_HWVERSION_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWVERSION)
        }
        eat::EAT_OEMID_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_OEMID)
        }
        eat::EAT_SWNAME_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_SWNAME)
        }
        eat::EAT_SWVERSION_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_SWVERSION)
        }
        eat::EAT_UPTIME_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_UPTIME)
        }
        eat::EAT_SUBMODS_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_USERMODS)
        }
        eat::EAT_NONCE_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_NONCE)
        }
        eat::EAT_IAT_NAME => {
            Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_TIMESTAMP)
        }
        _ => None,
    }
}


pub fn map_oid_to_name(oid: &ObjectIdentifier) -> Option<String> {
    if oid == &*ID_PKIX_EVIDENCE {
        Some(ID_PKIX_EVIDENCE_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_KEY {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_EXPIRY {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_EXPIRY_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_EXTRACTABLE {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_EXTRACTABLE_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_IDENTIFIER {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_IDENTIFIER_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_LOCAL {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_LOCAL_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_NEVER_EXTRACTABLE {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_NEVER_EXTRACTABLE_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_PURPOSE {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_PURPOSE_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_SENSITIVE {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_SENSITIVE_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_SPKI {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_SPKI_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_BOOTCOUNT {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_BOOTCOUNT_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_DEBUGSTAT {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_DEBUGSTAT_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSBOOT {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSBOOT_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSLEVEL {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSLEVEL_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSMODULE {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSMODULE_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSVER {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSVER_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWMODEL {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWMODEL_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWSERIAL {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWSERIAL_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWVERSION {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWVERSION_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_OEMID {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_OEMID_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_SWNAME {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_SWNAME_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_SWVERSION {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_SWVERSION_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_UPTIME {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_UPTIME_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_USERMODS {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_USERMODS_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_VENDOR {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_VENDOR_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_AK_SPKI {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_AK_SPKI_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_NONCE {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_NONCE_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_TIMESTAMP {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_TIMESTAMP_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ENTITY_KEY {
        Some(ID_PKIX_EVIDENCE_ENTITY_KEY_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ENTITY_PLATFORM {
        Some(ID_PKIX_EVIDENCE_ENTITY_PLATFORM_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ENTITY_TRANSACTION {
        Some(ID_PKIX_EVIDENCE_ENTITY_TRANSACTION_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ENTITY_TYPE {
        Some(ID_PKIX_EVIDENCE_ENTITY_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_KEY_CAPABILITY {
        Some(ID_PKIX_EVIDENCE_KEY_CAPABILITY_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_KEY_CAPABILITY_DECRYPT {
        Some(ID_PKIX_EVIDENCE_KEY_CAPABILITY_DECRYPT_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_KEY_CAPABILITY_DERIVE {
        Some(ID_PKIX_EVIDENCE_KEY_CAPABILITY_DERIVE_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_KEY_CAPABILITY_ENCRYPT {
        Some(ID_PKIX_EVIDENCE_KEY_CAPABILITY_ENCRYPT_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_KEY_CAPABILITY_SIGN {
        Some(ID_PKIX_EVIDENCE_KEY_CAPABILITY_SIGN_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_KEY_CAPABILITY_SIGN_RECOVER {
        Some(ID_PKIX_EVIDENCE_KEY_CAPABILITY_SIGN_RECOVER_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_KEY_CAPABILITY_UNWRAP {
        Some(ID_PKIX_EVIDENCE_KEY_CAPABILITY_UNWRAP_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_KEY_CAPABILITY_VERIFY {
        Some(ID_PKIX_EVIDENCE_KEY_CAPABILITY_VERIFY_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_KEY_CAPABILITY_VERIFY_RECOVER {
        Some(ID_PKIX_EVIDENCE_KEY_CAPABILITY_VERIFY_RECOVER_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_KEY_CAPABILITY_WRAP {
        Some(ID_PKIX_EVIDENCE_KEY_CAPABILITY_WRAP_NAME.to_string())
    } else {
        None
    }
}

pub static ID_PKIX_EVIDENCE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| Oid::const_new(&[1u32, 2u32, 3u32, 999u32]).to_owned());
pub static ID_PKIX_EVIDENCE_ATTRIBUTE: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE, &[1u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_KEY: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE, &[2u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_EXPIRY: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_KEY, &[6u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_EXTRACTABLE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_KEY, &[2u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_IDENTIFIER: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_KEY, &[0u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_LOCAL: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_KEY, &[5u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_NEVER_EXTRACTABLE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_KEY, &[4u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_PURPOSE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_KEY, &[7u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_SENSITIVE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_KEY, &[3u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_SPKI: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_KEY, &[1u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE, &[1u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_BOOTCOUNT: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[9u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_DEBUGSTAT: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[7u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSBOOT: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[11u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSLEVEL: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[13u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSMODULE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[14u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSVER: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[12u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWMODEL: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[2u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWSERIAL: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[4u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWVERSION: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[3u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_OEMID: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[1u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_SWNAME: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[5u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_SWVERSION: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[6u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_UPTIME: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[8u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_USERMODS: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[10u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_VENDOR: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[0u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE, &[0u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_AK_SPKI: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION, &[2u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_NONCE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION, &[0u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_TIMESTAMP: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION, &[1u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ENTITY_KEY: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE_ENTITY_TYPE, &[2u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_ENTITY_PLATFORM: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE_ENTITY_TYPE, &[1u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_ENTITY_TRANSACTION: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE_ENTITY_TYPE, &[0u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_ENTITY_TYPE: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE, &[0u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE, &[2u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY_DECRYPT: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_KEY_CAPABILITY, &[1u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY_DERIVE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_KEY_CAPABILITY, &[8u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY_ENCRYPT: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_KEY_CAPABILITY, &[0u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY_SIGN: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE_KEY_CAPABILITY, &[4u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY_SIGN_RECOVER: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_KEY_CAPABILITY, &[5u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY_UNWRAP: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_KEY_CAPABILITY, &[3u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY_VERIFY: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_KEY_CAPABILITY, &[6u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY_VERIFY_RECOVER: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_KEY_CAPABILITY, &[7u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY_WRAP: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE_KEY_CAPABILITY, &[2u32]].concat())
        .unwrap()
        .to_owned()
});
