use rasn::prelude::{ObjectIdentifier, Oid};
use std::ops::Deref;
use std::sync::LazyLock;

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
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_BOOTCOUNT_NAME: &str = "id-pkix-evidence-attribute-platform-bootcount";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_DEBUGSTAT_NAME: &str = "id-pkix-evidence-attribute-platform-debugstat";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSBOOT_NAME: &str = "id-pkix-evidence-attribute-platform-fipsboot";
pub const ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSLEVEL_NAME: &str = "id-pkix-evidence-attribute-platform-fipslevel";
// TODO: fill in the rest

pub fn map_name_to_oid(name: &String) -> Option<&ObjectIdentifier> {
    match name.as_str() {
        ID_PKIX_EVIDENCE_NAME => Some(&*ID_PKIX_EVIDENCE),
        ID_PKIX_EVIDENCE_ATTRIBUTE_NAME => Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE),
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
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_BOOTCOUNT_NAME => Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_BOOTCOUNT),
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_DEBUGSTAT_NAME => Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_DEBUGSTAT),
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSBOOT_NAME => Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSBOOT),
        ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSLEVEL_NAME => Some(&*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSLEVEL),

        // TODO -- finish filling in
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
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSBOOT {
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSBOOT_NAME.to_string())
    } else if oid == &*ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSLEVEL { 
        Some(ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSLEVEL_NAME.to_string())
    }
    // TODO -- finish filling in
    else {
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
