use crate::formats::pkixattest::{oids, ElementConfig};
use rasn::prelude::ObjectIdentifier;
use std::string::ToString;
use std::sync::LazyLock;

pub static KNOWN_ELEMENTS: LazyLock<Vec<&ElementConfig>> = LazyLock::new(|| {
    vec![
        &*PLATFORM_ELEMENT_CONFIG,
        &*KEY_ELEMENT_CONFIG,
        &*TRANSACTION_ELEMENT_CONFIG,
    ]
});

pub fn get_element_config_by_name(known_elements: &Vec<ElementConfig>, name: &str) -> Option<ElementConfig> {
    // This is almost certainly the wrong way to do this, but I have no idea how to
    // turn an Option<&&ElementConfig> into an Option<&ElementConfig> the "right" way".
    match known_elements.iter().find(|e| e.name == name) {
        Some(e) => Some(e.clone()),
        None => None,
    }
}

pub fn get_element_config_by_oid(known_elements: &Vec<ElementConfig>, oid: &ObjectIdentifier) -> Option<ElementConfig> {
    // This is almost certainly the wrong way to do this, but I have no idea how to
    // turn an Option<&&ElementConfig> into an Option<&ElementConfig> the "right" way".
    match known_elements.iter().find(|e| e.oid == *oid) {
        Some(e) => Some(e.clone()),
        None => None,
    }
}

static PLATFORM_ELEMENT_CONFIG: LazyLock<ElementConfig> = LazyLock::new(|| ElementConfig {
    name: "platform".to_string(),
    oid: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    duplicates_allowed: false,
});

static KEY_ELEMENT_CONFIG: LazyLock<ElementConfig> = LazyLock::new(|| ElementConfig {
    name: "key".to_string(),
    oid: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    duplicates_allowed: true,
});

static TRANSACTION_ELEMENT_CONFIG: LazyLock<ElementConfig> = LazyLock::new(|| ElementConfig {
    name: "transaction".to_string(),
    oid: oids::ID_EVIDENCE_ELEMENT_TRANSACTION.clone(),
    duplicates_allowed: false,
});
