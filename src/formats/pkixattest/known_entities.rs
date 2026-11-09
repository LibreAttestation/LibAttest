use std::string::ToString;
use std::sync::LazyLock;
use rasn::prelude::ObjectIdentifier;
use crate::formats::pkixattest::{oids, EntityConfig};

pub static KNOWN_ENTITIES: LazyLock<Vec<&EntityConfig>> = LazyLock::new(|| {
    vec![
        &*PLATFORM_ENTITY_CONFIG,
        &*KEY_ENTITY_CONFIG,
        &*TRANSACTION_ENTITY_CONFIG,
    ]
});

pub fn get_entity_config_by_name(known_entities: &Vec<EntityConfig>, name: &str) -> Option<EntityConfig> {
    // This is almost certainly the wrong way to do this, but I have no idea how to
    // turn an Option<&&EntityConfig> into an Option<&EntityConfig> the "right" way".
    match known_entities.iter().find(|e| e.name == name) {
        Some(e) => Some(e.clone()),
        None => None,
    }
}

pub fn get_entity_config_by_oid(known_entities: &Vec<EntityConfig>, oid: &ObjectIdentifier) -> Option<EntityConfig> {
    // This is almost certainly the wrong way to do this, but I have no idea how to
    // turn an Option<&&EntityConfig> into an Option<&EntityConfig> the "right" way".
    match known_entities.iter().find(|e| e.oid == *oid) {
        Some(e) => Some(e.clone()),
        None => None,
    }
}

static PLATFORM_ENTITY_CONFIG: LazyLock<EntityConfig> = LazyLock::new(|| {
    EntityConfig{
        name: "platform".to_string(),
        oid: oids::ID_PKIX_EVIDENCE_ENTITY_PLATFORM.clone(),
        duplicates_allowed: false,
    }});


static KEY_ENTITY_CONFIG: LazyLock<EntityConfig> = LazyLock::new( || {
    EntityConfig {
        name: "key".to_string(),
        oid: oids::ID_PKIX_EVIDENCE_ENTITY_KEY.clone(),
        duplicates_allowed: true,
    }});

static TRANSACTION_ENTITY_CONFIG: LazyLock<EntityConfig> = LazyLock::new(|| {
    EntityConfig {
        name: "transaction".to_string(),
        oid: oids::ID_PKIX_EVIDENCE_ENTITY_TRANSACTION.clone(),
        duplicates_allowed: false,
    }});