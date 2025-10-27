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

pub fn get_entity_config_by_name(name: &str) -> Option<&EntityConfig> {
    KNOWN_ENTITIES.iter().find(|&&e| e.name == name)
}

pub fn get_entity_config_by_oid(oid: &ObjectIdentifier) -> Option<&EntityConfig> {
    KNOWN_ENTITIES.iter().find(|&&e| e.oid == oid)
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