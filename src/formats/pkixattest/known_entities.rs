use std::string::ToString;
use std::sync::LazyLock;
use crate::formats::pkixattest::{oids, EntityConfig};

static PLATFORM_ENTITY_CONFIG: LazyLock<EntityConfig> = LazyLock::new(|| {
    EntityConfig{
        name: "Platform".to_string(),
        oid: oids::ID_PKIX_EVIDENCE_ENTITY_PLATFORM.clone(),
        allow_duplicates: false,
    }});


static KEY_ENTITY_CONFIG: LazyLock<EntityConfig> = LazyLock::new( || {
    EntityConfig {
        name: "Key".to_string(),
        oid: oids::ID_PKIX_EVIDENCE_ENTITY_KEY.clone(),
        allow_duplicates: true,
    }});

static TRANSACTION_ENTITY_CONFIG: LazyLock<EntityConfig> = LazyLock::new(|| {
    EntityConfig {
        name: "Transaction".to_string(),
        oid: oids::ID_PKIX_EVIDENCE_ENTITY_TRANSACTION.clone(),
        allow_duplicates: false,
    }});