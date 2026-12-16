use crate::formats::pkixattest_cms::{oids, PkixAttestError};
use rasn::prelude::ObjectIdentifier;
use std::string::ToString;
use std::sync::LazyLock;

/// Static config for describing an Element of a given type.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ElementConfig {
    pub name: String,
    pub oid: ObjectIdentifier,

    /// Whether multiple copies of this element type are allowed.
    pub duplicates_allowed: bool,
}

impl ElementConfig {
    pub fn new(name: impl Into<String>, oid: ObjectIdentifier, duplicates_allowed: bool) -> Self {
        Self {
            name: name.into(),
            oid,
            duplicates_allowed,
        }
    }
}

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

/// The set of element types that a [`PkixEvidenceBuilder`](super::PkixEvidenceBuilder) recognizes:
/// the built-in ones plus any custom ones.
///
/// This is built up front and then borrowed immutably (`&'a KnownElementTypes`), so it cannot
/// change while any PkixEvidenceBuilder that uses it exists.
#[derive(Debug, Clone)]
pub struct KnownElementTypes {
    configs: Vec<ElementConfig>,
}

impl KnownElementTypes {
    /// Create an empty list of known Element types.
    pub fn new() -> Self { KnownElementTypes { configs: vec![] }}
    
    /// Start with the element types statically known to this library.
    pub fn builtin() -> Self {
        KnownElementTypes {
            configs: KNOWN_ELEMENTS.iter().map(|&e| e.clone()).collect(),
        }
    }

    /// Add a custom element type.
    ///
    /// Idempotent: replaces any known or custom element type that shares the same OID.
    ///
    /// Returns [`PkixAttestError::RegistryConflict`], leaving the registry unchanged, if its
    /// name is already used by an element type with a different OID.
    pub fn add(&mut self, element_config: ElementConfig) -> Result<(), PkixAttestError> {
        let replacing_index = self.configs.iter().position(|e| e.oid == element_config.oid);
        let name_taken = self
            .configs
            .iter()
            .enumerate()
            .any(|(index, e)| Some(index) != replacing_index && e.name == element_config.name);
        if name_taken {
            return Err(PkixAttestError::RegistryConflict(
                "The element name conflicts with the name of another known element type.".to_string(),
            ));
        }
        match replacing_index {
            Some(index) => self.configs[index] = element_config,
            None => self.configs.push(element_config),
        }
        Ok(())
    }

    pub fn get_by_name(&self, name: &str) -> Option<ElementConfig> {
        get_element_config_by_name(&self.configs, name)
    }

    pub fn get_by_oid(&self, oid: &ObjectIdentifier) -> Option<ElementConfig> {
        get_element_config_by_oid(&self.configs, oid)
    }
}

impl Default for KnownElementTypes {
    fn default() -> Self {
        Self::builtin()
    }
}

/// Registry of built-in element types, for evidence that uses no custom types.
pub(crate) static BUILTIN_ELEMENT_TYPES: LazyLock<KnownElementTypes> = LazyLock::new(KnownElementTypes::builtin);

/// Drift guard: this module's element table is a copy of `pkixattest`'s, kept in sync by hand until
/// one of the two modules is deleted. Unlike the claim table, there is no intended difference.
#[cfg(test)]
mod drift_guard_tests {
    use super::*;
    use crate::formats::pkixattest::known_elements as pre_cms;

    type Fields = (String, String, bool);

    /// Both destructurings list every field, so a field added to either `ElementConfig` fails to
    /// compile here until the guard compares it.
    fn cms_fields(config: &ElementConfig) -> Fields {
        let ElementConfig { name, oid, duplicates_allowed } = config;
        (name.clone(), oid.to_string(), *duplicates_allowed)
    }

    fn pre_cms_fields(config: &pre_cms::ElementConfig) -> Fields {
        let pre_cms::ElementConfig { name, oid, duplicates_allowed } = config;
        (name.clone(), oid.to_string(), *duplicates_allowed)
    }

    #[test]
    fn element_tables_match() {
        let mut ours: Vec<Fields> = KNOWN_ELEMENTS.iter().map(|config| cms_fields(config)).collect();
        let mut theirs: Vec<Fields> = pre_cms::KNOWN_ELEMENTS.iter().map(|config| pre_cms_fields(config)).collect();
        assert_eq!(ours.len(), 3);
        ours.sort_by(|a, b| a.1.cmp(&b.1));
        theirs.sort_by(|a, b| a.1.cmp(&b.1));
        assert_eq!(ours, theirs);
    }
}
