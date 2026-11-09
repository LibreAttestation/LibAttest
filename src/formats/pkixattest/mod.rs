//! Implements:
//! draft-ietf-rats-pkix-key-attestation-01

// extern crate alloc;

mod known_entities;
mod oids;
mod asn1;
mod config;
mod known_attributes;

use core::borrow::Borrow;
use std::ops::DerefMut;
use rasn::prelude::ObjectIdentifier;
use rasn_pkix::{AlgorithmIdentifier, Certificate, SubjectPublicKeyInfo};

// MikeO: figure out what this is, and whether it can be removed for a no_std implementation.
// MikeO: I think it's a guard to prevent complex static constants from being instantiated on library load,
// MikeO: but instead on the first time they are accessed.
use std::sync::LazyLock;
use crate::formats;
use crate::formats::pkixattest::asn1::ReportedEntity;
use crate::formats::pkixattest::known_entities::KNOWN_ENTITIES;
use crate::formats::pkixattest::known_attributes::KNOWN_ATTRIBUTES;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entity {
    oid: ObjectIdentifier,
    attributes: Vec<asn1::ReportedAttribute>,

    /// How to handle the case where a second Attribute is added of an attribute type that does not
    /// allow duplicates.
    /// false: an error of type PkixErrorCode::DuplicateNotAllowed is returned.
    /// true: the original Attribute is replaced with the new Attribute.
    /// Defaults to false.
    pub replace_if_dup: bool,
}

/// Note that Entity does not define a ::from_string() because this should be done through
/// PkixAttest.new_entity_from_string() so that it can search the custom types as well as the
/// statically-known types.
impl Entity {
    pub fn new(oid: ObjectIdentifier, replace_if_dup: bool) -> Entity {
        Entity {
            oid,
            attributes: Vec::new(),
            replace_if_dup,
        }
    }
    pub fn new_from_oid(oid: ObjectIdentifier) -> Entity {
        Entity {
            oid,
            attributes: Vec::new(),
            replace_if_dup: false,
        }
    }

    pub fn set_oid(&mut self, oid: ObjectIdentifier) {
        self.oid = oid;
    }

    pub fn get_oid(&self) -> ObjectIdentifier {
        self.oid.clone()
    }
}


/// The main public interface for the PkixAttest format
pub struct PkixAttest {
    entities: Vec<Entity>,

    // LazyLock so that
    known_entities: LazyLock<Vec<EntityConfig>>,
    known_attributes: LazyLock<Vec<AttributeConfig>>,

    /// How to handle the case where a second Attribute is added of an attribute type that does not
    /// allow duplicates.
    /// false: an error of type PkixErrorCode::DuplicateNotAllowed is returned.
    /// true: the original Attribute is replaced with the new Attribute.
    /// Defaults to false.
    pub replace_if_dup: bool,
}

impl PkixAttest {
    pub fn new() -> PkixAttest {
        PkixAttest {
            entities: Vec::new(),

            // Provide a LazyLock that will load in the statically-known Entities the first time it is used.
            known_entities: LazyLock::new(|| {
                let mut entities: Vec<EntityConfig> = Vec::new();
                for &entity in KNOWN_ENTITIES.iter() {
                    entities.push(entity.clone());
                }
                entities
            }),

            // Provide a LazyLock that will load in the statically-known Attributes the first time it is used.
            known_attributes: LazyLock::new(|| {
                let mut attributes: Vec<AttributeConfig> = Vec::new();
                for &attribute in KNOWN_ATTRIBUTES.iter() {
                    attributes.push(attribute.clone());
                }
                attributes
            }),

            replace_if_dup: false,
        }
    }

    pub fn set_replace_if_dup(&mut self, replace_if_dup: bool) {
        self.replace_if_dup = replace_if_dup;
    }

    /// This is idempotent and will replace any known or custom Entity that
    /// shares the same OID.
    pub fn add_known_entity_config(&mut self, entity_config: EntityConfig) {
        match self.known_entities.iter().position(|e| e.oid == entity_config.oid) {
            Some(index) => {
                self.known_entities[index] = entity_config;
            },
            None => {
                self.known_entities.push(entity_config);
            }
        }
    }

    /// This is idempotent and will replace any known or custom Attribute that
    /// shares the same OID.
    pub fn add_known_attribute_config(&mut self, attribute_config: AttributeConfig) {
        match self.known_attributes.iter().position(|e| e.oid == attribute_config.oid) {
            Some(index) => {
                self.known_attributes[index] = attribute_config;
            },
            None => {
                self.known_attributes.push(attribute_config);
            }
        }
    }

    /// Creates a new Entity from the friendly name.
    /// Will search both the hard-coded known Entities and any custom entities that have been loaded.
    pub fn new_entity_from_string(self, name: String) -> Result<Entity, ()> {
        for entity_config in self.known_entities.iter() {
            if entity_config.name == name {
                return Ok(Entity::new_from_oid(entity_config.oid.clone()));
            }
        }
        Err(())
    }

    pub fn add_attribute_to_entity(&self, entity: &mut Entity, attr_to_add: asn1::ReportedAttribute) -> Result<(), PkixAttestErrorCode> {
        // Check if this Attribute belongs to this Entity type
        let attr_config = match (known_attributes::get_attribute_config_by_oid(&*self.known_attributes, &attr_to_add.attribute_type)) {
            Some(config) => config,
            None => return Err(PkixAttestErrorCode::AttributeTypeUnknown),
        };

        if (attr_config.entity_type != entity.oid) { return Err(PkixAttestErrorCode::AttributeEntityMismatch); }


        // Check if this Attribute type allows duplicates
        // Yes: nothing to check, just add it.
        // No, check if there is already and Attribute of this type.
        // Yes: check if replace_if_dup and either replace or error
        // No: error
        if (!attr_config.allow_duplicates) {
            match (entity.attributes.iter().position((|a| a.attribute_type == attr_to_add.attribute_type))) {
                Some(index) => {
                    if (self.replace_if_dup) {
                        entity.attributes.remove(index); // I suspect this is expensive, and a direct replacement would be more efficient.
                    } else {
                        return Err(PkixAttestErrorCode::DuplicateNotAllowed);
                    }
                },
                None => { /* Nothing to do; not a duplicate; safe to add */ },
            }
        } else { /* Nothing to do; duplicates are allowed safe to add */ }

        entity.attributes.push(attr_to_add);
        Ok(())
    }

    /// A simple method for adding Attributes based on the String name of the OID;
    /// the proper OID value will be looked up in internal mapping tables.
    ///
    /// This function will automatically assign Attributes to Entities.
    /// To explicitly specify and OID, use add_attribute_by_oid().
    /// For more complex control over assigning Attributes to Entities, manually construct the Entity and then
    /// add it with PkixAttest.add_entity().
    pub fn add_attribute_by_name(&mut self, attr_name: String, value: Option<formats::ClaimValue>) -> Result<(), PkixAttestErrorCode> {
        // look up the OID, then call add_attribute_by_oid()
        match known_attributes::get_attribute_config_by_name(&*self.known_attributes, attr_name.as_str()) {
            Some(attr_config) => self.add_attribute_by_oid(attr_config.oid.clone(), value, true),
            None => Err(PkixAttestErrorCode::AttributeTypeUnknown),
        }
    }

    /// General method for adding Attributes based on OID.
    /// If this is a standard OID from the internal table, then the entity_type may be omitted since we can figure it out.
    /// But if this is a custom OID, then we need to be told the entity_type.
    pub fn add_attribute_by_oid(&mut self, oid: ObjectIdentifier, value: Option<formats::ClaimValue>, replace_if_dup: bool) -> Result<(), PkixAttestErrorCode> {
                // Look up the Entity and add this Attribute to it
        let attr_config = match known_attributes::get_attribute_config_by_oid(&*self.known_attributes, &oid) {
            Some(config) => config,
            None => return Err(PkixAttestErrorCode::AttributeTypeUnknown),
        };

        let entity_config = match known_entities::get_entity_config_by_oid(&*self.known_entities, &attr_config.entity_type) {
            Some(config) => config,
            None => return Err(PkixAttestErrorCode::EntityTypeUnknown),
        };

        // Convert the generic formats::ClaimValua to the corresponding asn1 type
        let asn1value: Option<asn1::AttributeValue> = match value {
            Some(v) => Some(asn1::AttributeValue::from(v)),
            None => None,
        };
        let attr_to_add = asn1::ReportedAttribute{ attribute_type: oid, value: asn1value};

        // See if we already have one of those Entities, or if we need to create a new one.
        match self.entities.iter_mut().find(|e| e.oid == entity_config.oid) {
            Some(e) => { e.attributes.push(attr_to_add); }
            None => {
                // We need to create a new Entity first
                let mut entity_to_add = Entity::new_from_oid(entity_config.oid.clone());
                match self.add_attribute_to_entity(&mut entity_to_add, attr_to_add) {
                    Ok(()) => { self.add_entity(entity_to_add)?; },
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }

    pub fn add_entity(&mut self, entity: Entity) -> Result<(), PkixAttestErrorCode> {
        let dup_already_exists: bool = self.entities.iter().any(|e| e.oid == entity.oid);

        return if dup_already_exists {
            let entity_config: &EntityConfig = &known_entities::get_entity_config_by_oid(&*self.known_entities, &entity.oid).unwrap();
            if entity_config.duplicates_allowed {
                // nothing to check, just insert it
                self.entities.push(entity);
                Ok(())
            } else {
                if self.replace_if_dup {
                    // Remove the original.
                    self.entities.retain(|e| e.oid != entity.oid);
                    // Insert the new one.
                    self.entities.push(entity);
                    Ok(())
                } else {
                    Err(PkixAttestErrorCode::DuplicateNotAllowed)
                }
            }
        } else {  // !dup_already_exists
            self.entities.push(entity);
            Ok(())
        }
    }
}

/// Static config for describing an Entity of a given type.
#[derive(Debug, Clone)]
struct EntityConfig {
    name: String,
    oid: ObjectIdentifier,

    /// Whether multiple copies of this entity type are allowed.
    duplicates_allowed: bool,
}

#[derive(Debug, Clone)]
pub enum AttributeValueType {
    Bytes,
    Utf8String,
    Bool,
    Time,
    Int,
    Oid,
    Array,  // It would be nice to do this with a generic "Array<T>", but Rust enums don't seem to allow that.
    Null,
}

/// Static config for describing an Attribute of a given type.
#[derive(Debug, Clone)]
struct AttributeConfig {
    /// The String name by which the attribute is known, for example when serializing to and from JSON.
    /// Where this is a port of an EAT claim, this is the EAT name of the claim.
    name: String,

    /// OID of this attribute.
    oid: ObjectIdentifier,

    /// OID of the entity type under which this attribute must be placed.
    entity_type: ObjectIdentifier,

    /// The type of the value that this attribute can hold.
    valuetype: AttributeValueType,

    /// Whether multiple copies of this attribute type are allowed.
    allow_duplicates: bool,
}

#[derive(Debug)]
pub enum PkixAttestErrorCode {
    /// The library does not support the thing you requested.
    NotImplemented,

    /// The Entity or Attribute type that you attempted to add already exists and duplicates are not allowed.
    DuplicateNotAllowed,

    /// An Attribute was attempted to be added to an Entity type to which it cannot belong.
    AttributeEntityMismatch,

    /// The provided Entity is not in the list of known Entities, perhaps you need to load its config first?
    EntityTypeUnknown,

    /// The provided Attribute is not in the list of known Attributes, perhaps you need to load its config first?
    AttributeTypeUnknown,

    /// Some other error occured, description contained inside.
    OtherError(String),
}



#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add_attribute_by_name() {
        let mut pkix = PkixAttest::new();
        let res = pkix.add_attribute_by_name("key_identifier".to_string(), Some(formats::ClaimValue::String("test-key".to_string())));
        assert!(res.is_ok());
        assert_eq!(pkix.entities.len(), 1);
        assert_eq!(pkix.entities[0].attributes.len(), 1);
    }

    #[test]
    fn test_add_multiple_attributes_same_entity() {
        let mut pkix = PkixAttest::new();
        let res1 = pkix.add_attribute_by_name("key_identifier".to_string(), Some(formats::ClaimValue::String("key-1".to_string())));
        assert!(res1.is_ok());
        let res2 = pkix.add_attribute_by_name("key_identifier".to_string(), Some(formats::ClaimValue::String("key-2".to_string())));
        assert!(res2.is_ok());
        assert_eq!(pkix.entities.len(), 1);
        assert_eq!(pkix.entities[0].attributes.len(), 2);
    }

    #[test]
    fn test_add_attribute_unknown_name() {
        let mut pkix = PkixAttest::new();
        let res = pkix.add_attribute_by_name("nonexistent_attribute".to_string(), None);
        assert!(matches!(res, Err(PkixAttestErrorCode::AttributeTypeUnknown)));
    }

    #[test]
    fn test_add_attribute_various_claim_values() {
        let mut pkix = PkixAttest::new();
        assert!(pkix.add_attribute_by_name("key_extractable".to_string(), Some(formats::ClaimValue::Bool(false))).is_ok());
        assert!(pkix.add_attribute_by_name("key_expiry".to_string(), Some(formats::ClaimValue::Time(1700000000))).is_ok());
        assert!(pkix.add_attribute_by_name("key_protection".to_string(), Some(formats::ClaimValue::Bytes(vec![0x01, 0x02]))).is_ok());
    }

    #[test]
    fn test_add_attribute_by_oid() {
        let mut pkix = PkixAttest::new();
        let res = pkix.add_attribute_by_oid(oids::ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_IDENTIFIER.clone(), Some(formats::ClaimValue::String("my-key".to_string())), false);
        assert!(res.is_ok());
        assert_eq!(pkix.entities.len(), 1);
        assert_eq!(pkix.entities[0].attributes.len(), 1);
    }
}