//! Implements:
//! draft-ietf-rats-pkix-key-attestation-01

// extern crate alloc;

mod known_entities;
mod oids;
mod asn1;
mod config;
mod known_attributes;

use core::borrow::Borrow;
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


    pub fn add_attribute(&mut self, attribute: asn1::ReportedAttribute) -> Result<(), String> {
        // TODO: checking based on rules in draft-ietf-rats-pkix-key-attestation
        self.attributes.push(attribute);
        Err("Not Implemented".to_string())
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

    /// Returns an error if the config could not be parsed.
    /// This is idempotent and will replace any known or custom Entity or Attribute that
    /// shares the same OID.
    pub fn load_config(json: String) -> Result<(), String> {
        // TODO
        Err("Not Implemented".to_string())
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

    /// A simple method for adding Attributes based on the String name of the OID;
    /// the proper OID value will be looked up in internal mapping tables. TODO: add a config file option too.
    ///
    /// This function will automatically assign Attributes to Entities.
    /// To explicitly specify and OID, use add_attribute_by_oid().
    /// For more complex control of Entities, manually construct the ENtity and use add_entity().
    pub fn add_attribute_by_name(&mut self, attr_name: String, value: formats::ClaimValue) -> Result<(), PkixAttestErrorCode> {
        // TODO

        Err(PkixAttestErrorCode::NotImplemented)
    }

    /// General method for adding Attributes based on OID.
    /// If this is a standard OID from the internal table, then the entity_type may be omitted since we can figure it out.
    /// But if this is a custom OID, then we need to be told the entity_type.
    ///
    pub fn add_attribute_by_oid(&mut self, entity_oid: Option<ObjectIdentifier>, oid: ObjectIdentifier,
                                value: asn1::AttributeValue, replace_if_dup: bool) -> Result<(), PkixAttestErrorCode> {
        // TODO
        Err(PkixAttestErrorCode::NotImplemented)
    }

    pub fn add_entity(&mut self, entity: Entity) -> Result<(), PkixAttestErrorCode> {
        let dup_already_exists: bool = self.entities.iter().any(|e| e.oid == entity.oid);

        return if dup_already_exists {
            let entity_config: &EntityConfig = known_entities::get_entity_config_by_oid(&entity.oid).unwrap();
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
}