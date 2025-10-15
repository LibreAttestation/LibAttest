//! Implements:
//! draft-ietf-rats-pkix-key-attestation-01

extern crate alloc;

mod oids;
mod asn1;

use core::borrow::Borrow;
use std::ops::Deref;
use rasn::prelude::ObjectIdentifier;
use rasn_pkix::{AlgorithmIdentifier, Certificate, SubjectPublicKeyInfo};

// MikeO: figure out what this is, and whether it can be removed for a no_std implementation.
// MikeO: I think it's a guard to prevent complex static constants from being instantiated on library load,
// MikeO: but instead on the first time they are accessed.
use std::sync::LazyLock;
use crate::formats::pkixattest::asn1::ReportedEntity;

#[derive(Eq, PartialEq)]
pub enum EntityType {
    Platform,
    Transaction,
    Key,
    Custom(ObjectIdentifier),
}

impl EntityType {
    pub fn oid(&self) -> ObjectIdentifier {
        match self {
            EntityType::Platform => oids::ID_PKIX_EVIDENCE_ENTITY_PLATFORM.clone(),
            EntityType::Transaction => oids::ID_PKIX_EVIDENCE_ENTITY_TRANSACTION.clone(),
            EntityType::Key => oids::ID_PKIX_EVIDENCE_ENTITY_KEY.clone(),
            EntityType::Custom(oid) => oid.clone(),
        }
    }

    /// Returns true if this entity type allows duplicates, false otherwise.
    /// For custom types, this defaults to true and this must be handled by the calling application.
    /// TODO: this logic will need to be expanded once we support specifying entities and attributes in a config file.
    pub fn allows_duplicates(&self) -> bool {
        match self {
            EntityType::Platform => false,
            EntityType::Transaction => false,
            EntityType::Key => true,
            EntityType::Custom(_) => true,
        }
    }
}

pub struct Entity {
    entity_type: EntityType,
    attributes: Vec<asn1::ReportedAttribute>,

    /// How to handle the case where a second Attribute is added of an attribute type that does not
    /// allow duplicates.
    /// false: an error of type PkixErrorCode::DuplicateNotAllowed is returned.
    /// true: the original Attribute is replaced with the new Attribute.
    /// Defaults to false.
    pub replace_if_dup: bool,
}

impl Entity {
    pub fn new(entity_type: EntityType) -> Entity {
        Entity {
            entity_type,
            attributes: Vec::new(),
            replace_if_dup: false,
        }
    }

    pub fn set_entity_type(&mut self, entity_type: EntityType) {
        self.entity_type = entity_type;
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
            replace_if_dup: false,
        }
    }

    /// A simple method for adding Attributes based on the String name of the OID;
    /// the proper OID value will be looked up in internal mapping tables. TODO: add a config file option too.
    ///
    /// This function will automatically assign Attributes to Entities.
    /// To explicitly specify and OID, use add_attribute_by_oid().
    /// For more complex control of Entities, manually construct the ENtity and use add_entity().
    pub fn add_attribute_by_name(&mut self, attrName: String, value: asn1::AttributeValue) -> Result<(), PkixAttestErrorCode> {
        // TODO
        // TODO: is it right to force callers to muck wich asn1::AttributeValue, which is rasn-based, or should we
        // TODO: abstract that with a rust-native struct?
        Err(PkixAttestErrorCode::NotImplemented)
    }

    /// General method for adding Attributes based on OID.
    /// If this is a standard OID from the internal table, then the entity_type may be omitted since we can figure it out.
    /// But if this is a custom OID, then we need to be told the entity_type.
    ///
    pub fn add_attribute_by_oid(&mut self, entity_type: Option<EntityType>, oid: ObjectIdentifier,
                                value: asn1::AttributeValue, replace_if_dup: bool) -> Result<(), PkixAttestErrorCode> {
        // TODO
        Err(PkixAttestErrorCode::NotImplemented)
    }

    pub fn add_entity(&mut self, entity: Entity) -> Result<(), PkixAttestErrorCode> {
        let dup_already_exists: bool = self.entities.iter().any(|e| e.entity_type == entity.entity_type);

        return if dup_already_exists {
            if entity.entity_type.allows_duplicates() {
                // nothing to check, just insert it
                self.entities.push(entity);
                Ok(())
            } else {
                if self.replace_if_dup {
                    // Remove the original.
                    self.entities.retain(|e| e.entity_type != entity.entity_type);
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

#[derive(Debug)]
pub enum PkixAttestErrorCode {
    /// The library does not support the thing you requested.
    NotImplemented,

    /// The Entity or Attribute type that you attempted to add already exists and duplicates are not allowed.
    DuplicateNotAllowed,

    /// An Attribute was attempted to be added to an Entity type to which it cannot belong.
    AttributeEntityMismatch,
}