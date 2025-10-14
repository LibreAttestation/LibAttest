//! Implements:
//! draft-ietf-rats-pkix-key-attestation-01

extern crate alloc;

mod oids;
mod asn1;

use core::borrow::Borrow;
use rasn::prelude::ObjectIdentifier;
use rasn_pkix::{AlgorithmIdentifier, Certificate, SubjectPublicKeyInfo};

// MikeO: figure out what this is, and whether it can be removed for a no_std implementation.
// MikeO: I think it's a guard to prevent complex static constants from being instantiated on library load,
// MikeO: but instead on the first time they are accessed.
use std::sync::LazyLock;


pub enum EntityType {
  Platform,
  Transaction,
  Key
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
    pkixEvidence: asn1::PkixEvidence,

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
            pkixEvidence: asn1::PkixEvidence::new(),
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
        // TODO
        Err(PkixAttestErrorCode::NotImplemented)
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