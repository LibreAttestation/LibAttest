
// use crate::formats::pkixattest::{Entity, PkixPlatformAttribute, PkixTransactionAttribute, PkixKeyAttribute};
use crate::formats::pkixattest;

// TODO: Move all the public types into mod.rs to avoid the extra level of namespace?

/// A measurement value of NULL means that this measurement carries no value;
/// IE it is a flag.
/// The exact semantic will vary depending on the format being encoded.
pub enum MeasurementValue {
    Bytes(Vec<u8>),
    String(String),
    Bool(bool),
    Int(u64),
    Time(u64), // unix time -- is there a more rust-native way to handle time?
    Id(String),
    PkixAttestEntity(PkixAttestEntity),
    Null,
}

pub enum MeasurementType {
    String(String),
    PkixPlatformAttribute(pkixattest::PkixPlatformAttribute),
    PkixTransactionAttribute(pkixattest::PkixTransactionAttribute),
    PkixKeyAttribute(pkixattest::PkixKeyAttribute),
}

pub enum FormatSpecificMetadata {
    PkixAttestMetadata
}

pub struct PkixAttestEntity {
    t: pkixattest::Entity,
    v: Vec<MeasurementValue>,
}

impl PkixAttestEntity {
    pub fn add_measurement(&mut self, value: MeasurementValue) {
        // block recursive PkixAttestEntity
    }
}