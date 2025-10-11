pub mod attester_sim;
pub mod types;

use crate::formats::SupportedFormat;

pub struct Attester {
    
    // signing key
}

struct Measurement {
    t: types::MeasurementType,
    v: types::MeasurementValue,
}

impl Attester {
    
    /// Instantiate a new Attester from a json blob of measurements
    pub fn from_json(json: String) -> Attester {
        let mut attester: Attester = Attester {};
        attester
    }
    
    pub fn add_measurement(&mut self, t: types::MeasurementType, v: types::MeasurementValue,) {
        
    }
    
    pub fn set_signing_key(&mut self, /*private key*/) {
        
    }
    
    /// Encodes to the requested format.
    /// If a signing key has been set, then the data will be signed.
    pub fn encode(&self, format: SupportedFormat) -> Vec<u8> {
        vec![0; 0]
    }
}
