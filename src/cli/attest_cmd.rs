use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use attest::formats;
use attest::formats::FormatError;
use attest::formats::FormatError::EncodingError;
use crate::{hsm_sim, AvailableSims};


pub fn perform_sim(sim: &AvailableSims, format: Option<formats::SupportedFormat>, verbose: &bool) {
    match sim {
        AvailableSims::HsmSim => {
            let fmt = format.unwrap_or(formats::SupportedFormat::JSON);
            match hsm_sim::doBasicAttest(&fmt) {
                Ok(r) => {
                    match fmt {
                        formats::SupportedFormat::JSON => {
                            println!("{}", String::from_utf8(r).unwrap());
                        }
                        _ => {  // everything else is probably binary, so base64 it first.
                            println!("{:?}", BASE64_STANDARD.encode(&r));
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Error during encoding: {:?}.", e);
                },
            }
        }
    }

}