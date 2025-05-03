// TODO: remove this as the code matures
#![allow(dead_code)]


// mod format_sniffer;
pub mod pkixattest;


pub enum Type {
  PlatformAttestation,
  KeyAttestation,
}

pub enum Formats {
  PkixAttestation,
}


/*
/// Factory function for creating an instance of a format.
/// Takes a String to isolate the caller from specific code in the
/// Formats module that might be compiled out with conditional compilation flags.
/// See documentation for supported formats.
pub fn Factory(format: &String) -> Format {
    match format {
        "PkixAttestation" => {
            // TODO: construct a PkixAttestation object
        }
    }
}
*/