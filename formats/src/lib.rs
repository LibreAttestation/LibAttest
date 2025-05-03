// TODO: remove this as the code matures
#![allow(dead_code)]


// mod format_sniffer;
mod pkixattest;


enum Type {
    PlatformAttestation,
    KeyAttestation,
}

enum Format {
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