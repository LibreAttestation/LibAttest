// TODO: remove this as the code matures
// An attribute to hide warnings for unused code.
#![allow(dead_code)]
#![allow(unused_imports)]
#![allow(unused_variables)]


use crate::formats::FormatMetadata;
use crate::formats::SupportedEncoding;
use crate::formats::SupportedFormat;
use crate::formats::dummyattest::DummyAttest;

/// Will not decode the data, but will instead iterate through all supported formats
/// and return a FormatMetadata for each supported format for which the data appears to parse successfully.
/// This function simply calls sniff_as() with all supported formats.
/// A word of caution: Sniffers can be wrong! Especially for formats with similar syntax.
/// If the application has any context knowledge about what formats it is expecting, then it is
/// highly recommended to call sniff_as() with a more constrained list of encodings to try.
pub fn sniff(bytes: Vec<u8>) -> Option<Vec<FormatMetadata<'static>>> {
    // TODO -- iterate the supported types and try each with sniff_as.
    None
}


pub fn sniff_as(bytes: Vec<u8>, encodings_to_try: Vec<SupportedEncoding>) -> Option<Vec<FormatMetadata<'static>>> {
    // TODO -- try each supported encoding.
    None
}

/// Tries all known formats, returning when it finds the first one that parses successfully, 
/// returns None if no supported formats parse successfully.
/// May cause unexpected behaviour can be successfully parsed under multiple
/// supported formats, so it is better to use [sniff_as] if you know the format.
pub fn decode_with_sniffer(bytes: Vec<u8>) -> Option<SupportedFormat> {

    // DummyAttest
    match DummyAttest::decode(&bytes) {
        Ok(res) =>
            return Some(SupportedFormat::DummyAttest(res) ),
        Err(_) => {}  // ignore error and continue to next format.
    }


    None
}