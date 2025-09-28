// TODO: remove this as the code matures
// An attribute to hide warnings for unused code.
#![allow(dead_code)]
#![allow(unused_imports)]
#![allow(unused_variables)]


use crate::formats::FormatMetadata;
use crate::formats::SupportedEncoding;
use crate::formats::SupportedFormat;
use crate::formats::dummyattest::DummyAttest;

pub fn sniff(bytes: Vec<u8>) -> Option<FormatMetadata<'static>> {
    // TODO -- iterate the supported types and try each with sniff_as.
    None
}


pub fn sniff_as(bytes: Vec<u8>, encoding: SupportedEncoding) -> Option<FormatMetadata<'static>> {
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