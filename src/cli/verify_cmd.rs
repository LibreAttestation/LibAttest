// TODO: remove this as the code matures
// An attribute to hide warnings for unused code.
#![allow(dead_code)]
#![allow(unused_imports)]
#![allow(unused_variables)]

// use attest::formats::dummyattest::DummyAttest;
use attest::formats::SupportedFormat;
// use attest::formats::format_sniffer;

use std::io;
// use std::io::Error;

use base64::prelude::*;

// pub fn verify(format: Option<String>) {
//     // First, read the input from stdin
//     let input = String::new();
//     match io::stdin().read_line(&mut input) {  // compile error: cannot borrow as mutable
//       Ok(_) => {}
//       Err(err) => {
//         eprintln!("The Verify command requires the data to be verified on stdin.");
//         std::process::exit(-1);
//       },
//     }

//     let bytes = BASE64_STANDARD.decode(input);


//     let mut attr: SupportedFormat;
    // match format.as_str() {  // compile error: method not found in `Option<std::string::String>`
    //   Some("dummyattest") => {
    //     attr = DummyAttest::decode(bytes);
    //     // TODO handle error
    //   }
    //   Some(f) => {
    //     eprintln!("Format {} not supported. Options are: \n\t\"dummyattest\"", f);
    //     std::process::exit(-1);
    //   }
    //   // if format is empty, then sniff
    //   None => {
    //     attr = format_sniffer::decode_with_sniffer(bytes)
    //                     .unwrap_or_else(|| {
    //                       eprintln!("Could not decode input using the format sniffer. If you know what format it is, try again with an explicit format.");
    //                       std::process::exit(-1);
    //                     } )
    //   }
    // }

    // TODO: add a ::verify() to `impl DummyAttest`

// }
