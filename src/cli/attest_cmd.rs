use crate::{AvailableSims, OutputEncoding, SupportedFormat, hsm_sim};
use attest::attester::Attester;
use attest::formats;
use attest::formats::FormatError;
use attest::formats::FormatError::EncodingError;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use std::{
    fs,
    io::{self, Write},
};

pub fn perform_sim(
    sim: &AvailableSims,
    format: Option<formats::SupportedFormat>,
    verbose: bool,
    output_encoding: OutputEncoding,
) {
    match sim {
        AvailableSims::HsmSim => {
            if verbose {
                eprintln!("Generating simulated output with hsm_sim with format: {:?}", format);
            }
            let fmt = format.unwrap_or(formats::SupportedFormat::PlainJSON);
            match hsm_sim::do_basic_attest(&fmt) {
                Ok(r) => output(r, &fmt, output_encoding),
                Err(e) => eprintln!("Error during encoding: {:?}.", e),
            }
        }
    }
}

/// Just here so that I can step through this in a debugger.
#[test]
fn debug_perform_sim() {
    perform_sim(
        &AvailableSims::HsmSim,
        Some(formats::SupportedFormat::PkixAttest),
        false,
        OutputEncoding::Base64,
    );
}

pub fn parse_input(
    infile: &Option<String>,
    format: Option<formats::SupportedFormat>,
    verbose: bool,
    output_encoding: OutputEncoding,
) {
    if verbose {
        eprintln!("Parsing input with format: {:?}", format);
    }

    let mut buffer = String::new();
    match infile {
        Some(file_path) => {
            // Read the input from the file
            buffer = fs::read_to_string(file_path).expect("Error: File could not be read.");
            // TODO: this is a bit of a gnarly error / panic if the file doesn't exist,
            // TODO: but I don't know enough yet about Rust error handling to do this cleanly.
            // TODO: cleanly would be to eprintln! something and return.
        }
        None => {
            // grab the input from stdin
            let stdin = io::stdin(); // We get `Stdin` here.
            _ = stdin.read_line(&mut buffer);
        }
    }

    let mut attester: Attester = Attester::from_json(buffer);

    let fmt = format.unwrap_or(formats::SupportedFormat::PlainJSON);
    match attester.encode(&fmt) {
        Ok(r) => output(r, &fmt, output_encoding),
        Err(e) => eprintln!("Error during encoding: {:?}.", e),
    };
}

fn output(data: Vec<u8>, fmt: &formats::SupportedFormat, output_encoding: OutputEncoding) {
    match output_encoding {
        OutputEncoding::Hex => println!("{}", encode_hex(&data)),
        OutputEncoding::Base64 => println!("{}", BASE64_STANDARD.encode(&data)),
        OutputEncoding::Raw => match fmt {
            formats::SupportedFormat::PlainJSON => {
                println!("{}", String::from_utf8(data).unwrap());
            }
            _ => {
                if let Err(error) = io::stdout().lock().write_all(&data) {
                    eprintln!("Error writing output: {error}");
                }
            }
        },
    }
}

fn encode_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(data.len() * 2);
    for byte in data {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}
