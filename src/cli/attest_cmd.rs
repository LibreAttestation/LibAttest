use crate::{AvailableSims, SupportedFormat, hsm_sim};
use attest::attester::Attester;
use attest::formats;
use attest::formats::FormatError;
use attest::formats::FormatError::EncodingError;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use std::{fs, io};

pub fn perform_sim(sim: &AvailableSims, format: Option<formats::SupportedFormat>, verbose: &bool) {
    match sim {
        AvailableSims::HsmSim => {
            if *verbose {
                println!("Generating simulated output with hsm_sim with format: {:?}", format);
            }
            let fmt = format.unwrap_or(formats::SupportedFormat::PlainJSON);
            match hsm_sim::do_basic_attest(&fmt) {
                Ok(r) => output(r, &fmt),
                Err(e) => eprintln!("Error during encoding: {:?}.", e),
            }
        }
    }
}

pub fn parse_input(infile: &Option<String>, format: Option<formats::SupportedFormat>, verbose: &bool) {
    if *verbose {
        println!("Parsing input with format: {:?}", format);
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
        Ok(r) => output(r, &fmt),
        Err(e) => eprintln!("Error during encoding: {:?}.", e),
    };
}

fn output(data: Vec<u8>, fmt: &formats::SupportedFormat) {
    match fmt {
        formats::SupportedFormat::PlainJSON => {
            println!("{}", String::from_utf8(data).unwrap());
        }
        _ => {
            // everything else is probably binary, so base64 it first.
            println!("{:?}", BASE64_STANDARD.encode(&data));
        }
    };
}
