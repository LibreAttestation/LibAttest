//! `attesttool endorse countersign`: an Endorser's countersignature on pkix-evidence Evidence.

use std::fs;

use attest::crypto::x509::{parse_certificates, Certificate};
use attest::formats::pkixevidence::{PkixEvidence, Unverified};
use attest::formats::{EvidenceFormat, SupportedFormat};

use crate::OutputEncoding;
use crate::attest_cmd::output;
use attest::codecs;
use crate::verify_cmd::{InputEncoding, read_input, sniff_encoding_and_decode};

pub(super) struct Options<'a> {
    pub in_file: Option<&'a str>,
    pub ek_key: &'a str,
    pub ek_cert_file: Option<&'a str>,
    pub sig_alg: Option<attest::SigningAlg>,
    pub key_id: Option<&'a str>,
    pub chain_files: &'a [String],
    /// `None` keeps the input's encoding.
    pub output_encoding: Option<OutputEncoding>,
}

/// Reads the Evidence, countersigns it and writes it to stdout. On an error nothing is written.
pub(super) fn run(options: &Options<'_>) -> Result<(), String> {
    let key_id = options.key_id.map(codecs::hex::decode).transpose().map_err(|e| format!("--key-id: {e}"))?;

    let (input, input_encoding) = sniff_encoding_and_decode(read_input(options.in_file)?)?;
    let output_encoding = options.output_encoding.unwrap_or_else(|| match input_encoding {
        InputEncoding::Hex => OutputEncoding::Hex,
        InputEncoding::Base64 => OutputEncoding::Base64,
        InputEncoding::Raw if input.trim_ascii_start().starts_with(b"-----BEGIN ") => OutputEncoding::Pem,
        InputEncoding::Raw => OutputEncoding::Raw,
    });
    // Strict, so that what is written is not something LibAttest rejects.
    let mut evidence = PkixEvidence::<Unverified>::decode(&input)
        .map_err(|error| format!("the input is not valid {:?} evidence: {error}", SupportedFormat::PkixEvidence))?;

    let certificate = match options.ek_cert_file {
        Some(path) => {
            let mut certificates = read_certificate_file(path)?;
            if certificates.len() != 1 {
                return Err(format!("{path}: the EK certificate file must contain exactly one certificate"));
            }
            certificates.pop()
        }
        None => None,
    };
    let source = match (&certificate, options.sig_alg) {
        (Some(certificate), None) => attest::AlgSource::FromCertificate(certificate),
        (None, Some(alg)) => attest::AlgSource::Explicit(alg),
        _ => return Err("exactly one of --sig-alg or --ek-cert-file is required".into()),
    };
    let path = options.ek_key;
    let key_bytes = fs::read(path).map_err(|error| format!("cannot read EK private key {path}: {error}"))?;
    let key = attest::SigningKey::import_with(source, &key_bytes).map_err(|error| format!("{path}: {error}"))?;
    let mut chain = Vec::new();
    for path in options.chain_files {
        chain.extend(read_certificate_file(path)?);
    }
    let chain: Vec<&Certificate> = chain.iter().collect();

    evidence
        .countersign(&key, certificate.as_ref(), key_id.as_deref(), Some(&chain), &[])
        .map_err(|error| format!("cannot countersign: {error}"))?;
    let data = match output_encoding {
        OutputEncoding::Pem => evidence.to_pem().map(String::into_bytes),
        _ => evidence.to_der(),
    }
    .map_err(|error| error.to_string())?;
    output(data, output_encoding);
    Ok(())
}

fn read_certificate_file(path: &str) -> Result<Vec<Certificate>, String> {
    let data = fs::read(path).map_err(|error| format!("cannot read certificate {path}: {error}"))?;
    parse_certificates(&data).map_err(|error| format!("{path}: {error}"))
}
