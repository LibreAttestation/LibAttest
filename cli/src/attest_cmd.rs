use crate::OutputEncoding;
use attest::attester::{self, AttesterError};
use attest::codecs;
use attest::crypto::ak;
use attest::crypto::x509::Certificate;
use attest::formats;
use attest::Signer;
use std::{
    fs,
    io::{self, Write},
};

const DEFAULT_AK_KEY: &str = "ak.priv";
const DEFAULT_AK_CERT_FILE: &str = "ak.crt";

/// The options that configure the signer. clap rejects a repeated one, and `--sig-alg` with `--ak-cert-file`.
#[derive(Default)]
pub struct SigningOptions {
    pub tbs_only: bool,
    pub sig_alg: Option<attest::SigningAlg>,
    pub ak_key: Option<String>,
    pub ak_cert_file: Option<String>,
    pub chain_files: Vec<String>,
    pub key_id: Option<String>,
}

/// The signer's files, loaded. The `AkSigner` is made from this, and the key attached with `with_key` when
/// registering, since the builder borrows keys rather than owning them.
struct LoadedSigner {
    key: attest::SigningKey,
    /// The AK certificate, checked against the key.
    cert: Option<Certificate>,
    /// Intermediate certificates; empty without `cert`.
    chain: Vec<Certificate>,
    key_id: Option<Vec<u8>>,
}

fn load_signer(opts: &SigningOptions) -> Result<LoadedSigner, String> {
    let key_path = opts.ak_key.as_deref().unwrap_or(DEFAULT_AK_KEY);
    // Without --sig-alg or --ak-cert-file, the default certificate decides, if there is one.
    let cert_path = match (&opts.ak_cert_file, opts.sig_alg) {
        (None, None) if std::path::Path::new(DEFAULT_AK_CERT_FILE).exists() => Some(DEFAULT_AK_CERT_FILE),
        (None, None) => {
            return Err(format!("signing requires --sig-alg or --ak-cert-file (no ./{DEFAULT_AK_CERT_FILE} found), or use --tbs-only to emit unsigned to-be-signed data"));
        }
        (path, _) => path.as_deref(),
    };
    let cert = match cert_path {
        Some(path) => {
            let data = fs::read(path).map_err(|e| format!("cannot read AK certificate {path}: {e}"))?;
            let mut certs = attest::crypto::x509::parse_certificates(&data).map_err(|e| format!("{path}: {e}"))?;
            if certs.len() != 1 {
                return Err(format!("{path}: the AK certificate file must contain exactly one certificate"));
            }
            certs.pop()
        }
        None => None,
    };
    let source = match (&cert, opts.sig_alg) {
        (Some(cert), None) => attest::AlgSource::FromCertificate(cert),
        (None, Some(alg)) => attest::AlgSource::Explicit(alg),
        _ => return Err("exactly one of --sig-alg or --ak-cert-file is required".into()),
    };
    let key_bytes = fs::read(key_path).map_err(|e| {
        if key_path == DEFAULT_AK_KEY {
            format!(
                "cannot read the default signing key {key_path}: {e}; provide --ak-key, run `attesttool attest create-ak`, or use --tbs-only"
            )
        } else {
            format!("cannot read signing key {key_path}: {e}")
        }
    })?;
    let key = attest::SigningKey::import_with(source, &key_bytes).map_err(|e| format!("{key_path}: {e}"))?;
    let mut chain = Vec::new();
    for path in &opts.chain_files {
        let data = fs::read(path).map_err(|e| format!("cannot read certificate chain {path}: {e}"))?;
        chain.extend(attest::crypto::x509::parse_certificates(&data).map_err(|e| format!("{path}: {e}"))?);
    }
    let key_id = opts.key_id.as_deref().map(codecs::hex::decode).transpose().map_err(|e| format!("--key-id: {e}"))?;
    // A certificate that conflicts with its key is rejected here, before anything is signed.
    if let Some(cert) = &cert {
        cert.check_matches_signer(&key).map_err(|e| {
            format!(
                "AK certificate {} conflicts with signing key {key_path}: {e}",
                cert_path.unwrap_or("")
            )
        })?;
    }
    if cert.is_none() && !chain.is_empty() {
        return Err("--cert-chain-file requires --ak-cert-file".into());
    }
    Ok(LoadedSigner { key, cert, chain, key_id })
}

pub fn parse_input(
    infile: &Option<String>,
    format: Option<formats::SupportedFormat>,
    verbose: bool,
    output_encoding: OutputEncoding,
    signing: SigningOptions,
) {
    if verbose {
        eprintln!("Parsing input with format: {:?}", format);
    }

    let mut buffer = String::new();
    match infile {
        Some(file_path) => match fs::read_to_string(file_path) {
            Ok(text) => buffer = text,
            Err(e) => {
                eprintln!("Error: cannot read {file_path}: {e}");
                std::process::exit(1);
            }
        },
        None => {
            // grab the input from stdin
            if let Err(e) = io::Read::read_to_string(&mut io::stdin(), &mut buffer) {
                eprintln!("Error reading stdin: {e}");
                std::process::exit(1);
            }
        }
    }

    let format = format.unwrap_or(formats::SupportedFormat::PkixEvidence);
    let pem = matches!(output_encoding, OutputEncoding::Pem);
    match attest(format, &buffer, &signing, pem) {
        Ok(data) => output(data, output_encoding),
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    }
}

/// Loads the signer, unless only the to-be-signed data is requested, then chains to the library's [`attester::attest_json_claims`]. The error
/// is the whole line to print.
fn attest(
    format: formats::SupportedFormat,
    claims: &str,
    signing: &SigningOptions,
    pem: bool,
) -> Result<Vec<u8>, String> {
    let error = |e: AttesterError| match e {
        AttesterError::Claims(e) => format!("Error parsing input JSON: {e}"),
        AttesterError::Evidence(e) => format!("Error: {e}"),
    };
    if signing.tbs_only {
        return attester::attest_json_claims(format, claims, None, pem).map_err(error);
    }
    let LoadedSigner { key, cert, chain, key_id } = load_signer(signing).map_err(|e| format!("Error: {e}"))?;
    let mut ak_signer = match cert {
        Some(cert) => ak::AkSigner::from_certificate(cert, chain),
        None => ak::AkSigner::from_spki(key.subject_public_key_info_der().map_err(|e| format!("Error: {e}"))?),
    };
    if let Some(key_id) = key_id {
        ak_signer = ak_signer.with_key_id(key_id);
    }
    attester::attest_json_claims(format, claims, Some(ak_signer.with_key(&key)), pem).map_err(error)
}

/// Writes `data` in `output_encoding`. For `Pem`, `data` already is the PEM text, which ends in a newline.
pub(super) fn output(data: Vec<u8>, output_encoding: OutputEncoding) {
    match output_encoding {
        OutputEncoding::Hex => println!("{}", codecs::hex::encode(&data)),
        OutputEncoding::Base64 => println!("{}", codecs::base64::encode(&data)),
        OutputEncoding::Raw | OutputEncoding::Pem => {
            if let Err(error) = io::stdout().lock().write_all(&data) {
                eprintln!("Error writing output: {error}");
            }
        }
    }
}
