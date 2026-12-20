use crate::{AvailableSims, OutputEncoding, hsm_sim};
use attest::attester;
use attest::formats::{self, EvidenceFormat};
use attest::formats::pkixevidence::{PkixEvidence, PkixEvidenceBuilder};
use attest::formats::plainjson::PlainJsonBlob;
use attest::crypto::ak;
use attest::crypto::x509::Certificate;
use attest::codecs;
use std::{
    fs,
    io::{self, Write},
};

pub fn perform_sim(
    sim: &AvailableSims,
    format: Option<formats::SupportedFormat>,
    verbose: bool,
    output_encoding: OutputEncoding,
    signing: SigningOptions,
) {
    match sim {
        AvailableSims::HsmSim => {
            if verbose {
                eprintln!("Generating simulated output with hsm_sim with format: {:?}", format);
            }
            match format.unwrap_or(formats::SupportedFormat::PlainJSON) {
                formats::SupportedFormat::PlainJSON => emit_plain_json(hsm_sim::plain_json(), output_encoding, signing),
                formats::SupportedFormat::PkixEvidence => emit_pkix(hsm_sim::pkix_builder(), output_encoding, signing),
            }
        }
    }
}

/// Just here so that I can step through this in a debugger.
#[test]
fn debug_perform_sim() {
    perform_sim(
        &AvailableSims::HsmSim,
        Some(formats::SupportedFormat::PkixEvidence),
        false,
        OutputEncoding::Base64,
        SigningOptions {
            tbs_only: true,
            ..Default::default()
        },
    );
}

/// One signer-related command-line option, in command-line order.
#[derive(Debug, Clone)]
pub enum Opt {
    Signer,
    SigAlg(attest::SigningAlg),
    AkKey(String),
    AkCertFile(String),
    CertChainFile(String),
    KeyId(String),
}

#[derive(Default)]
pub struct SigningOptions {
    pub tbs_only: bool,
    pub opts: Vec<Opt>,
}

const DEFAULT_AK_KEY: &str = "ak.priv";
const DEFAULT_AK_CERT_FILE: &str = "ak.crt";

#[derive(Default, Debug)]
struct SignerSpec {
    alg: Option<attest::SigningAlg>,
    ak_key: Option<String>,
    ak_cert_file: Option<String>,
    chain_files: Vec<String>,
    key_id: Option<String>,
}

fn set_once<T>(slot: &mut Option<T>, value: T, name: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("{name} may be given at most once per signer"));
    }
    *slot = Some(value);
    Ok(())
}

fn spec_from(events: &[Opt]) -> Result<SignerSpec, String> {
    let mut spec = SignerSpec::default();
    for event in events {
        match event {
            Opt::Signer => unreachable!("group markers are split off before this point"),
            Opt::SigAlg(a) => set_once(&mut spec.alg, *a, "--sig-alg")?,
            Opt::AkKey(f) => set_once(&mut spec.ak_key, f.clone(), "--ak-key")?,
            Opt::AkCertFile(f) => set_once(&mut spec.ak_cert_file, f.clone(), "--ak-cert-file")?,
            Opt::KeyId(k) => set_once(&mut spec.key_id, k.clone(), "--key-id")?,
            Opt::CertChainFile(f) => spec.chain_files.push(f.clone()),
        }
    }
    Ok(spec)
}

/// `--sig-alg` and `--ak-cert-file` are mutually exclusive: the certificate determines the algorithm.
fn check_alg_source(spec: &SignerSpec) -> Result<(), String> {
    if spec.alg.is_some() && spec.ak_cert_file.is_some() {
        return Err("--sig-alg and --ak-cert-file are mutually exclusive (the AK certificate determines the algorithm)".into());
    }
    Ok(())
}

/// Splits the signer options into signers, applying the grouped / ungrouped rules.
fn build_signers(events: &[Opt]) -> Result<Vec<SignerSpec>, String> {
    let grouped = events.iter().any(|e| matches!(e, Opt::Signer));
    if !grouped {
        let mut spec = spec_from(events)?;
        check_alg_source(&spec)?;
        if spec.alg.is_none() && spec.ak_cert_file.is_none() {
            if std::path::Path::new(DEFAULT_AK_CERT_FILE).exists() {
                spec.ak_cert_file = Some(DEFAULT_AK_CERT_FILE.into());
            } else {
                return Err(format!("signing requires --sig-alg or --ak-cert-file (no ./{DEFAULT_AK_CERT_FILE} found), or use --tbs-only to emit unsigned to-be-signed data"));
            }
        }
        if spec.ak_key.is_none() {
            spec.ak_key = Some(DEFAULT_AK_KEY.into());
        }
        return Ok(vec![spec]);
    }
    if !matches!(events.first(), Some(Opt::Signer)) {
        return Err("signer options given before the first --signer; do not mix grouped and ungrouped signer options".into());
    }
    let mut specs = Vec::new();
    for (n, group) in events.split(|e| matches!(e, Opt::Signer)).skip(1).enumerate() {
        let n = n + 1;
        if group.is_empty() {
            return Err(format!("signer group {n} is empty"));
        }
        let spec = spec_from(group).map_err(|e| format!("signer group {n}: {e}"))?;
        check_alg_source(&spec).map_err(|e| format!("signer group {n}: {e}"))?;
        if spec.alg.is_none() && spec.ak_cert_file.is_none() {
            return Err(format!("signer group {n}: one of --sig-alg or --ak-cert-file is required"));
        }
        if spec.ak_key.is_none() {
            return Err(format!("signer group {n}: --ak-key is required"));
        }
        specs.push(spec);
    }
    Ok(specs)
}

pub(super) fn decode_hex_arg(text: &str) -> Result<Vec<u8>, String> {
    if text.is_empty() || text.len() % 2 != 0 || !text.is_ascii() {
        return Err("key ID must be a non-empty even-length hex string".into());
    }
    codecs::hex::decode(text).map_err(|_| "key ID is not valid hex".to_string())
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

fn load_signer(spec: &SignerSpec) -> Result<LoadedSigner, String> {
    check_alg_source(spec)?;
    let key_path = spec.ak_key.as_deref().unwrap_or(DEFAULT_AK_KEY);
    let cert = match &spec.ak_cert_file {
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
    let source = match (&cert, spec.alg) {
        (Some(cert), None) => attest::AlgSource::FromCertificate(cert),
        (None, Some(alg)) => attest::AlgSource::Explicit(alg),
        _ => return Err("exactly one of --sig-alg or --ak-cert-file is required".into()),
    };
    let key_bytes = fs::read(key_path).map_err(|e| {
        if spec.ak_key.as_deref() == Some(DEFAULT_AK_KEY) {
            format!(
                "cannot read the default signing key {key_path}: {e}; provide --ak-key, run `attesttool attest create-ak`, or use --tbs-only"
            )
        } else {
            format!("cannot read signing key {key_path}: {e}")
        }
    })?;
    let key = attest::SigningKey::import_with(source, &key_bytes).map_err(|e| format!("{key_path}: {e}"))?;
    let mut chain = Vec::new();
    for path in &spec.chain_files {
        let data = fs::read(path).map_err(|e| format!("cannot read certificate chain {path}: {e}"))?;
        chain.extend(attest::crypto::x509::parse_certificates(&data).map_err(|e| format!("{path}: {e}"))?);
    }
    let key_id = spec.key_id.as_deref().map(decode_hex_arg).transpose()?;
    // A certificate that conflicts with its key is rejected here, before anything is signed.
    if let Some(cert) = &cert {
        cert.check_matches_signer(&key).map_err(|e| {
            format!(
                "AK certificate {} conflicts with signing key {key_path}: {e}",
                spec.ak_cert_file.as_deref().unwrap_or("")
            )
        })?;
    }
    if cert.is_none() && !chain.is_empty() {
        return Err("--cert-chain-file requires --ak-cert-file".into());
    }
    Ok(LoadedSigner { key, cert, chain, key_id })
}

fn spki_of(key: &attest::SigningKey) -> Result<Vec<u8>, String> {
    use attest::Signer;
    key.subject_public_key_info_der().map_err(|e| e.to_string())
}

/// Signs with the signer. Nothing is returned (and so nothing is written) unless signing succeeds. The result is
/// DER, or with `pem` the PEM text of the Evidence's `to_pem`.
fn sign_pkix(builder: PkixEvidenceBuilder<'static, '_>, opts: &SigningOptions, pem: bool) -> Result<Vec<u8>, String> {
    let specs = build_signers(&opts.opts)?;
    let [spec] = specs.as_slice() else {
        return Err("pkix-evidence Evidence has exactly one signer: give --signer at most once".into());
    };
    let LoadedSigner { key, cert, chain, key_id } = load_signer(spec)?;
    // Declared after `key`, which it borrows.
    let mut builder = builder;
    let mut ak_signer = match cert {
        Some(cert) => ak::AkSigner::from_certificate(cert, chain),
        None => ak::AkSigner::from_spki(spki_of(&key)?),
    };
    if let Some(key_id) = key_id {
        ak_signer = ak_signer.with_key_id(key_id);
    }
    builder.add_signer(ak_signer.with_key(&key)).map_err(|e| e.to_string())?;
    let signed = builder.sign().map_err(|e| e.to_string())?;
    let der = signed.to_der().map_err(|e| e.to_string())?;
    // Act as the draft's Presenter check: what is written must pass a Strict decoder.
    PkixEvidence::from_der(&der, None, None)
        .map_err(|e| format!("the Evidence that was just generated fails Strict decoding: {e}"))?;
    if pem {
        return signed.to_pem().map(String::into_bytes).map_err(|e| e.to_string());
    }
    Ok(der)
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

    let fail = |e: formats::FormatError| -> ! {
        eprintln!("Error parsing input JSON: {e}");
        std::process::exit(1);
    };
    match format.unwrap_or(formats::SupportedFormat::PlainJSON) {
        formats::SupportedFormat::PlainJSON => {
            let blob = plain_json_claims(&buffer).unwrap_or_else(|e| fail(e));
            emit_plain_json(blob, output_encoding, signing);
        }
        formats::SupportedFormat::PkixEvidence => {
            let builder = attester::builder_from_json(&buffer).unwrap_or_else(|e| fail(e));
            emit_pkix(builder, output_encoding, signing);
        }
    }
}

/// Reads flat claims to be written back as plain JSON: arrays and objects are skipped, and so are any signature and
/// certificates.
fn plain_json_claims(json: &str) -> Result<PlainJsonBlob, formats::FormatError> {
    let mut blob = PlainJsonBlob::from_json(json).or_else(|_| {
        // Structured input is good input, which plain JSON cannot hold. For bad input, the library says what is wrong.
        attester::builder_from_json(json)?;
        Err(formats::FormatError::InvalidEncoding("Structured PKIX elements cannot be encoded as plain JSON".to_string()))
    })?;
    blob.claims.retain(|_, value| !value.is_array() && !value.is_object());
    blob.signature = None;
    blob.certs = None;
    Ok(blob)
}

/// Writes the claims as plain JSON, adding the time as `iat` if there is none. Signing options are ignored.
fn emit_plain_json(mut blob: PlainJsonBlob, output_encoding: OutputEncoding, signing: SigningOptions) {
    if matches!(output_encoding, OutputEncoding::Pem) {
        exit_pem_unsupported();
    }
    if signing.tbs_only {
        eprintln!("Error: --tbs-only is only supported with --format pkix-evidence.");
        std::process::exit(1);
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    blob.claims.entry("iat".to_string()).or_insert_with(|| now.into());
    write_unsigned(EvidenceFormat::encode(&blob), formats::SupportedFormat::PlainJSON, output_encoding);
}

/// Adds the timestamp if there is none, and writes the Evidence: signed unless `--tbs-only` was given.
fn emit_pkix(mut builder: PkixEvidenceBuilder<'static, '_>, output_encoding: OutputEncoding, signing: SigningOptions) {
    let pem = matches!(output_encoding, OutputEncoding::Pem);
    if pem && signing.tbs_only {
        exit_pem_unsupported();
    }
    if let Err(e) = attester::add_timestamp(&mut builder) {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
    let fmt = formats::SupportedFormat::PkixEvidence;
    if signing.tbs_only {
        return write_unsigned(EvidenceFormat::encode(&builder), fmt, output_encoding);
    }
    match sign_pkix(builder, &signing, pem) {
        Ok(r) => output(r, &fmt, output_encoding),
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
    }
}

fn exit_pem_unsupported() -> ! {
    eprintln!("Error: --pem is only supported for signed Evidence: use --format pkix-evidence, without --tbs-only.");
    std::process::exit(1);
}

fn write_unsigned(
    encoded: Result<Vec<u8>, formats::FormatError>,
    fmt: formats::SupportedFormat,
    output_encoding: OutputEncoding,
) {
    match encoded {
        Ok(r) => output(r, &fmt, output_encoding),
        Err(e) => {
            eprintln!("Error during encoding: {e}");
            std::process::exit(1);
        }
    }
}

/// Writes `data` in `output_encoding`. For `Pem`, `data` already is the PEM text, which ends in a newline.
pub(super) fn output(data: Vec<u8>, fmt: &formats::SupportedFormat, output_encoding: OutputEncoding) {
    match output_encoding {
        OutputEncoding::Hex => println!("{}", codecs::hex::encode(&data)),
        OutputEncoding::Base64 => println!("{}", codecs::base64::encode(&data)),
        OutputEncoding::Pem => {
            if let Err(error) = io::stdout().lock().write_all(&data) {
                eprintln!("Error writing output: {error}");
            }
        }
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
