use crate::{AvailableSims, OutputEncoding, hsm_sim};
use attest::attester::Attester;
use attest::formats;
use attest::formats::EvidenceFormat;
use attest::crypto::ak;
use attest::crypto::x509::Certificate;
use attest::formats::pkixattest::{AkSigner, SignedPkixEvidence};
use attest::formats::pkixattest_cms;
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
            let fmt = format.unwrap_or(formats::SupportedFormat::PlainJSON);
            let mut attester = hsm_sim::basic_attester();
            emit(&mut attester, fmt, output_encoding, signing);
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

/// One signer's files, loaded. Each format makes its own `AkSigner` from this, and attaches the key with
/// `with_key` when registering, since the builders borrow keys rather than owning them.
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

/// Signs with every signer. Each key file is read once, and every key is kept in memory until
/// the Evidence is signed. Nothing is returned (and so nothing is written) unless every signer
/// succeeds. The result is DER, or with `pem` the PEM text of `SignedPkixEvidence::to_pem`.
fn sign_pkix(attester: &mut Attester, opts: &SigningOptions, pem: bool) -> Result<Vec<u8>, String> {
    let specs = build_signers(&opts.opts)?;
    // Validate every key ID up front, before any key is loaded.
    for (n, spec) in specs.iter().enumerate() {
        if let Some(k) = &spec.key_id {
            decode_hex_arg(k).map_err(|e| format!("signer {}: {e}", n + 1))?;
        }
    }
    let mut builder = attester.pkix_builder().map_err(|e| e.to_string())?;

    // The builder borrows the keys, so the keys and the AkSigners live in separate Vecs: a key can't
    // be borrowed by an AkSigner held in the same Vec. Each AkSigner gets its key attached and is
    // moved into the builder.
    let mut keys = Vec::with_capacity(specs.len());
    let mut ak_signers = Vec::with_capacity(specs.len());
    for (n, spec) in specs.iter().enumerate() {
        let LoadedSigner { key, cert, chain, key_id } =
            load_signer(spec).map_err(|e| format!("signer {}: {e}", n + 1))?;
        let mut ak_signer = match cert {
            Some(cert) => AkSigner::from_certificate(cert, chain),
            None => AkSigner::from_spki(spki_of(&key).map_err(|e| format!("signer {}: {e}", n + 1))?),
        };
        if let Some(key_id) = key_id {
            ak_signer = ak_signer.with_key_id(key_id);
        }
        keys.push(key);
        ak_signers.push(ak_signer);
    }
    for (n, (ak_signer, key)) in ak_signers.into_iter().zip(&keys).enumerate() {
        builder.add_signer(ak_signer.with_key(key)).map_err(|e| format!("signer {}: {e}", n + 1))?;
    }
    let signed = builder.sign().map_err(|e| e.to_string())?;
    let der = EvidenceFormat::encode(&signed).map_err(|e| e.to_string())?;
    // Act as the draft's Presenter check: what is written must pass a Strict decoder.
    SignedPkixEvidence::from_der(&der, None, None)
        .map_err(|e| format!("the Evidence that was just generated fails Strict decoding: {e}"))?;
    if pem {
        return signed.to_pem().map(String::into_bytes).map_err(|e| e.to_string());
    }
    Ok(der)
}

/// Like [`sign_pkix`], for the CMS envelope, which has exactly one signer.
fn sign_pkix_cms(attester: &mut Attester, opts: &SigningOptions, pem: bool) -> Result<Vec<u8>, String> {
    let specs = build_signers(&opts.opts)?;
    let [spec] = specs.as_slice() else {
        return Err("pkix-attest-cms Evidence has exactly one signer: give --signer at most once".into());
    };
    let mut builder = attester.pkix_cms_builder().map_err(|e| e.to_string())?;
    let LoadedSigner { key, cert, chain, key_id } = load_signer(spec)?;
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
    pkixattest_cms::PkixEvidence::from_der(&der, None, None)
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

    let mut attester: Attester = match Attester::try_from_json(buffer) {
        Ok(attester) => attester,
        Err(e) => {
            eprintln!("Error parsing input JSON: {e}");
            std::process::exit(1);
        }
    };

    let fmt = format.unwrap_or(formats::SupportedFormat::PlainJSON);
    emit(&mut attester, fmt, output_encoding, signing);
}

/// Encodes the attester's claims in `fmt`. PKIX output is signed unless `--tbs-only` was
/// given; signing options are ignored for plain JSON.
fn emit(attester: &mut Attester, fmt: formats::SupportedFormat, output_encoding: OutputEncoding, signing: SigningOptions) {
    let is_cms = matches!(fmt, formats::SupportedFormat::PkixAttestCms);
    let is_pkix = is_cms || matches!(fmt, formats::SupportedFormat::PkixAttest);
    let pem = matches!(output_encoding, OutputEncoding::Pem);
    if pem && (!is_pkix || signing.tbs_only) {
        eprintln!("Error: --pem is only supported for signed Evidence: use --format pkix-attest or pkix-attest-cms, without --tbs-only.");
        std::process::exit(1);
    }
    if !is_pkix && signing.tbs_only {
        eprintln!("Error: --tbs-only is only supported with --format pkix-attest or pkix-attest-cms.");
        std::process::exit(1);
    }
    if is_pkix && !signing.tbs_only {
        let sign = if is_cms { sign_pkix_cms } else { sign_pkix };
        match sign(attester, &signing, pem) {
            Ok(r) => output(r, &fmt, output_encoding),
            Err(e) => {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    match attester.encode_unsigned(&fmt) {
        Ok(r) => output(r, &fmt, output_encoding),
        Err(e) => {
            eprintln!("Error during encoding: {e}");
            std::process::exit(1);
        }
    };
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
