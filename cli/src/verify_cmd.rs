use std::fs;
use std::io::{self, Read, Write};

use chrono::{DateTime, NaiveDate, NaiveDateTime};

use attest::codecs;
use attest::crypto;
use attest::formats::format_sniffer::decode_with_sniffer;
use attest::formats::{decode_as_with, AttestationData, FormatError, Strictness, SupportedFormat};
use attest::formats::pkixattest_cms::{Attribute, CountersignatureReport, SignerIdentifier};
use attest::verifier::{ResultEncoding, SignatureStatus, VerificationReport, VerifiedAttestationData, Verifier};

/// Files that configure trust. AK and EK trust are separate. For pkix-attest Evidence, `ak_keys` excludes
/// `ak_certs` and `ca_certs`, and there are no EK files.
pub(super) struct TrustedKeyFiles<'a> {
    pub ak_keys: &'a [String],
    pub ak_certs: &'a [String],
    pub ca_certs: &'a [String],
    pub ek_keys: &'a [String],
    pub ek_certs: &'a [String],
    pub ek_ca_certs: &'a [String],
}

/// What `verify` does with the Evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
    /// Verify and print the verification report.
    Verify,
    /// Verify, and print the format, the Evidence and the report.
    Display,
    /// Print the format and the Evidence; no verification.
    DisplayNoVerify,
}

pub(super) fn run(
    mode: Mode,
    input_file: Option<&str>,
    format: Option<SupportedFormat>,
    trust_files: &TrustedKeyFiles<'_>,
    verification_time: Option<u64>,
    verbose: bool,
) -> i32 {
    match run_inner(mode, input_file, format, trust_files, verification_time, verbose) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("Error: {error}");
            2
        }
    }
}

fn run_inner(
    mode: Mode,
    input_file: Option<&str>,
    format: Option<SupportedFormat>,
    trust_files: &TrustedKeyFiles<'_>,
    verification_time: Option<u64>,
    verbose: bool,
) -> Result<i32, String> {
    let input = read_input(input_file)?;
    let (input, input_encoding) = sniff_encoding_and_decode(input)?;
    if verbose {
        eprintln!("Input encoding detected as {input_encoding:?}");
    }

    // With --format the data must be in exactly that format; otherwise the format is sniffed.
    let data = match format {
        Some(format) => decode_as_with(&input, format, Strictness::Lenient)
            .map_err(|error| format!("the input is not valid {format:?} evidence: {error}"))?,
        None => decode_with_sniffer(input.clone())
            .ok_or_else(|| "the input is not in any recognized evidence format".to_string())?,
    };
    if verbose {
        eprintln!("Format: {}", data.format_metadata().name);
    }
    let is_cms = matches!(data, AttestationData::PkixEvidenceCms(_) | AttestationData::SignedPkixEvidenceCms(_));
    if mode == Mode::DisplayNoVerify {
        // The unsigned CMS payload has no marker of its own; signed CMS Evidence says `"verified": false` itself.
        let marker = matches!(data, AttestationData::PkixEvidenceCms(_)).then_some(false);
        if is_cms {
            eprintln!("Warning: NOT VERIFIED. Do not rely on anything shown here.");
        }
        println!("{}", display_json(&data, None, None, marker)?);
        return Ok(0);
    }
    // Only signed PKIX Evidence has signatures to verify.
    let format = match data {
        AttestationData::SignedPkixEvidence(_) => SupportedFormat::PkixAttest,
        AttestationData::SignedPkixEvidenceCms(_) => SupportedFormat::PkixAttestCms,
        _ => {
            let what = match data {
                AttestationData::PkixEvidence(_) => "unsigned PkixAttest TbsEvidence".to_string(),
                AttestationData::PkixEvidenceCms(_) => "unsigned PkixAttestCms PkixEvidence".to_string(),
                _ => format!("{} data", data.format_metadata().name),
            };
            return Err(format!("{what} cannot be verified; use --display-no-verify to display it"));
        }
    };
    if !is_cms {
        if !trust_files.ak_keys.is_empty() && !(trust_files.ak_certs.is_empty() && trust_files.ca_certs.is_empty()) {
            return Err("--ak-key cannot be used with --ak-cert or --ca-certs for pkix-attest Evidence".into());
        }
        if !(trust_files.ek_keys.is_empty() && trust_files.ek_certs.is_empty() && trust_files.ek_ca_certs.is_empty()) {
            return Err("--ek-key, --ek-cert and --ek-ca-certs apply only to pkix-attest-cms Evidence".into());
        }
    }
    if let AttestationData::SignedPkixEvidenceCms(evidence) = &data {
        if let (true, Some(signer_info)) = (verbose, evidence.signer_info()) {
            eprintln!("Signer: {}", describe_sid(&signer_info.sid));
        }
    }
    let mut verifier =
        Verifier::new_with(input, Some(format), Strictness::Lenient).map_err(|error| error.to_string())?;

    // Read bare ak key files
    for path in trust_files.ak_keys {
        let key = fs::read(path).map_err(|error| format!("cannot read AK public key {path}: {error}"))?;
        verifier
            .add_ak_key(key)
            .map_err(|error| format!("--ak-key {path}: {error}"))?;
    }
    // Read AK certificate files
    let ak_certs = read_certificates(trust_files.ak_certs, "AK certificates")?;
    let ak_cert_count = ak_certs.len();
    verifier.add_ak_certificates(ak_certs);
    // Read CA certificate files
    let ca_certs = read_certificates(trust_files.ca_certs, "CA certificates")?;
    let ca_count = ca_certs.len();
    verifier.add_trust_anchors(ca_certs);
    // EK trust, for countersignatures
    for path in trust_files.ek_keys {
        let key = fs::read(path).map_err(|error| format!("cannot read EK public key {path}: {error}"))?;
        verifier
            .add_ek_key(key)
            .map_err(|error| format!("--ek-key {path}: {error}"))?;
    }
    verifier.add_ek_certificates(read_certificates(trust_files.ek_certs, "EK certificates")?);
    verifier.add_ek_trust_anchors(read_certificates(trust_files.ek_ca_certs, "EK CA certificates")?);

    // Parse the verification at time
    if let Some(time) = verification_time {
        verifier.set_verification_time(time);
    }
    if verbose {
        eprintln!(
            "Parsed {} Evidence; loaded  {ak_cert_count} AK \
             certificates, and {ca_count} CA certificates",
            data.format_metadata().name,
        );
    }

    let (report, verified) = verifier.verify_with_data();
    let passed = report.success;
    // The Evidence was decoded Lenient, so say what it contained that this tool does not recognize. The same
    // items are in the JSON report, under "ignored".
    for item in &report.ignored {
        eprintln!("Warning: ignored unrecognized {item}");
    }
    for (index, countersignature) in report.countersignatures.iter().enumerate() {
        print_countersignature(index + 1, countersignature);
    }
    if verbose {
        eprintln!(
            "Verification result: {}",
            if passed { "passed" } else { "failed" }
        );
    }
    if mode == Mode::Display {
        // Verified Evidence says so itself; take it from the Verifier, which checked it.
        let verified_json = match verified {
            Some(VerifiedAttestationData::PkixEvidenceCms(evidence)) => Some(evidence.to_json()),
            _ => None,
        };
        println!("{}", display_json(&data, verified_json, Some(&report), None)?);
        return Ok(if passed { 0 } else { 1 });
    }
    let output = report
        .encode(ResultEncoding::Json)
        .map_err(|error| format!("cannot serialize verification report: {error}"))?;
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(&output)
        .map_err(|error| format!("cannot write verification report: {error}"))?;
    stdout
        .write_all(b"\n")
        .map_err(|error| format!("cannot write verification report: {error}"))?;
    Ok(if passed { 0 } else { 1 })
}

/// The whole of the Evidence file, or of stdin.
pub(super) fn read_input(input_file: Option<&str>) -> Result<Vec<u8>, String> {
    match input_file {
        Some(path) => fs::read(path).map_err(|error| format!("cannot read Evidence file {path}: {error}")),
        None => {
            let mut input = Vec::new();
            io::stdin()
                .read_to_end(&mut input)
                .map_err(|error| format!("cannot read Evidence from stdin: {error}"))?;
            Ok(input)
        }
    }
}

fn describe_sid(sid: &SignerIdentifier) -> String {
    match sid {
        SignerIdentifier::SubjectKeyIdentifier(key_id) => {
            format!("subjectKeyIdentifier {}", codecs::hex::encode(key_id))
        }
        SignerIdentifier::IssuerAndSerialNumber(sid) => {
            format!("issuerAndSerialNumber, serial number {}", sid.serial_number)
        }
    }
}

/// Writes one countersignature to stderr. Unless its status is `ok`, everything in it is unverified input, which
/// anyone may have added to the Evidence.
fn print_countersignature(number: usize, report: &CountersignatureReport) {
    // Text from the Evidence must not control the terminal.
    let printable = |text: &str| text.chars().map(|c| if c.is_control() { '?' } else { c }).collect::<String>();
    let status = match report.status {
        None => "not verified (no EK trust given)".to_string(),
        Some(status) => serde_json::to_value(status)
            .ok()
            .and_then(|value| value.as_str().map(str::to_string))
            .unwrap_or_else(|| format!("{status:?}")),
    };
    let message = report.status_msg.as_deref().map(|message| format!(": {}", printable(message))).unwrap_or_default();
    eprintln!("Countersignature {number}: {status}{message}");
    let verified = matches!(report.status, Some(SignatureStatus::Ok));
    let mark = if verified { "" } else { " (unverified)" };
    if let Some(identity) = &report.ek_identity {
        eprintln!("  EK{mark}: {}", printable(identity));
    }
    for attribute in &report.attrs {
        eprintln!("  signed attribute{mark} {}", describe_attribute(attribute));
    }
    for attribute in &report.unsigned_attrs {
        eprintln!("  unsigned attribute (unverified) {}", describe_attribute(attribute));
    }
}

/// The OID, and the DER of each value in hexadecimal.
fn describe_attribute(attribute: &Attribute) -> String {
    let values: Vec<String> =
        attribute.attr_values.to_vec().into_iter().map(|value| codecs::hex::encode(value.as_bytes())).collect();
    format!("{}: {}", attribute.attr_type, values.join(", "))
}

/// Pretty JSON of `{"format": ..., "evidence": ..., "verification": ...}`; the last is present only
/// when a report is given. `evidence` replaces the rendering of `data` if given, and `verified`, if given, is added
/// to the document.
fn display_json(
    data: &AttestationData<'static>,
    evidence: Option<Result<String, FormatError>>,
    report: Option<&VerificationReport>,
    verified: Option<bool>,
) -> Result<String, String> {
    let mut document = serde_json::Map::new();
    document.insert(
        "format".into(),
        serde_json::from_str(&data.format_metadata().to_json()).map_err(|e| e.to_string())?,
    );
    let evidence = evidence
        .unwrap_or_else(|| data.to_json())
        .map_err(|e| format!("cannot render the Evidence as JSON: {e}"))?;
    document.insert(
        "evidence".into(),
        serde_json::from_str(&evidence).map_err(|e| e.to_string())?,
    );
    if let Some(verified) = verified {
        document.insert("verified".into(), verified.into());
    }
    if let Some(report) = report {
        document.insert(
            "verification".into(),
            serde_json::to_value(report).map_err(|e| format!("cannot serialize verification report: {e}"))?,
        );
    }
    serde_json::to_string_pretty(&serde_json::Value::Object(document)).map_err(|e| e.to_string())
}

/// Read all the provided certificate files.
fn read_certificates(paths: &[String], what: &str) -> Result<Vec<crypto::x509::Certificate>, String> {
    let mut certificates = Vec::new();
    for path in paths {
        let encoded = fs::read(path).map_err(|error| format!("cannot read {what} {path}: {error}"))?;
        let parsed = crypto::x509::parse_certificates(&encoded).map_err(|error| format!("{path}: {error}"))?;
        if parsed.is_empty() {
            return Err(format!("{path}: no certificates found"));
        }
        certificates.extend(parsed);
    }
    Ok(certificates)
}

/// Parses a `--at-time` value into seconds since the Unix epoch. Accepted, tried in this order:
/// - Unix seconds: `1794651240`;
/// - X.509 GeneralizedTime `20261114101400Z` or UTCTime `261114101400Z` (the `Z` is required);
/// - RFC 3339 / ISO 8601 with a UTC offset: `2026-11-14T10:14:00Z`, `2026-11-14 10:14:00+01:00`;
/// - date and time without an offset, read as UTC: `2026-11-14T10:14:00`, `2026-11-14 10:14`;
/// - date only, read as midnight UTC: `2026-11-14`;
/// - RFC 2822 (`date -R`): `Sat, 14 Nov 2026 10:14:00 +0000`.
///
/// Times before the Unix epoch are rejected.
pub(super) fn parse_verification_time(value: &str) -> Result<u64, String> {
    let value = value.trim();
    let unix = if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return value
            .parse::<u64>()
            .map_err(|_| format!("Unix time {value:?} is out of range"));
    } else if let Some(time) = parse_certificate_time(value) {
        time.and_utc().timestamp()
    } else if let Ok(time) = DateTime::parse_from_rfc3339(value) {
        time.timestamp()
    } else if let Some(time) = [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d %H:%M",
    ]
    .iter()
    .find_map(|format| NaiveDateTime::parse_from_str(value, format).ok())
    {
        time.and_utc().timestamp()
    } else if let Ok(date) = NaiveDate::parse_from_str(value, "%Y-%m-%d") {
        date.and_hms_opt(0, 0, 0).expect("midnight is valid").and_utc().timestamp()
    } else if let Ok(time) = DateTime::parse_from_rfc2822(value) {
        time.timestamp()
    } else {
        return Err(format!(
            "unrecognized time {value:?}; use Unix seconds, YYYYMMDDHHMMSSZ, RFC 3339 \
             (2026-11-14T10:14:00Z), YYYY-MM-DD[ HH:MM[:SS]] (UTC) or RFC 2822"
        ));
    };
    u64::try_from(unix).map_err(|_| format!("time {value:?} is before the Unix epoch"))
}

/// X.509 GeneralizedTime (`YYYYMMDDHHMMSSZ`) or UTCTime (`YYMMDDHHMMSSZ`, with RFC 5280's
/// 1950-2049 century rule).
fn parse_certificate_time(value: &str) -> Option<NaiveDateTime> {
    let digits = value.strip_suffix('Z')?;
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let full = match digits.len() {
        14 => digits.to_string(),
        12 => {
            let century = if digits[..2].parse::<u8>().ok()? >= 50 { "19" } else { "20" };
            format!("{century}{digits}")
        }
        _ => return None,
    };
    NaiveDateTime::parse_from_str(&full, "%Y%m%d%H%M%S").ok()
}

/// How `verify`'s input was transported. Only reported with `--verbose`: `verify`'s output is a report, whatever the
/// input's encoding. PEM is not among them: it is raw input, which the library's decoders unwrap themselves.
#[derive(Debug)]
pub(super) enum InputEncoding {
    /// As given: DER, PEM, or a format's own text, such as JSON.
    Raw,
    Hex,
    Base64,
}

/// Undoes a transport encoding the input may have:
/// * hex
/// * base64
/// * else the input is returned as given (raw), for the library to decode. This includes PEM: with its whitespace
///   removed it has `-` characters, which are neither hex nor Base64.
pub(super) fn sniff_encoding_and_decode(input: Vec<u8>) -> Result<(Vec<u8>, InputEncoding), String> {
    // The caller-side normalisation that `codecs` leaves to its callers: pasted hex or Base64 may be wrapped.
    let text: String = match String::from_utf8(input.iter().copied().filter(|byte| !byte.is_ascii_whitespace()).collect()) {
        Ok(text) => text,
        Err(_) => return Ok((input, InputEncoding::Raw)),
    };
    if !text.is_empty() {
        if let Ok(decoded) = codecs::hex::decode(&text) {
            return Ok((decoded, InputEncoding::Hex));
        }
        if let Ok(decoded) = codecs::base64::decode(&text) {
            return Ok((decoded, InputEncoding::Base64));
        }
    }
    Ok((input, InputEncoding::Raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DER: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x01];

    #[test]
    fn hex_input_is_decoded() {
        let (bytes, encoding) = sniff_encoding_and_decode(b"3003020101\n".to_vec()).unwrap();
        assert_eq!(bytes, DER);
        assert!(matches!(encoding, InputEncoding::Hex));
        let (bytes, _) = sniff_encoding_and_decode(b"30030201 01".to_vec()).unwrap();
        assert_eq!(bytes, DER);
    }

    #[test]
    fn base64_input_is_decoded() {
        let (bytes, encoding) = sniff_encoding_and_decode(b"MAMCAQE=\n".to_vec()).unwrap();
        assert_eq!(bytes, DER);
        assert!(matches!(encoding, InputEncoding::Base64));
    }

    #[test]
    fn hex_is_preferred_over_base64() {
        // "abcd" is valid as both; hex wins.
        let (bytes, encoding) = sniff_encoding_and_decode(b"abcd".to_vec()).unwrap();
        assert_eq!(bytes, [0xab, 0xcd]);
        assert!(matches!(encoding, InputEncoding::Hex));
    }

    #[test]
    fn verification_time_formats() {
        // 2026-11-14T10:14:00Z
        const T: u64 = 1_794_651_240;
        for value in [
            "1794651240",
            " 1794651240 ",
            "20261114101400Z",
            "261114101400Z",
            "2026-11-14T10:14:00Z",
            "2026-11-14T11:14:00+01:00",
            "2026-11-14 10:14:00Z",
            "2026-11-14T10:14:00.000Z",
            "2026-11-14T10:14:00",
            "2026-11-14 10:14:00",
            "2026-11-14T10:14",
            "2026-11-14 10:14",
            "Sat, 14 Nov 2026 10:14:00 +0000",
            "Sat, 14 Nov 2026 11:14:00 +0100",
        ] {
            assert_eq!(parse_verification_time(value), Ok(T), "{value:?}");
        }
        assert_eq!(parse_verification_time("2026-11-14"), Ok(T - 10 * 3600 - 14 * 60));
        assert_eq!(parse_verification_time("0"), Ok(0));
        // UTCTime years 50-99 are 19xx.
        assert_eq!(parse_verification_time("700101000000Z"), Ok(0));
    }

    #[test]
    fn invalid_verification_times_are_rejected() {
        for value in [
            "",
            "now",
            "11/14/2026",
            "2026-13-01",
            "20261314101400Z",
            "2026111410140Z",
            "1969-12-31T23:59:59Z",
            "99999999999999999999999",
            "-1",
        ] {
            assert!(parse_verification_time(value).is_err(), "{value:?}");
        }
    }

    #[test]
    fn pem_is_raw() {
        let pem = b"-----BEGIN EVIDENCE-----\nMAMCAQE=\n-----END EVIDENCE-----\n";
        let (bytes, encoding) = sniff_encoding_and_decode(pem.to_vec()).unwrap();
        assert_eq!(bytes, pem);
        assert!(matches!(encoding, InputEncoding::Raw));
    }

    #[test]
    fn anything_else_is_raw() {
        let (bytes, encoding) = sniff_encoding_and_decode(DER.to_vec()).unwrap();
        assert_eq!(bytes, DER);
        assert!(matches!(encoding, InputEncoding::Raw));
        let (bytes, encoding) = sniff_encoding_and_decode(Vec::new()).unwrap();
        assert!(bytes.is_empty());
        assert!(matches!(encoding, InputEncoding::Raw));
    }
}
