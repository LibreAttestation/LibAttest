use std::fs;
use std::io::{self, Read, Write};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::{DateTime, NaiveDate, NaiveDateTime};

use attest::crypto;
use attest::formats::SupportedFormat;
use attest::verifier::{ResultEncoding, Verifier};

use super::OutputEncoding;

/// Files that configure trust. `--ak-key` excludes the other two; clap enforces that.
pub(super) struct TrustedKeyFiles<'a> {
    pub ak_keys: &'a [String],
    pub ak_certs: &'a [String],
    pub ca_certs: &'a [String],
}

pub(super) fn run(
    input_file: Option<&str>,
    format: Option<SupportedFormat>,
    trust_files: &TrustedKeyFiles<'_>,
    verification_time: Option<u64>,
    verbose: bool,
) -> i32 {
    match run_inner(input_file, format, trust_files, verification_time, verbose) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("Error: {error}");
            2
        }
    }
}

fn run_inner(
    input_file: Option<&str>,
    format: Option<SupportedFormat>,
    trust_files: &TrustedKeyFiles<'_>,
    verification_time: Option<u64>,
    verbose: bool,
) -> Result<i32, String> {
    let input = match input_file {
        Some(path) => fs::read(path).map_err(|error| format!("cannot read Evidence file {path}: {error}"))?,
        None => {
            let mut input = Vec::new();
            io::stdin()
                .read_to_end(&mut input)
                .map_err(|error| format!("cannot read Evidence from stdin: {error}"))?;
            input
        }
    };
    let (input, input_encoding) = sniff_encoding_and_decode(input);
    if verbose {
        eprintln!("Input encoding detected as {input_encoding:?}");
    }
    let mut verifier = Verifier::new(input, format).map_err(|error| error.to_string())?;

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
    verifier
        .add_ak_certificates(ak_certs)
        .map_err(|error| format!("--ak-cert: {error}"))?;
    // Read CA certificate files
    let ca_certs = read_certificates(trust_files.ca_certs, "CA certificates")?;
    let ca_count = ca_certs.len();
    verifier
        .add_trust_anchors(ca_certs)
        .map_err(|error| format!("--ca-certs: {error}"))?;

    // Parse the verification at time
    if let Some(time) = verification_time {
        verifier.set_verification_time(time);
    }
    if verbose {
        eprintln!(
            "Parsed PkixAttest Evidence; loaded  {ak_cert_count} AK \
             certificates, and {ca_count} CA certificates",
        );
    }

    let (passed, report) = verifier.verify();
    if verbose {
        eprintln!(
            "Verification result: {}",
            if passed { "passed" } else { "failed" }
        );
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

/// Attempt to decode the input as:
/// * hex
/// * base64
/// * else return as raw
fn sniff_encoding_and_decode(input: Vec<u8>) -> (Vec<u8>, OutputEncoding) {
    let text: Vec<u8> = input.iter().copied().filter(|byte| !byte.is_ascii_whitespace()).collect();
    if let Some(decoded) = std::str::from_utf8(&text).ok().and_then(decode_hex) {
        return (decoded, OutputEncoding::Hex);
    }
    if !text.is_empty() {
        if let Ok(decoded) = BASE64.decode(&text) {
            return (decoded, OutputEncoding::Base64);
        }
    }
    (input, OutputEncoding::Raw)
}

/// Decodes non-empty, even-length, case-insensitive hexadecimal.
fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() % 2 != 0 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DER: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x01];

    #[test]
    fn hex_input_is_decoded() {
        let (bytes, encoding) = sniff_encoding_and_decode(b"3003020101\n".to_vec());
        assert_eq!(bytes, DER);
        assert!(matches!(encoding, OutputEncoding::Hex));
        let (bytes, _) = sniff_encoding_and_decode(b"30030201 01".to_vec());
        assert_eq!(bytes, DER);
    }

    #[test]
    fn base64_input_is_decoded() {
        let (bytes, encoding) = sniff_encoding_and_decode(b"MAMCAQE=\n".to_vec());
        assert_eq!(bytes, DER);
        assert!(matches!(encoding, OutputEncoding::Base64));
    }

    #[test]
    fn hex_is_preferred_over_base64() {
        // "abcd" is valid as both; hex wins.
        let (bytes, encoding) = sniff_encoding_and_decode(b"abcd".to_vec());
        assert_eq!(bytes, [0xab, 0xcd]);
        assert!(matches!(encoding, OutputEncoding::Hex));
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
    fn anything_else_is_raw() {
        let (bytes, encoding) = sniff_encoding_and_decode(DER.to_vec());
        assert_eq!(bytes, DER);
        assert!(matches!(encoding, OutputEncoding::Raw));
        let (bytes, encoding) = sniff_encoding_and_decode(Vec::new());
        assert!(bytes.is_empty());
        assert!(matches!(encoding, OutputEncoding::Raw));
    }
}
