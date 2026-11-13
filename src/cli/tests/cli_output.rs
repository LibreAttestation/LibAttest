use attest::formats::pkixattest::asn1::TbsEvidence;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use std::io::Write;
use std::process::{Command, Output, Stdio};

fn run_pkix(args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_attesttool"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("attesttool should start");
    child
        .stdin
        .take()
        .expect("stdin should be piped")
        .write_all(b"{\"claims\":{\"hwmodel\":\"test\"}}\n")
        .expect("input should be written");
    child.wait_with_output().expect("attesttool should finish")
}

fn assert_tbs_der(der: &[u8]) {
    let tbs = rasn::der::decode::<TbsEvidence>(der).expect("output should be valid TBS DER");
    let encoded = rasn::der::encode(&tbs).expect("TBS should encode as DER");
    assert_eq!(encoded.as_slice(), der, "output should contain exactly the DER bytes");
}

fn decode_hex(encoded: &str) -> Vec<u8> {
    assert_eq!(encoded.len() % 2, 0, "hex output should have an even length");
    encoded
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("hex output should be ASCII");
            u8::from_str_radix(pair, 16).expect("output should be hexadecimal")
        })
        .collect()
}

#[test]
fn raw_pkix_output_is_der_without_verbose_text_or_newline() {
    let output = run_pkix(&["attest", "--format", "pkix-attest", "--verbose"]);

    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Parsing input with format:"));
    assert_tbs_der(&output.stdout);
}

#[test]
fn hex_pkix_output_is_lowercase_and_decodes_to_der() {
    let output = run_pkix(&["attest", "--format", "pkix-attest", "-x"]);

    assert!(output.status.success());
    let encoded = std::str::from_utf8(&output.stdout).expect("hex output should be UTF-8");
    let der = decode_hex(encoded.trim());
    assert!(encoded.trim().bytes().all(|byte| !byte.is_ascii_uppercase()));
    assert_tbs_der(&der);
}

#[test]
fn base64_pkix_output_is_selected_with_b() {
    let output = run_pkix(&["attest", "--format", "pkix-attest", "-b"]);

    assert!(output.status.success());
    let encoded = std::str::from_utf8(&output.stdout).expect("Base64 output should be UTF-8");
    let der = BASE64_STANDARD.decode(encoded.trim()).expect("output should be Base64");
    assert_tbs_der(&der);
}

#[test]
fn plain_json_output_remains_json() {
    let output = Command::new(env!("CARGO_BIN_EXE_attesttool"))
        .args(["attest", "--sim", "hsm-sim", "--format", "plain-json"])
        .output()
        .expect("attesttool should start");

    assert!(output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).expect("output should be JSON");
    assert_eq!(json["claims"]["hwmodel"], "AttestTool HSM Simulator");
}

#[test]
fn hex_encoding_applies_to_simulator_json_output() {
    let output = Command::new(env!("CARGO_BIN_EXE_attesttool"))
        .args(["attest", "--sim", "hsm-sim", "--format", "plain-json", "-x"])
        .output()
        .expect("attesttool should start");

    assert!(output.status.success());
    let decoded = decode_hex(
        std::str::from_utf8(&output.stdout)
            .expect("hex output should be UTF-8")
            .trim(),
    );
    let json: serde_json::Value = serde_json::from_slice(&decoded).expect("decoded output should be JSON");
    assert_eq!(json["claims"]["hwmodel"], "AttestTool HSM Simulator");
}

#[test]
fn hex_and_base64_flags_are_mutually_exclusive() {
    let cases: [&[&str]; 4] = [
        &["attest", "--sim", "hsm-sim", "--verbose", "-x", "-b"],
        &["attest", "--sim", "hsm-sim", "--verbose", "-b", "-x"],
        &[
            "attest",
            "--infile",
            "/definitely/not/read.json",
            "--verbose",
            "-x",
            "-b",
        ],
        &[
            "attest",
            "--infile",
            "/definitely/not/read.json",
            "--verbose",
            "-b",
            "-x",
        ],
    ];

    for args in cases {
        let output = Command::new(env!("CARGO_BIN_EXE_attesttool"))
            .args(args)
            .output()
            .expect("attesttool should start");

        assert!(!output.status.success(), "args should be rejected: {args:?}");
        assert!(output.stdout.is_empty(), "args should not produce output: {args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("cannot be used with"), "unexpected error: {stderr}");
        assert!(
            !stderr.contains("Generating simulated output"),
            "simulator ran before validation"
        );
        assert!(
            !stderr.contains("Parsing input with format:"),
            "input parsing ran before validation"
        );
        assert!(
            !stderr.contains("No such file or directory"),
            "input file was read before validation"
        );
    }
}

#[test]
fn help_describes_both_text_encodings() {
    let output = Command::new(env!("CARGO_BIN_EXE_attesttool"))
        .args(["attest", "--help"])
        .output()
        .expect("attesttool should start");

    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("-x"));
    assert!(help.contains("lowercase hexadecimal"));
    assert!(help.contains("-b"));
    assert!(help.contains("Base64"));
}
