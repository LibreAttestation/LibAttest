use attest::codecs::base64;
use bouncycastle_core::traits::PrivateKey;
use bouncycastle_pqc::mldsa::{MLDSA44, MLDSA44_SK_LEN, MLDSATrait};
use std::io::Write;
use std::process::{Command, Output, Stdio};

/// Checks of CMS output by the `cms` crate, shared with the library's tests.
#[path = "../../src/test-framework/cms/cms_checks.rs"]
#[allow(dead_code)] // Not every expectation it offers is used here.
mod cms_checks;

fn run_pkix(args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_attesttool"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("attesttool should start");
    // With --sim, or on an early usage error, attesttool may exit without reading stdin; the
    // write then fails with a broken pipe, which is not an error for these tests.
    let written = child
        .stdin
        .take()
        .expect("stdin should be piped")
        .write_all(b"{\"claims\":{\"hwmodel\":\"test\"}}\n");
    if let Err(error) = written {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe, "input should be written: {error}");
    }
    child.wait_with_output().expect("attesttool should finish")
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
            "--in-file",
            "/definitely/not/read.json",
            "--verbose",
            "-x",
            "-b",
        ],
        &[
            "attest",
            "--in-file",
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
    for alg in ["rsa2048", "rsa3072", "rsa4096", "p224", "p256", "p384", "p521"] {
        assert!(help.contains(alg), "missing algorithm {alg} from help: {help}");
    }
}

#[test]
fn pkix_without_tbs_only_requires_a_signing_key() {
    let dir = std::env::temp_dir().join(format!("attest_nokey_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_attesttool"))
        .args(["attest", "--format", "pkix-evidence", "--sig-alg", "mldsa44"])
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"{\"claims\":{\"hwmodel\":\"test\"}}\n").unwrap();
    let output = child.wait_with_output().unwrap();
    std::fs::remove_dir_all(&dir).ok();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--tbs-only"));
}

fn sample_without_key_identifier() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/sample_claims/pkixevidence/single_key_attestation.json");
    let mut json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    json["claims"].as_object_mut().unwrap().remove("key_identifier").expect("sample has key_identifier");
    json.to_string()
}

#[test]
fn missing_key_identifier_gives_descriptive_error() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_attesttool"))
        .args(["attest", "--format", "pkix-evidence", "--tbs-only", "-b"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(sample_without_key_identifier().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("MissingKeyIdentifier"), "stderr: {stderr}");
}

#[test]
fn legacy_raw_expanded_mldsa_key_is_rejected_without_changing_outputs() {
    let dir = temp_dir("legacy_mldsa");
    let (_, legacy_key) = MLDSA44::keygen(&mut bouncycastle_rng::DefaultRNG::default()).unwrap();
    let legacy_key = PrivateKey::<MLDSA44_SK_LEN>::encode(&legacy_key);
    std::fs::write(dir.join("legacy.priv"), legacy_key).unwrap();
    std::fs::write(dir.join("ca.priv"), b"existing private output").unwrap();
    std::fs::write(dir.join("ak.crt"), b"existing certificate output").unwrap();

    let output = tool(
        &dir,
        &[
            "attest",
            "create-ak",
            "--sig-alg",
            "mldsa44",
            "--priv-key-file",
            "legacy.priv",
            "--create-test-ca",
            "--force",
        ],
    );
    assert!(!output.status.success());
    assert!(std::fs::read(dir.join("ca.priv")).unwrap() == b"existing private output");
    assert!(std::fs::read(dir.join("ak.crt")).unwrap() == b"existing certificate output");
    assert!(!dir.join("ca.crt").exists());
    std::fs::remove_dir_all(&dir).ok();
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("attest_{name}_{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn tool(dir: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_attesttool"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap()
}

fn sim_sign(dir: &std::path::Path, extra: &[&str]) -> Output {
    let mut args = vec!["attest", "--sim", "hsm-sim", "--format", "pkix-evidence"];
    args.extend_from_slice(extra);
    tool(dir, &args)
}

fn create_test_ca(dir: &std::path::Path, extra: &[&str]) {
    let mut args = vec!["attest", "create-ak", "--create-test-ca"];
    args.extend_from_slice(extra);
    let out = tool(dir, &args);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

fn tool_with_stdin(dir: &std::path::Path, args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_attesttool"))
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn signed_test_evidence(dir: &std::path::Path) -> Vec<u8> {
    create_test_ca(dir, &["--format", "pkix-evidence"]);
    let output = sim_sign(dir, &["--cert-chain-file", "ca.crt"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    output.stdout
}

#[test]
fn verify_reads_stdin_and_outputs_json() {
    let dir = temp_dir("verify_stdin");
    let signed = signed_test_evidence(&dir);

    let json = tool_with_stdin(&dir, &["verify", "--ca-certs", "ca.crt"], &signed);
    assert!(json.status.success(), "{}", String::from_utf8_lossy(&json.stderr));
    let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(report["signature"]["status"], "ok");
    assert!(report["time"].is_u64());
    // The report is printed for Evidence that fails, too.
    let failed = tool_with_stdin(&dir, &["verify"], &signed);
    assert_eq!(failed.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(report["signature"]["status"], "valid_but_untrusted");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn verify_ak_key_and_ak_cert_inputs() {
    let dir = temp_dir("verify_ak_inputs");
    create_test_ca(&dir, &["--format", "pkix-evidence"]);
    let certificate_der = std::fs::read(dir.join("ak.crt")).unwrap();
    let certificate = attest::crypto::x509::Certificate::from_der(&certificate_der).unwrap();
    // The signer carries no certificate. Its key ID is the certificate's Subject Key Identifier, so that both a
    // pinned key and the certificate find it.
    // The extension's OID, 2.5.29.14, then the two OCTET STRING headers around the 20-byte identifier.
    let header = [0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14];
    let at = certificate_der.windows(header.len()).position(|window| window == header).unwrap() + header.len();
    let ski: String = certificate_der[at..at + 20].iter().map(|byte| format!("{byte:02x}")).collect();
    let sign = |extra: &[&str]| {
        let mut args = vec![
            "attest", "--sim", "hsm-sim", "--format", "pkix-evidence", "--sig-alg", "mldsa44", "--ak-key", "ak.priv",
        ];
        args.extend_from_slice(extra);
        let output = tool(&dir, &args);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        output
    };
    let signed = sign(&["--key-id", &ski]);
    let verify = |args: &[&str]| {
        let mut all = vec!["verify"];
        all.extend_from_slice(args);
        tool_with_stdin(&dir, &all, &signed.stdout)
    };
    let report = |output: &std::process::Output| -> serde_json::Value {
        serde_json::from_slice(&output.stdout).unwrap()
    };

    let spki_der = certificate.subject_public_key_info_der().unwrap();
    std::fs::write(dir.join("ak.spki"), &spki_der).unwrap();
    let pem = |label: &str, der: &[u8]| {
        let body = base64::encode(der);
        let lines = body.as_bytes().chunks(64).map(|line| std::str::from_utf8(line).unwrap()).collect::<Vec<_>>();
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
    };
    std::fs::write(dir.join("ak.pub.pem"), pem("PUBLIC KEY", &spki_der)).unwrap();
    std::fs::write(dir.join("ak.crt.pem"), pem("CERTIFICATE", &certificate_der)).unwrap();

    // --ak-key: a bare public key in DER or PEM is trusted as given.
    for key_file in ["ak.spki", "ak.pub.pem"] {
        let output = verify(&["--ak-key", key_file]);
        assert!(output.status.success(), "{key_file}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(report(&output)["signature"]["status"], "ok", "{key_file}");
    }
    // --ak-key does not accept certificates or anything ambiguous.
    std::fs::write(dir.join("two.pem"), pem("PUBLIC KEY", &spki_der) + &pem("PUBLIC KEY", &spki_der)).unwrap();
    std::fs::write(dir.join("private.pem"), pem("PRIVATE KEY", &spki_der)).unwrap();
    for key_file in ["ak.crt", "ak.crt.pem", "two.pem", "private.pem"] {
        assert_eq!(verify(&["--ak-key", key_file]).status.code(), Some(2), "{key_file}");
    }

    // --ak-cert: the certificate is path-validated against --ca-certs.
    for cert_file in ["ak.crt", "ak.crt.pem"] {
        let output = verify(&["--ak-cert", cert_file, "--ca-certs", "ca.crt"]);
        assert!(output.status.success(), "{cert_file}: {}", String::from_utf8_lossy(&output.stderr));
        let report = report(&output);
        assert_eq!(report["signature"]["status"], "ok", "{cert_file}");
        assert!(report["signature"]["trust_anchor"].is_string());
    }
    // Without CA certificates it is validated but untrusted: --ak-cert alone trusts nothing.
    let output = verify(&["--ak-cert", "ak.crt"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(report(&output)["signature"]["status"], "valid_but_untrusted");

    // --ak-key combines with --ak-cert and --ca-certs.
    succeed(verify(&["--ak-key", "ak.spki", "--ak-cert", "ak.crt", "--ca-certs", "ca.crt"]));
    assert_eq!(verify(&["--verification-key", "deadbeef=ak.spki"]).status.code(), Some(2));

    // Without --key-id, the key ID is derived from the key, which --ak-key finds.
    let output = tool_with_stdin(&dir, &["verify", "--ak-key", "ak.spki"], &sign(&[]).stdout);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));

    // With nothing to trust, there is no key for the signer at all.
    let untrusted = verify(&[]);
    assert_eq!(untrusted.status.code(), Some(1));
    assert_eq!(report(&untrusted)["signature"]["status"], "malformed");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn verify_accepts_date_formats_for_at_time() {
    let dir = temp_dir("verify_at_time");
    let signed = signed_test_evidence(&dir);
    let certificate = attest::crypto::x509::Certificate::from_der(&std::fs::read(dir.join("ak.crt")).unwrap()).unwrap();
    let (not_before, _) = certificate.validity_unix_seconds();
    let inside = chrono::DateTime::from_timestamp(not_before as i64 + 3600, 0).unwrap();
    let before = chrono::DateTime::from_timestamp(not_before as i64 - 2 * 86_400, 0).unwrap();

    for (time, expected) in [(inside, Some(0)), (before, Some(1))] {
        for value in [
            time.timestamp().to_string(),
            time.format("%Y%m%d%H%M%SZ").to_string(),
            time.to_rfc3339(),
            time.format("%Y-%m-%d %H:%M:%S").to_string(),
            time.to_rfc2822(),
        ] {
            let output = tool_with_stdin(&dir, &["verify", "--ca-certs", "ca.crt", "--at-time", &value], &signed);
            assert_eq!(output.status.code(), expected, "{value}: {}", String::from_utf8_lossy(&output.stderr));
        }
    }
    let before_day = before.format("%Y-%m-%d").to_string();
    let output = tool_with_stdin(&dir, &["verify", "--ca-certs", "ca.crt", "--at-time", &before_day], &signed);
    assert_eq!(output.status.code(), Some(1));

    let invalid = tool_with_stdin(&dir, &["verify", "--ca-certs", "ca.crt", "--at-time", "11/14/2026"], &signed);
    assert_eq!(invalid.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("--at-time"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn verify_returns_usage_and_input_error_exit_codes() {
    let dir = temp_dir("verify_errors");
    let usages: [&[&str]; 5] = [
        &["verify", "--unknown-flag"],
        &["verify", "-x"],
        &["verify", "-b"],
        &["verify", "-o", "bool"],
        &["verify", "--signer-key", "00=ak.spki"],
    ];
    for args in usages {
        let usage = tool(&dir, args);
        assert_eq!(usage.status.code(), Some(2), "{args:?}");
    }

    std::fs::write(dir.join("invalid.der"), b"not DER").unwrap();
    let input = tool(&dir, &["verify", "-i", "invalid.der"]);
    assert_eq!(input.status.code(), Some(2));

    // Neither hex (odd length) nor Base64, so it is read as raw bytes, which are not Evidence.
    std::fs::write(dir.join("invalid.hex"), "abc").unwrap();
    let hex = tool(&dir, &["verify", "-i", "invalid.hex"]);
    assert_eq!(hex.status.code(), Some(2));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn create_ak_outputs_csr_by_default_and_refuses_overwrite() {
    let dir = temp_dir("csr");
    let out = tool(&dir, &["attest", "create-ak"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(dir.join("ak.priv").exists() && dir.join("ak.csr").exists());
    assert!(!dir.join("ak.crt").exists() && !dir.join("ak.pub").exists());
    let again = tool(&dir, &["attest", "create-ak"]);
    assert!(!again.status.success());
    assert!(String::from_utf8_lossy(&again.stderr).contains("--force"));
    assert!(tool(&dir, &["attest", "create-ak", "--force"]).status.success());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn create_ak_ca_mode_outputs_certificates_and_keeps_imported_key() {
    let dir = temp_dir("ca");
    std::fs::write(dir.join("ak.csr"), b"unrelated").unwrap();
    create_test_ca(&dir, &["--format", "pkix-evidence"]);
    for f in ["ak.priv", "ca.priv", "ca.crt", "ak.crt"] {
        assert!(dir.join(f).exists(), "{f}");
    }
    assert_eq!(std::fs::read(dir.join("ak.csr")).unwrap(), b"unrelated");
    // An imported key is left in place and no ak.priv is written.
    let dir2 = temp_dir("ca_import");
    std::fs::copy(dir.join("ak.priv"), dir2.join("mine.key")).unwrap();
    create_test_ca(&dir2, &["--priv-key-file", "mine.key"]);
    assert!(!dir2.join("ak.priv").exists());
    // With --force, an output aliasing the imported key is still refused.
    let alias = tool(&dir2, &["attest", "create-ak", "--create-test-ca", "--force", "--priv-key-file", "ak.crt"]);
    assert!(!alias.status.success());
    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&dir2).ok();
}

#[test]
fn ak_crt_conflicting_with_key_is_an_error() {
    let dir = temp_dir("conflict");
    create_test_ca(&dir, &[]);
    // A different key now sits next to ak.crt.
    let other = temp_dir("conflict_other");
    create_test_ca(&other, &[]);
    std::fs::copy(other.join("ak.priv"), dir.join("ak.priv")).unwrap();
    let out = sim_sign(&dir, &[]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("conflicts with signing key"));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&other).ok();
}

#[test]
fn malformed_or_missing_explicit_certificate_is_an_error_even_with_key_id() {
    let dir = temp_dir("badcert");
    create_test_ca(&dir, &[]);
    std::fs::write(dir.join("bad.crt"), b"not a certificate").unwrap();
    for cert in ["bad.crt", "missing.crt"] {
        let out = sim_sign(&dir, &["--ak-cert-file", cert, "--key-id", "00"]);
        assert!(!out.status.success() && out.stdout.is_empty(), "{cert}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn plain_json_ignores_signing_options_and_tbs_only_is_pkix_only() {
    let out = run_pkix(&["attest", "--sim", "hsm-sim", "--format", "plain-json", "--ak-key", "missing"]);
    assert!(out.status.success());
    let out = run_pkix(&["attest", "--sim", "hsm-sim", "--format", "plain-json", "--tbs-only"]);
    assert!(!out.status.success());
}

fn run_with_input(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_attesttool"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("attesttool should start");
    child.stdin.take().expect("stdin should be piped").write_all(input).unwrap();
    child.wait_with_output().expect("attesttool should finish")
}

#[test]
fn structured_json_requires_key_identifier() {
    let output = run_with_input(
        &["attest", "--format", "pkix-evidence", "--tbs-only", "-b"],
        b"{\"key\":[{\"key_spki\":\"AAAA\"}]}",
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn invalid_json_reports_parse_error_without_panic() {
    let output = run_with_input(&["attest", "--format", "pkix-evidence", "--tbs-only", "-b"], b"{\"claims\":{\"x\":");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Error parsing input JSON"), "stderr: {stderr}");
    assert!(!stderr.contains("unknown field"), "stderr: {stderr}");
}

fn plain_json_evidence(dir: &std::path::Path) -> Vec<u8> {
    let output = tool(dir, &["attest", "--sim", "hsm-sim", "--format", "plain-json"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    output.stdout
}

fn json(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!("stdout is not JSON ({e}): {}", String::from_utf8_lossy(&output.stdout))
    })
}

#[test]
fn verify_display_verifies_and_shows_the_evidence() {
    let dir = temp_dir("verify_display");
    let signed = signed_test_evidence(&dir);

    let output = tool_with_stdin(&dir, &["verify", "--display", "--ca-certs", "ca.crt"], &signed);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let document = json(&output);
    assert_eq!(document["format"]["name"], "PkixEvidence");
    assert!(document["evidence"]["PkixEvidence"].is_object());
    assert!(document["evidence"]["signerInfo"].is_object());
    assert_eq!(document["verification"]["signature"]["status"], "ok");
    assert_eq!(document["evidence"]["verified"], true);
    assert!(document["evidence"].get("report").is_none());

    // Without the CA the signer is untrusted: the document is still printed, but the exit code is 1.
    let output = tool_with_stdin(&dir, &["verify", "--display"], &signed);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(json(&output)["verification"]["signature"]["status"], "valid_but_untrusted");

    // Formats that cannot be verified are refused.
    let output = tool_with_stdin(&dir, &["verify", "--display"], &plain_json_evidence(&dir));
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--display-no-verify"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn verify_display_no_verify_shows_any_format_without_verifying() {
    let dir = temp_dir("verify_display_no_verify");

    let output = tool_with_stdin(&dir, &["verify", "--display-no-verify"], &plain_json_evidence(&dir));
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let document = json(&output);
    assert_eq!(document["format"]["name"], "PlainJson");
    assert_eq!(document["evidence"]["claims"]["hwmodel"], "AttestTool HSM Simulator");
    assert!(document.get("verification").is_none());

    // The unsigned payload.
    let tbs = sim_sign(&dir, &["--tbs-only"]);
    assert!(tbs.status.success(), "{}", String::from_utf8_lossy(&tbs.stderr));
    let output = tool_with_stdin(&dir, &["verify", "--display-no-verify"], &tbs.stdout);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(json(&output)["evidence"]["platform"].is_object());
    assert_eq!(json(&output)["verified"], false);

    // Signed evidence is displayed even though it would not verify (no trust configured).
    let signed = signed_test_evidence(&dir);
    let output = tool_with_stdin(&dir, &["verify", "--display-no-verify"], &signed);
    assert!(output.status.success());
    assert!(json(&output)["evidence"]["signerInfo"].is_object());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn verify_inspection_flags_are_mutually_exclusive() {
    let dir = temp_dir("verify_inspect_conflicts");
    for args in [
        &["verify", "--display", "--display-no-verify"][..],
        &["verify", "--display-no-verify", "--ca-certs", "ca.crt"],
        &["verify", "--display-no-verify", "--at-time", "0"],
    ] {
        let output = tool_with_stdin(&dir, args, b"");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be used with"), "{args:?}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn api_encoded_payload_round_trips_through_the_cli() {
    use attest::formats::EvidenceFormat;
    use attest::formats::pkixevidence::PkixEvidenceBuilder;

    // Fixed timestamp, so the attester does not add one and the bytes are deterministic.
    const INPUT: &str = r#"{
        "platform": { "hwmodel": "eA==", "swname": "api test" },
        "transaction": { "nonce": "AAEC", "timestamp": 1763726400 },
        "key": [ { "key_identifier": "k1" }, { "key_identifier": "k2", "key_extractable": false } ]
    }"#;

    // Create an unsigned payload through the library APIs.
    let builder: PkixEvidenceBuilder<'_, '_> = PkixEvidenceBuilder::from_json(INPUT).unwrap();
    let tbs_der = EvidenceFormat::encode(&builder).unwrap();
    let expected_evidence: serde_json::Value = serde_json::from_str(&builder.to_json().unwrap()).unwrap();

    let dir = temp_dir("api_tbs_round_trip");

    // The CLI recognizes it as PkixEvidence, and it is displayed with exactly the content the API rendered, with no verification section...
    let output = tool_with_stdin(&dir, &["verify", "--display-no-verify"], &tbs_der);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let document = json(&output);
    assert_eq!(document["format"]["name"], "PkixEvidence");
    assert_eq!(document["evidence"], expected_evidence);
    assert!(document.get("verification").is_none());

    // ...and also when the input is hex or Base64 encoded, as `verify` detects those.
    let hex: String = tbs_der.iter().map(|byte| format!("{byte:02x}")).collect();
    let output = tool_with_stdin(&dir, &["verify", "--display-no-verify"], hex.as_bytes());
    assert_eq!(json(&output)["evidence"], expected_evidence);
    let output = tool_with_stdin(&dir, &["verify", "--display-no-verify"], base64::encode(&tbs_der).as_bytes());
    assert_eq!(json(&output)["evidence"], expected_evidence);

    // `--display` performs verification, which an unsigned payload cannot undergo.
    let output = tool_with_stdin(&dir, &["verify", "--display"], &tbs_der);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--display-no-verify"));

    // The same bytes come out of the CLI's `attest --tbs-only` for the same input.
    let cli_tbs = tool_with_stdin(&dir, &["attest", "--format", "pkix-evidence", "--tbs-only"], INPUT.as_bytes());
    assert!(cli_tbs.status.success(), "{}", String::from_utf8_lossy(&cli_tbs.stderr));
    assert_eq!(cli_tbs.stdout, tbs_der);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn flat_claims_are_written_as_plain_json_with_a_timestamp() {
    let claims = |input: &str| json(&run_with_input(&["attest"], input.as_bytes()));
    let input = r#"{"claims":{"hwmodel":"m","flag":true,"list":[1],"iat":42},"signature":"x"}"#;
    assert_eq!(claims(input), serde_json::json!({"claims":{"hwmodel":"m","flag":true,"iat":42},"signature":null}));
    assert!(claims(r#"{"claims":{}}"#)["claims"]["iat"].is_u64());

    let output = run_with_input(&["attest"], br#"{"platform":{"vendor":"Acme"}}"#);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be encoded as plain JSON"));
}

/// A claims file with a fixed timestamp, so that `attest` adds none and the payload is deterministic.
const PKIX_CLAIMS: &str = r#"{
    "platform": { "swname": "cli pkix test" },
    "transaction": { "timestamp": 1763726400 }
}"#;

fn succeed(output: Output) -> Output {
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    output
}

fn certificate_spki(path: &std::path::Path) -> Vec<u8> {
    attest::crypto::x509::Certificate::from_der(&std::fs::read(path).unwrap())
        .unwrap()
        .subject_public_key_info_der()
        .unwrap()
}

#[test]
fn pkix_evidence_and_verify_round_trip() {
    let dir = temp_dir("pkix_round_trip");
    succeed(tool(
        &dir,
        &["attest", "create-ak", "--create-test-ca", "--format", "pkix-evidence", "--sig-alg", "p256"],
    ));
    std::fs::write(dir.join("claims.json"), PKIX_CLAIMS).unwrap();
    let attest = |extra: &[&str]| {
        let mut args = vec!["attest", "--format", "pkix-evidence", "--in-file", "claims.json"];
        args.extend_from_slice(extra);
        succeed(tool(&dir, &args)).stdout
    };

    // CLI output, read by the independent `cms` crate. `--tbs-only` gives the payload that gets signed.
    let der = attest(&[]);
    cms_checks::assert_parses_as_cms(
        &der,
        &cms_checks::ExpectedShape {
            sid: cms_checks::ExpectedSid::IssuerAndSerialNumber(std::fs::read(dir.join("ak.crt")).unwrap()),
            payload_der: attest(&["--tbs-only"]),
            ak_spki_der: certificate_spki(&dir.join("ak.crt")),
        },
    );

    // PEM, verified with the format sniffed and given.
    let pem = attest(&["-p"]);
    assert!(pem.starts_with(b"-----BEGIN EVIDENCE-----\n"));
    for format in [&[][..], &["--format", "pkix-evidence"]] {
        let mut args = vec!["verify", "--ca-certs", "ca.crt"];
        args.extend_from_slice(format);
        let report = json(&succeed(tool_with_stdin(&dir, &args, &pem)));
        assert_eq!(report["signature"]["status"], "ok");
    }

    // Displayed claims say whether they were verified.
    let shown = json(&succeed(tool_with_stdin(&dir, &["verify", "--display", "--ca-certs", "ca.crt"], &der)));
    assert_eq!(shown["format"]["name"], "PkixEvidence");
    assert_eq!(shown["evidence"]["verified"], true);
    let untrusted = tool_with_stdin(&dir, &["verify", "--display"], &der);
    assert_eq!(untrusted.status.code(), Some(1));
    assert_eq!(json(&untrusted)["evidence"]["verified"], false);
    let unverified = succeed(tool_with_stdin(&dir, &["verify", "--display-no-verify"], &der));
    assert_eq!(json(&unverified)["evidence"]["verified"], false);
    assert!(String::from_utf8_lossy(&unverified.stderr).contains("NOT VERIFIED"));
    let payload = attest(&["--tbs-only"]);
    let args = ["verify", "--display-no-verify", "--format", "pkix-evidence"];
    assert_eq!(json(&succeed(tool_with_stdin(&dir, &args, &payload)))["verified"], false);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn pkix_countersign_and_verify() {
    let dir = temp_dir("pkix_countersign");
    succeed(tool(&dir, &["attest", "create-ak", "--create-test-ca", "--format", "pkix-evidence"]));
    // Two Endorsers' keys and certificates; only the first one countersigns.
    for ek in ["ek", "other"] {
        std::fs::create_dir(dir.join(ek)).unwrap();
        succeed(tool(&dir.join(ek), &["attest", "create-ak", "--create-test-ca", "--format", "pkix-evidence", "--sig-alg", "p256"]));
        std::fs::write(dir.join(format!("{ek}.spki")), certificate_spki(&dir.join(ek).join("ak.crt"))).unwrap();
    }
    std::fs::write(dir.join("ak.spki"), certificate_spki(&dir.join("ak.crt"))).unwrap();

    // An uncertified signer, identified by a key ID derived from its key.
    let signed = succeed(tool(
        &dir,
        &["attest", "--sim", "hsm-sim", "--format", "pkix-evidence", "--sig-alg", "mldsa44", "--ak-key", "ak.priv"],
    ))
    .stdout;
    let countersign = |input: &[u8], extra: &[&str]| {
        let mut args = vec!["countersign", "--ek-key", "ek/ak.priv"];
        args.extend_from_slice(extra);
        succeed(tool_with_stdin(&dir, &args, input)).stdout
    };
    let once = countersign(&signed, &["--sig-alg", "p256", "--attr", "1.3.6.1.4.1.32473.1=0c026869"]);
    assert_eq!(cms_checks::assert_countersignatures_parse_as_cms(&once, &std::fs::read(dir.join("ek.spki")).unwrap()), 1);

    // The output keeps the input's encoding, and a second run appends.
    let pem = countersign(&signed, &["--sig-alg", "p256", "-p"]);
    let twice = countersign(&pem, &["--ek-cert-file", "ek/ak.crt"]);
    assert!(twice.starts_with(b"-----BEGIN EVIDENCE-----\n"));

    let verify = |input: &[u8], extra: &[&str]| {
        let mut args = vec!["verify", "--ak-key", "ak.spki", "--ca-certs", "ca.crt"];
        args.extend_from_slice(extra);
        succeed(tool_with_stdin(&dir, &args, input))
    };
    let output = verify(&once, &["--ek-key", "ek.spki"]);
    let report = json(&output);
    assert_eq!(report["signature"]["status"], "ok");
    assert_eq!(report["countersignatures"][0]["status"], "ok");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Countersignature 1: ok"), "{stderr}");
    assert!(stderr.contains("signed attribute 1.3.6.1.4.1.32473.1: 0c026869"), "{stderr}");

    // The status is reported, and never changes the exit code.
    let report = json(&verify(&once, &["--ek-key", "other.spki"]));
    assert_eq!(report["countersignatures"][0]["status"], "valid_but_untrusted");
    let report = json(&verify(&once, &[]));
    assert!(report["countersignatures"][0]["status"].is_null());

    // EK trust anchors, apart from the AK's.
    let report = json(&verify(&twice, &["--ek-ca-certs", "ek/ca.crt"]));
    assert_eq!(report["countersignatures"].as_array().unwrap().len(), 2);
    let certified = report["countersignatures"].as_array().unwrap();
    assert!(certified.iter().any(|countersignature| countersignature["status"] == "ok"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn pkix_usage_errors() {
    let dir = temp_dir("pkix_usage");
    succeed(tool(&dir, &["attest", "create-ak", "--create-test-ca", "--format", "pkix-evidence"]));
    let cms = ["attest", "--sim", "hsm-sim", "--format", "pkix-evidence"];
    let with = |extra: &[&str]| {
        let mut args = cms.to_vec();
        args.extend_from_slice(extra);
        tool(&dir, &args)
    };
    assert_eq!(with(&["-p", "-x"]).status.code(), Some(2));
    let signer = ["--signer", "--ak-key", "ak.priv", "--sig-alg", "mldsa44"];
    let two = with(&[signer, signer].concat());
    assert_eq!(two.status.code(), Some(1));
    assert!(two.stdout.is_empty());
    assert!(String::from_utf8_lossy(&two.stderr).contains("exactly one signer"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn pkix_verify_prints_unrecognized_items() {
    use attest::crypto::ak::AkSigner;
    use attest::formats::pkixevidence::known_claims::ClaimConfig;
    use attest::formats::pkixevidence::{oids, ClaimValueType, PkixEvidenceBuilder};
    use attest::{Signer, SigningAlg, SigningKey};

    // The CLI cannot produce a claim that its registries don't know, so the library does.
    let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
    let mut builder = PkixEvidenceBuilder::from_json_with_types(PKIX_CLAIMS, None, None).unwrap();
    let custom = ClaimConfig {
        oid: rasn::prelude::ObjectIdentifier::new(vec![1, 3, 6, 1, 4, 1, 32473, 1]).unwrap(),
        name: "custom".into(),
        alt_names: Vec::new(),
        element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
        allow_duplicates: false,
        valuetype: ClaimValueType::Bool,
    };
    builder.add_claim_by_config(&custom, Some(attest::attester::ClaimValue::Bool(true)), false).unwrap();
    builder
        .add_signer(AkSigner::from_spki(key.subject_public_key_info_der().unwrap()).with_key(&key))
        .unwrap();
    let der = builder.sign().unwrap().to_der().unwrap();

    let dir = temp_dir("pkix_unrecognized");
    std::fs::write(dir.join("ak.spki"), key.subject_public_key_info_der().unwrap()).unwrap();
    let output = succeed(tool_with_stdin(&dir, &["verify", "--ak-key", "ak.spki"], &der));
    assert_eq!(json(&output)["parsing_mode"], "Lenient");
    assert_eq!(json(&output)["ignored"][0]["claim_type"], "1.3.6.1.4.1.32473.1");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("ignored unrecognized claim 1.3.6.1.4.1.32473.1"), "{stderr}");
    std::fs::remove_dir_all(&dir).ok();
}

/// Runs every shell test in this directory (`test_*.sh`) against the binary under test.
///
/// The scripts need bash and a Unix userland, so this only runs on Linux. They are given the binary
/// through `ATTESTTOOL`, so they do not build anything themselves (which would wait on cargo's own
/// lock). Set `ATTESTTOOL_SLOW_TESTS=1` in the environment to include their RSA-3072/4096 cases.
#[test]
#[ignore = "slow: runs every shell suite; use --include-ignored"]
fn shell_tests_pass() {
    if !cfg!(target_os = "linux") {
        eprintln!("skipping: the shell tests are only run on Linux");
        return;
    }

    // Suites that are known to fail, as (file name, why). They are skipped so that this test can stay
    // green and catch regressions in the rest, but each one is a problem to fix, not a feature. None
    // at the moment; the machinery stays so that a broken suite can be listed without hiding it.
    const KNOWN_BROKEN: &[(&str, &str)] = &[];

    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut scripts: Vec<(String, std::path::PathBuf)> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter_map(|path| {
            let name = path.file_name()?.to_str()?.to_string();
            // test_all.sh would run them all again, and builds; lib.sh is only sourced.
            (name.starts_with("test_") && name.ends_with(".sh") && name != "test_all.sh").then_some((name, path))
        })
        .collect();
    scripts.sort();
    assert!(!scripts.is_empty(), "no shell tests found in {}", dir.display());
    for (broken, _) in KNOWN_BROKEN {
        assert!(
            scripts.iter().any(|(name, _)| name == broken),
            "{broken} is listed as known-broken but no longer exists; remove it from the list"
        );
    }

    let mut failures = Vec::new();
    let mut ran = 0;
    for (name, path) in &scripts {
        if let Some((_, why)) = KNOWN_BROKEN.iter().find(|(broken, _)| broken == name) {
            eprintln!("skipping {name}: {why}");
            continue;
        }
        let output = Command::new("bash")
            .arg(path)
            .env("ATTESTTOOL", env!("CARGO_BIN_EXE_attesttool"))
            .output()
            .expect("bash should start");
        ran += 1;
        if !output.status.success() {
            failures.push(format!(
                "{name} ({}):\n{}{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
    }
    assert!(ran > 0, "every shell test was skipped");
    assert!(failures.is_empty(), "shell tests failed:\n{}", failures.join("\n"));
}
