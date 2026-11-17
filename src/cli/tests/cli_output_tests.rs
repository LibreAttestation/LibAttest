use attest::formats::pkixattest::asn1::TbsEvidence;
use attest::crypto::SigningKey;
use attest::crypto::x509::Certificate;
use attest::SigningAlg;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use bouncycastle_core::traits::SignaturePrivateKey;
use bouncycastle_mldsa::{MLDSA44, MLDSA44_SK_LEN, MLDSATrait};
use der::Decode;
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
    let output = run_pkix(&["attest", "--format", "pkix-attest", "--tbs-only", "--verbose"]);

    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Parsing input with format:"));
    assert_tbs_der(&output.stdout);
}

#[test]
fn hex_pkix_output_is_lowercase_and_decodes_to_der() {
    let output = run_pkix(&["attest", "--format", "pkix-attest", "--tbs-only", "-x"]);

    assert!(output.status.success());
    let encoded = std::str::from_utf8(&output.stdout).expect("hex output should be UTF-8");
    let der = decode_hex(encoded.trim());
    assert!(encoded.trim().bytes().all(|byte| !byte.is_ascii_uppercase()));
    assert_tbs_der(&der);
}

#[test]
fn base64_pkix_output_is_selected_with_b() {
    let output = run_pkix(&["attest", "--format", "pkix-attest", "--tbs-only", "-b"]);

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
        .args(["attest", "--format", "pkix-attest", "--sig-alg", "mldsa44"])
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
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/cli/sample_claims/pkixattest/single_key_attestation.json");
    let mut json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    json["claims"].as_object_mut().unwrap().remove("key_identifier").expect("sample has key_identifier");
    json.to_string()
}

#[test]
fn missing_key_identifier_gives_descriptive_error() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_attesttool"))
        .args(["attest", "--format", "pkix-attest", "--tbs-only", "-b"])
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
    assert!(stderr.contains("key_identifier"), "stderr: {stderr}");
    assert!(stderr.contains("identifier"), "stderr: {stderr}");
    assert!(!stderr.contains("MissingKeyIdentifier"), "stderr: {stderr}");
}

#[test]
fn pkix_tbs_only_does_not_load_signing_inputs() {
    let output = run_pkix(&["attest", "--format", "pkix-attest", "--tbs-only", "--ak-key", "/nonexistent"]);
    assert!(output.status.success());
    assert_tbs_der(&output.stdout);
}

#[test]
fn pkix_signs_with_default_ak_priv() {
    let dir = std::env::temp_dir().join(format!("attest_default_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_attesttool"))
        .args(["attest", "create-ak", "--sig-alg", "mldsa44"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(status.status.success());
    let private_key = std::fs::read(dir.join("ak.priv")).unwrap();
    let private_key_info = pkcs8::PrivateKeyInfo::from_der(&private_key).unwrap();
    assert_eq!(private_key_info.algorithm.oid.to_string(), SigningAlg::MlDsa44.oid());
    let mut child = Command::new(env!("CARGO_BIN_EXE_attesttool"))
        .args(["attest", "--format", "pkix-attest", "--sig-alg", "mldsa44"])
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"{\"claims\":{\"hwmodel\":\"test\"}}\n").unwrap();
    let output = child.wait_with_output().unwrap();
    std::fs::remove_dir_all(&dir).ok();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(!output.stdout.is_empty());
    assert!(rasn::der::decode::<TbsEvidence>(&output.stdout).is_err(), "signed evidence is not bare TBS");
}

#[test]
fn create_ak_p256_writes_pkcs8_and_certificate_inference_signs() {
    let dir = temp_dir("p256_pkcs8");
    let generated = tool(
        &dir,
        &["attest", "create-ak", "--sig-alg", "p256", "--create-test-ca", "--pkix-attest"],
    );
    assert!(generated.status.success(), "{}", String::from_utf8_lossy(&generated.stderr));

    let private_key = std::fs::read(dir.join("ak.priv")).unwrap();
    let key = SigningKey::import(SigningAlg::Ecdsa(256), &private_key).unwrap();
    let certificate = Certificate::from_der(&std::fs::read(dir.join("ak.crt")).unwrap()).unwrap();
    assert_eq!(certificate.signing_alg().unwrap(), SigningAlg::Ecdsa(256));
    certificate.check_matches_signer(&key).unwrap();

    let output = sim_sign(&dir, &[]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let ev = evidence(&output.stdout);
    assert!(ev.signatures[0].sid.certificate.is_some());
    assert_eq!(ev.signatures[0].signature_algorithm.algorithm.to_string(), SigningAlg::Ecdsa(256).oid());

    std::fs::remove_file(dir.join("ak.crt")).unwrap();
    let output = sim_sign(&dir, &["--sig-alg", "p256"]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(evidence(&output.stdout).signatures[0].sid.subject_public_key_info.is_some());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn legacy_raw_expanded_mldsa_key_is_rejected_without_changing_outputs() {
    let dir = temp_dir("legacy_mldsa");
    let (_, legacy_key) = MLDSA44::keygen(&mut bouncycastle_rng::DefaultRNG::default()).unwrap();
    let legacy_key = SignaturePrivateKey::<MLDSA44_SK_LEN>::encode(&legacy_key);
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

#[test]
fn hsm_sim_pkix_requires_signing_key_unless_tbs_only() {
    let dir = std::env::temp_dir().join(format!("attest_sim_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bin = env!("CARGO_BIN_EXE_attesttool");
    let no_key = Command::new(bin)
        .args(["attest", "--sim", "hsm-sim", "--format", "pkix-attest", "--sig-alg", "mldsa44"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(!no_key.status.success());
    assert!(no_key.stdout.is_empty());
    let tbs = Command::new(bin)
        .args(["attest", "--sim", "hsm-sim", "--format", "pkix-attest", "--tbs-only"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(tbs.status.success());
    assert!(rasn::der::decode::<TbsEvidence>(&tbs.stdout).is_ok());
    assert!(Command::new(bin).args(["attest", "create-ak", "--sig-alg", "mldsa44"]).current_dir(&dir).output().unwrap().status.success());
    let signed = Command::new(bin)
        .args(["attest", "--sim", "hsm-sim", "--format", "pkix-attest", "--sig-alg", "mldsa44"])
        .current_dir(&dir)
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).ok();
    assert!(signed.status.success(), "{}", String::from_utf8_lossy(&signed.stderr));
    assert!(rasn::der::decode::<TbsEvidence>(&signed.stdout).is_err());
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
    let mut args = vec!["attest", "--sim", "hsm-sim", "--format", "pkix-attest"];
    args.extend_from_slice(extra);
    tool(dir, &args)
}

fn create_test_ca(dir: &std::path::Path, extra: &[&str]) {
    let mut args = vec!["attest", "create-ak", "--create-test-ca"];
    args.extend_from_slice(extra);
    let out = tool(dir, &args);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

fn evidence(der: &[u8]) -> attest::formats::pkixattest::asn1::Evidence {
    rasn::der::decode(der).expect("signed evidence")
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
    create_test_ca(dir, &["--pkix-attest"]);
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
    assert_eq!(report["success"], true);
    assert!(report["signatures"].is_array());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn verify_sniffs_hex_and_base64_and_reports_tampered_evidence() {
    let dir = temp_dir("verify_encoded");
    let signed = signed_test_evidence(&dir);
    let hex = signed.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    std::fs::write(dir.join("evidence.hex"), format!("{}\n", hex.to_uppercase())).unwrap();
    let base64 = BASE64_STANDARD.encode(&signed);
    std::fs::write(dir.join("evidence.b64"), format!("{base64}\n")).unwrap();
    let wrapped = base64.as_bytes().chunks(64).map(|line| std::str::from_utf8(line).unwrap()).collect::<Vec<_>>();
    std::fs::write(dir.join("evidence.wrapped-b64"), wrapped.join("\n")).unwrap();

    for file in ["evidence.hex", "evidence.b64", "evidence.wrapped-b64"] {
        let output = tool(&dir, &["verify", "--ca-certs", "ca.crt", "-i", file]);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["success"], true);
    }

    let mut tampered = evidence(&signed);
    let mut signature = tampered.signatures[0].signature_value.as_ref().to_vec();
    signature[0] ^= 1;
    tampered.signatures[0].signature_value = signature.into();
    std::fs::write(dir.join("tampered.der"), rasn::der::encode(&tampered).unwrap()).unwrap();
    let output = tool(&dir, &["verify", "--ca-certs", "ca.crt", "-i", "tampered.der"]);
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["success"], false);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
#[ignore = "key-id-only signers are not yet resolved against --ak-key/--ak-cert in verify_v2"]
fn verify_resolves_keyid_only_signers_with_ak_key_and_ak_cert() {
    let dir = temp_dir("verify_keyid");
    create_test_ca(&dir, &["--pkix-attest"]);
    let signed = tool(
        &dir,
        &[
            "attest",
            "--sim",
            "hsm-sim",
            "--format",
            "pkix-attest",
            "--sig-alg",
            "mldsa44",
            "--ak-key",
            "ak.priv",
            "--key-id",
            "deadbeef",
        ],
    );
    assert!(signed.status.success(), "{}", String::from_utf8_lossy(&signed.stderr));
    let verify = |args: &[&str]| {
        let mut all = vec!["verify"];
        all.extend_from_slice(args);
        tool_with_stdin(&dir, &all, &signed.stdout)
    };
    let report = |output: &std::process::Output| -> serde_json::Value {
        serde_json::from_slice(&output.stdout).unwrap()
    };

    let certificate_der = std::fs::read(dir.join("ak.crt")).unwrap();
    let certificate = attest::crypto::x509::Certificate::from_der(&certificate_der).unwrap();
    let spki_der = certificate.subject_public_key_info_der().unwrap();
    std::fs::write(dir.join("ak.spki"), &spki_der).unwrap();
    let pem = |label: &str, der: &[u8]| {
        let body = BASE64_STANDARD.encode(der);
        let lines = body.as_bytes().chunks(64).map(|line| std::str::from_utf8(line).unwrap()).collect::<Vec<_>>();
        format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
    };
    std::fs::write(dir.join("ak.pub.pem"), pem("PUBLIC KEY", &spki_der)).unwrap();
    std::fs::write(dir.join("ak.crt.pem"), pem("CERTIFICATE", &certificate_der)).unwrap();

    // --ak-key: a bare public key in DER or PEM is trusted as given.
    for key_file in ["ak.spki", "ak.pub.pem"] {
        let output = verify(&["--ak-key", key_file]);
        assert!(output.status.success(), "{key_file}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(report(&output)["signatures"][0]["status"], "ok", "{key_file}");
    }
    // --ak-key does not accept certificates or anything ambiguous.
    std::fs::write(
        dir.join("two.pem"),
        pem("PUBLIC KEY", &spki_der) + &pem("PUBLIC KEY", &spki_der),
    )
    .unwrap();
    std::fs::write(dir.join("private.pem"), pem("PRIVATE KEY", &spki_der)).unwrap();
    for key_file in ["ak.crt", "ak.crt.pem", "two.pem", "private.pem"] {
        assert_eq!(verify(&["--ak-key", key_file]).status.code(), Some(2), "{key_file}");
    }

    // --ak-cert: the certificate is path-validated against --ca-certs.
    for cert_file in ["ak.crt", "ak.crt.pem"] {
        let output = verify(&["--ak-cert", cert_file, "--ca-certs", "ca.crt"]);
        assert!(output.status.success(), "{cert_file}: {}", String::from_utf8_lossy(&output.stderr));
        let report = report(&output);
        assert_eq!(report["signatures"][0]["status"], "ok", "{cert_file}");
        assert!(report["signatures"][0]["trust_anchor"].is_string());
    }
    // Without CA certificates it is validated but untrusted, because it is not self-signed.
    let output = verify(&["--ak-cert", "ak.crt"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(report(&output)["signatures"][0]["status"], "valid_but_untrusted");

    // --ak-key is mutually exclusive with --ak-cert and --ca-certs.
    assert_eq!(verify(&["--ak-key", "ak.spki", "--ak-cert", "ak.crt"]).status.code(), Some(2));
    assert_eq!(verify(&["--ak-key", "ak.spki", "--ca-certs", "ca.crt"]).status.code(), Some(2));
    assert_eq!(verify(&["--verification-key", "deadbeef=ak.spki"]).status.code(), Some(2));

    let unmapped = verify(&[]);
    assert_eq!(unmapped.status.code(), Some(1));
    assert_eq!(report(&unmapped)["signatures"][0]["status"], "malformed");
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
    create_test_ca(&dir, &["--pkix-attest"]);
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
fn ak_crt_is_discovered_and_included() {
    let dir = temp_dir("discover");
    create_test_ca(&dir, &["--pkix-attest"]);
    let out = sim_sign(&dir, &[]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let ev = evidence(&out.stdout);
    assert!(ev.signatures[0].sid.certificate.is_some());
    assert!(ev.signatures[0].sid.subject_public_key_info.is_none());
    std::fs::remove_dir_all(&dir).ok();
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
fn key_id_with_certificate_and_without() {
    let dir = temp_dir("keyid");
    create_test_ca(&dir, &[]);
    let out = sim_sign(&dir, &["--key-id", "00A1fF"]);
    assert!(out.status.success());
    let sid = &evidence(&out.stdout).signatures[0].sid;
    assert_eq!(sid.key_id.as_ref().unwrap().as_ref(), &[0x00, 0xa1, 0xff]);
    assert!(sid.certificate.is_some() && sid.subject_public_key_info.is_none());
    std::fs::remove_file(dir.join("ak.crt")).unwrap();
    let out = sim_sign(&dir, &["--sig-alg", "mldsa44"]);
    let sid = &evidence(&out.stdout).signatures[0].sid;
    assert!(sid.certificate.is_none() && sid.subject_public_key_info.is_some() && sid.key_id.is_none());
    for bad in ["", "0", "zz"] {
        let out = sim_sign(&dir, &["--sig-alg", "mldsa44", "--key-id", bad]);
        assert!(!out.status.success() && out.stdout.is_empty(), "{bad:?}");
    }
    let dup = sim_sign(&dir, &["--sig-alg", "mldsa44", "--key-id", "01", "--key-id", "02"]);
    assert!(!dup.status.success() && dup.stdout.is_empty());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn sig_alg_and_ak_cert_file_are_mutually_exclusive() {
    let dir = temp_dir("exclusive");
    create_test_ca(&dir, &[]);
    let out = sim_sign(&dir, &["--sig-alg", "mldsa44", "--ak-cert-file", "ak.crt"]);
    assert!(!out.status.success() && out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("mutually exclusive"));
    let out = sim_sign(&dir, &["--signer", "--ak-key", "ak.priv", "--sig-alg", "mldsa44", "--ak-cert-file", "ak.crt"]);
    assert!(!out.status.success() && out.stdout.is_empty());
    // An explicit algorithm alone works and includes no certificate.
    let out = sim_sign(&dir, &["--sig-alg", "mldsa44"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(evidence(&out.stdout).signatures[0].sid.certificate.is_none());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn signer_groups_sign_in_order_and_enforce_matching_subjects() {
    let dir = temp_dir("groups");
    let a = dir.join("a");
    let b = dir.join("b");
    let c = dir.join("c");
    for d in [&a, &b, &c] {
        std::fs::create_dir_all(d).unwrap();
    }
    create_test_ca(&a, &[]);
    create_test_ca(&b, &["--sig-alg", "mldsa65"]);
    create_test_ca(&c, &["--ak-dn", "CN=Someone Else"]);
    let p = |d: &std::path::Path, f: &str| d.join(f).to_str().unwrap().to_string();
    let (ak_a, crt_a, ak_b, crt_b, ak_c, crt_c) =
        (p(&a, "ak.priv"), p(&a, "ak.crt"), p(&b, "ak.priv"), p(&b, "ak.crt"), p(&c, "ak.priv"), p(&c, "ak.crt"));
    let ok = sim_sign(&dir, &[
        "--signer", "--ak-key", &ak_a, "--ak-cert-file", &crt_a,
        "-b",
        "--signer", "--ak-key", &ak_b, "--ak-cert-file", &crt_b,
    ]);
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    let der = BASE64_STANDARD.decode(String::from_utf8_lossy(&ok.stdout).trim()).unwrap();
    assert_eq!(evidence(&der).signatures.len(), 2);

    let mismatch = sim_sign(&dir, &[
        "--signer", "--ak-key", &ak_a, "--ak-cert-file", &crt_a,
        "--signer", "--ak-key", &ak_c, "--ak-cert-file", &crt_c,
    ]);
    assert!(!mismatch.status.success() && mismatch.stdout.is_empty());
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("MultipleAKCertificateDNsMustMatch"));

    // Grouped signers have no defaults; empty groups and misplaced options are rejected.
    let bad: [&[&str]; 4] = [
        &["--signer", "--sig-alg", "mldsa44"],
        &["--signer"],
        &["--sig-alg", "mldsa44", "--signer", "--sig-alg", "mldsa44", "--ak-key", "x"],
        &["--signer", "--sig-alg", "mldsa44", "--sig-alg", "mldsa44", "--ak-key", "x"],
    ];
    for args in bad {
        let out = sim_sign(&a, args);
        assert!(!out.status.success() && out.stdout.is_empty(), "{args:?}");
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
fn multi_key_sample_encodes_two_key_elements() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/cli/sample_claims/pkixattest/multi_key_attestation.json");
    let output = run_with_input(
        &["attest", "--format", "pkix-attest", "--tbs-only", "-b", "--in-file", path],
        b"",
    );
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
    let der = BASE64_STANDARD.decode(String::from_utf8(output.stdout).unwrap().trim()).unwrap();
    assert_tbs_der(&der);
    let tbs = rasn::der::decode::<TbsEvidence>(&der).unwrap();
    let key_oid = &attest::formats::pkixattest::oids::ID_EVIDENCE_ELEMENT_KEY;
    let keys = tbs.reported_elements.iter().filter(|e| e.element_type == **key_oid).count();
    assert_eq!(keys, 2);
}

#[test]
fn structured_json_requires_key_identifier() {
    let output = run_with_input(
        &["attest", "--format", "pkix-attest", "--tbs-only", "-b"],
        b"{\"key\":[{\"key_spki\":\"AAAA\"}]}",
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn invalid_json_reports_parse_error_without_panic() {
    let output = run_with_input(&["attest", "--format", "pkix-attest", "--tbs-only", "-b"], b"{\"claims\":{\"x\":");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Error parsing input JSON"), "stderr: {stderr}");
    assert!(!stderr.contains("unknown field"), "stderr: {stderr}");
}
