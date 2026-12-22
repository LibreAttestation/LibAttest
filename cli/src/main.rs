use clap::{Parser, Subcommand, ValueEnum};

mod attest_cmd;
mod countersign_cmd;
mod create_key_cmd;
mod verify_cmd;

#[derive(ValueEnum, Clone, Copy, Debug)]
enum SigAlg {
    Mldsa44,
    Mldsa65,
    Mldsa87,
    Rsa2048,
    Rsa3072,
    Rsa4096,
    P224,
    P256,
    P384,
    P521,
}

impl From<SigAlg> for attest::SigningAlg {
    fn from(alg: SigAlg) -> Self {
        match alg {
            SigAlg::Mldsa44 => attest::SigningAlg::MlDsa44,
            SigAlg::Mldsa65 => attest::SigningAlg::MlDsa65,
            SigAlg::Mldsa87 => attest::SigningAlg::MlDsa87,
            SigAlg::Rsa2048 => attest::SigningAlg::RsaPss(2048),
            SigAlg::Rsa3072 => attest::SigningAlg::RsaPss(3072),
            SigAlg::Rsa4096 => attest::SigningAlg::RsaPss(4096),
            SigAlg::P224 => attest::SigningAlg::Ecdsa(224),
            SigAlg::P256 => attest::SigningAlg::Ecdsa(256),
            SigAlg::P384 => attest::SigningAlg::Ecdsa(384),
            SigAlg::P521 => attest::SigningAlg::Ecdsa(521),
        }
    }
}

#[derive(ValueEnum, Clone, Debug)]
enum SupportedFormat {
    PkixEvidence,
}

#[derive(Clone, Copy, Debug)]
enum OutputEncoding {
    Raw,
    Hex,
    Base64,
    /// One PEM block labelled `EVIDENCE`. Only signed Evidence has one.
    Pem,
}

fn map_format(format: &Option<SupportedFormat>) -> Option<attest::formats::SupportedFormat> {
    match format {
        None => None,
        Some(SupportedFormat::PkixEvidence) => Some(attest::formats::SupportedFormat::PkixEvidence),
    }
}

#[derive(Parser)]
#[command(version, about, long_about=None, arg_required_else_help=true)]
struct Cli {
    #[command(subcommand)]
    subcommands: Option<Subcommands>,
}

#[derive(Subcommand)]
enum Subcommands {
    /// Perform Attester actions.
    /// This command expects a JSON blob either on stdin, or via a file and will process
    /// this into the requested attestation format.
    Attest {
        #[arg(short, long)]
        /// File from which to read the JSON input. Accepts relative paths.
        in_file: Option<String>,

        #[arg(short, long)]
        /// Output format; pkix-evidence, the only one, by default.
        format: Option<SupportedFormat>,

        #[arg(short, long)]
        /// Outputs additional details to stderr.
        verbose: bool,

        #[arg(long)]
        /// Do not perform the signing step, instead output the to-be-signed structure that would have been signed.
        /// This is intended for debugging claims without needing a signing key or certificate; it is not Evidence, and
        /// `verify` rejects it. Any provided key or certificate inputs are ignored.
        tbs_only: bool,

        #[arg(long, conflicts_with = "ak_cert_file")]
        /// Signing profile of the AK. An RSA key file does not identify its modulus size, and a
        /// certificate is needed to infer its profile. Mutually exclusive with --ak-cert-file, whose
        /// certificate determines the algorithm.
        sig_alg: Option<SigAlg>,

        #[arg(long)]
        /// File holding the AK's unencrypted PKCS#8 DER private key. An ML-DSA key may also be
        /// provided as an exact 32-byte seed. Defaults to ./ak.priv.
        ak_key: Option<String>,

        #[arg(long)]
        /// The AK certificate (a single DER or PEM certificate), checked against the key. ./ak.crt is
        /// used when present and neither this nor --sig-alg is given. A certificate that conflicts with
        /// the key is an error.
        ak_cert_file: Option<String>,

        #[arg(long)]
        /// File of supporting certificates (DER certificate, PEM certificate or PEM bundle) included as
        /// intermediate certificates. May be repeated.
        cert_chain_file: Vec<String>,

        #[arg(long)]
        /// Key ID of the signer as hexadecimal (case-insensitive, e.g. 00A1fF), included in the signer
        /// identifier. With a certificate it must be the certificate's Subject Key Identifier; without
        /// either, the ID is derived from the key.
        key_id: Option<String>,

        #[arg(short = 'x', conflicts_with_all = ["base64", "pem"])]
        /// Encode the output as lowercase hexadecimal.
        hex: bool,

        #[arg(short = 'b', conflicts_with_all = ["hex", "pem"])]
        /// Encode the output as Base64.
        base64: bool,

        #[arg(short = 'p', long, conflicts_with_all = ["hex", "base64", "tbs_only"])]
        /// Write the signed Evidence as PEM: one block labelled EVIDENCE. Only signed
        /// Evidence has a PEM form.
        pem: bool,

        #[command(subcommand)]
        command: Option<AttestCommands>,
    },

    /// Perform Verifier actions
    #[command(group(clap::ArgGroup::new("inspect").args(["display", "display_no_verify"]).multiple(false)))]
    Verify {
        #[arg(short, long)]
        /// Parse the provided data strictly as the given format.
        /// Exits with an error (exit 2) if parsing fails.
        /// Without this option the format is sniffed from the data.
        format: Option<SupportedFormat>,

        #[arg(long)]
        /// Perform the full verification and, in addition, print a JSON document with the
        /// format, the entire Evidence, and the verification report, instead of just the report.
        /// Exits 0 only if verification passes.
        display: bool,

        #[arg(long, conflicts_with_all = ["ak_key", "ak_cert", "ca_certs", "at_time", "ek_key", "ek_cert", "ek_ca_certs"])]
        /// Print a JSON document with the format and the entire Evidence, without performing any
        /// verification. Works for any recognized format, including an unsigned PKIX Evidence payload.
        display_no_verify: bool,

        #[arg(short, long)]
        /// Evidence file. Reads from stdin by default. The encoding is detected: input that begins
        /// with "-----BEGIN " is PEM (one block labelled EVIDENCE, holding signed Evidence), otherwise
        /// input that decodes as hexadecimal is hex, otherwise input that decodes as Base64 is Base64,
        /// otherwise it is raw DER. Whitespace in hex or Base64 input is ignored.
        in_file: Option<String>,
        
        #[arg(long = "ak-key", value_name = "FILE")]
        /// Bare AK public key (DER SubjectPublicKeyInfo or PEM "PUBLIC KEY"; not a certificate) that
        /// is trusted as given, without path validation. May be repeated. Where possible, `ak-cert` is preferred.
        ak_key: Vec<String>,

        #[arg(long = "ak-cert", value_name = "FILE")]
        /// AK certificate(s) (DER, PEM, or a PEM bundle) for a signer that the Evidence identifies only
        /// by a key ID. Validated like a certificate in the Evidence (KU/EKU and a
        /// path to --ca-certs); without a path the result is untrusted (exit 1). To trust a self-signed
        /// AK certificate, also pass it to --ca-certs. May be repeated.
        ak_cert: Vec<String>,
        
        #[arg(long = "ca-certs", value_name = "FILE")]
        /// Bag of CA certificates (DER, PEM, or a PEM bundle) used for path building; each is accepted
        /// as a trust anchor for AK certificates from the Evidence or --ak-cert. May be repeated.
        ca_certs: Vec<String>,

        #[arg(long = "ek-key", value_name = "FILE")]
        /// Bare EK public key (DER SubjectPublicKeyInfo or PEM "PUBLIC KEY"; not a certificate) that is
        /// trusted for countersignatures as given. May be repeated. Like the other
        /// --ek options, it makes `verify` check countersignatures; they never affect the exit code.
        ek_key: Vec<String>,

        #[arg(long = "ek-cert", value_name = "FILE")]
        /// EK certificate(s) (DER, PEM, or a PEM bundle) for countersigners whose certificates are not in the
        /// Evidence, and intermediates for them. This trusts none of them. May be repeated.
        ek_cert: Vec<String>,

        #[arg(long = "ek-ca-certs", value_name = "FILE")]
        /// Trust anchor(s) for EK certificates (DER, PEM, or a PEM bundle). They are never trust anchors for AK
        /// certificates, nor --ca-certs for EK certificates. May be repeated.
        ek_ca_certs: Vec<String>,

        #[arg(long, value_name = "TIME", value_parser = verify_cmd::parse_verification_time)]
        /// Verification time (defaults to the current time). Accepts Unix seconds (1794651240),
        /// certificate time (20261114101400Z), RFC 3339 (2026-11-14T10:14:00Z or with an offset such
        /// as +01:00), date and time without an offset taken as UTC (`2026-11-14 10:14[:00]`), a date
        /// taken as midnight UTC (2026-11-14), or RFC 2822 as printed by `date -R`.
        at_time: Option<u64>,

        #[arg(short, long)]
        /// Write progress and diagnostics to stderr.
        verbose: bool,
    },

    /// Perform Endorser actions: create an Endorsement Key (EK), and countersign Evidence with it.
    Endorse {
        #[command(subcommand)]
        command: EndorseCommands,
    },
}

#[derive(Subcommand)]
enum AttestCommands {
    /// Create an attestation key (AK) and either a signed CSR or, with --create-test-ca, a test CA and AK
    /// certificate. Writes ./ak.priv (unless --priv-key-file is given) and either ./ak.csr, or
    /// ./ca.priv, ./ca.crt and ./ak.crt. Private keys are unencrypted PKCS#8 DER; certificates and
    /// the CSR are DER. For testing only.
    CreateAk {
        #[arg(long, default_value = "mldsa44")]
        /// Signature algorithm of the AK (and CA).
        sig_alg: SigAlg,

        #[arg(long)]
        /// Existing unencrypted PKCS#8 DER private key (or a 32-byte ML-DSA seed) to use instead of
        /// generating one. It is never modified and no ak.priv is written.
        priv_key_file: Option<String>,

        #[arg(long, default_value = "CN=Attestation Key")]
        /// RFC 4514 distinguished name of the AK.
        ak_dn: String,

        #[arg(long)]
        /// For development testing only: issue ak.crt from a newly generated, untrusted test CA instead
        /// of creating a CSR. Both certificates are valid from 5 minutes ago to 10 days from now.
        create_test_ca: bool,

        #[arg(long, default_value = "CN=TEST CA -- DO NOT TRUST")]
        /// RFC 4514 distinguished name of the test CA (with --create-test-ca).
        ca_dn: String,

        #[arg(short, long)]
        /// Select the AK certificate profile of this evidence format: pkix-evidence adds the KU/EKU extensions of
        /// an attestation key. May be repeated.
        format: Vec<SupportedFormat>,

        #[arg(long)]
        /// Replace existing output files.
        force: bool,
    },
}

#[derive(Subcommand)]
enum EndorseCommands {
    /// Add a countersignature, made with an Endorsement Key (EK), to signed
    /// pkix-evidence Evidence, and write the result to stdout. Countersignatures already there are kept.
    /// The input is decoded Strict. Nothing is verified: an Endorser that should only endorse verified Evidence
    /// runs `verify` first.
    #[command(group(clap::ArgGroup::new("ek_alg").args(["ek_cert_file", "sig_alg"]).required(true)))]
    Countersign {
        #[arg(short, long)]
        /// Evidence file. Reads from stdin by default. The encoding is detected as for `verify`.
        in_file: Option<String>,

        #[arg(long, value_name = "FILE")]
        /// The EK's unencrypted PKCS#8 DER private key. An ML-DSA key may also be provided as an exact
        /// 32-byte seed.
        ek_key: String,

        #[arg(long, value_name = "FILE")]
        /// The EK certificate (a single DER or PEM certificate), checked against the key. It determines the
        /// signature algorithm and is included in the Evidence.
        ek_cert_file: Option<String>,

        #[arg(long)]
        /// Signing profile of the EK, when there is no certificate.
        sig_alg: Option<SigAlg>,

        #[arg(long)]
        /// Key ID of the EK as hexadecimal, used as the signer identifier. With --ek-cert-file it must be the
        /// certificate's Subject Key Identifier. Without either option the ID is derived from the key.
        key_id: Option<String>,

        #[arg(long, value_name = "FILE", requires = "ek_cert_file")]
        /// File of intermediate certificates for the EK certificate (DER, PEM, or a PEM bundle) to include in
        /// the Evidence. May be repeated.
        cert_chain_file: Vec<String>,

        #[arg(long = "attr", value_name = "OID=HEX")]
        /// An extra signed attribute of the countersignature: its dotted OID and one DER-encoded value in
        /// hexadecimal. May be repeated, with a different OID each time.
        attrs: Vec<String>,

        #[arg(short = 'x', conflicts_with_all = ["base64", "pem"])]
        /// Encode the output as lowercase hexadecimal. Without -x, -b or -p the output has the input's encoding.
        hex: bool,

        #[arg(short = 'b', conflicts_with_all = ["hex", "pem"])]
        /// Encode the output as Base64.
        base64: bool,

        #[arg(short = 'p', long, conflicts_with_all = ["hex", "base64"])]
        /// Write the Evidence as PEM: one block labelled EVIDENCE.
        pem: bool,
    },

    /// Create an endorsement key (EK) for `endorse countersign`, and either a signed CSR or, with --create-test-ca,
    /// a test CA and EK certificate. Writes ./ek.priv (unless --priv-key-file is given) and either ./ek.csr,
    /// or ./ca.priv, ./ca.crt and ./ek.crt. Nothing requires particular X.509 extensions of an EK, so the
    /// certificate is a basic one. Private keys are unencrypted PKCS#8 DER; certificates and the CSR are DER.
    /// For testing only.
    CreateEk {
        #[arg(long, default_value = "mldsa44")]
        /// Signature algorithm of the EK (and CA).
        sig_alg: SigAlg,

        #[arg(long)]
        /// Existing unencrypted PKCS#8 DER private key (or a 32-byte ML-DSA seed) to use instead of
        /// generating one. It is never modified and no ek.priv is written.
        priv_key_file: Option<String>,

        #[arg(long, default_value = "CN=Endorsement Key")]
        /// RFC 4514 distinguished name of the EK.
        ek_dn: String,

        #[arg(long)]
        /// For development testing only: issue ek.crt from a newly generated, untrusted test CA instead
        /// of creating a CSR. Both certificates are valid from 5 minutes ago to 10 days from now.
        create_test_ca: bool,

        #[arg(long, default_value = "CN=TEST CA -- DO NOT TRUST")]
        /// RFC 4514 distinguished name of the test CA (with --create-test-ca).
        ca_dn: String,

        #[arg(long)]
        /// Replace existing output files.
        force: bool,
    },
}

/// Collects the signer-related options of `attest` in command-line order.
fn main() {
    let cli = Cli::parse();

    match &cli.subcommands {
        Some(Subcommands::Attest {
            command:
                Some(AttestCommands::CreateAk {
                    sig_alg,
                    priv_key_file,
                    ak_dn,
                    create_test_ca,
                    ca_dn,
                    format,
                    force,
                }),
            ..
        }) => {
            let profiles = format.iter().filter_map(|format| map_format(&Some(format.clone()))).collect();
            let opts = create_key_cmd::CreateAkOptions {
                alg: (*sig_alg).into(),
                priv_key_file: priv_key_file.clone(),
                ak_dn: ak_dn.clone(),
                create_test_ca: *create_test_ca,
                ca_dn: ca_dn.clone(),
                profiles,
                force: *force,
            };
            if let Err(e) = create_key_cmd::create_ak(&opts) {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
        }

        Some(Subcommands::Endorse {
            command: EndorseCommands::CreateEk { sig_alg, priv_key_file, ek_dn, create_test_ca, ca_dn, force },
        }) => {
            let opts = create_key_cmd::CreateEkOptions {
                alg: (*sig_alg).into(),
                priv_key_file: priv_key_file.clone(),
                ek_dn: ek_dn.clone(),
                create_test_ca: *create_test_ca,
                ca_dn: ca_dn.clone(),
                force: *force,
            };
            if let Err(e) = create_key_cmd::create_ek(&opts) {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
        }

        Some(Subcommands::Attest {
            in_file,
            format,
            verbose,
            hex,
            base64,
            pem,
            tbs_only,
            sig_alg,
            ak_key,
            ak_cert_file,
            cert_chain_file,
            key_id,
            ..
        }) => {
            let output_encoding = if *hex {
                OutputEncoding::Hex
            } else if *base64 {
                OutputEncoding::Base64
            } else if *pem {
                OutputEncoding::Pem
            } else {
                OutputEncoding::Raw
            };

            let signing = attest_cmd::SigningOptions {
                tbs_only: *tbs_only,
                sig_alg: sig_alg.map(Into::into),
                ak_key: ak_key.clone(),
                ak_cert_file: ak_cert_file.clone(),
                chain_files: cert_chain_file.clone(),
                key_id: key_id.clone(),
            };
            attest_cmd::parse_input(in_file, map_format(format), *verbose, output_encoding, signing);
        }

        Some(Subcommands::Verify {
            format,
            in_file,
            ak_cert,
            ca_certs,
            ak_key,
            ek_key,
            ek_cert,
            ek_ca_certs,
            at_time,
            verbose,
            display,
            display_no_verify,
        }) => {
            let mode = if *display {
                verify_cmd::Mode::Display
            } else if *display_no_verify {
                verify_cmd::Mode::DisplayNoVerify
            } else {
                verify_cmd::Mode::Verify
            };
            let result = verify_cmd::run(
                mode,
                in_file.as_deref(),
                map_format(format),
                &verify_cmd::TrustedKeyFiles {
                    ak_keys: ak_key,
                    ak_certs: ak_cert,
                    ca_certs,
                    ek_keys: ek_key,
                    ek_certs: ek_cert,
                    ek_ca_certs,
                },
                *at_time,
                *verbose,
            );
            let output_code = result.unwrap_or_else(|error| {
                eprintln!("Error: {error}");
                2
            });
            if output_code != 0 {
                std::process::exit(output_code);
            }
        }

        Some(Subcommands::Endorse {
            command:
                EndorseCommands::Countersign {
                    in_file,
                    ek_key,
                    ek_cert_file,
                    sig_alg,
                    key_id,
                    cert_chain_file,
                    attrs,
                    hex,
                    base64,
                    pem,
                },
        }) => {
            let output_encoding = if *hex {
                Some(OutputEncoding::Hex)
            } else if *base64 {
                Some(OutputEncoding::Base64)
            } else if *pem {
                Some(OutputEncoding::Pem)
            } else {
                None
            };
            let options = countersign_cmd::Options {
                in_file: in_file.as_deref(),
                ek_key,
                ek_cert_file: ek_cert_file.as_deref(),
                sig_alg: sig_alg.map(Into::into),
                key_id: key_id.as_deref(),
                chain_files: cert_chain_file,
                attrs,
                output_encoding,
            };
            if let Err(e) = countersign_cmd::run(&options) {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
        }

        None => {
            eprintln!("No command provided. See -h")
        }
    }
}
