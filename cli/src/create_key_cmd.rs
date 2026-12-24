use attest::SigningAlg;
use attest::crypto::x509::{create_csr, create_test_ca_certificate, issue_certificate};
use attest::crypto::{Signer, SigningKey};
use attest::crypto::ExtensionRequests;
use attest::formats::pkixevidence::{PkixEvidence, Unverified};
use attest::formats::{EvidenceFormat, SupportedFormat};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How long the test CA and AK certificates from `--create-test-ca` stay valid. They start 5 minutes in the past.
const TEST_CA_LIFETIME: Duration = Duration::from_secs(10 * 24 * 60 * 60);

pub struct CreateEkOptions {
    pub alg: SigningAlg,
    pub priv_key_file: Option<String>,
    pub ek_dn: String,
    pub create_test_ca: bool,
    pub ca_dn: String,
    pub force: bool,
}

pub struct CreateAkOptions {
    pub alg: SigningAlg,
    pub priv_key_file: Option<String>,
    pub ak_dn: String,
    pub create_test_ca: bool,
    pub ca_dn: String,
    pub profiles: Vec<SupportedFormat>,
    pub force: bool,
}

fn write_file(path: &Path, data: &[u8], private: bool, force: bool) -> Result<(), String> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("{}: {e}", path.display()))?;
    }
    file.write_all(data).map_err(|e| format!("{}: {e}", path.display()))
}

/// Creates an AK and either a CSR or (with a test CA) an AK certificate in the current directory.
/// Without `force`, an existing intended output is an error and nothing is written.
pub fn create_ak(opts: &CreateAkOptions) -> Result<(), String> {
    // Union of what each selected format requires of the AK certificate.
    let mut extensions = ExtensionRequests::default();
    for format in &opts.profiles {
        extensions.add(&match format {
            SupportedFormat::PkixEvidence => PkixEvidence::<Unverified>::x509_ak_extensions(),
        });
    }
    let key = KeyToCreate {
        name: "ak",
        alg: opts.alg,
        priv_key_file: opts.priv_key_file.as_deref(),
        dn: &opts.ak_dn,
        create_test_ca: opts.create_test_ca,
        ca_dn: &opts.ca_dn,
        force: opts.force,
    };
    create_key(&key, &extensions)
}

/// Creates an EK and either a CSR or (with a test CA) an EK certificate in the current directory. Nothing
/// requires particular X.509 extensions of an EK, so the certificate is a basic one. As for [`create_ak`], an
/// existing intended output is an error without `force`.
pub fn create_ek(opts: &CreateEkOptions) -> Result<(), String> {
    let key = KeyToCreate {
        name: "ek",
        alg: opts.alg,
        priv_key_file: opts.priv_key_file.as_deref(),
        dn: &opts.ek_dn,
        create_test_ca: opts.create_test_ca,
        ca_dn: &opts.ca_dn,
        force: opts.force,
    };
    create_key(&key, &ExtensionRequests::default())
}

/// What `attest create-ak` and `endorse create-ek` share. `name` is `"ak"` or `"ek"`, and gives the output file names.
struct KeyToCreate<'a> {
    name: &'a str,
    alg: SigningAlg,
    priv_key_file: Option<&'a str>,
    dn: &'a str,
    create_test_ca: bool,
    ca_dn: &'a str,
    force: bool,
}

fn create_key(opts: &KeyToCreate<'_>, extensions: &ExtensionRequests) -> Result<(), String> {
    let name = opts.name;
    let (key_file, cert_file, csr_file) = (format!("{name}.priv"), format!("{name}.crt"), format!("{name}.csr"));
    let mut outputs: Vec<&str> = Vec::new();
    if opts.priv_key_file.is_none() {
        outputs.push(&key_file);
    }
    if opts.create_test_ca {
        outputs.extend(["ca.priv", "ca.crt", &cert_file]);
    } else {
        outputs.push(&csr_file);
    }
    for output in &outputs {
        let path = Path::new(output);
        if let Some(input) = opts.priv_key_file {
            if let (Ok(a), Ok(b)) = (fs::canonicalize(input), fs::canonicalize(path)) {
                if a == b {
                    return Err(format!("{output} is the imported private key and would be overwritten"));
                }
            }
        }
        if !opts.force && path.exists() {
            return Err(format!("{output} already exists; use --force to replace it"));
        }
    }

    let (key, generated) = match opts.priv_key_file {
        Some(path) => {
            let bytes = fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
            (SigningKey::import(opts.alg, &bytes).map_err(|e| format!("{path}: {e}"))?, false)
        }
        None => (SigningKey::generate(opts.alg).map_err(|e| e.to_string())?, true),
    };

    let mut files: Vec<(PathBuf, Vec<u8>, bool)> = Vec::new();
    if generated {
        files.push((key_file.into(), key.export_private_key().map_err(|e| e.to_string())?, true));
    }
    if opts.create_test_ca {
        let ca_key = SigningKey::generate(opts.alg).map_err(|e| e.to_string())?;
        let ca = create_test_ca_certificate(&ca_key, opts.ca_dn, TEST_CA_LIFETIME).map_err(|e| e.to_string())?;
        let certificate = issue_certificate(
            &ca,
            &ca_key,
            opts.dn,
            &key.subject_public_key_info_der().map_err(|e| e.to_string())?,
            extensions,
            TEST_CA_LIFETIME,
        )
        .map_err(|e| e.to_string())?;
        files.push(("ca.priv".into(), ca_key.export_private_key().map_err(|e| e.to_string())?, true));
        files.push(("ca.crt".into(), ca.der().to_vec(), false));
        files.push((cert_file.into(), certificate.der().to_vec(), false));
    } else {
        let csr = create_csr(&key, opts.dn, extensions).map_err(|e| e.to_string())?;
        files.push((csr_file.into(), csr, false));
    }
    for (path, data, private) in &files {
        write_file(path, data, *private, opts.force)?;
    }
    let names: Vec<String> = files.iter().map(|(p, _, _)| p.display().to_string()).collect();
    eprintln!("Wrote {} using {}", names.join(", "), opts.alg);
    Ok(())
}
