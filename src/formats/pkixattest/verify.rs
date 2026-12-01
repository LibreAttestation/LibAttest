//! Verification of signed PkixAttest Evidence: [`SignedPkixEvidence::verify`].
//!
//! This is where a signature block's signer is found, its signature is checked, and its AK is
//! tied to a trust anchor. The caller supplies the trust material ([`TrustedKeysAndCerts`]), an
//! optional [`KeyIdResolver`] and the verification time.

use serde::Serialize;

use bouncycastle_utils::ct;

use crate::crypto::PublicKey;
use crate::crypto::path::{validate_path, PathValidationOptions};
use crate::crypto::x509::{Certificate, SubjectPublicKey, TrustedKeysAndCerts};
use crate::formats::pkixattest::{check_signer_subject, oids, validate_ak_certificate, PkixAttestError, SignedPkixEvidence};
use crate::formats::pkixattest::asn1::SignatureBlock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    /// The success state. All other states represent an error.
    Ok,
    Malformed,
    /// The signature could not be checked because this library does not support its algorithm, or
    /// the algorithm of the AK's key. This says nothing about whether the signature is good.
    Unsupported,
    /// The signature in the SignatureBlock validates under the AK key in the SignatureBlock, but its DN does not match the other signers.
    SignerIdentityMismatch,
    /// The signature in the SignatureBlock validates under the AK key in the SignatureBlock, but does not chain to a provided trust anchor.
    ValidButUntrusted,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignatureReport {
    pub signer: Option<String>,
    pub trust_anchor: Option<String>,
    pub algorithm: Option<String>,
    pub status: SignatureStatus,
    pub status_msg: Option<String>,
}


/// Callback for externally resolving a `keyId` to an AK raw public key or certificate.
///
/// Called with the raw bytes of the `keyId` (format left up to callee to interpret).
///
/// Return `(Some(key), _)` and/or `(_, Some(certificate))` for a key ID you recognise, or
/// `(None, None)` for one you do not.
///
/// * A returned certificate is used only to obtain the public key and to name the signer in the
///   report.
///
/// # 🚨 Security Considerations 🚨
///
/// * **Whatever the callback returns is trusted unconditionally as a trust anchor.**
/// The key (or the public key of
///   the certificate) is treated as an explicitly trusted AK: no path building or validation is
///   performed, and KU/EKU of a returned certificate are not checked. The callback is therefore
///   the place to enforce your own policy, for example looking the key ID up in a database of
///   enrolled devices. Never return a key merely because the Evidence asked for it.
/// * The `keyId` is attacker-controlled input; treat it as untrusted data when looking it up.
/// * If both a key and a certificate are returned, their public keys must be identical, otherwise
///   undefined behavior may occur.
pub type KeyIdResolver = dyn Fn(&[u8]) -> (Option<PublicKey>, Option<Certificate>);


/// The outcome for one SignatureBlock: its report, and the certificate of its signer when there is
/// one. The certificates are what the signer-identity rule is checked on.
struct BlockResult {
    report: SignatureReport,
    signer: Option<Certificate>,
}

impl BlockResult {
    fn new(report: SignatureReport) -> Self {
        Self { report, signer: None }
    }

    fn with_signer(report: SignatureReport, signer: Certificate) -> Self {
        Self { report, signer: Some(signer) }
    }
}

/// An AK extracted from a SignatureBlock.
struct ExtractedAk {
    key: SubjectPublicKey,
    /// Set when the AK came from the caller's key-id resolver, which makes it explicitly trusted.
    resolved: Option<ResolvedAk>,
}

struct ResolvedAk {
    /// The certificate returned by the resolver, if any; it names the signer.
    certificate: Option<Certificate>,
}

mod canned_reports {
    use super::{SignatureReport, SignatureStatus};

    pub(crate) fn malformed(msg: &str) -> SignatureReport {
        SignatureReport {
            signer: None,
            trust_anchor: None,
            algorithm: None,
            status: SignatureStatus::Malformed,
            status_msg: Some(msg.to_string()),
        }
    }

    pub(crate) fn unsupported(msg: &str) -> SignatureReport {
        SignatureReport {
            signer: None,
            trust_anchor: None,
            algorithm: None,
            status: SignatureStatus::Unsupported,
            status_msg: Some(msg.to_string()),
        }
    }
}

/// The report for a public key that could not be used: unsupported when its algorithm is one this
/// library does not handle, malformed otherwise. `what` names the key, for the message.
fn unusable_key_report(what: &str, error: &crate::crypto::CryptoError) -> SignatureReport {
    if error.is_unsupported() {
        canned_reports::unsupported(&format!("{what} uses an unsupported algorithm: {error}"))
    } else {
        canned_reports::malformed(&format!("{what} is unusable: {error}"))
    }
}


/// Resolves the AK for a SignatureBlock that identifies its signer only by key ID.
/// Whatever the resolver returns is trusted; see [`KeyIdResolver`].
fn resolve_ak_from_key_id(key_id: &[u8], resolver: Option<&KeyIdResolver>) -> Result<ExtractedAk, SignatureReport> {
    let Some(resolver) = resolver else {
        return Err(canned_reports::malformed("Signer is identified only by key ID, but no key ID resolver was provided"));
    };
    let (key, cert) = resolver(key_id);
    let cert_spki_der = match &cert {
        Some(cert) => Some(
            cert.subject_public_key_info_der()
                .map_err(|_| canned_reports::malformed("Certificate from key ID resolver is malformed"))?,
        ),
        None => None,
    };
    let spki_der = match (key, cert_spki_der) {
        (Some(key), Some(cert_spki)) => {
            if !ct::ct_eq_bytes(key.spki_der(), &cert_spki) {
                return Err(canned_reports::malformed("Key ID resolver returned a key and certificate that do not match"));
            }
            cert_spki
        }
        (Some(key), None) => key.spki_der().to_vec(),
        (None, Some(cert_spki)) => cert_spki,
        (None, None) => return Err(canned_reports::malformed("Key ID was not recognized by the key ID resolver")),
    };
    let public_key = PublicKey::from_spki_der(&spki_der)
        .map_err(|error| unusable_key_report("Public key from key ID resolver", &error))?;
    Ok(ExtractedAk {
        key: SubjectPublicKey { spki_der, public_key },
        resolved: Some(ResolvedAk { certificate: cert }),
    })
}

/// Extracts an AK from a SignerBlock: the SPKI or certificate it carries (see
/// [`asn1::SignerIdentifier::embedded_spki_der`]) or, when the block carries neither, by resolving
/// its key ID with the caller-provided resolver.
fn extract_ak_from_signerblock(
    sig_block: &SignatureBlock,
    key_resolver: Option<&KeyIdResolver>,
) -> Result<ExtractedAk, SignatureReport> {
    let embedded = sig_block
        .sid
        .embedded_spki_der()
        .map_err(|error| canned_reports::malformed(&error.to_string()))?;
    let Some(ak_spki) = embedded else {
        // Neither an SPKI nor a certificate: fall back to the key ID.
        return match sig_block.sid.key_id.as_ref() {
            Some(key_id) => resolve_ak_from_key_id(key_id.as_ref(), key_resolver),
            None => Err(canned_reports::malformed("No public key provided")),
        };
    };

    // The SPKI comes from the Evidence, so it is untrusted input: a malformed or unsupported key is
    // a Malformed signature, not a panic.
    let public_key = PublicKey::from_spki_der(&ak_spki)
        .map_err(|error| unusable_key_report("Embedded AK public key", &error))?;
    Ok(ExtractedAk {
        key: SubjectPublicKey {
            spki_der: ak_spki,
            public_key,
        },
        resolved: None,
    })
}

impl SignedPkixEvidence<'_> {
    /// Verifies every signature block of this evidence, returning whether all of them passed
    /// along with one report per block, in order.
    ///
    /// The flow for each block is:
    /// 1. Get the AK from the block (an SPKI, a certificate, or, failing both, the caller's
    ///    `key_resolver`).
    /// 2. Verify the signature over the TBS with that AK.
    /// 3. Establish trust in the AK: it was returned by the resolver, it is one of the explicitly
    ///    trusted AKs in `trust_anchors`, or its certificate builds a path to a trust anchor at
    ///    `verification_time`.
    ///
    /// Then every signer must have the same subject DN, by RFC 5280 §7.1 matching (the same rule
    /// that signing enforces). The boolean is true if and only if there is at least one signature
    /// and every signature passed.
    pub fn verify(
        &self,
        trust_anchors: &TrustedKeysAndCerts<'_>,
        key_resolver: Option<&KeyIdResolver>,
        verification_time: u64,
    ) -> (bool, Vec<SignatureReport>) {
        let mut results = Vec::<BlockResult>::with_capacity(self.signatures().len());

        // Process each SignatureBlock one at a time.
        for sig_block in self.signatures().iter() {
            results.push(self.verify_block(sig_block, trust_anchors, key_resolver, verification_time));
        }

        // Every signer must have the same subject DN as the first one that names a signer. Only a
        // passing signature is downgraded; any other status already says it did not pass.
        let mut first_signer: Option<Certificate> = None;
        for result in results.iter_mut() {
            let Some(signer) = &result.signer else { continue };
            match &first_signer {
                None => first_signer = Some(signer.clone()),
                Some(first) => {
                    if check_signer_subject([first], signer).is_err() && result.report.status == SignatureStatus::Ok {
                        result.report.status = SignatureStatus::SignerIdentityMismatch;
                    }
                }
            }
        }
        let signature_reports: Vec<SignatureReport> = results.into_iter().map(|result| result.report).collect();

        // Evaluated after the identity check above, which can downgrade an Ok status.
        let all_passed = !signature_reports.is_empty()
            && signature_reports.iter().all(|report| report.status == SignatureStatus::Ok);

        (all_passed, signature_reports)
    }

    /// Verifies one SignatureBlock: finds its AK, checks its signature, and establishes trust in
    /// the AK (see [`SignedPkixEvidence::verify`]). Checking the signers against each other is left
    /// to the caller.
    fn verify_block(
        &self,
        sig_block: &SignatureBlock,
        trust_anchors: &TrustedKeysAndCerts<'_>,
        key_resolver: Option<&KeyIdResolver>,
        verification_time: u64,
    ) -> BlockResult {
        let ak = match extract_ak_from_signerblock(sig_block, key_resolver) {
            Ok(extracted) => extracted,
            Err(report) => {
                return BlockResult::new(report);
            }
        };

        let ExtractedAk { key: ak, resolved } = ak;
        if let Err(error) = self.verify_signature_block(sig_block, &ak.public_key) {
            // A signature that cannot be checked is not the same as one that is wrong.
            let (status, message) = match &error {
                PkixAttestError::Crypto(crypto) if crypto.is_unsupported() => (
                    SignatureStatus::Unsupported,
                    format!("Signature algorithm {} is not supported", sig_block.algorithm_name()),
                ),
                _ => (SignatureStatus::Malformed, "Signature failed to validate".to_string()),
            };
            return BlockResult::new(SignatureReport {
                signer: None,
                trust_anchor: None,
                algorithm: Some(sig_block.algorithm_name()),
                status,
                status_msg: Some(message),
            });
        }

        // Path-build the AK up to a trusted root

        // Case 0: The AK was returned by the caller's key ID resolver, which is trusted unconditionally.
        if let Some(resolved) = resolved {
            let signer = resolved.certificate.as_ref().map(|cert| cert.subject_name().to_string());
            let report = SignatureReport {
                signer,
                trust_anchor: None,
                algorithm: Some(sig_block.algorithm_name()),
                status: SignatureStatus::Ok,
                status_msg: Some("Valid against AK resolved from key ID".to_string()),
            };
            return BlockResult { report, signer: resolved.certificate };
        }

        // Case 1: This ak was explicitly trusted as a raw AK
        if trust_anchors.ak_keys.iter().find(|ak_candidate| ct::ct_eq_bytes(&ak_candidate.spki_der, &ak.spki_der)).is_some() {
            return BlockResult::new(SignatureReport{
                signer: None,
                trust_anchor: None,
                algorithm: Some(sig_block.algorithm_name()),
                status: SignatureStatus::Ok,
                status_msg: Some("Valid against explicitly-trusted AK".to_string()),
            });
        }

        // Case 2: This AK chains to a provided root CA

        // Pull the first cert out of trust_anchors.ak_certificates that has a matching SPKI.
        let ak_cert = if let Some(ak_cert) = trust_anchors.ak_certificates.iter()
            .find(|ak_candidate|
                ct::ct_eq_bytes(&ak_candidate.subject_public_key_info_der().unwrap(), &ak.spki_der)) {
            // Case 2a: An AK cert was explicitly provided
            ak_cert.clone()
        } else if let Some(ak_cert) = sig_block.sid.certificate.as_ref() {
            // Case 2b: AK cert was provided in the signature block
            match rasn::der::encode(&ak_cert)
                .map_err(|error| error.to_string())
                .and_then(|der| Certificate::from_der(&der).map_err(|error| error.to_string()))
            {
                Ok(ak_cert) => ak_cert,
                Err(error) => {
                    return BlockResult::new(canned_reports::malformed(&format!("Embedded AK Certificate could not be decoded: {error}")));
                }
            }
        } else {
            return BlockResult::new(SignatureReport{
                signer: None,
                trust_anchor: None,
                algorithm: Some(sig_block.algorithm_name()),
                status: SignatureStatus::ValidButUntrusted,
                status_msg: Some("Embedded AK Certificate does not chain to a provided trust anchor.".to_string()),
            });
        };

        // Check that the AK is a structurally valid certificate for PkixAttestation (the right EKUs, etc)
        if let Err(err_msg) = validate_ak_certificate(&ak_cert) {
            return BlockResult::with_signer(SignatureReport {
                signer: Some(ak_cert.subject_name().to_string()),
                trust_anchor: None,
                algorithm: Some(sig_block.algorithm_name()),
                status: SignatureStatus::Malformed,
                status_msg: Some(format!("Embedded AK Certificate is unacceptable: {err_msg}")),
            }, ak_cert);
        }

        // Do path-building to the provided CAs, through any intermediate certificates carried in
        // the Evidence. (The trust anchors are already considered as issuers by the path builder.)
        let intermediates = self.intermediate_certificates();
        let path_options = PathValidationOptions {
            time: verification_time,
            initial_policy_set: Vec::new(),
            explicit_policy: false,
            inhibit_policy_mapping: false,
            inhibit_any_policy: false,
            required_leaf_eku: Some(oids::ATTESTATION_KEY_EKU_OID.to_string()),
            max_depth: 16,
        };
        match validate_path(
            &ak_cert,
            &intermediates,
            trust_anchors.trust_anchors,
            &path_options,
        ) {
            Ok(path) => {
                BlockResult::with_signer(SignatureReport{
                    signer: Some(ak_cert.subject_name().to_string()),
                    trust_anchor: Some(path.certificates.last().unwrap().subject_name().to_string()),
                    algorithm: Some(sig_block.algorithm_name()),
                    status: SignatureStatus::Ok,
                    status_msg: None,
                }, ak_cert.clone())
            }
            Err(path_error) => {
                BlockResult::with_signer(SignatureReport{
                    signer: Some(ak_cert.subject_name().to_string()),
                    trust_anchor: None,
                    algorithm: Some(sig_block.algorithm_name()),
                    status: SignatureStatus::ValidButUntrusted,
                    status_msg: Some(format!("Path validation failed: {path_error}")),
                }, ak_cert.clone())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::pkixattest::asn1;
    use crate::formats::EvidenceFormat;
    use crate::formats::pkixattest::{AkSigner, PkixEvidenceBuilder};
    use crate::crypto::Signer;

    /// Evidence whose only signature block identifies its signer by the given SPKI (DER), which the
    /// block does not actually sign with; the signature bytes are junk.
    fn evidence_with_spki(spki_der: &[u8]) -> SignedPkixEvidence<'static> {
        let tbs = <PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::from_json(r#"{"platform":{"vendor":"v"}}"#)
            .unwrap()
            .to_tbs_evidence()
            .unwrap();
        let spki = rasn::der::decode(spki_der).unwrap();
        // SEQUENCE { OID 1.2.3 }
        let algorithm = rasn::der::decode(&[0x30, 0x04, 0x06, 0x02, 0x2a, 0x03]).unwrap();
        let sid = asn1::SignerIdentifier::new(None, Some(spki), None);
        let block = SignatureBlock::new(sid, algorithm, vec![0x55].into());
        let der = rasn::der::encode(&asn1::Evidence::new(tbs, vec![block], None)).unwrap();
        SignedPkixEvidence::from_der(&der, None, None).unwrap()
    }

    fn verify_with_no_trust(evidence: &SignedPkixEvidence<'_>) -> (bool, Vec<SignatureReport>) {
        let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &[] };
        evidence.verify(&trust, None, 0)
    }

    #[test]
    fn spki_that_differs_from_the_certificate_is_malformed() {
        use crate::crypto::x509::create_test_ca_certificate;
        use crate::crypto::{Signer, SigningAlg, SigningKey};

        let key = |dn: &str| {
            let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
            let cert = create_test_ca_certificate(&key, dn).unwrap();
            (key, cert)
        };
        let (_, cert) = key("CN=One");
        let (other_key, _) = key("CN=Two");
        let tbs = <PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::from_json(r#"{"platform":{"vendor":"v"}}"#)
            .unwrap()
            .to_tbs_evidence()
            .unwrap();
        let sid = asn1::SignerIdentifier::new(
            None,
            Some(rasn::der::decode(&other_key.subject_public_key_info_der().unwrap()).unwrap()),
            Some(rasn::der::decode(cert.der()).unwrap()),
        );
        let algorithm = rasn::der::decode(&[0x30, 0x04, 0x06, 0x02, 0x2a, 0x03]).unwrap();
        let block = SignatureBlock::new(sid, algorithm, vec![0x55].into());
        let der = rasn::der::encode(&asn1::Evidence::new(tbs, vec![block], None)).unwrap();
        let evidence = SignedPkixEvidence::from_der(&der, None, None).unwrap();

        let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &[] };
        let (passed, reports) = evidence.verify(&trust, None, 0);
        assert!(!passed);
        assert_eq!(reports[0].status, SignatureStatus::Malformed);
        assert_eq!(
            reports[0].status_msg.as_deref(),
            Some("Embedded AK SPKI and AK Certificate SPKI do not match")
        );
    }

    #[test]
    fn an_embedded_key_with_an_unsupported_algorithm_is_reported_as_unsupported_not_a_panic() {
        // SEQUENCE { SEQUENCE { OID 1.2.3.4 }, BIT STRING 0x00 }
        let spki = [0x30, 0x0b, 0x30, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x04, 0x03, 0x02, 0x00, 0x00];
        let (passed, reports) = verify_with_no_trust(&evidence_with_spki(&spki));
        assert!(!passed);
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].status, SignatureStatus::Unsupported);
        assert!(reports[0].status_msg.as_deref().unwrap().contains("Embedded AK public key uses an unsupported algorithm"));
    }

    #[test]
    fn a_malformed_embedded_key_for_a_supported_algorithm_is_malformed() {
        // SEQUENCE { SEQUENCE { OID 2.16.840.1.101.3.4.3.17 (ML-DSA-44) }, BIT STRING aa bb cc }:
        // a known algorithm, but nowhere near the right length for its public key.
        let spki = [
            0x30, 0x13, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11, 0x03, 0x04,
            0x00, 0xaa, 0xbb, 0xcc,
        ];
        let (passed, reports) = verify_with_no_trust(&evidence_with_spki(&spki));
        assert!(!passed);
        assert_eq!(reports[0].status, SignatureStatus::Malformed);
        assert!(reports[0].status_msg.as_deref().unwrap().contains("Embedded AK public key is unusable"));
    }

    #[test]
    fn an_unsupported_signature_algorithm_is_unsupported_but_a_bad_signature_is_malformed() {
        use crate::crypto::{SigningAlg, SigningKey};
        let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        let mut builder = <PkixEvidenceBuilder<'static, '_> as EvidenceFormat>::from_json(r#"{"platform":{"vendor":"v"}}"#)
            .unwrap();
        builder.add_signer(AkSigner::from_spki(key.subject_public_key_info_der().unwrap()).with_key(&key)).unwrap();
        let signed = builder.sign().unwrap();
        let reparse = |evidence: &asn1::Evidence| {
            SignedPkixEvidence::from_der(&rasn::der::encode(evidence).unwrap(), None, None).unwrap()
        };

        // A genuine signature, relabelled with an algorithm OID this library cannot verify:
        // SEQUENCE { OID 1.2.3.4 }
        let mut relabelled = signed.evidence().unwrap();
        relabelled.signatures[0].signature_algorithm =
            rasn::der::decode(&[0x30, 0x05, 0x06, 0x03, 0x2a, 0x03, 0x04]).unwrap();
        let (passed, reports) = verify_with_no_trust(&reparse(&relabelled));
        assert!(!passed);
        assert_eq!(reports[0].status, SignatureStatus::Unsupported, "{reports:?}");
        assert_eq!(reports[0].algorithm.as_deref(), Some("Unknown (1.2.3.4)"));
        assert!(reports[0].status_msg.as_deref().unwrap().contains("is not supported"));

        // A supported algorithm with a wrong signature is a failure of the signature itself.
        let mut tampered = signed.evidence().unwrap();
        let mut value = tampered.signatures[0].signature_value.to_vec();
        value[0] ^= 1;
        tampered.signatures[0].signature_value = value.into();
        let (passed, reports) = verify_with_no_trust(&reparse(&tampered));
        assert!(!passed);
        assert_eq!(reports[0].status, SignatureStatus::Malformed);
        assert_eq!(reports[0].status_msg.as_deref(), Some("Signature failed to validate"));
    }

    /// Evidence over one TBS, signed by two AKs whose certificates -- issued by one CA, with the
    /// given subjects -- name different signers. `add_signer` refuses to register this when the
    /// subjects differ, so both are registered by key and the second certificate is spliced into
    /// its signature block's signer identifier afterwards (the signature covers only the TBS).
    fn two_signer_evidence(dn1: &str, dn2: &str) -> (SignedPkixEvidence<'static>, Certificate) {
        use crate::crypto::x509::{create_test_ca_certificate, issue_certificate};
        use crate::crypto::{Signer, SigningAlg, SigningKey};

        let ca_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        let ca = create_test_ca_certificate(&ca_key, "CN=CA").unwrap();
        let keys_and_certs: Vec<_> = [dn1, dn2]
            .iter()
            .map(|dn| {
                let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
                let cert = issue_certificate(
                    &ca,
                    &ca_key,
                    dn,
                    &key.subject_public_key_info_der().unwrap(),
                    &crate::formats::pkixattest::x509_extensions(),
                )
                .unwrap();
                (key, cert)
            })
            .collect();
        let mut builder = <PkixEvidenceBuilder<'static, '_> as EvidenceFormat>::from_json(r#"{"platform":{"vendor":"v"}}"#)
            .unwrap();
        for (key, _) in &keys_and_certs {
            builder.add_signer(AkSigner::from_spki(key.subject_public_key_info_der().unwrap()).with_key(key)).unwrap();
        }
        let mut evidence = builder.sign().unwrap().evidence().unwrap();
        for (block, (_, cert)) in evidence.signatures.iter_mut().zip(&keys_and_certs) {
            block.sid = asn1::SignerIdentifier::new(None, None, Some(rasn::der::decode(cert.der()).unwrap()));
        }
        let der = rasn::der::encode(&evidence).unwrap();
        (SignedPkixEvidence::from_der(&der, None, None).unwrap(), ca)
    }

    fn verify_against(evidence: &SignedPkixEvidence<'_>, ca: &Certificate) -> (bool, Vec<SignatureReport>) {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let trust = TrustedKeysAndCerts {
            ak_keys: &[],
            ak_certificates: &[],
            trust_anchors: std::slice::from_ref(ca),
        };
        evidence.verify(&trust, None, now)
    }

    /// Evidence signed by an AK whose certificate is issued by an intermediate CA, which in turn is
    /// issued by the returned root. The intermediate is carried in the Evidence only when
    /// `carry_intermediate` is set.
    fn evidence_via_intermediate(carry_intermediate: bool) -> (SignedPkixEvidence<'static>, Certificate) {
        use crate::crypto::x509::{create_test_ca_certificate, issue_certificate, issue_test_certificate};
        use crate::crypto::{Signer, SigningAlg, SigningKey};

        let root_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        let root = create_test_ca_certificate(&root_key, "CN=Root").unwrap();
        let int_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        let intermediate = issue_test_certificate(
            &root,
            &root_key,
            "CN=Intermediate",
            &int_key.subject_public_key_info_der().unwrap(),
            true,
            None,
            vec![],
            5,
        )
        .unwrap();
        let ak_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        let ak_cert = issue_certificate(
            &intermediate,
            &int_key,
            "CN=Attestation Key",
            &ak_key.subject_public_key_info_der().unwrap(),
            &crate::formats::pkixattest::x509_extensions(),
        )
        .unwrap();

        let mut builder = <PkixEvidenceBuilder<'static, '_> as EvidenceFormat>::from_json(r#"{"platform":{"vendor":"v"}}"#)
            .unwrap();
        let chain = if carry_intermediate { vec![intermediate.clone()] } else { Vec::new() };
        builder.add_signer(AkSigner::from_certificate(ak_cert.clone(), chain).with_key(&ak_key)).unwrap();
        let evidence = builder.sign().unwrap();
        let der = EvidenceFormat::encode(&evidence).unwrap();
        (SignedPkixEvidence::from_der(&der, None, None).unwrap(), root)
    }

    #[test]
    fn intermediates_carried_in_the_evidence_are_used_for_path_building() {
        // Only the root is trusted; the path to it exists only through the carried intermediate.
        let (evidence, root) = evidence_via_intermediate(true);
        assert_eq!(evidence.intermediate_certificates().len(), 1);
        let (passed, reports) = verify_against(&evidence, &root);
        assert!(passed, "{reports:?}");
        assert_eq!(reports[0].status, SignatureStatus::Ok);
        assert_eq!(reports[0].trust_anchor.as_deref(), Some("CN=Root"));
    }

    #[test]
    fn without_the_intermediate_the_ak_does_not_chain_to_the_root() {
        let (evidence, root) = evidence_via_intermediate(false);
        let (passed, reports) = verify_against(&evidence, &root);
        assert!(!passed);
        assert_eq!(reports[0].status, SignatureStatus::ValidButUntrusted);
    }

    #[test]
    fn signers_with_different_subjects_fail() {
        let (evidence, ca) = two_signer_evidence("CN=Attestation Key", "CN=Some Other Key");
        let (passed, reports) = verify_against(&evidence, &ca);
        assert!(!passed);
        assert_eq!(reports[0].status, SignatureStatus::Ok);
        assert_eq!(reports[1].status, SignatureStatus::SignerIdentityMismatch);
    }

    #[test]
    fn signers_are_compared_by_rfc5280_matching_not_as_strings() {
        // Different strings, same subject by RFC 5280 §7.1 (case folding, whitespace normalization),
        // which is also the rule `sign()` applies.
        let (evidence, ca) = two_signer_evidence("CN=Attestation Key", "CN=ATTESTATION   KEY");
        let (passed, reports) = verify_against(&evidence, &ca);
        assert_ne!(reports[0].signer, reports[1].signer, "the names differ as strings");
        assert!(passed, "{reports:?}");
        assert!(reports.iter().all(|report| report.status == SignatureStatus::Ok));
    }
}
