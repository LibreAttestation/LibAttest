// TODO: this whole file is doing an insane amount of rasn encoding and decoding. Surely this can be refactored to only decode stuff once.

use std::collections::{BTreeMap, HashSet};

use bouncycastle_base64 as base64;
use bouncycastle_hex as hex;
use bouncycastle_utils::ct;
use rasn::prelude::{Any, GeneralizedTime, Integer, ObjectIdentifier, OctetString, Utf8String};

use crate::crypto::{CryptoError, PublicKey};
use crate::verifier::KeyIdResolver;
use crate::crypto::path::{validate_path, PathValidationOptions};
use crate::crypto::x509::{Certificate, SubjectPublicKey, TrustedKeysAndCerts};
use crate::formats::pkixattest::parser::{ParsedPkixEvidence, UnrecognizedItem};
use crate::formats::pkixattest::{self, ClaimValueType, asn1};
use crate::formats::pkixattest::asn1::{SignatureBlock, TbsEvidence};
use crate::verifier::results::{AkSpkiReport, FailReason, SignatureReport, SignatureReportV2, SignatureStatus, UnrecognizedReport};

// TODO: why is this necessary?
enum KeySource<'a> {
    Owned(PublicKey),
    Borrowed(&'a PublicKey),
}

impl KeySource<'_> {
    fn public_key(&self) -> &PublicKey {
        match self {
            Self::Owned(key) => key,
            Self::Borrowed(key) => key,
        }
    }
}

/// An AK extracted from a SignatureBlock.
struct ExtractedAk {
    key: SubjectPublicKey,
    /// Set when the AK came from the caller's key-id resolver, which makes it explicitly trusted.
    resolved: Option<ResolvedAk>,
}

struct ResolvedAk {
    /// Subject DN of the certificate returned by the resolver, if any.
    signer: Option<String>,
}

mod canned_reports {
    use crate::verifier::results::SignatureReportV2;
    use crate::verifier::SignatureStatus;

    pub(crate) fn malformed(msg: &str) -> SignatureReportV2 {
        SignatureReportV2 {
            signer: None,
            trust_anchor: None,
            algorithm: None,
            status: SignatureStatus::Malformed,
            status_msg: Some(msg.to_string()),
        }
    }
}


/// Resolves the AK for a SignatureBlock that identifies its signer only by key ID.
/// Whatever the resolver returns is trusted; see [`KeyIdResolver`].
fn resolve_ak_from_key_id(key_id: &[u8], resolver: Option<&KeyIdResolver>) -> Result<ExtractedAk, SignatureReportV2> {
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
        .map_err(|_| canned_reports::malformed("Public key from key ID resolver is malformed"))?;
    Ok(ExtractedAk {
        key: SubjectPublicKey { spki_der, public_key },
        resolved: Some(ResolvedAk {
            signer: cert.map(|cert| cert.subject_name().to_string()),
        }),
    })
}

/// Extracts a AK from a SignerBlock, from a raw SPKI, an embedded certificate, or, when the block
/// carries neither, by resolving its key ID with the caller-provided resolver.
fn extract_ak_from_signerblock(
    sig_block: &SignatureBlock,
    key_resolver: Option<&KeyIdResolver>,
) -> Result<ExtractedAk, SignatureReportV2> {
    // Try extracting a raw spki
    let raw_spki_der = match sig_block.sid.subject_public_key_info.as_ref() {
        Some(spki) => match rasn::der::encode(spki) {
            Ok(der) => Some(der),
            Err(_) => {
                return Err(canned_reports::malformed("Embedded AK SPKI is malformed"));
            }
        },
        None => None,
    };

    // Try extracting an spki from an ak certificate
    let cert_spki_der = match sig_block.sid.certificate.as_ref() {
        Some(cert) => {
            match rasn::der::encode(&cert.tbs_certificate.subject_public_key_info) {
                Ok(spki_der) => Some(spki_der),
                Err(_) => {
                    return Err(canned_reports::malformed("Embedded AK Certificate is malformed"));
                }
            }
        },
        None => None,
    };

    let ak_spki = match (raw_spki_der, cert_spki_der) {
        (Some(raw_spki_der), Some(cert_spki_der)) => {
            // Check that they match
            if !ct::ct_eq_bytes(&raw_spki_der, &cert_spki_der) {
                return Err(canned_reports::malformed("Embedded AK SPKI and AK Certificate SPKI do not match"));
            }
            raw_spki_der
        },
        (Some(raw_spki_der), None) => raw_spki_der,
        (None, Some(cert_spki_der)) => cert_spki_der,
        (None, None) => {
            // Neither an SPKI nor a certificate: fall back to the key ID.
            return match sig_block.sid.key_id.as_ref() {
                Some(key_id) => resolve_ak_from_key_id(key_id.as_ref(), key_resolver),
                None => Err(canned_reports::malformed("No public key provided")),
            };
        },
    };

    Ok(ExtractedAk {
        key: SubjectPublicKey {
            spki_der: ak_spki.clone(),
            public_key: PublicKey::from_spki_der(ak_spki.as_slice()).unwrap(),
        },
        resolved: None,
    })
}

fn validate_signature(ak: &PublicKey, tbs_evidence: &TbsEvidence, signature_block: &SignatureBlock) -> Result<(), ()> {
    let sig_alg_der = rasn::der::encode(&signature_block.signature_algorithm).map_err(|_| ())?;
    let tbs_der = rasn::der::encode(&tbs_evidence).map_err(|_| ())?;
    ak.verify(&sig_alg_der, &tbs_der, signature_block.signature_value.as_ref()).map_err(|_| ())
}

// TODO: move all of this into formats/pkixattest?
/// Flow for each SignatureBlock:
/// 1. Verify the Evidence with the embedded AK (raw SPKI or cert)
/// 2. Built a path from the AK to a trust anchor
pub(super) fn verify_v2(
    evidence: &ParsedPkixEvidence,
    trust_anchors: &TrustedKeysAndCerts<'_>,
    key_resolver: Option<&KeyIdResolver>,
    verification_time: u64
) -> (bool, Vec<SignatureReportV2>) {
    let mut signature_reports = Vec::<SignatureReportV2>::with_capacity(evidence.evidence.signatures.len());

    // Process each SignatureBlock one at a time.
    for sig_block in evidence.evidence.signatures.iter() {
        let ak = match extract_ak_from_signerblock(sig_block, key_resolver) {
            Ok(extracted) => extracted,
            Err(report) => {
                signature_reports.push(report);
                continue;
            }
        };

        let ExtractedAk { key: ak, resolved } = ak;
        if validate_signature(&ak.public_key, &evidence.evidence.tbs, sig_block).is_err() {
            signature_reports.push(SignatureReportV2 {
                signer: None,
                trust_anchor: None,
                algorithm: algorithm_oid_from_sigblock(&sig_block),
                status: SignatureStatus::Malformed,
                status_msg: Some("Signature failed to validate".to_string()),
            });
            continue;
        }

        // Path-build the AK up to a trusted root

        // Case 0: The AK was returned by the caller's key ID resolver, which is trusted unconditionally.
        if let Some(resolved) = resolved {
            signature_reports.push(SignatureReportV2 {
                signer: resolved.signer,
                trust_anchor: None,
                algorithm: algorithm_oid_from_sigblock(&sig_block),
                status: SignatureStatus::Ok,
                status_msg: Some("Valid against AK resolved from key ID".to_string()),
            });
            continue;
        }

        // Case 1: This ak was explicitly trusted as a raw AK
        if trust_anchors.ak_keys.iter().find(|ak_candidate| ct::ct_eq_bytes(&ak_candidate.spki_der, &ak.spki_der)).is_some() {
            signature_reports.push(SignatureReportV2{
                signer: None,
                trust_anchor: None,
                algorithm: algorithm_oid_from_sigblock(&sig_block),
                status: SignatureStatus::Ok,
                status_msg: Some("Valid against explicitly-trusted AK".to_string()),
            });
            continue;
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
                    signature_reports.push(canned_reports::malformed(&format!("Embedded AK Certificate could not be decoded: {error}")));
                    continue;
                }
            }
        } else {
            signature_reports.push(SignatureReportV2{
                signer: None,
                trust_anchor: None,
                algorithm: algorithm_oid_from_sigblock(&sig_block),
                status: SignatureStatus::ValidButUntrusted,
                status_msg: Some("Embedded AK Certificate does not chain to a provided trust anchor.".to_string()),
            });
            continue;
        };

        // Check that the AK is a structurally valid certificate for PkixAttestation (the right EKUs, etc)
        if let Err(err_msg) = validate_ak_certificate_v2(&ak_cert) {
            signature_reports.push(SignatureReportV2 {
                signer: Some(ak_cert.subject_name().to_string()),
                trust_anchor: None,
                algorithm: algorithm_oid_from_sigblock(&sig_block),
                status: SignatureStatus::Malformed,
                status_msg: Some(format!("Embedded AK Certificate is unacceptable: {err_msg}")),
            });
            continue;
        }

        // Do path-building to the provided CAs
        let path_options = PathValidationOptions {
            time: verification_time,
            initial_policy_set: Vec::new(),
            explicit_policy: false,
            inhibit_policy_mapping: false,
            inhibit_any_policy: false,
            required_leaf_eku: Some(pkixattest::signing::ATTESTATION_KEY_EKU_PLACEHOLDER_OID.to_string()),
            max_depth: 16,
        };
        match validate_path(
            &ak_cert,
            trust_anchors.trust_anchors,
            trust_anchors.trust_anchors,
            &path_options,
        ) {
            Ok(path) => {
                signature_reports.push(SignatureReportV2{
                    signer: Some(ak_cert.subject_name().to_string()),
                    trust_anchor: Some(path.certificates.last().unwrap().subject_name().to_string()),
                    algorithm: algorithm_oid_from_sigblock(&sig_block),
                    status: SignatureStatus::Ok,
                    status_msg: None,
                })
            }
            Err(path_error) => {
                signature_reports.push(SignatureReportV2{
                    signer: Some(ak_cert.subject_name().to_string()),
                    trust_anchor: None,
                    algorithm: algorithm_oid_from_sigblock(&sig_block),
                    status: SignatureStatus::ValidButUntrusted,
                    status_msg: Some(format!("Path validation failed: {path_error}")),
                })
            }
        }


    } // for SignatureBlock


    // Iterate over the signature reports; AND mode, all must pass
    let mut first_signer_dn: Option<&String> = None;
    for report in signature_reports.iter_mut() {
        match (&first_signer_dn, &report.signer) {
            (_, None) => { /* Do nothing */ },
            (None, Some(signer_dn)) => {
                first_signer_dn = Some(&signer_dn);
            },
            (Some(first_signer_dn), Some(signer_dn)) => {
                if *first_signer_dn != signer_dn {
                    if report.status == SignatureStatus::Ok {
                        report.status = SignatureStatus::SignerIdentityMismatch;
                    } // Leave any other status alone.
                }
            }
        }
    }

    // Evaluated after the identity check above, which can downgrade an Ok status.
    let all_passed = !signature_reports.is_empty()
        && signature_reports.iter().all(|report| report.status == SignatureStatus::Ok);

    (all_passed, signature_reports)
}

// pub(super) fn verify(parsed: &ParsedPkixEvidence, trust: &TrustedKeysAndCerts<'_>, verification_time: u64) -> VerificationReport {
//     let mut signatures = Vec::with_capacity(parsed.evidence.signatures.len());
//     let mut failures = Vec::new();
//     let mut warnings = Vec::new();
//     let mut signer_certificates: Vec<(usize, Certificate)> = Vec::new();
//     let mut signer_identity_mismatch = false;
//     let mut verified_spkis = Vec::new();
//
//     // Configured CA certificates are trust anchors; a self-signed AK certificate supplied out of
//     // band is its own trust anchor.
//     let mut anchors: Vec<Certificate> = trust.trust_anchors.to_vec();
//     for ak_certificate in trust.ak_certificates {
//         if ak_certificate.is_self_signed()
//             && !anchors
//                 .iter()
//                 .any(|anchor| anchor.der() == ak_certificate.der())
//         {
//             anchors.push(ak_certificate.clone());
//         }
//     }
//
//     // Process the signature blocks one at a time.
//     for (sid_index, sig_block) in parsed.evidence.signatures.iter().enumerate() {
//         let algorithm_der = match rasn::der::encode(&sig_block.signature_algorithm) {
//             Ok(der) => der,
//             Err(error) => {
//                 failures.push(FailReason::Malformed(format!(
//                     "signature block {sid_index} algorithm: {error}"
//                 )));
//                 signatures.push(SignatureReport {
//                     index: sid_index,
//                     signer: None,
//                     algorithm: "invalid".into(),
//                     status: SignatureStatus::Malformed,
//                     path_subjects: Vec::new(),
//                     errors: vec![error.to_string()],
//                 });
//                 continue;
//             }
//         };
//         let algorithm = algorithm_oid(&algorithm_der).unwrap_or_else(|| "unknown".into());
//         let mut errors = Vec::new();
//         let mut path_subjects = Vec::new();
//
//         // Try verifying first with the certificate embedded in the signature block.
//         let embedded_certificate = if let Some(certificate) = &sig_block.sid.certificate {
//             match rasn::der::encode(certificate)
//                 .map_err(|error| error.to_string())
//                 .and_then(|der| Certificate::from_der(&der).map_err(|error| error.to_string()))
//             {
//                 Ok(certificate) => Some(certificate),
//                 Err(error) => {
//                     errors.push(error.clone());
//                     failures.push(FailReason::Malformed(format!(
//                         "signer certificate in block {sid_index}: {error}"
//                     )));
//                     signatures.push(SignatureReport {
//                         index: sid_index,
//                         signer: None,
//                         algorithm,
//                         status: SignatureStatus::Malformed,
//                         path_subjects,
//                         errors,
//                     });
//                     continue;
//                 }
//             }
//         } else {
//             None
//         };
//
//         let sid_spki_der = match sig_block.sid.subject_public_key_info.as_ref() {
//             Some(spki) => match rasn::der::encode(spki) {
//                 Ok(der) => Some(der),
//                 Err(error) => {
//                     errors.push(error.to_string());
//                     failures.push(FailReason::Malformed(format!("signer SPKI in block {sid_index}: {error}")));
//                     signatures.push(SignatureReport {
//                         index: sid_index,
//                         signer: signer_description(&sig_block.sid, embedded_certificate.as_ref()),
//                         algorithm,
//                         status: SignatureStatus::Malformed,
//                         path_subjects,
//                         errors,
//                     });
//                     continue;
//                 }
//             },
//             None => None,
//         };
//
//         // Resolve the signer's certificate (if any), public key and SPKI.
//         let mut signature_checked = false;
//         let (certificate, key_source, spki_der) = if let Some(certificate) = embedded_certificate {
//             let cert_spki = match certificate.subject_public_key_info_der() {
//                 Ok(spki) => spki,
//                 Err(error) => {
//                     add_invalid(
//                         &mut signatures,
//                         &mut failures,
//                         sid_index,
//                         signer_description(&sig_block.sid, Some(&certificate)),
//                         algorithm,
//                         error.to_string(),
//                     );
//                     continue;
//                 }
//             };
//             if sid_spki_der.as_ref().is_some_and(|spki| *spki != cert_spki) {
//                 failures.push(FailReason::SignerPublicKeyMismatch(sid_index));
//                 signatures.push(SignatureReport {
//                     index: sid_index,
//                     signer: Some(certificate.subject_string()),
//                     algorithm,
//                     status: SignatureStatus::Malformed,
//                     path_subjects,
//                     errors: vec!["signer identifiers contain different public keys".into()],
//                 });
//                 continue;
//             }
//             match PublicKey::from_spki_der(&cert_spki) {
//                 Ok(key) => (Some(certificate), KeySource::Owned(key), cert_spki),
//                 Err(error) if is_unsupported(&error) => {
//                     signatures.push(SignatureReport {
//                         index: sid_index,
//                         signer: Some(certificate.subject_string()),
//                         algorithm,
//                         status: SignatureStatus::Unsupported,
//                         path_subjects,
//                         errors: vec![error.to_string()],
//                     });
//                     continue;
//                 }
//                 Err(error) => {
//                     add_invalid(
//                         &mut signatures,
//                         &mut failures,
//                         sid_index,
//                         Some(certificate.subject_string()),
//                         algorithm,
//                         error.to_string(),
//                     );
//                     continue;
//                 }
//             }
//         } else if let Some(spki_der) = sid_spki_der {
//             if let Some(ak_certificate) = trust
//                 .ak_certificates
//                 .iter()
//                 .find(|ak_certificate| ak_certificate.spki_der == spki_der)
//             {
//                 (
//                     Some(ak_certificate.clone()),
//                     KeySource::Borrowed(&ak_certificate.public_key),
//                     spki_der,
//                 )
//             } else {
//                 match PublicKey::from_spki_der(&spki_der) {
//                     Ok(key) => (None, KeySource::Owned(key), spki_der),
//                     Err(error) if is_unsupported(&error) => {
//                         signatures.push(SignatureReport {
//                             index: sid_index,
//                             signer: signer_description(&sig_block.sid, None),
//                             algorithm,
//                             status: SignatureStatus::Unsupported,
//                             path_subjects,
//                             errors: vec![error.to_string()],
//                         });
//                         continue;
//                     }
//                     Err(error) => {
//                         add_invalid(
//                             &mut signatures,
//                             &mut failures,
//                             sid_index,
//                             signer_description(&sig_block.sid, None),
//                             algorithm,
//                             error.to_string(),
//                         );
//                         continue;
//                     }
//                 }
//             }
//         } else if let Some(key_id) = &sig_block.sid.key_id {
//             // A keyId is opaque: the signer is whichever configured AK certificate verifies the signature.
//             let candidates = trust
//                 .ak_certificates
//                 .iter()
//                 .map(|ak| (Some(&ak.certificate), &ak.public_key, &ak.spki_der));
//             let mut found = None;
//             for (candidate_certificate, public_key, candidate_spki) in candidates {
//                 if public_key
//                     .verify(&algorithm_der, parsed.tbs_der(), sig_block.signature_value.as_ref())
//                     .is_ok()
//                 {
//                     found = Some((candidate_certificate.cloned(), public_key, candidate_spki.clone()));
//                     break;
//                 }
//             }
//             let Some((certificate, public_key, spki_der)) = found else {
//                 failures.push(FailReason::UnverifiableKeyId(sid_index));
//                 signatures.push(SignatureReport {
//                     index: sid_index,
//                     signer: Some(format!("keyId:{}", hex::encode(key_id.as_ref()))),
//                     algorithm,
//                     status: SignatureStatus::Malformed,
//                     path_subjects,
//                     errors: vec![if trust.ak_certificates.is_empty() {
//                         "no AK certificate is configured for this keyId-only signer".into()
//                     } else {
//                         "no configured AK certificate verifies this keyId-only signature".into()
//                     }],
//                 });
//                 continue;
//             };
//             signature_checked = true;
//             (certificate, KeySource::Borrowed(public_key), spki_der)
//         } else {
//             failures.push(FailReason::Malformed(format!(
//                 "signature block {sid_index} has no signer identifier"
//             )));
//             signatures.push(SignatureReport {
//                 index: sid_index,
//                 signer: None,
//                 algorithm,
//                 status: SignatureStatus::Malformed,
//                 path_subjects,
//                 errors: vec!["no signer identifier".into()],
//             });
//             continue;
//         };
//
//         let signer = signer_description(&sig_block.sid, certificate.as_ref());
//         if !signature_checked {
//             match key_source
//                 .public_key()
//                 .verify(&algorithm_der, parsed.tbs_der(), sig_block.signature_value.as_ref())
//             {
//                 Err(error) if is_unsupported(&error) => {
//                     signatures.push(SignatureReport {
//                         index: sid_index,
//                         signer,
//                         algorithm,
//                         status: SignatureStatus::Unsupported,
//                         path_subjects,
//                         errors: vec![error.to_string()],
//                     });
//                     continue;
//                 }
//                 Err(error) => {
//                     add_invalid(
//                         &mut signatures,
//                         &mut failures,
//                         sid_index,
//                         signer,
//                         algorithm,
//                         error.to_string(),
//                     );
//                     continue;
//                 }
//                 Ok(()) => {}
//             }
//         }
//
//         let Some(certificate) = certificate else {
//                 failures.push(FailReason::Untrusted {
//                     signature: sid_index,
//                     reason: "public key is not a configured AK key and has no AK certificate".into(),
//                 });
//                 signatures.push(SignatureReport {
//                     index: sid_index,
//                     signer,
//                     algorithm,
//                     status: SignatureStatus::ValidButUntrusted,
//                     path_subjects,
//                     errors: vec!["public key is not trusted".into()],
//                 });
//             continue;
//         };
//
//         for (_, previous) in &signer_certificates {
//             if !previous.subject_matches(&certificate).unwrap_or(false) {
//                 signer_identity_mismatch = true;
//             }
//         }
//         signer_certificates.push((sid_index, certificate.clone()));
//
//         if let Err(reason) = validate_ak_certificate(sid_index, &certificate, &mut warnings) {
//             failures.push(FailReason::KeyUsage(sid_index));
//             errors.push(reason);
//             signatures.push(SignatureReport {
//                 index: sid_index,
//                 signer,
//                 algorithm,
//                 status: SignatureStatus::Malformed,
//                 path_subjects,
//                 errors,
//             });
//             continue;
//         }
//
//         let path_options = PathValidationOptions {
//             time: verification_time,
//             initial_policy_set: Vec::new(),
//             explicit_policy: false,
//             inhibit_policy_mapping: false,
//             inhibit_any_policy: false,
//             required_leaf_eku: Some(pkixattest::signing::ATTESTATION_KEY_EKU_PLACEHOLDER_OID.to_string()),
//             max_depth: 16,
//         };
//         let path_result = if anchors.is_empty() {
//             // Still validate the certificate itself (validity, extensions, EKU) so that the report
//             // explains every problem, but without a trust anchor it can never pass.
//             validate_path(
//                 &certificate,
//                 parsed.intermediates(),
//                 std::slice::from_ref(&certificate),
//                 &path_options,
//             )
//             .map_err(|error| error.to_string())
//             .and_then(|_| {
//                 Err("no trust anchor is configured and the AK certificate is not a self-signed AK certificate supplied out of band".to_string())
//             })
//         } else {
//             validate_path(&certificate, parsed.intermediates(), &anchors, &path_options)
//                 .map_err(|error| error.to_string())
//         };
//         match path_result {
//             Ok(path) => {
//                 path_subjects = path.certificates.iter().map(Certificate::subject_string).collect();
//                 verified_spkis.push(spki_der);
//                 signatures.push(SignatureReport {
//                     index: sid_index,
//                     signer,
//                     algorithm,
//                     status: SignatureStatus::Ok,
//                     path_subjects,
//                     errors,
//                 });
//             }
//             Err(error) => {
//                 failures.push(FailReason::Untrusted {
//                     signature: sid_index,
//                     reason: error.clone(),
//                 });
//                 signatures.push(SignatureReport {
//                     index: sid_index,
//                     signer,
//                     algorithm,
//                     status: SignatureStatus::ValidButUntrusted,
//                     path_subjects,
//                     errors: vec![error],
//                 });
//             }
//         }
//     }
//
//     if signer_identity_mismatch {
//         failures.push(FailReason::SignerIdentityMismatch);
//     }
//     if !signatures
//         .iter()
//         .any(|signature| signature.status == SignatureStatus::Ok)
//     {
//         failures.push(FailReason::NoValidSignature);
//     }
//
//     let ak_spki = report_ak_spkis(parsed, &verified_spkis, &mut warnings);
//     let claims = report_claims(parsed, &mut warnings);
//     let unrecognized = parsed.unrecognized.iter().map(unrecognized_item).collect();
//     let verified = failures.is_empty();
//     VerificationReport {
//         format: "pkix-attest".into(),
//         verified,
//         signatures,
//         ak_spki,
//         claims,
//         unrecognized,
//         warnings,
//         failures,
//     }
// }

/// Validate all the required AK certificate properties, according to §3.2. Attestation Key Certificate Chain
fn validate_ak_certificate_v2(ak_cert: &Certificate) -> Result<(), String> {
    let usage = ak_cert
        .key_usage()
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "Key Usage is absent".to_string())?;
    if !usage.digital_signature() {
        return Err("digitalSignature is not asserted".into());
    }
    let eku = ak_cert
        .extended_key_usage()
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "Extended Key Usage is absent".to_string())?;
    let attestation_eku = pkixattest::signing::ATTESTATION_KEY_EKU_PLACEHOLDER_OID;
    if !eku.0.iter().any(|oid| oid.to_string() == attestation_eku) {
        return Err("id-kp-attestationKey is absent".into());
    }
    Ok(())
}

/// Validate all the required AK certificate properties, according to §3.2. Attestation Key Certificate Chain
fn validate_ak_certificate(index: usize, certificate: &Certificate, warnings: &mut Vec<String>) -> Result<(), String> {
    let usage = certificate
        .key_usage()
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "Key Usage is absent".to_string())?;
    if !usage.digital_signature() {
        return Err("digitalSignature is not asserted".into());
    }
    let eku = certificate
        .extended_key_usage()
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "Extended Key Usage is absent".to_string())?;
    let attestation_eku = pkixattest::signing::ATTESTATION_KEY_EKU_PLACEHOLDER_OID;
    if !eku.0.iter().any(|oid| oid.to_string() == attestation_eku) {
        return Err("id-kp-attestationKey is absent".into());
    }
    let eku_critical = certificate
        .extension_critical("2.5.29.37")
        .map_err(|error| error.to_string())?;
    if eku.0.len() == 1 && eku_critical == Some(false) {
        warnings.push(format!(
            "signature block {index} AK EKU should be critical when it is the only purpose"
        ));
    }
    Ok(())
}

fn report_claims(parsed: &ParsedPkixEvidence, warnings: &mut Vec<String>) -> BTreeMap<String, Vec<serde_json::Value>> {
    let mut claims = BTreeMap::new();
    for element in &parsed.evidence.tbs.reported_elements {
        for claim in &element.claims {
            let Some(config) = pkixattest::claim_config_by_oid(&claim.claim_type) else {
                continue;
            };
            match claim_json_value(&config.valuetype, &claim.value) {
                Ok(value) => claims.entry(config.name.clone()).or_insert_with(Vec::new).push(value),
                Err(error) => warnings.push(format!("claim {} could not be rendered: {error}", config.name)),
            }
        }
    }
    claims
}

fn claim_json_value(value_type: &ClaimValueType, value: &Any) -> Result<serde_json::Value, String> {
    use serde_json::Value;

    let der = value.as_bytes();
    match value_type {
        ClaimValueType::Bytes => {
            let value = decode_claim::<OctetString>(der)?;
            Ok(Value::String(base64::encode(value.as_ref())))
        }
        ClaimValueType::Utf8String => decode_claim::<Utf8String>(der).map(|value| Value::String(value.to_string())),
        ClaimValueType::Bool => decode_claim::<bool>(der).map(Value::Bool),
        ClaimValueType::Time => decode_claim::<GeneralizedTime>(der).map(|value| Value::from(value.timestamp())),
        ClaimValueType::Int => decode_claim::<Integer>(der)
            .and_then(|value| value.to_string().parse::<i64>().map_err(|error| error.to_string()))
            .map(Value::from),
        ClaimValueType::Oid => decode_claim::<ObjectIdentifier>(der).map(|value| Value::String(value.to_string())),
        ClaimValueType::KeyPurposes => {
            let values = decode_claim::<asn1::KeyPurposes>(der)?;
            Ok(Value::Array(
                values.0.iter().map(|oid| Value::String(oid.to_string())).collect(),
            ))
        }
        ClaimValueType::SubjectPublicKeyInfo => Ok(Value::String(base64::encode(der))),
        ClaimValueType::Array => {
            let values = decode_claim::<Vec<Any>>(der)?;
            Ok(Value::Array(
                values
                    .iter()
                    .map(|value| Value::String(base64::encode(value.as_bytes())))
                    .collect(),
            ))
        }
        ClaimValueType::Null => Ok(Value::Null),
    }
}

fn decode_claim<T: rasn::Decode>(der: &[u8]) -> Result<T, String> {
    let (value, remainder) = rasn::der::decode_with_remainder::<T>(der).map_err(|error| error.to_string())?;
    if remainder.is_empty() {
        Ok(value)
    } else {
        Err("trailing bytes in claim value".into())
    }
}

fn report_ak_spkis(parsed: &ParsedPkixEvidence, verified_spkis: &[Vec<u8>], warnings: &mut Vec<String>) -> AkSpkiReport {
    let mut report = AkSpkiReport::default();
    let mut matched_der = HashSet::new();
    let mut unbacked_der = HashSet::new();
    for element in &parsed.evidence.tbs.reported_elements {
        for claim in &element.claims {
            if claim.claim_type != *pkixattest::oids::ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI {
                continue;
            }
            let decoded = decode_claim::<rasn_pkix::SubjectPublicKeyInfo>(claim.value.as_bytes())
                .and_then(|spki| rasn::der::encode(&spki).map_err(|error| error.to_string()));
            match decoded {
                Ok(spki_der) if verified_spkis.iter().any(|verified| *verified == spki_der) => {
                    if matched_der.insert(spki_der.clone()) {
                        report.matched.push(base64::encode(spki_der));
                    }
                }
                Ok(spki_der) => {
                    if unbacked_der.insert(spki_der.clone()) {
                        report.unbacked.push(base64::encode(spki_der));
                    }
                }
                Err(error) => warnings.push(format!("ak-spki claim could not be decoded: {error}")),
            }
        }
    }
    if !report.unbacked.is_empty() {
        warnings.push("one or more ak-spki claims are not backed by a valid signer".into());
    }
    report
}

fn unrecognized_item(item: &UnrecognizedItem) -> UnrecognizedReport {
    match item {
        UnrecognizedItem::Element(oid) => UnrecognizedReport::Element { oid: oid.to_string() },
        UnrecognizedItem::Claim {
            element_type,
            claim_type,
        } => UnrecognizedReport::Claim {
            element_oid: element_type.to_string(),
            claim_oid: claim_type.to_string(),
        },
    }
}

fn signer_description(sid: &asn1::SignerIdentifier, certificate: Option<&Certificate>) -> Option<String> {
    if let Some(certificate) = certificate {
        Some(certificate.subject_string())
    } else if let Some(key_id) = &sid.key_id {
        Some(format!("keyId:{}", hex::encode(key_id.as_ref())))
    } else if let Some(spki) = &sid.subject_public_key_info {
        rasn::der::encode(spki)
            .ok()
            .map(|der| format!("spki:{}", base64::encode(der)))
    } else {
        None
    }
}

fn algorithm_oid(algorithm_der: &[u8]) -> Option<String> {
    <spki::AlgorithmIdentifierOwned as der::Decode>::from_der(algorithm_der)
        .ok()
        .map(|algorithm| algorithm.oid.to_string())
}

fn algorithm_oid_from_sigblock(sig_block: &SignatureBlock) -> Option<String> {
    match rasn::der::encode(&sig_block.signature_algorithm) {
        Ok(sigalg_der) => {
            Some(algorithm_oid(&sigalg_der).unwrap_or_else(|| "Unknown Algorithm".into()))
        },
        Err(_) => Some("Unknown Algorithm".into()),
    }
}

fn is_unsupported(error: &CryptoError) -> bool {
    matches!(
        error,
        CryptoError::UnsupportedSignatureAlgorithm(_) | CryptoError::UnsupportedAlgorithmProfile(_)
    )
}

fn add_invalid(
    signatures: &mut Vec<SignatureReport>,
    failures: &mut Vec<FailReason>,
    index: usize,
    signer: Option<String>,
    algorithm: String,
    error: String,
) {
    failures.push(FailReason::Signature(index));
    signatures.push(SignatureReport {
        index,
        signer,
        algorithm,
        status: SignatureStatus::Malformed,
        path_subjects: Vec::new(),
        errors: vec![error],
    });
}
