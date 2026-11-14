use std::collections::{BTreeMap, HashSet};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use rasn::prelude::{Any, GeneralizedTime, Integer, ObjectIdentifier, OctetString, Utf8String};

use crate::crypto::path::{PathValidationOptions, validate_path};
use crate::crypto::{Certificate, CryptoError, PublicKey};
use crate::formats::pkixattest::parser::{ParsedEvidence, UnrecognizedItem};
use crate::formats::pkixattest::{self, ClaimValueType, asn1};
use crate::verifier::results::{
    AkSpkiReport, FailReason, SignatureReport, SignatureStatus, UnrecognizedReport, VerificationReport,
};

/// An AK certificate supplied out of band. It identifies signers that carry only a keyId or a bare
/// public key, and is subject to the same KU/EKU and path validation as a certificate carried in
/// the Evidence.
pub(super) struct AkCertificate {
    pub certificate: Certificate,
    pub spki_der: Vec<u8>,
    pub public_key: PublicKey,
}

/// A pinned AK public key supplied out of band. A signer using it is trusted without a path.
pub(super) struct AkKey {
    pub spki_der: Vec<u8>,
    pub public_key: PublicKey,
}

/// Everything the caller configured to decide trust.
pub(super) struct TrustInputs<'a> {
    pub trust_anchors: &'a [Certificate],
    pub ak_certificates: &'a [AkCertificate],
    pub ak_keys: &'a [AkKey],
}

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

pub(super) fn verify(parsed: &ParsedEvidence, trust: &TrustInputs<'_>, verification_time: u64) -> VerificationReport {
    let mut signatures = Vec::with_capacity(parsed.evidence.signatures.len());
    let mut failures = Vec::new();
    let mut warnings = Vec::new();
    let mut signer_certificates: Vec<(usize, Certificate)> = Vec::new();
    let mut signer_identity_mismatch = false;
    let mut verified_spkis = Vec::new();

    // Configured CA certificates are trust anchors; a self-signed AK certificate supplied out of
    // band is its own trust anchor.
    let mut anchors: Vec<Certificate> = trust.trust_anchors.to_vec();
    for ak_certificate in trust.ak_certificates {
        if ak_certificate.certificate.is_self_signed()
            && !anchors
                .iter()
                .any(|anchor| anchor.der() == ak_certificate.certificate.der())
        {
            anchors.push(ak_certificate.certificate.clone());
        }
    }

    for (index, block) in parsed.evidence.signatures.iter().enumerate() {
        let algorithm_der = match rasn::der::encode(&block.signature_algorithm) {
            Ok(der) => der,
            Err(error) => {
                failures.push(FailReason::Malformed(format!(
                    "signature block {index} algorithm: {error}"
                )));
                signatures.push(SignatureReport {
                    index,
                    signer: None,
                    algorithm: "invalid".into(),
                    status: SignatureStatus::Invalid,
                    path_subjects: Vec::new(),
                    errors: vec![error.to_string()],
                });
                continue;
            }
        };
        let algorithm = algorithm_oid(&algorithm_der).unwrap_or_else(|| "unknown".into());
        let mut errors = Vec::new();
        let mut path_subjects = Vec::new();

        let embedded_certificate = if let Some(certificate) = &block.sid.certificate {
            match rasn::der::encode(certificate)
                .map_err(|error| error.to_string())
                .and_then(|der| Certificate::from_der(&der).map_err(|error| error.to_string()))
            {
                Ok(certificate) => Some(certificate),
                Err(error) => {
                    errors.push(error.clone());
                    failures.push(FailReason::Malformed(format!(
                        "signer certificate in block {index}: {error}"
                    )));
                    signatures.push(SignatureReport {
                        index,
                        signer: None,
                        algorithm,
                        status: SignatureStatus::Invalid,
                        path_subjects,
                        errors,
                    });
                    continue;
                }
            }
        } else {
            None
        };

        let sid_spki_der = match block.sid.subject_public_key_info.as_ref() {
            Some(spki) => match rasn::der::encode(spki) {
                Ok(der) => Some(der),
                Err(error) => {
                    errors.push(error.to_string());
                    failures.push(FailReason::Malformed(format!("signer SPKI in block {index}: {error}")));
                    signatures.push(SignatureReport {
                        index,
                        signer: signer_description(&block.sid, embedded_certificate.as_ref()),
                        algorithm,
                        status: SignatureStatus::Invalid,
                        path_subjects,
                        errors,
                    });
                    continue;
                }
            },
            None => None,
        };

        // Resolve the signer's certificate (if any), public key and SPKI.
        let mut signature_checked = false;
        let (certificate, key_source, spki_der) = if let Some(certificate) = embedded_certificate {
            let cert_spki = match certificate.subject_public_key_info_der() {
                Ok(spki) => spki,
                Err(error) => {
                    add_invalid(
                        &mut signatures,
                        &mut failures,
                        index,
                        signer_description(&block.sid, Some(&certificate)),
                        algorithm,
                        error.to_string(),
                    );
                    continue;
                }
            };
            if sid_spki_der.as_ref().is_some_and(|spki| *spki != cert_spki) {
                failures.push(FailReason::SignerPublicKeyMismatch(index));
                signatures.push(SignatureReport {
                    index,
                    signer: Some(certificate.subject_string()),
                    algorithm,
                    status: SignatureStatus::Invalid,
                    path_subjects,
                    errors: vec!["signer identifiers contain different public keys".into()],
                });
                continue;
            }
            match PublicKey::from_spki_der(&cert_spki) {
                Ok(key) => (Some(certificate), KeySource::Owned(key), cert_spki),
                Err(error) if is_unsupported(&error) => {
                    signatures.push(SignatureReport {
                        index,
                        signer: Some(certificate.subject_string()),
                        algorithm,
                        status: SignatureStatus::Unsupported,
                        path_subjects,
                        errors: vec![error.to_string()],
                    });
                    continue;
                }
                Err(error) => {
                    add_invalid(
                        &mut signatures,
                        &mut failures,
                        index,
                        Some(certificate.subject_string()),
                        algorithm,
                        error.to_string(),
                    );
                    continue;
                }
            }
        } else if let Some(spki_der) = sid_spki_der {
            if let Some(ak_certificate) = trust
                .ak_certificates
                .iter()
                .find(|ak_certificate| ak_certificate.spki_der == spki_der)
            {
                (
                    Some(ak_certificate.certificate.clone()),
                    KeySource::Borrowed(&ak_certificate.public_key),
                    spki_der,
                )
            } else {
                match PublicKey::from_spki_der(&spki_der) {
                    Ok(key) => (None, KeySource::Owned(key), spki_der),
                    Err(error) if is_unsupported(&error) => {
                        signatures.push(SignatureReport {
                            index,
                            signer: signer_description(&block.sid, None),
                            algorithm,
                            status: SignatureStatus::Unsupported,
                            path_subjects,
                            errors: vec![error.to_string()],
                        });
                        continue;
                    }
                    Err(error) => {
                        add_invalid(
                            &mut signatures,
                            &mut failures,
                            index,
                            signer_description(&block.sid, None),
                            algorithm,
                            error.to_string(),
                        );
                        continue;
                    }
                }
            }
        } else if let Some(key_id) = &block.sid.key_id {
            // A keyId is opaque: the signer is whichever configured AK certificate or AK key
            // verifies the signature.
            let candidates = trust
                .ak_certificates
                .iter()
                .map(|ak| (Some(&ak.certificate), &ak.public_key, &ak.spki_der))
                .chain(trust.ak_keys.iter().map(|ak| (None, &ak.public_key, &ak.spki_der)));
            let mut found = None;
            for (candidate_certificate, public_key, candidate_spki) in candidates {
                if public_key
                    .verify(&algorithm_der, parsed.tbs_der(), block.signature_value.as_ref())
                    .is_ok()
                {
                    found = Some((candidate_certificate.cloned(), public_key, candidate_spki.clone()));
                    break;
                }
            }
            let Some((certificate, public_key, spki_der)) = found else {
                failures.push(FailReason::UnverifiableKeyId(index));
                signatures.push(SignatureReport {
                    index,
                    signer: Some(format!("keyId:{}", hex(key_id.as_ref()))),
                    algorithm,
                    status: SignatureStatus::Unverifiable,
                    path_subjects,
                    errors: vec![if trust.ak_certificates.is_empty() && trust.ak_keys.is_empty() {
                        "no AK certificate or AK key is configured for this keyId-only signer".into()
                    } else {
                        "no configured AK certificate or AK key verifies this keyId-only signature".into()
                    }],
                });
                continue;
            };
            signature_checked = true;
            (certificate, KeySource::Borrowed(public_key), spki_der)
        } else {
            failures.push(FailReason::Malformed(format!(
                "signature block {index} has no signer identifier"
            )));
            signatures.push(SignatureReport {
                index,
                signer: None,
                algorithm,
                status: SignatureStatus::Invalid,
                path_subjects,
                errors: vec!["no signer identifier".into()],
            });
            continue;
        };

        let signer = signer_description(&block.sid, certificate.as_ref());
        if !signature_checked {
            match key_source
                .public_key()
                .verify(&algorithm_der, parsed.tbs_der(), block.signature_value.as_ref())
            {
                Err(error) if is_unsupported(&error) => {
                    signatures.push(SignatureReport {
                        index,
                        signer,
                        algorithm,
                        status: SignatureStatus::Unsupported,
                        path_subjects,
                        errors: vec![error.to_string()],
                    });
                    continue;
                }
                Err(error) => {
                    add_invalid(
                        &mut signatures,
                        &mut failures,
                        index,
                        signer,
                        algorithm,
                        error.to_string(),
                    );
                    continue;
                }
                Ok(()) => {}
            }
        }

        let pinned = trust.ak_keys.iter().any(|ak_key| ak_key.spki_der == spki_der);
        let Some(certificate) = certificate else {
            if pinned {
                verified_spkis.push(spki_der);
                signatures.push(SignatureReport {
                    index,
                    signer,
                    algorithm,
                    status: SignatureStatus::Valid,
                    path_subjects,
                    errors,
                });
            } else {
                failures.push(FailReason::Untrusted {
                    signature: index,
                    reason: "public key is not a configured AK key and has no AK certificate".into(),
                });
                signatures.push(SignatureReport {
                    index,
                    signer,
                    algorithm,
                    status: SignatureStatus::Untrusted,
                    path_subjects,
                    errors: vec!["public key is not trusted".into()],
                });
            }
            continue;
        };

        for (_, previous) in &signer_certificates {
            if !previous.subject_matches(&certificate).unwrap_or(false) {
                signer_identity_mismatch = true;
            }
        }
        signer_certificates.push((index, certificate.clone()));

        if let Err(reason) = validate_ak_certificate(index, &certificate, &mut warnings) {
            failures.push(FailReason::KeyUsage(index));
            errors.push(reason);
            signatures.push(SignatureReport {
                index,
                signer,
                algorithm,
                status: SignatureStatus::Invalid,
                path_subjects,
                errors,
            });
            continue;
        }
        if pinned {
            verified_spkis.push(spki_der);
            signatures.push(SignatureReport {
                index,
                signer,
                algorithm,
                status: SignatureStatus::Valid,
                path_subjects,
                errors,
            });
            continue;
        }

        let path_options = PathValidationOptions {
            time: verification_time,
            initial_policy_set: Vec::new(),
            explicit_policy: false,
            inhibit_policy_mapping: false,
            inhibit_any_policy: false,
            required_leaf_eku: Some(pkixattest::signing::ATTESTATION_KEY_EKU_PLACEHOLDER_OID.to_string()),
            max_depth: 16,
        };
        let path_result = if anchors.is_empty() {
            // Still validate the certificate itself (validity, extensions, EKU) so that the report
            // explains every problem, but without a trust anchor it can never be trusted.
            validate_path(
                &certificate,
                parsed.intermediates(),
                std::slice::from_ref(&certificate),
                &path_options,
            )
            .map_err(|error| error.to_string())
            .and_then(|_| {
                Err("no trust anchor is configured and the AK certificate is not a self-signed AK certificate supplied out of band".to_string())
            })
        } else {
            validate_path(&certificate, parsed.intermediates(), &anchors, &path_options)
                .map_err(|error| error.to_string())
        };
        match path_result {
            Ok(path) => {
                path_subjects = path.certificates.iter().map(Certificate::subject_string).collect();
                verified_spkis.push(spki_der);
                signatures.push(SignatureReport {
                    index,
                    signer,
                    algorithm,
                    status: SignatureStatus::Valid,
                    path_subjects,
                    errors,
                });
            }
            Err(error) => {
                failures.push(FailReason::Untrusted {
                    signature: index,
                    reason: error.clone(),
                });
                signatures.push(SignatureReport {
                    index,
                    signer,
                    algorithm,
                    status: SignatureStatus::Untrusted,
                    path_subjects,
                    errors: vec![error],
                });
            }
        }
    }

    if signer_identity_mismatch {
        failures.push(FailReason::SignerIdentityMismatch);
    }
    if !signatures
        .iter()
        .any(|signature| signature.status == SignatureStatus::Valid)
    {
        failures.push(FailReason::NoValidSignature);
    }

    let ak_spki = report_ak_spkis(parsed, &verified_spkis, &mut warnings);
    let claims = report_claims(parsed, &mut warnings);
    let unrecognized = parsed.unrecognized.iter().map(unrecognized_item).collect();
    let verified = failures.is_empty();
    VerificationReport {
        format: "pkix-attest".into(),
        verified,
        signatures,
        ak_spki,
        claims,
        unrecognized,
        warnings,
        failures,
    }
}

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

fn report_claims(parsed: &ParsedEvidence, warnings: &mut Vec<String>) -> BTreeMap<String, Vec<serde_json::Value>> {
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
            Ok(Value::String(BASE64.encode(value.as_ref())))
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
        ClaimValueType::SubjectPublicKeyInfo => Ok(Value::String(BASE64.encode(der))),
        ClaimValueType::Array => {
            let values = decode_claim::<Vec<Any>>(der)?;
            Ok(Value::Array(
                values
                    .iter()
                    .map(|value| Value::String(BASE64.encode(value.as_bytes())))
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

fn report_ak_spkis(parsed: &ParsedEvidence, verified_spkis: &[Vec<u8>], warnings: &mut Vec<String>) -> AkSpkiReport {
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
                        report.matched.push(BASE64.encode(spki_der));
                    }
                }
                Ok(spki_der) => {
                    if unbacked_der.insert(spki_der.clone()) {
                        report.unbacked.push(BASE64.encode(spki_der));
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
        Some(format!("keyId:{}", hex(key_id.as_ref())))
    } else if let Some(spki) = &sid.subject_public_key_info {
        rasn::der::encode(spki)
            .ok()
            .map(|der| format!("spki:{}", BASE64.encode(der)))
    } else {
        None
    }
}

fn algorithm_oid(algorithm_der: &[u8]) -> Option<String> {
    <spki::AlgorithmIdentifierOwned as der::Decode>::from_der(algorithm_der)
        .ok()
        .map(|algorithm| algorithm.oid.to_string())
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
        status: SignatureStatus::Invalid,
        path_subjects: Vec::new(),
        errors: vec![error],
    });
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
