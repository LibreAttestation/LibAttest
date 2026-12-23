//! Verification of PKIX Evidence, [`PkixEvidence::verify`], and the verification state that guards
//! its claims.
//!
//! Claims of received Evidence are reachable only through verification: they are accessors of
//! `PkixEvidence<'reg, Verified>`, which only [`PkixEvidence::verify`] returns.

use core::fmt;

use crate::crypto::ct_eq_bytes;
use rasn::prelude::OctetString;
use serde::Serialize;

use crate::codecs;
use crate::codecs::der::decode_der_exact;
use crate::crypto::key_resolver::{KeyIdResolver, PinnedKeyResolver, ResolvedKey};
use crate::crypto::path::{validate_path, PathValidationOptions};
use crate::crypto::x509::{Certificate as CryptoCertificate, TrustedKeysAndCerts};
use crate::crypto::{digest, signature_algorithm_name, CryptoError, DigestAlgorithm, PublicKey};
use crate::crypto::signature_hash_algorithm;
use crate::verifier::verification_report::{SignatureReport, SignatureStatus, VerificationReport};
use crate::formats::pkixevidence::countersign::{serialize_indexed_bytes, serialize_optional_bytes};
use crate::formats::pkixevidence::{
    asn1, oids, cms_profile, signed_attrs, validate_ak_certificate, EkTrust, PkixEvidence,
};

/// The most included certificates that may match a `sid`. `SignedData.certificates` is not signed,
/// so anyone can append certificates to it, and each candidate costs a signature verification and a
/// path validation.
///
/// # 🚨 Security Considerations 🚨
/// Since additional certificates can be appended to encoded PkixEvidence without breaking the signature,
/// this is a guard against denial-of-service via appending more certificates than the parser has memory
/// to process.
pub(super) const MAX_SKID_CANDIDATES: usize = 8;

/// The sealed-trait pattern: traits that need to be public, but that no external crate should be
/// able to implement.
pub(super) mod sealed {
    use super::PkixEvidenceVerificationReport;

    pub trait Sealed {
        /// The report of the verification that this state records, if it records one. It is here,
        /// and not in [`VerificationState`](super::VerificationState), so that it is not part of
        /// the public API.
        fn verification_report(&self) -> Option<&PkixEvidenceVerificationReport>;
    }
}

/// Whether a [`PkixEvidence`] has been verified: [`Unverified`] or [`Verified`]. No other crate can
/// add a state.
pub trait VerificationState: sealed::Sealed {}

/// What only the verification of PKIX Evidence reports, as the `details` of its
/// [`VerificationReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PkixVerificationReportDetails {
    /// The name and OID of the `SignerInfo`'s signature algorithm.
    pub algorithm: Option<String>,
    /// The DER of `SigningCertificateV2.policies`, if another producer sent it. It is reported, not
    /// checked, and authenticated only when the signature's `status` is `Ok`.
    #[serde(serialize_with = "serialize_optional_bytes")]
    pub scv2_policies: Option<Vec<u8>>,
    /// The DER of each `ESSCertIDv2.issuerSerial` that another producer sent, with the index of its
    /// entry in SCv2's `certs`. Reported, not checked, and authenticated only when the signature's
    /// `status` is `Ok`.
    #[serde(serialize_with = "serialize_indexed_bytes")]
    pub scv2_issuer_serials: Vec<(usize, Vec<u8>)>,
}

/// The [`VerificationReport`] of PKIX Evidence.
pub type PkixEvidenceVerificationReport = VerificationReport<PkixVerificationReportDetails>;

/// The state of Evidence that has not been verified: it was decoded or built. It has no claim
/// accessors.
#[derive(Debug, Clone)]
pub struct Unverified;

/// The state of Evidence that [`PkixEvidence::verify`] accepted. It holds that verification's
/// report, and only `verify` can make one.
#[derive(Debug, Clone)]
pub struct Verified {
    report: PkixEvidenceVerificationReport,
}

impl sealed::Sealed for Unverified {
    fn verification_report(&self) -> Option<&PkixEvidenceVerificationReport> {
        None
    }
}
impl VerificationState for Unverified {}
impl sealed::Sealed for Verified {
    fn verification_report(&self) -> Option<&PkixEvidenceVerificationReport> {
        Some(&self.report)
    }
}
impl VerificationState for Verified {}

/// A failed [`PkixEvidence::verify`]: the Evidence, in the state it was in, and the failed
/// attempt's report.
#[derive(Debug, Clone)]
pub struct VerificationFailed<'reg, S: VerificationState> {
    pub evidence: PkixEvidence<'reg, S>,
    pub report: PkixEvidenceVerificationReport,
}

/// A short summary: the signature's status and its message. The whole report is `self.report`.
impl<S: VerificationState> fmt::Display for VerificationFailed<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let signature = &self.report.signature;
        write!(f, "Evidence verification failed: signature status {:?}", signature.status)?;
        match &signature.status_msg {
            Some(message) => write!(f, " ({message})"),
            None => Ok(()),
        }
    }
}

/// The error carries the Evidence, so `Box<dyn Error>` needs it to be `'static`, which holds for
/// the built-in registries.
impl<S: VerificationState + fmt::Debug> std::error::Error for VerificationFailed<'_, S> {}

/// What the checks on the signer concluded.
pub(super) struct Outcome {
    pub(super) status: SignatureStatus,
    pub(super) status_msg: Option<String>,
    pub(super) signer: Option<String>,
    pub(super) trust_anchor: Option<String>,
}

impl Outcome {
    pub(super) fn failed(status: SignatureStatus, status_msg: impl Into<String>) -> Self {
        Self { status, status_msg: Some(status_msg.into()), signer: None, trust_anchor: None }
    }

    pub(super) fn malformed(status_msg: impl Into<String>) -> Self {
        Self::failed(SignatureStatus::Malformed, status_msg)
    }

    /// For a public key that could not be used: unsupported when its algorithm is one this library
    /// does not handle, malformed otherwise. `what` names the key, for the message.
    fn unusable_key(what: &str, error: &CryptoError) -> Self {
        if error.is_unsupported() {
            Self::failed(SignatureStatus::Unsupported, format!("{what} uses an unsupported algorithm: {error}"))
        } else {
            Self::malformed(format!("{what} is unusable: {error}"))
        }
    }
}

impl<'reg, S: VerificationState> PkixEvidence<'reg, S> {
    /// Verifies the signature of the Attestation Key (AK) and establishes trust in the AK, as of
    /// `time`, in seconds since the Unix epoch.
    ///
    /// This is the code path to convert a `PkixEvidence<'reg, Unverified>` into `PkixEvidence<'reg, Verified>`.
    /// It consumes the Evidence, whether it was Verified or Unverified, and returns Verified on success.
    ///
    /// On success the result gives access to the claims, and holds this
    /// verification's [`report`](PkixEvidence::report). On failure [`VerificationFailed`] gives the
    /// Evidence back, in the state it was in, with the report of this attempt. Verified Evidence
    /// can be verified again, for example against other trust anchors or with the addition of an EK
    /// for additionally verifying countersignatures.
    ///
    /// Countersignatures are listed in the report, and verified if `ek_trust` holds an EK key, EK
    /// certificate or EK trust anchor; see [`EkTrust`]. The report says what became of each. **They
    /// never affect whether verification succeeds**, and neither does `ek_trust`: a countersignature
    /// that fails, or an `ek_trust` that matches none, is reported, and the Evidence is still
    /// `Verified` if the Attester's own signature and trust checks pass.
    ///
    /// The `SignerInfo` of the Attester is checked as follows.
    ///
    /// 1. The signed `message-digest` must be the digest of `eContent`, by the `SignerInfo`'s
    ///    `digestAlgorithm`.
    /// 2. The signer is found from the `sid`, in the included certificates using the following procedure:
    ///    - An `issuerAndSerialNumber` names one certificate, by the contract of a certification
    ///      authority: the first that matches, in `certificates` order, is the signer's.
    ///    - A `subjectKeyIdentifier` matches the Subject Key Identifier contained in a certificate.
    ///      If it matches multiple provided certificates, then `signing-certificate-v2` selects one,
    ///      and otherwise the first that passes steps 4 and 5 is used.
    ///
    ///    If no included certificate matches, a `subjectKeyIdentifier` is looked up with
    ///    `resolver`. If that knows nothing, or the `sid` is an `issuerAndSerialNumber`, the `sid`
    ///    is matched against `trust.ak_certificates` in the same way. Last, a
    ///    `subjectKeyIdentifier` may be derived from one of `trust.ak_keys`, by the methods of
    ///    [`PinnedKeyResolver`]: the signer is then considered to be uncertified.
    /// 3. `signing-certificate-v2`, if present, must match the signer's certificate.
    /// 4. The signature over the signed attributes must verify with the resolved signer AK.
    /// 5. A trust chain is built for the AK to a provided trust anchor.
    ///    A key or certificate from `resolver` is trusted as it is, and so is a key of
    ///    `trust.ak_keys`. A certificate for a key in `ak_keys` must still be acceptable as an AK
    ///    certificate, but is considered to be a trust anchor. Any other certificate must be acceptable
    ///    as an AK certificate and chain to one of `trust`'s trust anchors, through the included
    ///    certificates.
    ///
    ///    For that, a certificate of `trust.ak_certificates` with the signer's public key takes the
    ///    place of the included one: the first such, with no fallback. It does not when
    ///    `signing-certificate-v2` is present, since that names the signer's certificate.
    ///
    /// `trust.ak_certificates` are not trust anchors, and are not used as intermediates.
    ///
    /// SHA-256, SHA-384 and SHA-512 are accepted as the `digestAlgorithm` and the
    /// `ESSCertIDv2.hashAlgorithm`, whatever the key. The hash of an ECDSA or RSA-PSS signature
    /// must be the `digestAlgorithm` (RFC 5753 section 2.1.1, RFC 4056 section 3), else the
    /// signature is `Malformed`.
    pub fn verify(
        self,
        trust: &TrustedKeysAndCerts<'_>,
        resolver: Option<&KeyIdResolver>,
        ek_trust: Option<&EkTrust<'_>>,
        time: u64,
    ) -> Result<PkixEvidence<'reg, Verified>, VerificationFailed<'reg, S>> {
        // The heavy lifting is done by self.signature_report()
        let (signature, details) = self.signature_report(trust, resolver, time);
        let report = VerificationReport {
            verification_time: time,
            signature,
            countersignatures: self.countersignature_reports(ek_trust, time),
            #[cfg(feature = "allow_lenient_parsing")]
            parsing_mode: self.parsing_mode,
            #[cfg(feature = "allow_lenient_parsing")]
            ignored: self.unrecognized.clone(),
            format_specific_details: details,
        };
        if report.signature.status == SignatureStatus::Ok {
            Ok(self.with_state(Verified { report }))
        } else {
            Err(VerificationFailed { evidence: self, report })
        }
    }

    /// The same Evidence in another state.
    fn with_state<T: VerificationState>(self, state: T) -> PkixEvidence<'reg, T> {
        PkixEvidence {
            signed_data: self.signed_data,
            elements: self.elements,
            certificates: self.certificates,
            pending: self.pending,
            known_element_types: self.known_element_types,
            known_claim_types: self.known_claim_types,
            #[cfg(feature = "allow_lenient_parsing")]
            parsing_mode: self.parsing_mode,
            unrecognized: self.unrecognized,
            state,
        }
    }

    fn signature_report(
        &self,
        trust: &TrustedKeysAndCerts<'_>,
        resolver: Option<&KeyIdResolver>,
        time: u64,
    ) -> (SignatureReport, PkixVerificationReportDetails) {
        let mut details = PkixVerificationReportDetails { algorithm: None, scv2_policies: None, scv2_issuer_serials: Vec::new() };
        let mut report = SignatureReport {
            signer: None,
            trust_anchor: None,
            status: SignatureStatus::NoSignature,
            status_msg: Some("The signer's signature is not attached yet".to_string()),
        };
        let Some(signer_info) = self.signer_info() else {
            return (report, details);
        };
        details.algorithm = Some(algorithm_name(signer_info));

        let outcome = signing_certificate_v2(signer_info).and_then(|signing_certificate| {
            if let Some(signing_certificate) = &signing_certificate {
                details.scv2_policies = scv2_policies(signing_certificate);
                details.scv2_issuer_serials = scv2_issuer_serials(signing_certificate);
            }
            self.check_signer(signer_info, signing_certificate.as_ref(), trust, resolver, time)
        });
        let outcome = outcome.unwrap_or_else(|failure| failure);
        report.status = outcome.status;
        report.status_msg = outcome.status_msg;
        report.signer = outcome.signer;
        report.trust_anchor = outcome.trust_anchor;
        (report, details)
    }

    /// Steps 1 to 5 of [`Self::verify`].
    fn check_signer(
        &self,
        signer_info: &asn1::SignerInfo,
        signing_certificate: Option<&asn1::SigningCertificateV2>,
        trust: &TrustedKeysAndCerts<'_>,
        resolver: Option<&KeyIdResolver>,
        time: u64,
    ) -> Result<Outcome, Outcome> {
        self.check_message_digest(signer_info)?;

        let mut matching = matching_certificates(&self.certificates, &signer_info.sid);
        if matching.is_empty() {
            if let asn1::SignerIdentifier::SubjectKeyIdentifier(key_id) = &signer_info.sid {
                if let Some(resolved) = resolver.and_then(|resolve| resolve(key_id)) {
                    let message = "Verified against AK resolved from key ID";
                    return check_uncarried_signer(signer_info, signing_certificate, resolved, message);
                }
            }
            matching = matching_certificates(trust.ak_certificates, &signer_info.sid);
        }
        if matching.is_empty() {
            return match &signer_info.sid {
                asn1::SignerIdentifier::SubjectKeyIdentifier(key_id) => {
                    check_pinned_key_id(signer_info, signing_certificate, key_id, trust, resolver.is_some())
                }
                asn1::SignerIdentifier::IssuerAndSerialNumber(_) => {
                    Err(Outcome::malformed("The certificate that the sid names is not included"))
                }
            };
        }
        // An `issuerAndSerialNumber` identifies one certificate.
        if let asn1::SignerIdentifier::IssuerAndSerialNumber(_) = signer_info.sid {
            matching.truncate(1);
        }
        if matching.len() > MAX_SKID_CANDIDATES {
            return Err(Outcome::malformed(format!("More than {MAX_SKID_CANDIDATES} certificates match the sid")));
        }
        let candidates = match signing_certificate {
            Some(signing_certificate) => vec![identified_certificate(signing_certificate, &matching)?],
            None => matching,
        };
        let check = |certificate| {
            self.check_certified_signer(signer_info, signing_certificate.is_some(), certificate, trust, time)
        };

        if let [certificate] = candidates[..] {
            return check(certificate);
        }
        for certificate in &candidates {
            if let Ok(outcome) = check(certificate) {
                return Ok(outcome);
            }
        }
        Err(Outcome::malformed(format!(
            "{} certificates were tried, and none verified the signature and path-validated",
            candidates.len()
        )))
    }

    /// The signed attributes' counts, and `message-digest` against `eContent`.
    fn check_message_digest(&self, signer_info: &asn1::SignerInfo) -> Result<(), Outcome> {
        let attributes = signer_info
            .signed_attrs
            .as_ref()
            .ok_or_else(|| Outcome::malformed("The signed attributes are absent"))?
            .to_vec();
        cms_profile::single_attribute(&attributes, &oids::ID_CONTENT_TYPE)
            .map_err(|error| Outcome::malformed(format!("content-type attribute: {error}")))?;
        let message_digest = cms_profile::single_attribute(&attributes, &oids::ID_MESSAGE_DIGEST)
            .map_err(|error| Outcome::malformed(format!("message-digest attribute: {error}")))?;
        let message_digest = decode_der_exact::<OctetString>(message_digest.as_bytes())
            .map_err(|_| Outcome::malformed("The message-digest attribute is not an OCTET STRING"))?;

        let algorithm = supported_digest(&signer_info.digest_algorithm.algorithm.to_string())?;
        check_signature_digest(signer_info, algorithm)?;
        if !ct_eq_bytes(&digest(algorithm, self.payload_der()), &message_digest) {
            return Err(Outcome::failed(
                SignatureStatus::InvalidSignature,
                "The message-digest attribute does not match the content",
            ));
        }
        Ok(())
    }

    /// Steps 4 and 5 for a signer certified by a certificate that the Evidence or
    /// `trust.ak_certificates` holds. `is_bound` says that `signing-certificate-v2` names it.
    fn check_certified_signer(
        &self,
        signer_info: &asn1::SignerInfo,
        is_bound: bool,
        certificate: &CryptoCertificate,
        trust: &TrustedKeysAndCerts<'_>,
        time: u64,
    ) -> Result<Outcome, Outcome> {
        let key = certificate_key(certificate, "The AK certificate's public key")?;
        check_signature(signer_info, &key)?;

        // Every key is compared, rather than stopping at the first match.
        let is_pinned = trust
            .ak_keys
            .iter()
            .fold(false, |found, pinned| found | ct_eq_bytes(&pinned.spki_der, key.spki_der()));
        if is_pinned {
            check_ak_certificate(certificate)?;
            return Ok(Outcome {
                status: SignatureStatus::Ok,
                status_msg: Some("Verified against explicitly-trusted AK".to_string()),
                signer: None,
                trust_anchor: None,
            });
        }

        let certificate = match find_certificate_by_spki(trust.ak_certificates, key.spki_der()) {
            Some(provided) if !is_bound => provided,
            _ => certificate,
        };
        let signer = check_ak_certificate(certificate)?;
        // The trust anchors are already considered as issuers by the path builder.
        let path_options = PathValidationOptions {
            time,
            initial_policy_set: Vec::new(),
            explicit_policy: false,
            inhibit_policy_mapping: false,
            inhibit_any_policy: false,
            required_leaf_eku: Some(oids::ATTESTATION_KEY_EKU_OID.to_string()),
            max_depth: 16,
        };
        match validate_path(certificate, &self.certificates, trust.trust_anchors, &path_options) {
            Ok(path) => Ok(Outcome {
                status: SignatureStatus::Ok,
                status_msg: None,
                signer,
                trust_anchor: path.certificates.last().map(|anchor| anchor.subject_name().to_string()),
            }),
            Err(error) => Err(Outcome {
                signer,
                ..Outcome::failed(SignatureStatus::ValidButUntrusted, format!("Path validation failed: {error}"))
            }),
        }
    }
}

impl<'reg> PkixEvidence<'reg, Verified> {
    /// The report of the verification: which AK signed, how it was trusted and at what time.
    /// "Verified" holds for that trust at that time.
    pub fn report(&self) -> &PkixEvidenceVerificationReport {
        &self.state.report
    }

    /// Gives the verification up, for example to countersign after verifying.
    pub fn into_unverified(self) -> PkixEvidence<'reg, Unverified> {
        self.with_state(Unverified)
    }
}

/// Those of `certificates` that `sid` names, in their order. Every certificate is compared, rather
/// than stopping at the first match.
pub(super) fn matching_certificates<'c>(
    certificates: &'c [CryptoCertificate],
    sid: &asn1::SignerIdentifier,
) -> Vec<&'c CryptoCertificate> {
    certificates
        .iter()
        .filter(|certificate| match sid {
            asn1::SignerIdentifier::IssuerAndSerialNumber(sid) => {
                cms_profile::has_issuer_and_serial_number(certificate, sid).unwrap_or(false)
            }
            // A certificate with no readable Subject Key Identifier matches no `sid`.
            asn1::SignerIdentifier::SubjectKeyIdentifier(key_id) => certificate
                .subject_key_identifier()
                .ok()
                .flatten()
                .is_some_and(|identifier| ct_eq_bytes(identifier.0.as_bytes(), key_id)),
        })
        .collect()
}

/// The first of the caller's AK certificates whose public key is `spki_der`.
fn find_certificate_by_spki<'c>(certificates: &'c [CryptoCertificate], spki_der: &[u8]) -> Option<&'c CryptoCertificate> {
    // A certificate whose public key cannot be encoded is no certificate for this key.
    certificates
        .iter()
        .find(|certificate| certificate.subject_public_key_info_der()
            .is_ok_and(|other| ct_eq_bytes(&other, spki_der)))
}

/// Checks that `certificate` is acceptable as an AK certificate, and returns its subject DN for the
/// report.
fn check_ak_certificate(certificate: &CryptoCertificate) -> Result<Option<String>, Outcome> {
    let signer = Some(certificate.subject_name().to_string());
    match validate_ak_certificate(certificate) {
        Ok(()) => Ok(signer),
        Err(message) => Err(Outcome {
            signer,
            ..Outcome::malformed(format!("The AK certificate is unacceptable: {message}"))
        }),
    }
}

/// A signer known only by a key ID that the resolver does not know, and that no certificate has: it
/// may be derived from one of `trust.ak_keys`.
fn check_pinned_key_id(
    signer_info: &asn1::SignerInfo,
    signing_certificate: Option<&asn1::SigningCertificateV2>,
    key_id: &[u8],
    trust: &TrustedKeysAndCerts<'_>,
    has_resolver: bool,
) -> Result<Outcome, Outcome> {
    // Every key is compared, rather than stopping at the first match.
    let mut pinned = None;
    for ak in trust.ak_keys {
        if let Some(resolved) = PinnedKeyResolver::new(std::slice::from_ref(&ak.public_key)).resolve(key_id) {
            pinned.get_or_insert(resolved);
        }
    }
    match pinned {
        Some(resolved) => {
            let message = "Verified against explicitly-trusted AK";
            check_uncarried_signer(signer_info, signing_certificate, resolved, message)
        }
        None if !has_resolver && trust.ak_keys.is_empty() => {
            Err(Outcome::malformed("Signer is identified only by key ID, but no key ID resolver was provided"))
        }
        None => Err(Outcome::failed(
            SignatureStatus::ValidButUntrusted,
            "No trusted key is known for the signer's key ID",
        )),
    }
}

/// A signer whose key comes from the resolver or from `trust.ak_keys` by its key ID, and is trusted
/// for that.
fn check_uncarried_signer(
    signer_info: &asn1::SignerInfo,
    signing_certificate: Option<&asn1::SigningCertificateV2>,
    resolved: ResolvedKey,
    message: &str,
) -> Result<Outcome, Outcome> {
    let (key, certificate) = match resolved {
        ResolvedKey::Uncertified(spki_der) => {
            let key = PublicKey::from_spki_der(&spki_der)
                .map_err(|error| Outcome::unusable_key("The public key from the key ID resolver", &error))?;
            (key, None)
        }
        ResolvedKey::Certified(certificate) => {
            let key = certificate_key(&certificate, "The certificate's public key from the key ID resolver")?;
            (key, Some(certificate))
        }
    };
    if let Some(signing_certificate) = signing_certificate {
        let Some(certificate) = &certificate else {
            return Err(Outcome::malformed("signing-certificate-v2 is present, but the signer is not certified"));
        };
        identified_certificate(signing_certificate, &[certificate])?;
    }
    check_signature(signer_info, &key)?;
    Ok(Outcome {
        status: SignatureStatus::Ok,
        status_msg: Some(message.to_string()),
        signer: certificate.map(|certificate| certificate.subject_name().to_string()),
        trust_anchor: None,
    })
}

/// The `signing-certificate-v2` attribute, if present.
pub(super) fn signing_certificate_v2(signer_info: &asn1::SignerInfo) -> Result<Option<asn1::SigningCertificateV2>, Outcome> {
    let attributes = signer_info.signed_attrs.iter().flat_map(|attributes| attributes.to_vec());
    let mut matching = attributes.filter(|attribute| attribute.attr_type == *oids::ID_AA_SIGNING_CERTIFICATE_V2);
    let Some(attribute) = matching.next() else {
        return Ok(None);
    };
    let (None, [value]) = (matching.next(), &attribute.attr_values.to_vec()[..]) else {
        return Err(Outcome::malformed("There is more than one signing-certificate-v2 attribute or value"));
    };
    decode_der_exact::<asn1::SigningCertificateV2>(value.as_bytes())
        .map(Some)
        .map_err(|_| Outcome::malformed("The signing-certificate-v2 attribute cannot be decoded"))
}

/// The DER of `SigningCertificateV2.policies`, for a report.
pub(super) fn scv2_policies(signing_certificate: &asn1::SigningCertificateV2) -> Option<Vec<u8>> {
    signing_certificate.policies.as_ref().map(|policies| policies.as_bytes().to_vec())
}

/// The DER of each `ESSCertIDv2.issuerSerial`, with the index of its entry, for a report.
pub(super) fn scv2_issuer_serials(signing_certificate: &asn1::SigningCertificateV2) -> Vec<(usize, Vec<u8>)> {
    signing_certificate
        .certs
        .iter()
        .enumerate()
        .filter_map(|(index, id)| Some((index, id.issuer_serial.as_ref()?.as_bytes().to_vec())))
        .collect()
}

/// The one of `certificates` that the first `ESSCertIDv2` identifies. RFC 5035 section 3: "The
/// first certificate identified in the sequence of certificate identifiers MUST be the certificate
/// used to verify the signature".
pub(super) fn identified_certificate<'c>(
    signing_certificate: &asn1::SigningCertificateV2,
    certificates: &[&'c CryptoCertificate],
) -> Result<&'c CryptoCertificate, Outcome> {
    let Some(first) = signing_certificate.certs.first() else {
        return Err(Outcome::malformed("signing-certificate-v2 identifies no certificate"));
    };
    let algorithm = supported_digest(&first.hash_algorithm.algorithm.to_string())?;
    certificates
        .iter()
        .find(|certificate| ct_eq_bytes(&digest(algorithm, certificate.der()), &first.cert_hash))
        .copied()
        .ok_or_else(|| Outcome::malformed("signing-certificate-v2 does not match the signer's certificate"))
}

/// The digest algorithm with this OID. The parameters are not consulted: the OID alone identifies
/// it.
pub(super) fn supported_digest(oid: &str) -> Result<DigestAlgorithm, Outcome> {
    DigestAlgorithm::from_oid(oid).ok_or_else(|| {
        Outcome::failed(SignatureStatus::Unsupported, format!("Digest algorithm {oid} is not supported"))
    })
}

pub(super) fn certificate_key(certificate: &CryptoCertificate, what: &str) -> Result<PublicKey, Outcome> {
    certificate
        .subject_public_key_info_der()
        .and_then(|spki_der| PublicKey::from_spki_der(&spki_der))
        .map_err(|error| Outcome::unusable_key(what, &error))
}

/// The hash that the signature algorithm names must be the `digestAlgorithm`. RFC 5753 section
/// 2.1.1, for ECDSA: "The hash algorithm identified in the name of the signature algorithm MUST be
/// the same as the digestAlgorithm". RFC 4056 section 3, for RSA-PSS: "The same one-way hash
/// function MUST be used for computing the message digest on the signedAttributes and as the
/// hashAlgorithm in the RSA-PSS-params structure." An algorithm that names no hash passes, and so
/// does one that [`check_signature_over`] will report as unusable.
pub(super) fn check_signature_digest(
    signer_info: &asn1::SignerInfo,
    digest_algorithm: DigestAlgorithm,
) -> Result<(), Outcome> {
    let algorithm = codecs::der::encode(&signer_info.signature_algorithm)
        .map_err(|error| Outcome::malformed(format!("The signature algorithm cannot be encoded: {error}")))?;
    if signature_hash_algorithm(&algorithm).is_some_and(|named| named != digest_algorithm) {
        return Err(Outcome::malformed("The hash of the signature algorithm is not the digestAlgorithm"));
    }
    Ok(())
}

/// Verifies the signature over the signed attributes, as an external signer signed them.
fn check_signature(signer_info: &asn1::SignerInfo, key: &PublicKey) -> Result<(), Outcome> {
    let message = signed_attrs::signed_attrs_tbs(signer_info)
        .map_err(|error| Outcome::malformed(format!("The signed attributes cannot be encoded: {error}")))?;
    check_signature_over(signer_info, key, &message)
}

/// Verifies the signature of `signer_info` over `message`.
pub(super) fn check_signature_over(
    signer_info: &asn1::SignerInfo,
    key: &PublicKey,
    message: &[u8],
) -> Result<(), Outcome> {
    let algorithm = codecs::der::encode(&signer_info.signature_algorithm)
        .map_err(|error| Outcome::malformed(format!("The signature algorithm cannot be encoded: {error}")))?;
    // A signature that cannot be checked is not the same as one that is wrong.
    key.verify(&algorithm, message, &signer_info.signature).map_err(|error| {
        if error.is_unsupported() {
            Outcome::failed(
                SignatureStatus::Unsupported,
                format!("Signature algorithm {} is not supported", algorithm_name(signer_info)),
            )
        } else {
            Outcome::failed(SignatureStatus::InvalidSignature, "Signature failed to verify")
        }
    })
}

pub(super) fn algorithm_name(signer_info: &asn1::SignerInfo) -> String {
    let oid = signer_info.signature_algorithm.algorithm.to_string();
    match signature_algorithm_name(&oid) {
        Some(name) => format!("{name} ({oid})"),
        None => format!("Unknown ({oid})"),
    }
}

#[cfg(test)]
#[path = "tests/verify_tests.rs"]
mod verify_tests;
