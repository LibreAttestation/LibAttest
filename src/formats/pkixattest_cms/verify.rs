//! Verification of PKIX Evidence, [`PkixEvidence::verify`], and the verification state that guards its claims.
//!
//! Claims of received Evidence are reachable only through verification: they are accessors of
//! `PkixEvidence<'reg, Verified>`, which only [`PkixEvidence::verify`] returns.
//!
//! Cloned and adapted from the verifier of `pkixattest`.

use bouncycastle_utils::ct;
use rasn::prelude::OctetString;
use serde::Serialize;

use crate::codecs;
use crate::codecs::der::decode_der_exact;
use crate::crypto::key_resolver::{KeyIdResolver, ResolvedKey};
use crate::crypto::path::{validate_path, PathValidationOptions};
use crate::crypto::x509::{Certificate as CryptoCertificate, TrustedKeysAndCerts};
use crate::crypto::{digest, signature_algorithm_name, CryptoError, DigestAlgorithm, PublicKey};
use crate::formats::pkixattest_cms::{asn1, oids, profile, signed_attrs, validate_ak_certificate, PkixEvidence};
#[cfg(feature = "allow_lenient_parsing")]
use crate::formats::pkixattest_cms::UnrecognizedItem;
#[cfg(feature = "allow_lenient_parsing")]
use crate::formats::Strictness;

/// The most included certificates that may match a `sid`. `SignedData.certificates` is not signed, so anyone can
/// append certificates to it, and each candidate costs a signature verification and a path validation.
const MAX_SKID_CANDIDATES: usize = 8;

mod sealed {
    pub trait Sealed {}
}

/// Whether a [`PkixEvidence`] has been verified: [`Unverified`] or [`Verified`]. No other crate can add a state.
pub trait VerificationState: sealed::Sealed {}

/// The state of Evidence that has not been verified: it was decoded or built. It has no claim accessors.
#[derive(Debug, Clone)]
pub struct Unverified;

/// The state of Evidence that [`PkixEvidence::verify`] accepted. It holds that verification's report, and only
/// `verify` can make one.
#[derive(Debug, Clone)]
pub struct Verified {
    report: VerificationReport,
}

impl sealed::Sealed for Unverified {}
impl VerificationState for Unverified {}
impl sealed::Sealed for Verified {}
impl VerificationState for Verified {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStatus {
    /// The success state. All other states represent an error.
    Ok,
    /// The Evidence or the signer's key or certificate is unusable, so the signature could not be
    /// checked properly. Points to a producer bug or corrupted transport.
    Malformed,
    /// The signature was checked and is wrong for this content under the signer's key, or the signed
    /// `message-digest` is not that of the content. Points to tampering or a substituted key: unlike `Malformed`,
    /// a security event.
    InvalidSignature,
    /// The signature could not be checked because this library does not support its algorithm, its digest
    /// algorithm, or the algorithm of the AK's key. This says nothing about whether the signature is good.
    Unsupported,
    /// Never reported for CMS Evidence, which has one signer.
    SignerIdentityMismatch,
    /// No trusted key is known for the signer, or its certificate does not chain to a provided trust anchor. The
    /// remedy is to add trust.
    ValidButUntrusted,
    /// The signer's external signature has not been attached yet, so there is nothing to check.
    Pending,
}

/// The outcome for the signer of the Evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SignatureReport {
    /// The subject DN of the AK certificate. `None` for an uncertified AK, or if no certificate was established.
    pub signer: Option<String>,
    /// The subject DN of the trust anchor that the AK certificate chains to. `None` for a key or certificate from
    /// the key ID resolver.
    pub trust_anchor: Option<String>,
    /// The name and OID of the `SignerInfo`'s signature algorithm.
    pub algorithm: Option<String>,
    pub status: SignatureStatus,
    pub status_msg: Option<String>,
    /// The DER of `SigningCertificateV2.policies`, if another producer sent it. It is reported, not checked, and
    /// authenticated only when `status` is `Ok`.
    pub scv2_policies: Option<Vec<u8>>,
    /// The DER of each `ESSCertIDv2.issuerSerial` that another producer sent, with the index of its entry in
    /// SCv2's `certs`. Reported, not checked, and authenticated only when `status` is `Ok`.
    pub scv2_issuer_serials: Vec<(usize, Vec<u8>)>,
}

/// What one call of [`PkixEvidence::verify`] found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerificationReport {
    /// The verification time, in seconds since the Unix epoch.
    pub time: u64,
    /// The report on the one `SignerInfo`.
    pub signature: SignatureReport,

    /// The mode the Evidence was decoded with.
    ///
    /// Only available with the `allow_lenient_parsing` feature. Without it every report is Strict.
    #[cfg(feature = "allow_lenient_parsing")]
    pub strictness: Strictness,

    /// What decoding accepted although it was not recognized; see `PkixEvidence::unrecognized`. It does not stop
    /// verification: whether to accept Evidence that has such items is the caller's policy.
    ///
    /// Only available with the `allow_lenient_parsing` feature.
    #[cfg(feature = "allow_lenient_parsing")]
    pub ignored: Vec<UnrecognizedItem>,
}

/// A failed [`PkixEvidence::verify`]: the Evidence, in the state it was in, and the failed attempt's report.
#[derive(Debug, Clone)]
pub struct VerificationFailed<'reg, S: VerificationState> {
    pub evidence: PkixEvidence<'reg, S>,
    pub report: VerificationReport,
}

/// What the checks on the signer concluded.
struct Outcome {
    status: SignatureStatus,
    status_msg: Option<String>,
    signer: Option<String>,
    trust_anchor: Option<String>,
}

impl Outcome {
    fn failed(status: SignatureStatus, status_msg: impl Into<String>) -> Self {
        Self { status, status_msg: Some(status_msg.into()), signer: None, trust_anchor: None }
    }

    fn malformed(status_msg: impl Into<String>) -> Self {
        Self::failed(SignatureStatus::Malformed, status_msg)
    }

    /// For a public key that could not be used: unsupported when its algorithm is one this library does not
    /// handle, malformed otherwise. `what` names the key, for the message.
    fn unusable_key(what: &str, error: &CryptoError) -> Self {
        if error.is_unsupported() {
            Self::failed(SignatureStatus::Unsupported, format!("{what} uses an unsupported algorithm: {error}"))
        } else {
            Self::malformed(format!("{what} is unusable: {error}"))
        }
    }
}

impl<'reg, S: VerificationState> PkixEvidence<'reg, S> {
    /// Verifies the signature of the Attestation Key (AK) and establishes trust in the AK, as of `time`, in
    /// seconds since the Unix epoch.
    ///
    /// It consumes the Evidence. On success the result gives access to the claims, and holds this verification's
    /// [`report`](PkixEvidence::report). On failure [`VerificationFailed`] gives the Evidence back, in the state it
    /// was in, with the report of this attempt. Verified Evidence can be verified again, for example against other
    /// trust anchors.
    ///
    /// 1. The signed `message-digest` must be the digest of `eContent`, by the `SignerInfo`'s `digestAlgorithm`.
    /// 2. The AK is found from the `sid`: in the included certificates, or, for a `subjectKeyIdentifier` that
    ///    matches the Subject Key Identifier of none of them, with `resolver`. Up to 8 included certificates may
    ///    match; `signing-certificate-v2` selects one, and otherwise the first, in `certificates` order, that passes
    ///    steps 4 and 5 is the signer's.
    /// 3. `signing-certificate-v2`, if present, must identify the signer's certificate.
    /// 4. The signature over the signed attributes must verify.
    /// 5. A key or certificate from `resolver` is trusted as it is. An included certificate must be acceptable as
    ///    an AK certificate and chain to one of `trust`'s trust anchors, through the included certificates.
    ///
    /// Only `trust.trust_anchors` is used: `trust.ak_keys` and `trust.ak_certificates` are not. To trust an AK
    /// key, give it to the resolver, for example a
    /// [`PinnedKeyResolver`](crate::crypto::key_resolver::PinnedKeyResolver).
    ///
    /// SHA-256, SHA-384 and SHA-512 are accepted as the `digestAlgorithm` and the `ESSCertIDv2.hashAlgorithm`, and
    /// as the hash of an RSA-PSS signature, whatever the key size.
    pub fn verify(
        self,
        trust: &TrustedKeysAndCerts<'_>,
        resolver: Option<&KeyIdResolver>,
        time: u64,
    ) -> Result<PkixEvidence<'reg, Verified>, VerificationFailed<'reg, S>> {
        let report = VerificationReport {
            time,
            signature: self.signature_report(trust, resolver, time),
            #[cfg(feature = "allow_lenient_parsing")]
            strictness: self.strictness,
            #[cfg(feature = "allow_lenient_parsing")]
            ignored: self.unrecognized.clone(),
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
            payload: self.payload,
            payload_der: self.payload_der,
            certificates: self.certificates,
            pending: self.pending,
            known_element_types: self.known_element_types,
            known_claim_types: self.known_claim_types,
            #[cfg(feature = "allow_lenient_parsing")]
            strictness: self.strictness,
            unrecognized: self.unrecognized,
            state,
        }
    }

    fn signature_report(
        &self,
        trust: &TrustedKeysAndCerts<'_>,
        resolver: Option<&KeyIdResolver>,
        time: u64,
    ) -> SignatureReport {
        let mut report = SignatureReport {
            signer: None,
            trust_anchor: None,
            algorithm: None,
            status: SignatureStatus::Pending,
            status_msg: Some("The signer's signature is not attached yet".to_string()),
            scv2_policies: None,
            scv2_issuer_serials: Vec::new(),
        };
        let Some(signer_info) = self.signer_info() else {
            return report;
        };
        report.algorithm = Some(algorithm_name(signer_info));

        let outcome = signing_certificate_v2(signer_info).and_then(|signing_certificate| {
            if let Some(signing_certificate) = &signing_certificate {
                report.scv2_policies =
                    signing_certificate.policies.as_ref().map(|policies| policies.as_bytes().to_vec());
                report.scv2_issuer_serials = signing_certificate
                    .certs
                    .iter()
                    .enumerate()
                    .filter_map(|(index, id)| Some((index, id.issuer_serial.as_ref()?.as_bytes().to_vec())))
                    .collect();
            }
            self.check_signer(signer_info, signing_certificate.as_ref(), trust, resolver, time)
        });
        let outcome = outcome.unwrap_or_else(|failure| failure);
        report.status = outcome.status;
        report.status_msg = outcome.status_msg;
        report.signer = outcome.signer;
        report.trust_anchor = outcome.trust_anchor;
        report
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

        // Every certificate is compared, rather than stopping at the first match.
        let matching: Vec<&CryptoCertificate> = self
            .certificates
            .iter()
            .filter(|certificate| match &signer_info.sid {
                asn1::SignerIdentifier::IssuerAndSerialNumber(sid) => {
                    profile::has_issuer_and_serial_number(certificate, sid).unwrap_or(false)
                }
                // A certificate with no readable Subject Key Identifier matches no `sid`.
                asn1::SignerIdentifier::SubjectKeyIdentifier(key_id) => certificate
                    .subject_key_identifier()
                    .ok()
                    .flatten()
                    .is_some_and(|identifier| ct::ct_eq_bytes(identifier.0.as_bytes(), key_id)),
            })
            .collect();

        if matching.is_empty() {
            return match &signer_info.sid {
                asn1::SignerIdentifier::SubjectKeyIdentifier(key_id) => {
                    check_resolved_signer(signer_info, signing_certificate, key_id, resolver)
                }
                asn1::SignerIdentifier::IssuerAndSerialNumber(_) => {
                    Err(Outcome::malformed("The certificate that the sid names is not included"))
                }
            };
        }
        if matching.len() > MAX_SKID_CANDIDATES {
            return Err(Outcome::malformed(format!(
                "More than {MAX_SKID_CANDIDATES} included certificates match the sid"
            )));
        }
        let candidates = match signing_certificate {
            Some(signing_certificate) => vec![identified_certificate(signing_certificate, &matching)?],
            None => matching,
        };

        if let [certificate] = candidates[..] {
            return self.check_certified_signer(signer_info, certificate, trust, time);
        }
        for certificate in &candidates {
            if let Ok(outcome) = self.check_certified_signer(signer_info, certificate, trust, time) {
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
        profile::single_attribute(&attributes, &oids::ID_CONTENT_TYPE)
            .map_err(|error| Outcome::malformed(format!("content-type attribute: {error}")))?;
        let message_digest = profile::single_attribute(&attributes, &oids::ID_MESSAGE_DIGEST)
            .map_err(|error| Outcome::malformed(format!("message-digest attribute: {error}")))?;
        let message_digest = decode_der_exact::<OctetString>(message_digest.as_bytes())
            .map_err(|_| Outcome::malformed("The message-digest attribute is not an OCTET STRING"))?;

        let algorithm = supported_digest(&signer_info.digest_algorithm.algorithm.to_string())?;
        if !ct::ct_eq_bytes(&digest(algorithm, self.payload_der()), &message_digest) {
            return Err(Outcome::failed(
                SignatureStatus::InvalidSignature,
                "The message-digest attribute does not match the content",
            ));
        }
        Ok(())
    }

    /// Steps 4 and 5 for a signer certified by an included certificate.
    fn check_certified_signer(
        &self,
        signer_info: &asn1::SignerInfo,
        certificate: &CryptoCertificate,
        trust: &TrustedKeysAndCerts<'_>,
        time: u64,
    ) -> Result<Outcome, Outcome> {
        check_signature(signer_info, &certificate_key(certificate, "The AK certificate's public key")?)?;

        let signer = Some(certificate.subject_name().to_string());
        if let Err(message) = validate_ak_certificate(certificate) {
            return Err(Outcome {
                signer,
                ..Outcome::malformed(format!("The AK certificate is unacceptable: {message}"))
            });
        }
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
    /// The report of the verification: which AK signed, how it was trusted and at what time. "Verified" holds for
    /// that trust at that time.
    pub fn report(&self) -> &VerificationReport {
        &self.state.report
    }

    /// Gives the verification up, for example to countersign after verifying.
    pub fn into_unverified(self) -> PkixEvidence<'reg, Unverified> {
        self.with_state(Unverified)
    }
}

/// A signer whose `sid` matches no included certificate: its key comes from `resolver`, and is trusted for that.
fn check_resolved_signer(
    signer_info: &asn1::SignerInfo,
    signing_certificate: Option<&asn1::SigningCertificateV2>,
    key_id: &[u8],
    resolver: Option<&KeyIdResolver>,
) -> Result<Outcome, Outcome> {
    let Some(resolver) = resolver else {
        return Err(Outcome::malformed("Signer is identified only by key ID, but no key ID resolver was provided"));
    };
    let (key, certificate) = match resolver(key_id) {
        None => {
            return Err(Outcome::failed(
                SignatureStatus::ValidButUntrusted,
                "No trusted key is known for the signer's key ID",
            ));
        }
        Some(ResolvedKey::Uncertified(spki_der)) => {
            let key = PublicKey::from_spki_der(&spki_der)
                .map_err(|error| Outcome::unusable_key("The public key from the key ID resolver", &error))?;
            (key, None)
        }
        Some(ResolvedKey::Certified(certificate)) => {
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
        status_msg: Some("Valid against AK resolved from key ID".to_string()),
        signer: certificate.map(|certificate| certificate.subject_name().to_string()),
        trust_anchor: None,
    })
}

/// The `signing-certificate-v2` attribute, if present.
fn signing_certificate_v2(signer_info: &asn1::SignerInfo) -> Result<Option<asn1::SigningCertificateV2>, Outcome> {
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

/// The one of `certificates` that the first `ESSCertIDv2` identifies. RFC 5035 section 3: "The first certificate
/// identified in the sequence of certificate identifiers MUST be the certificate used to verify the signature".
fn identified_certificate<'c>(
    signing_certificate: &asn1::SigningCertificateV2,
    certificates: &[&'c CryptoCertificate],
) -> Result<&'c CryptoCertificate, Outcome> {
    let Some(first) = signing_certificate.certs.first() else {
        return Err(Outcome::malformed("signing-certificate-v2 identifies no certificate"));
    };
    let algorithm = supported_digest(&first.hash_algorithm.algorithm.to_string())?;
    // Every certificate is compared, rather than stopping at the first match.
    let mut identified = None;
    for certificate in certificates {
        if ct::ct_eq_bytes(&digest(algorithm, certificate.der()), &first.cert_hash) {
            identified.get_or_insert(*certificate);
        }
    }
    identified.ok_or_else(|| Outcome::malformed("signing-certificate-v2 does not match the signer's certificate"))
}

/// The digest algorithm with this OID. The parameters are not consulted: the OID alone identifies it.
fn supported_digest(oid: &str) -> Result<DigestAlgorithm, Outcome> {
    DigestAlgorithm::from_oid(oid).ok_or_else(|| {
        Outcome::failed(SignatureStatus::Unsupported, format!("Digest algorithm {oid} is not supported"))
    })
}

fn certificate_key(certificate: &CryptoCertificate, what: &str) -> Result<PublicKey, Outcome> {
    certificate
        .subject_public_key_info_der()
        .and_then(|spki_der| PublicKey::from_spki_der(&spki_der))
        .map_err(|error| Outcome::unusable_key(what, &error))
}

/// Verifies the signature over the signed attributes, as an external signer signed them.
fn check_signature(signer_info: &asn1::SignerInfo, key: &PublicKey) -> Result<(), Outcome> {
    let message = signed_attrs::signed_attrs_tbs(signer_info)
        .map_err(|error| Outcome::malformed(format!("The signed attributes cannot be encoded: {error}")))?;
    let algorithm = codecs::der::encode(&signer_info.signature_algorithm)
        .map_err(|error| Outcome::malformed(format!("The signature algorithm cannot be encoded: {error}")))?;
    // A signature that cannot be checked is not the same as one that is wrong.
    key.verify(&algorithm, &message, &signer_info.signature).map_err(|error| {
        if error.is_unsupported() {
            Outcome::failed(
                SignatureStatus::Unsupported,
                format!("Signature algorithm {} is not supported", algorithm_name(signer_info)),
            )
        } else {
            Outcome::failed(SignatureStatus::InvalidSignature, "Signature failed to validate")
        }
    })
}

fn algorithm_name(signer_info: &asn1::SignerInfo) -> String {
    let oid = signer_info.signature_algorithm.algorithm.to_string();
    match signature_algorithm_name(&oid) {
        Some(name) => format!("{name} ({oid})"),
        None => format!("Unknown ({oid})"),
    }
}

#[cfg(test)]
#[path = "tests/verify_tests.rs"]
mod verify_tests;
