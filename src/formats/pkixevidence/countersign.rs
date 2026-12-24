//! Countersignatures (RFC 5652 section 11.4) on the Attester's `SignerInfo`:
//! [`PkixEvidence::countersign`] makes them, and [`PkixEvidence::verify`] lists and checks them.
//!
//! The key of a countersigner, such as a third-party Endorser, is an EK (Endorser Key). EK trust,
//! [`EkTrust`], is kept apart from AK trust, and the two never stand in for each other.
//!
//! The draft says that it defines no processing rules for countersignatures. LibAttest applies RFC
//! 5652 section 11.4 and, for `signing-certificate-v2`, the rules it applies to the AK.
//! Countersignatures of countersignatures are not processed. See `draft-ambiguities.md`, questions
//! 4, 10, 18 and 19.

use crate::crypto::ct_eq_bytes;
use rasn::prelude::{Any, Integer, OctetString, SetOf};
use serde::ser::{SerializeStruct, Serializer};
use serde::Serialize;

use crate::codecs;
use crate::codecs::der::{check_tlv, decode_algorithm_identifier, decode_der_exact};
use crate::crypto::ak::Ak;
use crate::crypto::key_resolver::PinnedKeyResolver;
use crate::crypto::path::{validate_path, PathValidationOptions};
use crate::crypto::x509::{contains_certificate, Certificate as CryptoCertificate, SubjectPublicKey};
use crate::crypto::{digest, PublicKey, Signer};
use crate::formats::pkixevidence::verify::{
    algorithm_name, certificate_key, check_signature_digest, check_signature_over, identified_certificate, matching_certificates,
    signing_certificate_v2, supported_digest, Outcome, MAX_SKID_CANDIDATES,
};
use crate::formats::pkixevidence::{asn1, oids, cms_profile, signed_attrs, PkixEvidence, Unverified, VerificationState};
use crate::formats::pkixevidence::errors::{EvidenceValidationError as Invalid, PkixEvidenceError};
use crate::verifier::verification_report::SignatureStatus;
#[cfg(feature = "allow_lenient_parsing")]
use crate::formats::ParsingMode;

/// The label to use in a report for an explicitly-pinned EK key in [`CountersignatureReport::ek_identity`].
const PINNED_EK_LABEL: &str = "explicitly-trusted EK key";

/// The EK keys and certificates LibAttest verifies countersignatures against. Separate from the AK
/// trust store, so that an EK is never accepted as an AK, or the reverse.
///
/// With all three empty, countersignatures are listed and not verified, as without an `EkTrust`.
#[derive(Clone, Copy)]
pub struct EkTrust<'ek> {
    /// Pinned raw EK public keys, trusted as given. A countersigner certificate for one of them
    /// needs no path, but must still have the `digitalSignature` key usage. The report returns it
    /// as [`CountersignatureReport::ek_certificate`].
    pub ek_keys: &'ek [SubjectPublicKey],
    /// EK certificates not carried in the Evidence, and intermediates for path building.
    pub ek_certificates: &'ek [CryptoCertificate],
    /// Trust anchors for EK certificates, separate from the AK ones.
    pub trust_anchors: &'ek [CryptoCertificate],
}

/// One countersignature, as found and (with an [`EkTrust`]) verified. Everything a caller needs to
/// apply its own countersignature policy.
///
/// Nothing here affects whether the Evidence passes. Unless `status` is `Ok`, treat every field as
/// unverified input: a countersignature is an unsigned attribute, which anyone can add to the
/// Evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CountersignatureReport {
    /// `NotVerified` (no EK trust was given), `Ok`, `InvalidSignature` (a bad signature or a wrong
    /// `message-digest`), `Malformed`, `Unsupported` or `ValidButUntrusted`.
    pub status: SignatureStatus,
    pub status_msg: Option<String>,
    /// The EK's identity for display and for the caller's policy: the EK certificate's subject DN,
    /// or a label for a pinned key, whether or not there is a certificate for it. `None` if the EK
    /// wasn't resolved. With `NotVerified`, it is what the Evidence's own EK certificate says,
    /// when that certificate's key verifies the signature: no one has vouched for it.
    pub ek_identity: Option<String>,
    /// The EK certificate the countersignature was checked with, as DER. `None` if the EK wasn't
    /// resolved, or is a pinned key with no certificate at hand. With `NotVerified`, the
    /// certificate included in the Evidence, if its key verifies the signature. The caller applies any further
    /// certificate policy to it.
    ///
    /// For a pinned key no path is checked, only that the certificate is for that key and asserts
    /// `digitalSignature`: nobody has vouched for its names, validity period or extensions.
    #[serde(serialize_with = "serialize_optional_bytes")]
    pub ek_certificate: Option<Vec<u8>>,
    /// The EK's SubjectPublicKeyInfo, as DER, when the EK was resolved.
    #[serde(serialize_with = "serialize_optional_bytes")]
    pub ek_spki: Option<Vec<u8>>,
    /// The trust anchor the EK certificate validated to, for display. `None` for a pinned key.
    pub trust_anchor: Option<String>,
    /// What only PKIX Evidence (CMS) reports about a countersignature. `None` when `status` is
    /// `NotVerified`: a countersignature that was not trusted is reported only as present, and as
    /// signed by the EK certificate in the Evidence if there is one, since nothing in it is to be
    /// believed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format_specific_details: Option<PkixCountersignatureDetails>,
}

/// What only PKIX Evidence reports about a countersignature, as the `format_specific_details` of
/// its [`CountersignatureReport`]: what is CMS's own, namely its `SignerInfo` fields and
/// attributes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PkixCountersignatureDetails {
    /// The countersignature's `sid`, serialized as the base64 of its DER. `None` if the value
    /// doesn't decode.
    #[serde(serialize_with = "serialize_sid")]
    pub sid: Option<asn1::SignerIdentifier>,
    /// The OID of the countersignature's digest algorithm, for display.
    pub digest_algorithm: Option<String>,
    /// The countersignature's signature algorithm, for display.
    pub algorithm: Option<String>,
    /// The signed attributes, raw: everything except `message-digest`, which LibAttest checks
    /// itself. That includes `signing-certificate-v2`, whose `policies` and `issuerSerial` are
    /// reported and not checked. Authenticated by the EK only when `status` is `Ok`; otherwise
    /// listed for information.
    pub attrs: Vec<asn1::Attribute>,
    /// The countersignature's unsigned attributes, a countersignature of this countersignature
    /// among them. None is processed, and **none is ever authenticated**, whatever `status` is.
    pub unsigned_attrs: Vec<asn1::Attribute>,
}

/// As `{"oid": "…", "values": ["…"]}`, each value being the base64 of its DER, like the binary
/// values in the rest of the JSON display. A list of attributes is a list of such objects, so each
/// OID stays with its own values.
impl Serialize for asn1::Attribute {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let values: Vec<String> =
            self.attr_values.to_vec().into_iter().map(|value| codecs::base64::encode(value.as_bytes())).collect();
        let mut attribute = serializer.serialize_struct("Attribute", 2)?;
        attribute.serialize_field("oid", &oids::describe_oid(&self.attr_type))?;
        attribute.serialize_field("values", &values)?;
        attribute.end()
    }
}

/// As the base64 of the bytes, like the binary values in the rest of the JSON display.
pub(super) fn serialize_optional_bytes<S: Serializer>(bytes: &Option<Vec<u8>>, serializer: S) -> Result<S::Ok, S::Error> {
    bytes.as_deref().map(codecs::base64::encode).serialize(serializer)
}

/// As a list of `[index, base64]` pairs.
pub(super) fn serialize_indexed_bytes<S: Serializer>(
    entries: &[(usize, Vec<u8>)],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let entries: Vec<(usize, String)> = entries.iter().map(|(index, bytes)| (*index, codecs::base64::encode(bytes))).collect();
    entries.serialize(serializer)
}

/// As the base64 of the `sid`'s DER, like the binary values in the rest of the JSON display.
fn serialize_sid<S: Serializer>(sid: &Option<asn1::SignerIdentifier>, serializer: S) -> Result<S::Ok, S::Error> {
    sid.as_ref()
        .map(|sid| codecs::der::encode(sid).map(|der| codecs::base64::encode(&der)))
        .transpose()
        .map_err(serde::ser::Error::custom)?
        .serialize(serializer)
}

impl<'reg> PkixEvidence<'reg, Unverified> {
    /// Countersigns the Attester's signature with the EK `key` (RFC 5652 section 11.4).
    /// In the Remote ATtestation procedureS (RATS) model, this is an Endorsement.
    /// The countersignature is added to the `SignerInfo`'s `unsignedAttrs`, and
    /// `cert` and `chain` to `SignedData.certificates`, each once.
    ///
    /// Nothing is verified or appraised: not the AK's signature, and not the certificates, nothing
    /// about the Claims are checked. An Endorser that only endorses under certain conditions
    /// must perform its own verifications and appraisals before countersigning.
    ///
    /// - With `cert`, the `sid` is its `issuerAndSerialNumber`, or with `key_id` a
    ///   `subjectKeyIdentifier`, and `key_id` must then be the certificate's Subject Key
    ///   Identifier.
    /// - Without `cert`, the `sid` is a `subjectKeyIdentifier`: `key_id`, or if `None` the one
    ///   derived from the key by RFC 5280 method (1).
    ///
    /// There are always signed attributes: `message-digest`, `signing-certificate-v2` if there is a
    /// `cert`, and `extra_signed_attrs`, such as the attribute that the draft says SHOULD name the
    /// type of the countersignature.
    ///
    /// # Errors
    /// - [`PkixEvidenceError::Incomplete`] while the Attester's signer is pending;
    /// - [`Invalid::EmptyKeyId`], or [`Invalid::SignerKeyIdMismatch`] for a `key_id` that is not
    ///   the certificate's;
    /// - [`Invalid::SignedAttributeCount`] for an extra `content-type`, `message-digest`,
    ///   `signing-certificate-v2` or `countersignature` attribute;
    /// - [`Invalid::InvalidEncoding`] for an extra attribute value that is not one DER value;
    /// - [`PkixEvidenceError::Signer`] if `cert` doesn't match `key`, the key's type is not
    ///   supported, or signing fails.
    ///
    /// On any error, `self` is unchanged.
    pub fn countersign(
        &mut self,
        key: &dyn Signer,
        cert: Option<&CryptoCertificate>,
        key_id: Option<&[u8]>,
        chain: Option<&[&CryptoCertificate]>,
        extra_signed_attrs: &[asn1::Attribute],
    ) -> Result<(), PkixEvidenceError> {
        let Some(countersigned) = self.signer_info() else {
            return Err(PkixEvidenceError::Incomplete(
                "There is no signature to countersign yet; see add_external_signature.".to_string(),
            ));
        };
        if matches!(key_id, Some([])) {
            return Err(Invalid::EmptyKeyId.into());
        }
        check_extra_signed_attributes(extra_signed_attrs)?;

        let chain = chain.unwrap_or_default();
        for certificate in chain {
            certificate.to_rasn_certificate()?;
        }
        let ek = match cert {
            Some(certificate) => {
                certificate.to_rasn_certificate()?;
                certificate.check_matches_signer(key)?;
                // A key ID for a certified signer must be its certificate's Subject Key Identifier.
                if let Some(key_id) = key_id {
                    if !certificate.has_subject_key_identifier(key_id) {
                        return Err(Invalid::SignerKeyIdMismatch.into());
                    }
                }
                Ak::Certificate { certificate: certificate.clone(), chain: Vec::new() }
            }
            None => Ak::Spki(key.subject_public_key_info_der()?),
        };

        let digest_algorithm = signed_attrs::signer_digest(&ek)?;
        let algorithm_identifier =
            decode_der_exact::<rasn_pkix::AlgorithmIdentifier>(&digest_algorithm.algorithm_identifier_der())
                .map_err(|_| Invalid::InvalidEncoding)?;
        let sid = signed_attrs::signer_identifier(&ek, key_id)?;
        let version = match sid {
            asn1::SignerIdentifier::IssuerAndSerialNumber(_) => 1,
            asn1::SignerIdentifier::SubjectKeyIdentifier(_) => 3,
        };
        let signed_attrs = signed_attrs::build_countersignature(
            digest_algorithm,
            &countersigned.signature,
            cert,
            extra_signed_attrs,
        )?;
        let mut countersignature = asn1::SignerInfo {
            version: Integer::from(version),
            sid,
            digest_algorithm: algorithm_identifier.clone(),
            signed_attrs: Some(signed_attrs),
            // Placeholders until the message, which is the signed attributes alone, is signed.
            signature_algorithm: algorithm_identifier,
            signature: OctetString::from(Vec::new()),
            unsigned_attrs: None,
        };
        let message = signed_attrs::signed_attrs_tbs(&countersignature)?;
        countersignature.signature_algorithm =
            decode_algorithm_identifier(&key.algorithm_identifier_der()).ok_or_else(|| {
                PkixEvidenceError::Signer("The signer's signature AlgorithmIdentifier is not DER.".to_string())
            })?;
        let signature = key.sign(&message)?;
        if signature.is_empty() {
            return Err(PkixEvidenceError::Signer("The signer returned an empty signature.".to_string()));
        }
        countersignature.signature = OctetString::from(signature);

        let mut signer_info = countersigned.clone();
        let mut unsigned: Vec<asn1::Attribute> =
            signer_info.unsigned_attrs.iter().flat_map(|attributes| attributes.to_vec()).cloned().collect();
        unsigned.push(asn1::Attribute {
            attr_type: oids::ID_COUNTERSIGNATURE.clone(),
            attr_values: SetOf::from_vec(vec![
                codecs::der::encode_any(&countersignature).map_err(|_| Invalid::InvalidEncoding)?,
            ]),
        });
        signer_info.unsigned_attrs = Some(SetOf::from_vec(unsigned));

        let mut certificates: Vec<&CryptoCertificate> = self.certificates.iter().collect();
        for certificate in cert.into_iter().chain(chain.iter().copied()) {
            if !contains_certificate(certificates.iter().copied(), certificate) {
                certificates.push(certificate);
            }
        }
        let mut signed_data = self.signed_data.clone();
        signed_data.certificates = (!certificates.is_empty()).then(|| {
            SetOf::from_vec(certificates.iter().map(|certificate| Any::new(certificate.der().to_vec())).collect())
        });
        signed_data.signer_infos = SetOf::from_vec(vec![signer_info]);

        // Debug builds read the result back as a decoder does, before `self` changes. The checks
        // that came before it have done the work, so this only catches a mistake in them.
        #[cfg(debug_assertions)]
        {
            let content = codecs::der::encode_any(&signed_data).map_err(|_| Invalid::InvalidEncoding)?;
            let content_info = asn1::ContentInfo { content_type: oids::ID_SIGNED_DATA.clone(), content };
            let der = codecs::der::encode(&content_info).map_err(|_| Invalid::InvalidEncoding)?;
            PkixEvidence::decode_checked(&der, self.known_element_types, self.known_claim_types)?;
        }
        // The sets are in the order they were added. `to_der()` writes them in DER order, and the order
        // has no meaning.
        self.certificates = certificates.into_iter().cloned().collect();
        self.signed_data = signed_data;
        Ok(())
    }
}

/// The attributes that `countersign()` sets itself, or that a countersignature's signed attributes
/// must not have: `content-type` and `countersignature` (RFC 5652 sections 11.1 and 11.4).
fn check_extra_signed_attributes(attributes: &[asn1::Attribute]) -> Result<(), PkixEvidenceError> {
    for attribute in attributes {
        let reserved = [
            &*oids::ID_CONTENT_TYPE,
            &*oids::ID_MESSAGE_DIGEST,
            &*oids::ID_AA_SIGNING_CERTIFICATE_V2,
            &*oids::ID_COUNTERSIGNATURE,
        ];
        if reserved.contains(&&attribute.attr_type) {
            return Err(Invalid::SignedAttributeCount.into());
        }
        for value in attribute.attr_values.to_vec() {
            check_tlv(value.as_bytes()).map_err(|_| Invalid::InvalidEncoding)?;
        }
    }
    Ok(())
}

/// What checking one countersignature found: the verdict, and the EK if it was resolved.
struct Endorsement {
    /// `signer` is the EK's identity.
    outcome: Outcome,
    certificate: Option<Vec<u8>>,
    spki_der: Option<Vec<u8>>,
}

impl From<Outcome> for Endorsement {
    /// An outcome for which no EK was resolved.
    fn from(outcome: Outcome) -> Self {
        Self { outcome, certificate: None, spki_der: None }
    }
}

impl<'reg, S: VerificationState> PkixEvidence<'reg, S> {
    /// The report on each countersignature of the `SignerInfo`, in order of appearance; none while
    /// the signer is pending.
    pub(super) fn countersignature_reports(
        &self,
        ek_trust: Option<&EkTrust<'_>>,
        time: u64,
    ) -> Vec<CountersignatureReport> {
        let Some(signer_info) = self.signer_info() else {
            return Vec::new();
        };
        let ek_trust = ek_trust.filter(|trust| {
            !(trust.ek_keys.is_empty() && trust.ek_certificates.is_empty() && trust.trust_anchors.is_empty())
        });
        signer_info
            .unsigned_attrs
            .iter()
            .flat_map(|attributes| attributes.to_vec())
            .filter(|attribute| attribute.attr_type == *oids::ID_COUNTERSIGNATURE)
            .flat_map(|attribute| attribute.attr_values.to_vec())
            .map(|value| self.countersignature_report(signer_info, value, ek_trust, time))
            .collect()
    }

    /// The report on the countersignature `value` of `countersigned`. Without `ek_trust` it is
    /// listed, `NotVerified`, with no details; if the Evidence includes the EK's certificate, the
    /// certificate and its key are reported when they verify the signature, which does not make
    /// either trusted.
    fn countersignature_report(
        &self,
        countersigned: &asn1::SignerInfo,
        value: &Any,
        ek_trust: Option<&EkTrust<'_>>,
        time: u64,
    ) -> CountersignatureReport {
        let mut report = CountersignatureReport {
            status: SignatureStatus::NotVerified,
            status_msg: Some("No EK trust was given, so the countersignature was not verified".to_string()),
            ek_identity: None,
            ek_certificate: None,
            ek_spki: None,
            trust_anchor: None,
            format_specific_details: None,
        };
        let Some(ek_trust) = ek_trust else {
            self.report_included_ek(countersigned, value, &mut report);
            return report;
        };
        let mut details = PkixCountersignatureDetails {
            sid: None,
            digest_algorithm: None,
            algorithm: None,
            attrs: Vec::new(),
            unsigned_attrs: Vec::new(),
        };
        let Ok(countersignature) = cms_profile::decode_canonical::<asn1::SignerInfo>(value.as_bytes()) else {
            report.status = SignatureStatus::Malformed;
            report.status_msg = Some("The countersignature cannot be decoded as a DER SignerInfo".to_string());
            report.format_specific_details = Some(details);
            return report;
        };
        details.sid = Some(countersignature.sid.clone());
        details.digest_algorithm = Some(oids::describe_oid(&countersignature.digest_algorithm.algorithm));
        details.algorithm = Some(algorithm_name(&countersignature));
        details.attrs = countersignature
            .signed_attrs
            .iter()
            .flat_map(|attributes| attributes.to_vec())
            .filter(|attribute| attribute.attr_type != *oids::ID_MESSAGE_DIGEST)
            .cloned()
            .collect();
        details.unsigned_attrs =
            countersignature.unsigned_attrs.iter().flat_map(|attributes| attributes.to_vec()).cloned().collect();
        report.format_specific_details = Some(details);

        let endorsement = self
            .check_countersignature(countersigned, &countersignature, ek_trust, time)
            .unwrap_or_else(Endorsement::from);
        report.status = endorsement.outcome.status;
        report.status_msg = endorsement.outcome.status_msg;
        report.ek_identity = endorsement.outcome.signer;
        report.trust_anchor = endorsement.outcome.trust_anchor;
        report.ek_certificate = endorsement.certificate;
        report.ek_spki = endorsement.spki_der;
        report
    }

    /// Without EK trust: if the Evidence includes the certificate that the countersignature names,
    /// checks the signature with it, and on success puts the certificate, its key and its subject
    /// in `report`, as what the certificate says, not as what anyone has vouched for.
    /// The status stays `NotVerified`, since nothing says that the EK is who it claims to be, and
    /// the message says what was found. Anything that cannot be checked leaves `report` as it was.
    fn report_included_ek(&self, countersigned: &asn1::SignerInfo, value: &Any, report: &mut CountersignatureReport) {
        let Ok(countersignature) = cms_profile::decode_canonical::<asn1::SignerInfo>(value.as_bytes()) else {
            return;
        };
        let Ok((message, signing_certificate)) = self.countersignature_message(countersigned, &countersignature)
        else {
            return;
        };
        let mut candidates = matching_certificates(&self.certificates, &countersignature.sid);
        // An `issuerAndSerialNumber` identifies one certificate.
        if let asn1::SignerIdentifier::IssuerAndSerialNumber(_) = countersignature.sid {
            candidates.truncate(1);
        }
        if candidates.is_empty() || candidates.len() > MAX_SKID_CANDIDATES {
            return;
        }
        if let Some(signing_certificate) = &signing_certificate {
            match identified_certificate(signing_certificate, &candidates) {
                Ok(certificate) => candidates = vec![certificate],
                Err(_) => return,
            }
        }
        let verified = candidates.into_iter().find_map(|certificate| {
            let key = certificate_key(certificate, "The EK certificate's public key").ok()?;
            check_signature_over(&countersignature, &key, &message).ok()?;
            Some((certificate, key))
        });
        const NOT_VERIFIED: &str = "No EK trust was given, so the countersignature was not verified";
        match verified {
            Some((certificate, key)) => {
                report.ek_identity = Some(certificate.subject_name().to_string());
                report.ek_certificate = Some(certificate.der().to_vec());
                report.ek_spki = Some(key.spki_der().to_vec());
                report.status_msg = Some(format!(
                    "{NOT_VERIFIED}. Its signature is valid under the EK certificate in the Evidence, which is not trusted"
                ));
            }
            None => {
                report.status_msg = Some(format!(
                    "{NOT_VERIFIED}. Its signature is not valid under the EK certificate in the Evidence"
                ));
            }
        }
    }

    /// The bytes that `countersignature` signs, and its `signing-certificate-v2` if it has one.
    fn countersignature_message(
        &self,
        countersigned: &asn1::SignerInfo,
        countersignature: &asn1::SignerInfo,
    ) -> Result<(Vec<u8>, Option<asn1::SigningCertificateV2>), Outcome> {
        Ok(match &countersignature.signed_attrs {
            Some(_) => {
                check_countersignature_attributes(countersigned, countersignature)?;
                let message = signed_attrs::signed_attrs_tbs(countersignature).map_err(|error| {
                    Outcome::malformed(format!("The signed attributes cannot be encoded: {error}"))
                })?;
                (message, signing_certificate_v2(countersignature)?)
            }
            // RFC 5652 section 11.4: the signature is then over the countersigned signature itself.
            None if self.accepts_direct_countersignature() => (countersigned.signature.to_vec(), None),
            None => {
                return Err(Outcome::malformed(
                    "The countersignature has no signed attributes, which only Lenient decoding accepts",
                ));
            }
        })
    }

    /// Verifies `countersignature` over `countersigned`'s signature, finds its EK and establishes
    /// trust in it. The AK trust store is never consulted.
    fn check_countersignature(
        &self,
        countersigned: &asn1::SignerInfo,
        countersignature: &asn1::SignerInfo,
        ek_trust: &EkTrust<'_>,
        time: u64,
    ) -> Result<Endorsement, Outcome> {
        let (message, signing_certificate) = self.countersignature_message(countersigned, countersignature)?;
        let mut candidates = matching_certificates(&self.certificates, &countersignature.sid);
        for provided in matching_certificates(ek_trust.ek_certificates, &countersignature.sid) {
            // A certificate that is both included and provided is one candidate.
            if !contains_certificate(candidates.iter().copied(), provided) {
                candidates.push(provided);
            }
        }
        if candidates.is_empty() {
            return check_pinned_ek(countersignature, &message, signing_certificate.as_ref(), ek_trust);
        }
        // An `issuerAndSerialNumber` identifies one certificate.
        if let asn1::SignerIdentifier::IssuerAndSerialNumber(_) = countersignature.sid {
            candidates.truncate(1);
        }
        if candidates.len() > MAX_SKID_CANDIDATES {
            return Err(Outcome::malformed(format!("More than {MAX_SKID_CANDIDATES} certificates match the sid")));
        }
        if let Some(signing_certificate) = &signing_certificate {
            candidates = vec![identified_certificate(signing_certificate, &candidates)?];
        }
        let check = |certificate| {
            self.check_ek_certificate(countersignature, &message, certificate, ek_trust, time)
        };

        if let [certificate] = candidates[..] {
            return Ok(check(certificate));
        }
        for certificate in &candidates {
            let endorsement = check(certificate);
            if endorsement.outcome.status == SignatureStatus::Ok {
                return Ok(endorsement);
            }
        }
        Err(Outcome::malformed(format!(
            "{} certificates were tried, and none verified the signature and path-validated",
            candidates.len()
        )))
    }

    /// The signature and trust checks of one EK certificate.
    fn check_ek_certificate(
        &self,
        countersignature: &asn1::SignerInfo,
        message: &[u8],
        certificate: &CryptoCertificate,
        ek_trust: &EkTrust<'_>,
        time: u64,
    ) -> Endorsement {
        let key = match certificate_key(certificate, "The EK certificate's public key") {
            Ok(key) => key,
            Err(outcome) => return outcome.into(),
        };
        // Every key is compared, rather than stopping at the first match.
        let is_pinned = ek_trust
            .ek_keys
            .iter()
            .fold(false, |found, pinned| found | ct_eq_bytes(&pinned.spki_der, key.spki_der()));
        let identity = Some(certificate.subject_name().to_string());
        let checked = check_signature_over(countersignature, &key, message)
            .and_then(|()| check_ek_key_usage(certificate));
        let outcome = match checked {
            Err(outcome) => Outcome { signer: identity, ..outcome },
            Ok(()) if is_pinned => pinned_ek_outcome(countersignature),
            Ok(()) => {
                // Unlike for an AK, no extended key usage is required.
                let path_options = PathValidationOptions {
                    time,
                    initial_policy_set: Vec::new(),
                    explicit_policy: false,
                    inhibit_policy_mapping: false,
                    inhibit_any_policy: false,
                    required_leaf_eku: None,
                    max_depth: 16,
                };
                let intermediates: Vec<CryptoCertificate> =
                    self.certificates.iter().chain(ek_trust.ek_certificates).cloned().collect();
                match validate_path(certificate, &intermediates, ek_trust.trust_anchors, &path_options) {
                    Ok(path) => Outcome {
                        status: SignatureStatus::Ok,
                        status_msg: direct_note(countersignature).map(str::to_string),
                        signer: identity,
                        trust_anchor: path.certificates.last().map(|anchor| anchor.subject_name().to_string()),
                    },
                    Err(error) => Outcome {
                        signer: identity,
                        ..Outcome::failed(
                            SignatureStatus::ValidButUntrusted,
                            format!("Path validation failed: {error}"),
                        )
                    },
                }
            }
        };
        Endorsement { outcome, certificate: Some(certificate.der().to_vec()), spki_der: Some(key.spki_der().to_vec()) }
    }
}

#[cfg(feature = "allow_lenient_parsing")]
impl<S: VerificationState> PkixEvidence<'_, S> {
    /// Whether a countersignature without `signedAttrs` is accepted: only in Lenient mode.
    fn accepts_direct_countersignature(&self) -> bool {
        self.parsing_mode >= ParsingMode::Lenient
    }
}

#[cfg(not(feature = "allow_lenient_parsing"))]
impl<S: VerificationState> PkixEvidence<'_, S> {
    /// Whether a countersignature without `signedAttrs` is accepted: not by Strict decoding.
    fn accepts_direct_countersignature(&self) -> bool {
        false
    }
}

/// RFC 5652 section 11.4: there is no `content-type`, and `message-digest` is that of the
/// countersigned `SignerInfo`'s signature.
fn check_countersignature_attributes(
    countersigned: &asn1::SignerInfo,
    countersignature: &asn1::SignerInfo,
) -> Result<(), Outcome> {
    let attributes: Vec<&asn1::Attribute> =
        countersignature.signed_attrs.iter().flat_map(|attributes| attributes.to_vec()).collect();
    if attributes.iter().any(|attribute| attribute.attr_type == *oids::ID_CONTENT_TYPE) {
        return Err(Outcome::malformed("A countersignature must not have a content-type attribute"));
    }
    let message_digest = cms_profile::single_attribute(&attributes, &oids::ID_MESSAGE_DIGEST)
        .map_err(|error| Outcome::malformed(format!("message-digest attribute: {error}")))?;
    let message_digest = decode_der_exact::<OctetString>(message_digest.as_bytes())
        .map_err(|_| Outcome::malformed("The message-digest attribute is not an OCTET STRING"))?;
    let algorithm = supported_digest(&countersignature.digest_algorithm.algorithm.to_string())?;
    check_signature_digest(countersignature, algorithm)?;
    if !ct_eq_bytes(&digest(algorithm, &countersigned.signature), &message_digest) {
        return Err(Outcome::failed(
            SignatureStatus::InvalidSignature,
            "The message-digest attribute does not match the countersigned signature",
        ));
    }
    Ok(())
}

/// An EK certificate needs the `digitalSignature` key usage. Path validation doesn't check a leaf's
/// key usage.
fn check_ek_key_usage(certificate: &CryptoCertificate) -> Result<(), Outcome> {
    let unacceptable = |why: &str| Outcome::malformed(format!("The EK certificate is unacceptable: {why}"));
    match certificate.key_usage() {
        Ok(Some(usage)) if usage.digital_signature() => Ok(()),
        Ok(Some(_)) => Err(unacceptable("digitalSignature is not asserted")),
        Ok(None) => Err(unacceptable("Key Usage is absent")),
        Err(error) => Err(unacceptable(&error.to_string())),
    }
}

/// A countersigner with no certificate at hand: it may be any of the pinned EK keys, since a
/// countersignature carries no key of its own. If none verifies, but the `sid` is a key ID derived
/// from one of them (by the methods of [`PinnedKeyResolver`]), that key is the signer's and the
/// signature is bad.
fn check_pinned_ek(
    countersignature: &asn1::SignerInfo,
    message: &[u8],
    signing_certificate: Option<&asn1::SigningCertificateV2>,
    ek_trust: &EkTrust<'_>,
) -> Result<Endorsement, Outcome> {
    let mut unsupported = None;
    // What checking with the key that the `sid` names found.
    let mut named_failure = None;
    for pinned in ek_trust.ek_keys {
        match check_signature_over(countersignature, &pinned.public_key, message) {
            Ok(()) if signing_certificate.is_some() => {
                return Err(Outcome::malformed(
                    "signing-certificate-v2 is present, but the countersigner is not certified",
                ));
            }
            Ok(()) => {
                return Ok(Endorsement {
                    outcome: pinned_ek_outcome(countersignature),
                    certificate: None,
                    spki_der: Some(pinned.public_key.spki_der().to_vec()),
                });
            }
            Err(outcome) => {
                if is_derived_key_id(&countersignature.sid, &pinned.public_key) {
                    named_failure = Some(outcome);
                } else if outcome.status == SignatureStatus::Unsupported {
                    unsupported = Some(outcome);
                }
            }
        }
    }
    Err(named_failure.or(unsupported).unwrap_or_else(|| {
        Outcome::failed(
            SignatureStatus::ValidButUntrusted,
            "No EK certificate matches the sid, and no pinned EK key verifies the signature",
        )
    }))
}

fn is_derived_key_id(sid: &asn1::SignerIdentifier, key: &PublicKey) -> bool {
    match sid {
        asn1::SignerIdentifier::SubjectKeyIdentifier(key_id) => {
            PinnedKeyResolver::new(std::slice::from_ref(key)).resolve(key_id).is_some()
        }
        asn1::SignerIdentifier::IssuerAndSerialNumber(_) => false,
    }
}

fn pinned_ek_outcome(countersignature: &asn1::SignerInfo) -> Outcome {
    let mut status_msg = "Verified against explicitly-trusted EK".to_string();
    if let Some(note) = direct_note(countersignature) {
        status_msg = format!("{status_msg}. {note}");
    }
    Outcome {
        status: SignatureStatus::Ok,
        status_msg: Some(status_msg),
        signer: Some(PINNED_EK_LABEL.to_string()),
        trust_anchor: None,
    }
}

/// What a report says of an accepted countersignature that Strict decoding would not have accepted.
fn direct_note(countersignature: &asn1::SignerInfo) -> Option<&'static str> {
    countersignature
        .signed_attrs
        .is_none()
        .then_some("It has no signed attributes: the countersigned signature was signed directly")
}

#[cfg(test)]
#[path = "tests/countersign_tests.rs"]
mod countersign_tests;
