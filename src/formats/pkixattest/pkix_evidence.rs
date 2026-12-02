use chrono::Datelike;
use rasn::prelude::{Any, GeneralizedTime, Integer, ObjectIdentifier, OctetString, Utf8String};
use rasn_pkix::{AlgorithmIdentifier, Certificate, SubjectPublicKeyInfo};
use crate::attester::ClaimValue;
use crate::formats::{FormatError, FormatMetadata};
use crate::{formats, Signer};
use crate::formats::pkixattest::known_claims::{ClaimConfig, KnownClaimTypes, BUILTIN_CLAIM_TYPES};
use crate::formats::pkixattest::known_elements::{KnownElementTypes, BUILTIN_ELEMENT_TYPES};
use crate::formats::pkixattest::{PkixAttestError, asn1, validate_claim_der, oids};

use oids::{parse_oid, valid_oid_arcs};
use crate::crypto::{ExtensionRequests, PublicKey};
use crate::crypto::der_util::{decode_der_exact, encode_any, is_canonical_der};
use crate::crypto::x509::Certificate as CryptoCertificate;
use crate::formats::pkixattest::asn1::ReportedClaim;
use crate::formats::pkixattest::parser::{ParseError, UnrecognizedItem};

const PKIX_ATTEST_METADATA: FormatMetadata = FormatMetadata {
    name: "PkixAttest",
    description: "A key attestation evidence format standardized by the IETF in draft-ietf-rats-pkix-key-attestation-08 for an HSM to describe keys it holds as well as the platform environment.",
};

/// The main public interface for the PkixAttest format
///
/// `'a` is the lifetime of the [`KnownElementTypes`] / [`KnownClaimTypes`] registries that this
/// evidence (and every [`Element`] created from it) borrows. Build any custom types into the
/// registries first, then create the evidence.
///
/// `'k` is the lifetime of the private keys borrowed by signers registered with
/// [`PkixEvidenceBuilder::add_signer`] and [`AkSigner::with_key`]. A builder that holds no keys can
/// use any `'k`; [`PkixEvidenceBuilder::new`] does not constrain it.
///
/// Register every signer with [`PkixEvidenceBuilder::add_signer`], then call
/// [`PkixEvidenceBuilder::sign`] to freeze the TBS and sign with every local key. Signatures made
/// elsewhere are attached to the result with [`SignedPkixEvidence::add_external_signature`].
#[derive(Clone)]
pub struct PkixEvidenceBuilder<'a, 'k> {
    elements: Vec<Element<'a>>,

    /// Signers registered with `add_signer`, in registration order.
    signers: Vec<AkSigner<'k>>,

    known_element_types: &'a KnownElementTypes,
    known_claim_types: &'a KnownClaimTypes,

    /// How to handle the case where a second claim is added of a claim type that does not
    /// allow duplicates.
    /// false: an error of type PkixErrorCode::DuplicateNotAllowed is returned.
    /// true: the original Claim is replaced with the new Claim.
    /// Defaults to false.
    pub replace_if_dup: bool,
}

impl<'k> PkixEvidenceBuilder<'static, 'k> {
    /// Evidence that recognizes only the built-in element and claim types.
    ///
    /// To create an instance with customized Element and Claim registries, use [PkixEvidenceBuilder::new_with_types].
    pub fn new() -> PkixEvidenceBuilder<'static, 'k> {
        PkixEvidenceBuilder::new_with_types(None, None)
    }

    /// Parses structured PkixAttest JSON using only the built-in element and claim types.
    ///
    /// To use customized registries, see [PkixEvidenceBuilder::from_json_with_types].
    fn from_json(json: &str) -> Result<PkixEvidenceBuilder<'static, 'k>, FormatError> {
        PkixEvidenceBuilder::from_json_with_types(json, None, None)
    }
}

impl<'a, 'k> PkixEvidenceBuilder<'a, 'k> {
    /// Evidence that recognizes the given (possibly customized) element and claim types.
    /// `None` for either parameter will use the built-in list.
    pub fn new_with_types(
        known_element_types: Option<&'a KnownElementTypes>,
        known_claim_types: Option<&'a KnownClaimTypes>,
    ) -> PkixEvidenceBuilder<'a, 'k> {
        PkixEvidenceBuilder {
            elements: Vec::new(),
            signers: Vec::new(),
            known_element_types: if let Some(known_element_types) = known_element_types {
                known_element_types } else { &BUILTIN_ELEMENT_TYPES },
            known_claim_types: if let Some(known_claim_types) = known_claim_types {
                known_claim_types } else { &BUILTIN_CLAIM_TYPES },
            replace_if_dup: false,
        }
    }

    /// Parses structured PkixAttest JSON, in which elements are explicit:
    ///
    /// ```json
    /// {
    ///   "platform":    { "hwmodel": "..." },
    ///   "transaction": { "nonce": "<base64>" },
    ///   "key": [ { "key_identifier": "17", "key_spki": "<base64>" }, { ... } ]
    /// }
    /// ```
    ///
    /// Every element is optional, and `key` may repeat. This form is strict: unknown fields,
    /// unknown claim names and unsupported value types are errors.
    ///
    /// `None` for either registry will use the built-in list.
    pub fn from_json_with_types(
        json: &str,
        known_element_types: Option<&'a KnownElementTypes>,
        known_claim_types: Option<&'a KnownClaimTypes>,
    ) -> Result<PkixEvidenceBuilder<'a, 'k>, FormatError> {
        let mut evidence = PkixEvidenceBuilder::new_with_types(known_element_types, known_claim_types);
        super::json::parse_structured(json, &mut evidence)?;
        Ok(evidence)
    }

    /// The claim registry this evidence uses.
    pub(super) fn known_claim_types(&self) -> &'a KnownClaimTypes {
        self.known_claim_types
    }

    /// True if any element of this evidence contains a claim of the given type.
    pub fn has_claim(&self, claim_oid: &ObjectIdentifier) -> bool {
        self.elements
            .iter()
            .any(|element| element.claims.iter().any(|claim| claim.claim_type == *claim_oid))
    }

    pub fn set_replace_if_dup(&mut self, replace_if_dup: bool) {
        self.replace_if_dup = replace_if_dup;
    }

    pub fn elements(&self) -> &Vec<Element<'a>> {
        &self.elements
    }

    pub fn add_element(&mut self, element: Element<'a>) -> Result<(), PkixAttestError> {
        if !valid_oid_arcs(element.oid.as_ref()) {
            return Err(PkixAttestError::InvalidObjectIdentifier);
        }
        if element.claims.is_empty() {
            return Err(PkixAttestError::EmptyElement);
        }

        let duplicate_exists = self.elements.iter().any(|existing| existing.oid == element.oid);
        let duplicates_allowed = self.known_element_types.get_by_oid(&element.oid)
            .map_or(true, |config| config.duplicates_allowed);
        if duplicate_exists && !duplicates_allowed {
            if self.replace_if_dup {
                self.elements.retain(|existing| existing.oid != element.oid);
            } else {
                return Err(PkixAttestError::DuplicateNotAllowed);
            }
        }
        self.elements.push(element);
        Ok(())
    }

    /// Creates a new Element from the friendly name.
    ///
    /// Uses this object's list of known element types.
    pub fn new_element_from_string(&self, name: String) -> Result<Element<'a>, ()> {
        match self.known_element_types.get_by_name(&name) {
            Some(element_config) => Ok(Element::new(element_config.oid, self.known_claim_types)),
            None => Err(()),
        }
    }

    /// Add the given claim to the given Element.
    ///
    /// Uses this object's list of known element types.
    pub fn add_claim_to_element(
        &self,
        element: &mut Element<'a>,
        claim: asn1::ReportedClaim,
    ) -> Result<(), PkixAttestError> {
        element.add_claim(claim, self.replace_if_dup)
    }

    /// Add a Claim using its canonical name or one of its configured alternate names.
    /// The proper OID value will be looked up in the internal mapping tables.
    ///
    /// Uses this object's list of known claim types and known element types.
    ///
    /// This function automatically assigns claims to an elements.
    /// Inserts into an existing element of the appropriate type if there already is one
    /// in this instance, or else creates a new element.
    ///
    /// For more complex control over assigning claims to elements, manually construct the Element and then
    /// add it with PkixAttest.add_element().
    pub fn add_claim_by_name(
        &mut self,
        claim_name: String,
        value: Option<ClaimValue>,
    ) -> Result<(), PkixAttestError> {
        match self.known_claim_types.get_by_name(claim_name.as_str()) {
            Some(claim_config) => self.add_claim_by_config(&claim_config, value, self.replace_if_dup),
            None => Err(PkixAttestError::ClaimTypeUnknown),
        }
    }

    /// A simple method for adding Claims based on the String name of the claim;
    /// the proper OID value will be looked up in internal mapping tables.
    ///
    /// Uses this object's list of known claim types and known element types.
    ///
    /// This function automatically assigns claims to an elements.
    /// Inserts into an existing element of the appropriate type if there already is one
    /// in this instance, or else creates a new element.
    ///
    /// For more complex control over assigning claims to elements, manually construct the Element and then
    /// add it with PkixAttest.add_element().
    pub fn add_claim_by_oid(
        &mut self,
        oid: &ObjectIdentifier,
        value: Option<ClaimValue>,
    ) -> Result<(), PkixAttestError> {
        match self.known_claim_types.get_by_oid(oid) {
            Some(claim_config) => self.add_claim_by_config(&claim_config, value, self.replace_if_dup),
            None => Err(PkixAttestError::ClaimTypeUnknown),
        }
    }

    /// Add a claim with a provided [ClaimConfig].
    /// Works even if the claim type is not in the known list.
    ///
    /// Uses this object's list of known element types.
    ///
    /// This function automatically assigns claims to an elements.
    /// Inserts into an existing element of the appropriate type if there already is one
    /// in this instance, or else creates a new element.
    ///
    /// For more complex control over assigning claims to elements, manually construct the Element and then
    /// add it with PkixAttest.add_element().
    pub fn add_claim_by_config(
        &mut self,
        claim_config: &ClaimConfig,
        value: Option<ClaimValue>,
        replace_if_dup: bool,
    ) -> Result<(), PkixAttestError> {
        let element_config =
            match self.known_element_types.get_by_oid(&claim_config.element_type) {
                Some(config) => config,
                None => return Err(PkixAttestError::ElementTypeUnknown),
            };
        let claim = make_claim(claim_config, value)?;

        match self.elements.iter_mut().find(|e| e.oid == element_config.oid) {
            Some(element) => element.add_claim(claim, replace_if_dup)?,
            None => {
                let mut element_to_add = Element::new(element_config.oid.clone(), self.known_claim_types);
                element_to_add.add_claim(claim, replace_if_dup)?;
                self.add_element(element_to_add)?;
            }
        }
        Ok(())
    }

    /// Builds a complete Element of the named known type, including
    /// claims given by name.
    pub fn add_element_with_claims(
        &mut self,
        element_name: &str,
        claims: Vec<(String, ClaimValue)>,
    ) -> Result<(), PkixAttestError> {
        let element_config = self.known_element_types.get_by_name(element_name)
            .ok_or(PkixAttestError::ElementTypeUnknown)?;
        let mut element = Element::new(element_config.oid.clone(), self.known_claim_types);
        for (name, value) in claims {
            let claim_config = self
                .known_claim_types
                .get_by_name(name.as_str())
                .ok_or(PkixAttestError::ClaimTypeUnknown)?;
            if claim_config.element_type != element_config.oid {
                return Err(PkixAttestError::ClaimElementMismatch);
            }
            let claim = make_claim(&claim_config, Some(value))?;
            element.add_claim(claim, self.replace_if_dup)?;
        }

        self.add_element(element)?;

        Ok(())
    }

    /// Build the TBS structure.
    /// Largely for internal use, but exposed publicly for callers who want the raw, unsigned TbsEvidence in der.
    pub fn to_tbs_evidence(&self) -> Result<asn1::TbsEvidence, PkixAttestError> {
        if self.elements.is_empty() {
            return Err(PkixAttestError::NoReportedElements);
        }
        let mut elements = Vec::with_capacity(self.elements.len());
        for element in &self.elements {
            if element.claims.is_empty() {
                return Err(PkixAttestError::EmptyElement);
            }
            elements.push(asn1::ReportedElement::new(element.oid.clone(), element.claims.clone()));
        }
        let tbs = asn1::TbsEvidence::new(Integer::from(1), elements);
        tbs.validate()?;
        Ok(tbs)
    }

    /// Registers one Attestation Key that will sign the Evidence.
    ///
    /// Runs every check that does not need a signature, then adds one `ak-spki` claim (the AK's
    /// SPKI) to the transaction element, creating the element if needed. The checks are:
    /// - this builder's element registry defines the transaction element, which holds the
    ///   `ak-spki` claim ([`PkixAttestError::ElementTypeUnknown`]);
    /// - the key ID, if given, is not empty ([`PkixAttestError::EmptyKeyId`]);
    /// - the SPKI is a well-formed DER SubjectPublicKeyInfo ([`PkixAttestError::InvalidClaimValue`]);
    ///   its algorithm is not checked, so an AK of a type LibAttest does not support can still be
    ///   signed for with [`SignedPkixEvidence::add_external_signature`];
    /// - with a key and a certificate, the certificate matches the key
    ///   (`Certificate::check_matches_signer`, giving [`PkixAttestError::Crypto`]);
    /// - with a key and an SPKI, the key's SPKI equals it ([`PkixAttestError::SignerKeyMismatch`]);
    /// - with a certificate, its subject matches that of every previously registered certificate
    ///   ([`PkixAttestError::MultipleAKCertificateDNsMustMatch`]);
    /// - the SPKI differs from the value of every `ak-spki` claim already in this builder,
    ///   whether it came from an earlier `add_signer`, from the claim methods, from JSON or from
    ///   a decoded builder ([`PkixAttestError::DuplicateSigner`]).
    ///
    /// The SPKI is stored in canonical DER. On any error, `self` is unchanged.
    pub fn add_signer(&mut self, signer: AkSigner<'k>) -> Result<(), PkixAttestError> {
        let AkSigner { ak, key_id, key } = signer;
        // The ak-spki claim goes in the transaction element, so the registry must know it.
        if self.known_element_types.get_by_oid(&oids::ID_EVIDENCE_ELEMENT_TRANSACTION).is_none() {
            return Err(PkixAttestError::ElementTypeUnknown);
        }
        if matches!(key_id.as_deref(), Some([])) {
            return Err(PkixAttestError::EmptyKeyId);
        }
        let spki = ak_spki_der(&ak)?;
        let ak = match ak {
            Ak::Spki(_) => Ak::Spki(spki.clone()),
            certificate => certificate,
        };

        if let Ak::Certificate { certificate, chain } = &ak {
            certificate.to_rasn_certificate()?;
            for intermediate in chain {
                intermediate.to_rasn_certificate()?;
            }
            if let Some(key) = key {
                certificate.check_matches_signer(key)?;
            }
            super::check_signer_subject(self.signers.iter().filter_map(|s| s.ak.leaf_certificate()), certificate)?;
        } else if let Some(key) = key {
            if canonical_spki(&key.subject_public_key_info_der()?)? != spki {
                return Err(PkixAttestError::SignerKeyMismatch);
            }
        }

        if self.ak_spki_claim_values().contains(&spki) {
            return Err(PkixAttestError::DuplicateSigner);
        }

        let config = self
            .known_claim_types
            .get_by_oid(&oids::ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI)
            .unwrap_or_else(|| crate::formats::pkixattest::known_claims::CLAIM_TRANSACTION_AK_SPKI.clone());
        // The element registry defines the transaction element (checked above), but the claim
        // registry may not define the ak-spki claim, so the built-in definition is the fallback.
        let claim = make_claim(&config, Some(ClaimValue::Bytes(spki.clone())))?;
        let mut candidate = self.clone();
        match candidate.elements.iter_mut().find(|element| element.oid == config.element_type) {
            Some(element) => element.add_claim(claim, false)?,
            None => {
                let mut element = Element::new(config.element_type.clone(), self.known_claim_types);
                element.add_claim(claim, false)?;
                candidate.add_element(element)?;
            }
        }
        // For `Ak::Spki`, `ak` already holds the canonical SPKI.
        candidate.signers.push(AkSigner { ak, key_id, key });
        *self = candidate;
        Ok(())
    }

    /// The canonical SPKI DER of every `ak-spki` claim in this builder, from whatever source.
    fn ak_spki_claim_values(&self) -> Vec<Vec<u8>> {
        self.elements
            .iter()
            .flat_map(|element| element.claims.iter())
            .filter(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI)
            .map(|claim| {
                let bytes = claim.value.as_bytes();
                canonical_spki(bytes).unwrap_or_else(|_| bytes.to_vec())
            })
            .collect()
    }

    /// Freezes the TBS (which already contains one `ak-spki` claim per registered signer) and
    /// signs it, in registration order, with every signer that has a key. A signer without a key
    /// is pending in the result: see [`SignedPkixEvidence::pending_signers`].
    ///
    /// The result owns its own frozen TBS, so later changes to this builder do not affect it, and
    /// the keys are not kept. If a key fails, the error is returned and nothing is produced.
    ///
    /// The signer identifier written for each signer carries the key ID if one was given, and the
    /// AK certificate if there is one; the SPKI only when there is neither.
    ///
    /// Fails with [`PkixAttestError::NoSigners`] if no signer is registered; unsigned output is the
    /// job of [`PkixEvidenceBuilder::to_tbs_evidence`] or the `EvidenceFormat` encoding of the builder.
    pub fn sign(&self) -> Result<SignedPkixEvidence<'a>, PkixAttestError> {
        if self.signers.is_empty() {
            return Err(PkixAttestError::NoSigners);
        }
        let tbs = self.to_tbs_evidence()?;
        let tbs_der = rasn::der::encode(&tbs).map_err(|_| PkixAttestError::TbsEncoding)?;

        let mut signers = Vec::with_capacity(self.signers.len());
        let mut signatures = Vec::new();
        let mut intermediates: Vec<Certificate> = Vec::new();
        for signer in &self.signers {
            let certificate = match &signer.ak {
                Ak::Certificate { certificate, chain } => {
                    for intermediate in chain {
                        let intermediate = intermediate.to_rasn_certificate()?;
                        if !intermediates.contains(&intermediate) {
                            intermediates.push(intermediate);
                        }
                    }
                    Some(certificate.to_rasn_certificate()?)
                }
                Ak::Spki(_) => None,
            };
            let subject_public_key_info = if signer.key_id.is_none() && certificate.is_none() {
                Some(decode_der_exact::<SubjectPublicKeyInfo>(&ak_spki_der(&signer.ak)?).ok_or(PkixAttestError::InvalidClaimValue)?)
            } else {
                None
            };
            let sid = asn1::SignerIdentifier::new(
                signer.key_id.as_deref().map(OctetString::from_slice),
                subject_public_key_info,
                certificate,
            );
            if let Some(key) = signer.key {
                let algorithm = rasn::der::decode::<AlgorithmIdentifier>(&key.algorithm_identifier_der())
                    .map_err(|_| PkixAttestError::EvidenceEncoding)?;
                let signature_value = key.sign(&tbs_der)?;
                if signature_value.is_empty() {
                    return Err(PkixAttestError::EmptySignature);
                }
                signatures.push(asn1::SignatureBlock::new(sid.clone(), algorithm, OctetString::from(signature_value)));
            }
            signers.push(SignerSlot { ak: signer.ak.clone(), sid, completed: signer.key.is_some() });
        }

        let signed = SignedPkixEvidence {
            tbs,
            signatures,
            intermediates_certs: intermediates,
            signers,
            known_element_types: self.known_element_types,
            known_claim_types: self.known_claim_types,
        };
        if signed.pending_signers().is_empty() {
            signed.evidence()?.validate()?;
        }
        Ok(signed)
    }
}

/// One Attestation Key that will sign the Evidence, and how it is identified. Register it with
/// [`PkixEvidenceBuilder::add_signer`].
///
/// `'k` is the lifetime of the private key attached with [`AkSigner::with_key`], if any.
#[derive(Clone)]
pub struct AkSigner<'k> {
    ak: Ak,
    key_id: Option<Vec<u8>>,
    key: Option<&'k dyn Signer>,
}

impl std::fmt::Debug for AkSigner<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AkSigner")
            .field("ak", &self.ak)
            .field("key_id", &self.key_id)
            .field("has_key", &self.key.is_some())
            .finish()
    }
}

/// An Attestation Key, as identified in the Evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ak {
    /// A certified AK. `chain` holds intermediates to carry in `intermediateCertificates`.
    Certificate {
        certificate: CryptoCertificate,
        chain: Vec<CryptoCertificate>,
    },
    /// An uncertified AK, as a DER SubjectPublicKeyInfo.
    Spki(Vec<u8>),
}

impl<'k> AkSigner<'k> {
    /// A certified AK. `chain` holds intermediate CA certificates to carry in the Evidence's
    /// `intermediateCertificates`; don't include the trust anchor.
    pub fn from_certificate(certificate: CryptoCertificate, chain: Vec<CryptoCertificate>) -> Self {
        AkSigner { ak: Ak::Certificate { certificate, chain }, key_id: None, key: None }
    }

    /// An uncertified AK, given as its DER SubjectPublicKeyInfo. The key's algorithm needn't be one
    /// LibAttest supports, if the signature is added with `add_external_signature`.
    pub fn from_spki(spki_der: Vec<u8>) -> Self {
        AkSigner { ak: Ak::Spki(spki_der), key_id: None, key: None }
    }

    /// Adds a key ID to the signer identifier. With an SPKI-only AK, it replaces the SPKI in the
    /// identifier.
    pub fn with_key_id(mut self, key_id: Vec<u8>) -> Self {
        self.key_id = Some(key_id);
        self
    }

    /// Attaches the private key, so `sign()` signs for this AK without requiring a separate call to `add_external_signature`.
    pub fn with_key(mut self, key: &'k dyn Signer) -> Self {
        self.key = Some(key);
        self
    }
}

impl Ak {
    /// The AK certificate, for a certified AK.
    fn leaf_certificate(&self) -> Option<&CryptoCertificate> {
        match self {
            Ak::Certificate { certificate, .. } => Some(certificate),
            Ak::Spki(_) => None,
        }
    }
}

/// A signer of a [`SignedPkixEvidence`], in registration order.
#[derive(Debug, Clone)]
struct SignerSlot {
    ak: Ak,
    sid: asn1::SignerIdentifier,
    /// True once this signer's signature block is in `SignedPkixEvidence::signatures`.
    completed: bool,
}

impl SignerSlot {
    /// True if this signer's AK has the given canonical SPKI.
    fn has_spki(&self, canonical_spki: &[u8]) -> bool {
        ak_spki_der(&self.ak).is_ok_and(|spki| spki == canonical_spki)
    }
}

/// Canonical DER of a SubjectPublicKeyInfo: decoded, then re-encoded.
fn canonical_spki(der: &[u8]) -> Result<Vec<u8>, PkixAttestError> {
    let spki = decode_der_exact::<SubjectPublicKeyInfo>(der).ok_or(PkixAttestError::InvalidClaimValue)?;
    rasn::der::encode(&spki).map_err(|_| PkixAttestError::InvalidClaimValue)
}

/// The canonical DER SPKI of an AK.
fn ak_spki_der(ak: &Ak) -> Result<Vec<u8>, PkixAttestError> {
    match ak {
        Ak::Certificate { certificate, .. } => canonical_spki(&certificate.subject_public_key_info_der()?),
        Ak::Spki(der) => canonical_spki(der),
    }
}

/// PKIX Evidence with a frozen TBS plus zero or more signature blocks.
///
/// There are two ways to get one: freeze and sign evidence you built with a
/// [`PkixEvidenceBuilder`] ([`PkixEvidenceBuilder::add_signer`] then [`PkixEvidenceBuilder::sign`]),
/// or decode evidence you received ([`SignedPkixEvidence::from_der`]). Either way the TBS cannot
/// change. Signers registered without a key are pending until their signature is attached with
/// [`SignedPkixEvidence::add_external_signature`]; encoding fails while any signer is pending.
/// Decoded evidence has no registered signers.
///
/// `'a` is the lifetime of the [`KnownElementTypes`] / [`KnownClaimTypes`] registries that this
/// evidence borrows, used to decide which elements and claims are recognized.
#[derive(Debug, Clone)]
pub struct SignedPkixEvidence<'a> {
    tbs: asn1::TbsEvidence,
    signatures: Vec<asn1::SignatureBlock>,
    intermediates_certs: Vec<Certificate>,
    /// Signers registered with the builder, in registration order. Empty for decoded evidence.
    signers: Vec<SignerSlot>,

    known_element_types: &'a KnownElementTypes,
    known_claim_types: &'a KnownClaimTypes,
}

impl<'a> SignedPkixEvidence<'a> {
    /// Decodes received PKIX Evidence.
    ///
    /// The input must be canonical DER with no trailing data, and must validate. Elements and
    /// claims that are not in the registries are not an error; see [`Self::unrecognized`].
    ///
    /// `None` for either registry will use the built-in list.
    pub fn from_der(
        der: &[u8],
        known_element_types: Option<&'a KnownElementTypes>,
        known_claim_types: Option<&'a KnownClaimTypes>,
    ) -> Result<Self, ParseError> {
        let (evidence, remainder) = rasn::der::decode_with_remainder::<asn1::Evidence>(der)
            .map_err(|error| ParseError::Der(error.to_string()))?;
        if !remainder.is_empty() {
            return Err(ParseError::TrailingData);
        }

        let canonical = rasn::der::encode(&evidence).map_err(|error| ParseError::Der(error.to_string()))?;
        if canonical != der {
            return Err(ParseError::NonCanonicalDer);
        }

        evidence.validate().map_err(ParseError::Validation)?;

        // Intermediates must be canonical, decodable certificates.
        let intermediates = evidence.intermediate_certificates.unwrap_or_default();
        for (index, certificate) in intermediates.iter().enumerate() {
            let certificate_der = rasn::der::encode::<Certificate>(certificate)
                .map_err(|_| ParseError::InvalidCertificate(index))?;
            CryptoCertificate::from_der(&certificate_der).map_err(|_| ParseError::InvalidCertificate(index))?;
        }

        Ok(Self {
            tbs: evidence.tbs,
            signatures: evidence.signatures,
            intermediates_certs: intermediates,
            signers: Vec::new(),
            known_element_types: known_element_types.unwrap_or(&BUILTIN_ELEMENT_TYPES),
            known_claim_types: known_claim_types.unwrap_or(&BUILTIN_CLAIM_TYPES),
        })
    }

    pub fn known_element_types(&self) -> &'a KnownElementTypes {
        self.known_element_types
    }

    pub fn known_claim_types(&self) -> &'a KnownClaimTypes {
        self.known_claim_types
    }

    pub fn tbs(&self) -> &asn1::TbsEvidence {
        &self.tbs
    }

    /// DER encoding of the TBS; the bytes that are signed.
    pub fn tbs_der(&self) -> Result<Vec<u8>, PkixAttestError> {
        rasn::der::encode(&self.tbs).map_err(|_| PkixAttestError::TbsEncoding)
    }

    pub fn signatures(&self) -> &[asn1::SignatureBlock] {
        &self.signatures
    }

    /// The intermediate certificates carried in the evidence.
    pub fn intermediate_certificates(&self) -> Vec<CryptoCertificate> {
        // Both ways of getting certificates in here ([`Self::from_der`] and [`PkixEvidenceBuilder::sign`]) check
        // that they convert, so none are dropped.
        self.intermediates_certs
            .iter()
            .filter_map(|certificate| rasn::der::encode(certificate).ok())
            .filter_map(|der| CryptoCertificate::from_der(&der).ok())
            .collect()
    }

    /// Elements and claims that are not in this evidence's registries, in document order.
    ///
    /// The claims of an unrecognized element are not listed separately.
    pub fn unrecognized(&self) -> Vec<UnrecognizedItem> {
        let mut unrecognized = Vec::new();
        for element in &self.tbs.reported_elements {
            if self.known_element_types.get_by_oid(&element.element_type).is_none() {
                unrecognized.push(UnrecognizedItem::Element(element.element_type.clone()));
                continue;
            }
            for claim in &element.claims {
                if self.known_claim_types.get_by_oid(&claim.claim_type).is_none() {
                    unrecognized.push(UnrecognizedItem::Claim {
                        element_type: element.element_type.clone(),
                        claim_type: claim.claim_type.clone(),
                    });
                }
            }
        }
        unrecognized
    }

    pub fn signature_count(&self) -> usize {
        self.signatures.len()
    }

    /// Signers still waiting for a signature, each as registered (with its SPKI in canonical DER).
    pub fn pending_signers(&self) -> Vec<Ak> {
        self.signers.iter().filter(|slot| !slot.completed).map(|slot| slot.ak.clone()).collect()
    }

    /// The exact bytes that the signer with this AK SPKI must sign.
    ///
    /// In this format every signer signs the TBS, so this is [`Self::tbs_der`]. It takes a signer
    /// anyway so that a format whose signers sign different bytes can expose the same API. The
    /// bytes are the message, not a hash. `ak_spki_der` is compared in canonical DER, so any
    /// valid encoding of the registered SPKI names the signer. Fails with
    /// [`PkixAttestError::UnknownSigner`] if no registered signer has this SPKI.
    pub fn to_be_signed(&self, ak_spki_der: &[u8]) -> Result<Vec<u8>, PkixAttestError> {
        let spki = canonical_spki(ak_spki_der)?;
        if !self.signers.iter().any(|slot| slot.has_spki(&spki)) {
            return Err(PkixAttestError::UnknownSigner);
        }
        self.tbs_der()
    }

    /// Attach a signature made elsewhere for the pending signer with this AK SPKI.
    ///
    /// This is a supported pathway for signatures whose algorithm LibAttest doesn't implement:
    /// the AK's SPKI, `signature_algorithm_der` and `signature_value` are handled as bytes, so any
    /// algorithm an external signer (such as an HSM) supports can be used. The signature is not
    /// verified: it is recorded as given, and a broken value is for a Verifier to reject.
    ///
    /// `ak` names the pending signer by its SPKI (from the certificate for [`Ak::Certificate`]),
    /// compared in canonical DER; the rest of the `Ak` is not compared. `signature_algorithm_der`
    /// is the DER `AlgorithmIdentifier` to record. Fails with [`PkixAttestError::UnknownSigner`]
    /// if `ak` is not a pending signer of this object, [`PkixAttestError::EmptySignature`] for an
    /// empty value and [`PkixAttestError::InvalidDerValue`] for a malformed algorithm identifier.
    /// On success the signature block is placed in registration order. On any error, `self` is
    /// unchanged.
    pub fn add_external_signature(
        &mut self,
        ak: &Ak,
        signature_algorithm_der: &[u8],
        signature_value: &[u8],
    ) -> Result<(), PkixAttestError> {
        let spki = ak_spki_der(ak)?;
        let index = self
            .signers
            .iter()
            .position(|slot| slot.has_spki(&spki) && !slot.completed)
            .ok_or(PkixAttestError::UnknownSigner)?;
        if signature_value.is_empty() {
            return Err(PkixAttestError::EmptySignature);
        }
        let algorithm = decode_der_exact::<AlgorithmIdentifier>(signature_algorithm_der)
            .ok_or(PkixAttestError::InvalidDerValue)?;
        let block = asn1::SignatureBlock::new(
            self.signers[index].sid.clone(),
            algorithm,
            OctetString::from(signature_value.to_vec()),
        );

        let mut candidate = self.clone();
        let position = candidate.signers[..index].iter().filter(|slot| slot.completed).count();
        candidate.signatures.insert(position, block);
        candidate.signers[index].completed = true;
        if candidate.pending_signers().is_empty() {
            candidate.evidence()?.validate()?;
        }
        *self = candidate;
        Ok(())
    }

    /// Cryptographically verifies the signature in `block` over this evidence's TBS, using `key`.
    ///
    /// This checks only the signature; trust in `key` is [`SignedPkixEvidence::verify`]'s concern.
    /// `block` need not even be one of this evidence's own blocks.
    pub(super) fn verify_signature_block(&self, block: &asn1::SignatureBlock, key: &PublicKey) -> Result<(), PkixAttestError> {
        let algorithm_der =
            rasn::der::encode(&block.signature_algorithm).map_err(|_| PkixAttestError::EvidenceEncoding)?;
        key.verify(&algorithm_der, &self.tbs_der()?, block.signature_value.as_ref())?;
        Ok(())
    }

    /// The assembled Evidence. Fails with [`PkixAttestError::PendingSigners`] while any signer
    /// is still waiting for a signature.
    pub fn evidence(&self) -> Result<asn1::Evidence, PkixAttestError> {
        if self.signers.iter().any(|slot| !slot.completed) {
            return Err(PkixAttestError::PendingSigners);
        }
        Ok(asn1::Evidence::new(
            self.tbs.clone(),
            self.signatures.clone(),
            (!self.intermediates_certs.is_empty()).then(|| self.intermediates_certs.clone()),
        ))
    }

    /// DER-encode the complete Evidence. Repeatable; reuses the frozen TBS. Fails with
    /// [`PkixAttestError::PendingSigners`] while any signer is still waiting for a signature.
    pub fn encode(&self) -> Result<Vec<u8>, PkixAttestError> {
        let evidence = self.evidence()?;
        
        // In debug mode, check all the signatures. Useful for debugging unit tests.
        debug_assert_eq!(evidence.validate()?, ());
        
        rasn::der::encode(&evidence).map_err(|_| PkixAttestError::EvidenceEncoding)
    }
}

impl<'a, 'k> formats::EvidenceFormat for PkixEvidenceBuilder<'a, 'k> {
    /// Parses structured PkixAttest JSON with the built-in types. See
    /// [`PkixEvidenceBuilder::from_json_with_types`] for the JSON form and for custom registries.
    fn from_json(json_blob: &str) -> Result<Self, FormatError> {
        PkixEvidenceBuilder::from_json(json_blob)
    }

    /// Renders the elements in the structured JSON form that `from_json` accepts.
    fn to_json(&self) -> Result<String, FormatError> {
        let elements = super::json::render_structured(
            self.elements.iter().map(|e| (&e.oid, e.claims.as_slice())),
            self.known_element_types,
            self.known_claim_types,
        )?;
        super::json::to_json_string(&elements)
    }

    /// DER of the unsigned `TbsEvidence` (see [`PkixEvidenceBuilder::to_tbs_evidence`]).
    fn encode(&self) -> Result<Vec<u8>, FormatError> {
        rasn::der::encode(&self.to_tbs_evidence()?).map_err(|_| PkixAttestError::TbsEncoding.into())
    }

    /// Decodes canonical-DER `TbsEvidence` (with no trailing data) into a builder that uses the
    /// built-in types. Elements and claims that are not in the registries are kept as-is.
    fn decode(data: &[u8]) -> Result<Self, FormatError> {
        if !is_canonical_der::<asn1::TbsEvidence>(data) {
            return Err(FormatError::EncodingError("TbsEvidence is not canonical DER".to_string()));
        }
        let tbs = decode_der_exact::<asn1::TbsEvidence>(data)
            .ok_or_else(|| FormatError::EncodingError("TbsEvidence could not be decoded".to_string()))?;
        tbs.validate().map_err(PkixAttestError::from)?;

        let mut builder = PkixEvidenceBuilder::new();
        for reported in tbs.reported_elements {
            let mut element = Element::new(reported.element_type, builder.known_claim_types);
            for claim in reported.claims {
                element.add_claim(claim, false)?;
            }
            builder.add_element(element)?;
        }
        Ok(builder)
    }

    fn x509_ak_extensions() -> ExtensionRequests {
        super::x509_extensions()
    }

    fn format_metadata() -> FormatMetadata<'static> {
        PKIX_ATTEST_METADATA
    }
}

impl<'a> formats::EvidenceFormat for SignedPkixEvidence<'a> {
    /// Always an error: signed Evidence cannot be built from JSON. Build it with
    /// `PkixEvidenceBuilder::from_json`, [`PkixEvidenceBuilder::add_signer`] and
    /// [`PkixEvidenceBuilder::sign`].
    fn from_json(_json_blob: &str) -> Result<Self, FormatError> {
        Err(FormatError::EncodingError(
            "signed Evidence cannot be built from JSON; use PkixEvidenceBuilder::from_json, add_signer and sign()"
                .to_string(),
        ))
    }

    /// Renders `{"TbsEvidence": <same as PkixEvidenceBuilder::to_json>, "signatures": [...]}`,
    /// plus `"intermediateCertificates"` when present.
    fn to_json(&self) -> Result<String, FormatError> {
        let tbs = super::json::render_structured(
            self.tbs.reported_elements.iter().map(|e| (&e.element_type, e.claims.as_slice())),
            self.known_element_types,
            self.known_claim_types,
        )?;
        let mut root = serde_json::Map::new();
        root.insert("TbsEvidence".into(), tbs);
        if let serde_json::Value::Object(rest) =
            super::json::render_signatures(&self.signatures, &self.intermediates_certs)?
        {
            root.extend(rest);
        }
        super::json::to_json_string(&serde_json::Value::Object(root))
    }

    /// DER of the full `Evidence`: the TBS plus all signature blocks.
    fn encode(&self) -> Result<Vec<u8>, FormatError> {
        Ok(SignedPkixEvidence::encode(self)?)
    }

    /// Decodes received canonical-DER `Evidence` using the built-in types. Parse failures are
    /// returned as [`FormatError::PkixParseError`], keeping the typed [`ParseError`]; use
    /// [`SignedPkixEvidence::from_der`] for custom registries.
    fn decode(data: &[u8]) -> Result<Self, FormatError> {
        SignedPkixEvidence::from_der(data, None, None).map_err(FormatError::PkixParseError)
    }

    fn x509_ak_extensions() -> ExtensionRequests {
        super::x509_extensions()
    }

    fn format_metadata() -> FormatMetadata<'static> {
        PKIX_ATTEST_METADATA
    }
}

#[derive(Clone, Debug)]
pub struct Element<'a> {
    oid: ObjectIdentifier,
    claims: Vec<ReportedClaim>,
    /// The claim types of the PkixEvidenceBuilder that this Element was created from.
    known_claim_types: &'a KnownClaimTypes,
}

/// Note that Element does not define a ::from_string() because this should be done through
/// PkixAttest.new_element_from_string() so that it can search the custom types as well as the
/// statically-known types.
impl<'a> Element<'a> {
    /// Private constructor; has to be constructed via a PkixEvidenceBuilder
    fn new(oid: ObjectIdentifier, known_claim_types: &'a KnownClaimTypes) -> Element<'a> {
        Element {
            oid,
            claims: Vec::new(),
            known_claim_types,
        }
    }

    pub fn set_oid(&mut self, oid: ObjectIdentifier) {
        self.oid = oid;
    }

    pub fn oid(&self) -> &ObjectIdentifier {
        &self.oid
    }

    pub fn claims(&self) -> &[ReportedClaim] {
        &self.claims
    }

    /// Validate a claim against the owning PkixEvidenceBuilder's known claim configs and insert it.
    pub fn add_claim(&mut self, claim: ReportedClaim, replace_if_dup: bool) -> Result<(), PkixAttestError> {
        if !valid_oid_arcs(self.oid.as_ref()) || !valid_oid_arcs(claim.claim_type.as_ref()) {
            return Err(PkixAttestError::InvalidObjectIdentifier);
        }
        let claim_config = self.known_claim_types.get_by_oid(&claim.claim_type);
        if let Some(config) = &claim_config {
            if config.element_type != self.oid {
                return Err(PkixAttestError::ClaimElementMismatch);
            }
            if !validate_claim_der(&config.valuetype, &claim.value) {
                return Err(PkixAttestError::InvalidClaimValue);
            }
        } else if decode_der_exact::<Any>(claim.value.as_bytes()).is_none() {
            return Err(PkixAttestError::InvalidDerValue);
        }

        if claim.claim_type == oids::ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI.clone()
            && self
                .claims
                .iter()
                .any(|existing| existing.claim_type == claim.claim_type && existing.value == claim.value)
        {
            return Err(PkixAttestError::DuplicateNotAllowed);
        }

        if !claim_config.as_ref().map_or(true, |config| config.allow_duplicates) {
            if let Some(index) = self.claims.iter().position(|existing| existing.claim_type == claim.claim_type) {
                if replace_if_dup {
                    self.claims.remove(index);
                } else {
                    return Err(PkixAttestError::DuplicateNotAllowed);
                }
            }
        }

        self.claims.push(claim);
        Ok(())
    }
}

impl Eq for Element<'_> {}

impl PartialEq<Self> for Element<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.oid == other.oid && self.claims().eq(other.claims())
    }
}

/*** Helper Functions ***/

fn make_claim(
    claim_config: &ClaimConfig,
    value: Option<ClaimValue>,
) -> Result<ReportedClaim, PkixAttestError> {
    let value = if claim_config.valuetype == ClaimValueType::Null {
        // If this claim doesn't take a value, then ignore one, even if it was provided.
        ClaimValue::Null
    } else {
        // Otherwise the claim is supposed to have a value, and this is an error.
        value.ok_or(PkixAttestError::MissingClaimValue)?
    };
    let value = match value {
        ClaimValue::String(b64) if claim_config.oid == *oids::ID_EVIDENCE_CLAIM_TRANSACTION_NONCE => {
            use base64::Engine;
            ClaimValue::Bytes(
                base64::engine::general_purpose::STANDARD
                    .decode(b64.as_bytes())
                    .map_err(|_| PkixAttestError::InvalidClaimValue)?,
            )
        }
        other => other,
    };
    let der_value = encode_claim_value(&claim_config.valuetype, value)?;
    Ok(asn1::ReportedClaim::new(claim_config.oid.clone(), der_value))
}

/// DER-encodes a claim value as an `ANY`; any encoding failure means the claim value was invalid.
fn encode_claim_any<T: rasn::Encode>(value: &T) -> Result<Any, PkixAttestError> {
    encode_any(value).map_err(|_| PkixAttestError::InvalidClaimValue)
}

fn encode_claim_value(value_type: &ClaimValueType, value: formats::ClaimValue) -> Result<Any, PkixAttestError> {
    use formats::ClaimValue;

    match (value_type, value) {
        (ClaimValueType::Bytes, ClaimValue::Bytes(bytes)) => encode_claim_any(&OctetString::from(bytes)),
        (ClaimValueType::Bytes, ClaimValue::String(value)) => encode_claim_any(&OctetString::from(value.as_bytes())),
        (ClaimValueType::Utf8String, ClaimValue::String(value)) => encode_claim_any(&Utf8String::from(value)),
        (ClaimValueType::Bool, ClaimValue::Bool(value)) => encode_claim_any(&value),
        (ClaimValueType::Int, ClaimValue::Int(value)) => encode_claim_any(&Integer::from(value)),
        (ClaimValueType::Time, ClaimValue::Time(seconds)) => {
            let seconds = i64::try_from(seconds).map_err(|_| PkixAttestError::InvalidClaimValue)?;
            let time = chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, 0)
                .ok_or(PkixAttestError::InvalidClaimValue)?;
            if time.year() > 9999 {
                return Err(PkixAttestError::InvalidClaimValue);
            }
            encode_claim_any(&GeneralizedTime::from(time))
        }
        (ClaimValueType::Oid, ClaimValue::String(value)) => encode_claim_any(&parse_oid(&value)?),
        (ClaimValueType::KeyPurposes, ClaimValue::Array(values)) => {
            let purposes = values
                .iter()
                .map(|value| match value {
                    // A capability name from the draft, or a dotted OID for any other purpose.
                    ClaimValue::String(purpose) => oids::parse_key_purpose(purpose),
                    _ => Err(PkixAttestError::InvalidClaimValue),
                })
                .collect::<Result<Vec<_>, _>>()?;
            encode_claim_any(&asn1::KeyPurposes(purposes))
        }
        (ClaimValueType::SubjectPublicKeyInfo, ClaimValue::String(b64)) => {
            use base64::Engine;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .map_err(|_| PkixAttestError::InvalidClaimValue)?;
            encode_claim_value(value_type, ClaimValue::Bytes(bytes))
        }
        (ClaimValueType::SubjectPublicKeyInfo, ClaimValue::Bytes(bytes)) => {
            if !is_canonical_der::<SubjectPublicKeyInfo>(&bytes) {
                return Err(PkixAttestError::InvalidClaimValue);
            }
            let spki =
                decode_der_exact::<SubjectPublicKeyInfo>(&bytes).ok_or(PkixAttestError::InvalidClaimValue)?;
            encode_claim_any(&spki)
        }
        (ClaimValueType::Null, ClaimValue::Null) => Ok(Any::new(vec![0x05, 0x00])),
        _ => Err(PkixAttestError::InvalidClaimValue),
    }
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimValueType {
    Bytes,
    Utf8String,
    Bool,
    Time,
    Int,
    Oid,
    KeyPurposes,
    SubjectPublicKeyInfo,
    Null,
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add_claim_by_name() {
        let mut pkix = PkixEvidenceBuilder::new();
        let res = pkix.add_claim_by_name(
            "key_identifier".to_string(),
            Some(ClaimValue::String("test-key".to_string())),
        );
        assert!(res.is_ok());
        assert_eq!(pkix.elements.len(), 1);
        assert_eq!(pkix.elements[0].claims.len(), 1);
    }

    #[test]
    fn test_reject_duplicate_claim() {
        let mut pkix = PkixEvidenceBuilder::new();
        let res1 = pkix.add_claim_by_name("key_extractable".to_string(), Some(formats::ClaimValue::Bool(false)));
        assert!(res1.is_ok());
        let res2 = pkix.add_claim_by_name("key_extractable".to_string(), Some(formats::ClaimValue::Bool(true)));
        assert!(matches!(res2, Err(PkixAttestError::DuplicateNotAllowed)));
        assert_eq!(pkix.elements.len(), 1);
        assert_eq!(pkix.elements[0].claims.len(), 1);
    }

    #[test]
    fn test_add_claim_unknown_name() {
        let mut pkix = PkixEvidenceBuilder::new();
        let res = pkix.add_claim_by_name("nonexistent_claim".to_string(), None);
        assert!(matches!(res, Err(PkixAttestError::ClaimTypeUnknown)));
    }

    #[test]
    fn test_add_claim_various_claim_values() {
        let mut pkix = PkixEvidenceBuilder::new();
        assert!(
            pkix.add_claim_by_name("key_extractable".to_string(), Some(ClaimValue::Bool(false)))
                .is_ok()
        );
        assert!(
            pkix.add_claim_by_name("key_expiry".to_string(), Some(ClaimValue::Time(1700000000)))
                .is_ok()
        );
        assert!(
            pkix.add_claim_by_name("key_device_bound".to_string(), Some(ClaimValue::Bool(true)))
                .is_ok()
        );
    }

    #[test]
    fn test_add_claim_by_oid() {
        let mut pkix = PkixEvidenceBuilder::new();
        let res = pkix.add_claim_by_oid(
            &oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER,
            Some(formats::ClaimValue::String("my-key".to_string())),
        );
        assert!(res.is_ok());
        assert_eq!(pkix.elements.len(), 1);
        assert_eq!(pkix.elements[0].claims.len(), 1);
    }

    #[test]
    fn test_from_json() {
        let pkix = PkixEvidenceBuilder::from_json(
            r#"{ "platform": { "hwmodel": "eA==" },
                 "transaction": { "nonce": "AAEC" },
                 "key": [ { "key_identifier": "a" }, { "key_identifier": "b" } ] }"#,
        )
        .unwrap();
        assert_eq!(pkix.elements().len(), 4); // platform, transaction, 2 keys
        assert!(pkix.has_claim(&oids::ID_EVIDENCE_CLAIM_TRANSACTION_NONCE));
        assert!(!pkix.has_claim(&oids::ID_EVIDENCE_CLAIM_KEY_SPKI));
    }

    #[test]
    fn test_from_json_is_strict() {
        assert!(PkixEvidenceBuilder::from_json(r#"{ "bogus": {} }"#).is_err());
        assert!(PkixEvidenceBuilder::from_json(r#"{ "key": [ { "no_such_claim": "x" } ] }"#).is_err());
        assert!(PkixEvidenceBuilder::from_json("not json").is_err());
    }

    // Signing tests: crypto-layer keys and certificates are used here, because pkixattest depends
    // on the crypto module and not the other way around.

    fn signing_fixtures(dn: &str) -> (crate::crypto::SigningKey, crate::crypto::x509::Certificate) {
        use crate::crypto::x509::{create_test_ca_certificate, issue_certificate};
        use crate::crypto::{Signer, SigningAlg, SigningKey};
        let ca_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        let ca = create_test_ca_certificate(&ca_key, "CN=CA").unwrap();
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
    }

    /// A builder with one claim and no signers.
    fn base_builder<'k>() -> PkixEvidenceBuilder<'static, 'k> {
        let mut pkix = PkixEvidenceBuilder::new();
        pkix.add_claim_by_name("key_identifier".to_string(), Some(ClaimValue::String("k".to_string())))
            .unwrap();
        pkix
    }

    /// Registers a certificate-and-key signer on `builder`, with an optional key ID.
    fn add_certified<'k>(
        builder: &mut PkixEvidenceBuilder<'static, 'k>,
        key: &'k crate::crypto::SigningKey,
        cert: &CryptoCertificate,
        key_id: Option<&[u8]>,
    ) -> Result<(), PkixAttestError> {
        let mut signer = AkSigner::from_certificate(cert.clone(), Vec::new()).with_key(key);
        if let Some(key_id) = key_id {
            signer = signer.with_key_id(key_id.to_vec());
        }
        builder.add_signer(signer)
    }

    /// A signed Evidence from a builder with one claim and one certificate-and-key signer.
    fn signed_by(
        key: &crate::crypto::SigningKey,
        cert: &CryptoCertificate,
        key_id: Option<&[u8]>,
    ) -> SignedPkixEvidence<'static> {
        let mut builder = base_builder();
        add_certified(&mut builder, key, cert, key_id).unwrap();
        builder.sign().unwrap()
    }

    fn spki_of(key: &crate::crypto::SigningKey) -> Vec<u8> {
        use crate::crypto::Signer;
        key.subject_public_key_info_der().unwrap()
    }

    fn ak_spki_claims(builder: &PkixEvidenceBuilder<'_, '_>) -> usize {
        builder
            .elements()
            .iter()
            .flat_map(|element| element.claims())
            .filter(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI)
            .count()
    }

    #[test]
    fn test_add_signer_rejects_bad_signers_and_leaves_the_builder_unchanged() {
        use crate::crypto::CryptoError;
        let (k1, c1) = signing_fixtures("CN=AK");
        let (k2, c2) = signing_fixtures("CN=Different");

        let mut builder = base_builder();
        add_certified(&mut builder, &k1, &c1, Some(b"id1")).unwrap();
        let before = builder.to_tbs_evidence().unwrap();

        let rejections = [
            // A second certificate with a different subject DN.
            (
                AkSigner::from_certificate(c2.clone(), Vec::new()).with_key(&k2),
                PkixAttestError::MultipleAKCertificateDNsMustMatch,
            ),
            // A key that does not match the certificate.
            (
                AkSigner::from_certificate(c1.clone(), Vec::new()).with_key(&k2),
                PkixAttestError::Crypto(CryptoError::CertificateKeyMismatch),
            ),
            // The same SPKI twice.
            (AkSigner::from_spki(spki_of(&k1)).with_key(&k1), PkixAttestError::DuplicateSigner),
            // A key that does not match the SPKI.
            (AkSigner::from_spki(spki_of(&k2)).with_key(&k1), PkixAttestError::SignerKeyMismatch),
            (AkSigner::from_spki(spki_of(&k2)).with_key_id(Vec::new()), PkixAttestError::EmptyKeyId),
            (AkSigner::from_spki(vec![1, 2, 3]), PkixAttestError::InvalidClaimValue),
        ];
        for (signer, expected) in rejections {
            assert_eq!(builder.add_signer(signer), Err(expected));
            assert_eq!(builder.to_tbs_evidence().unwrap(), before, "a failed add_signer leaves the builder unchanged");
        }
        assert_eq!(ak_spki_claims(&builder), 1);
    }

    #[test]
    fn test_sign_requires_a_signer() {
        assert_eq!(base_builder().sign().map(|_| ()), Err(PkixAttestError::NoSigners));
    }

    #[test]
    fn test_two_signers_give_two_ak_spki_claims_and_two_valid_signatures() {
        let (k1, c1) = signing_fixtures("CN=AK");
        let (k2, c2) = signing_fixtures("CN=AK");
        let mut builder = base_builder();
        add_certified(&mut builder, &k1, &c1, None).unwrap();
        builder.add_signer(AkSigner::from_certificate(c2.clone(), Vec::new()).with_key(&k2)).unwrap();
        let signed = builder.sign().unwrap();

        let tbs = signed.tbs();
        let spkis: Vec<_> = tbs
            .reported_elements
            .iter()
            .flat_map(|element| element.claims.iter())
            .filter(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI)
            .map(|claim| claim.value.as_bytes().to_vec())
            .collect();
        assert_eq!(spkis, vec![spki_of(&k1), spki_of(&k2)]);

        assert!(signed.pending_signers().is_empty());
        assert_eq!(signed.signature_count(), 2);
        for (block, key) in signed.signatures().iter().zip([&k1, &k2]) {
            let public_key = PublicKey::from_spki_der(&spki_of(key)).unwrap();
            assert_eq!(signed.verify_signature_block(block, &public_key), Ok(()));
        }
        assert!(signed.encode().is_ok());
    }

    #[test]
    fn test_add_signer_collides_with_ak_spki_claims_from_other_sources() {
        use base64::Engine;
        let (key, _) = signing_fixtures("CN=AK");
        let spki = spki_of(&key);

        let mut by_name = base_builder();
        by_name
            .add_claim_by_name(
                "ak-spki".to_string(),
                Some(ClaimValue::String(base64::engine::general_purpose::STANDARD.encode(&spki))),
            )
            .unwrap();
        let before = by_name.to_tbs_evidence().unwrap();
        assert_eq!(
            by_name.add_signer(AkSigner::from_spki(spki.clone()).with_key(&key)),
            Err(PkixAttestError::DuplicateSigner)
        );
        assert_eq!(by_name.to_tbs_evidence().unwrap(), before);

        let mut by_oid = base_builder();
        by_oid
            .add_claim_by_oid(&oids::ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI, Some(ClaimValue::Bytes(spki.clone())))
            .unwrap();
        let before = by_oid.to_tbs_evidence().unwrap();
        assert_eq!(by_oid.add_signer(AkSigner::from_spki(spki)), Err(PkixAttestError::DuplicateSigner));
        assert_eq!(by_oid.to_tbs_evidence().unwrap(), before);
    }

    #[test]
    fn test_signer_identifier_forms() {
        let (key, _) = signing_fixtures("CN=AK");
        let (key2, _) = signing_fixtures("CN=AK");
        let (key3, cert3) = signing_fixtures("CN=AK");
        let mut builder = base_builder();
        builder.add_signer(AkSigner::from_spki(spki_of(&key)).with_key(&key)).unwrap();
        builder.add_signer(AkSigner::from_spki(spki_of(&key2)).with_key_id(b"kid".to_vec()).with_key(&key2)).unwrap();
        add_certified(&mut builder, &key3, &cert3, None).unwrap();
        let evidence = builder.sign().unwrap().evidence().unwrap();
        assert!(evidence.signatures[0].sid.subject_public_key_info.is_some());
        assert!(evidence.signatures[1].sid.subject_public_key_info.is_none());
        assert_eq!(evidence.signatures[1].sid.key_id.as_ref().unwrap().as_ref(), b"kid");
        assert!(evidence.signatures[2].sid.certificate.is_some());
        assert!(evidence.signatures[2].sid.subject_public_key_info.is_none());
    }

    #[test]
    fn test_external_signature_and_pending_signers() {
        use crate::crypto::{Signer, SigningAlg, SigningKey};
        use crate::crypto::x509::{SubjectPublicKey, TrustedKeysAndCerts};
        use crate::formats::EvidenceFormat;

        let local = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        let external = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        let external_spki = spki_of(&external);

        // The external signer is registered first, so its block must still come first.
        let mut builder = base_builder();
        builder.add_signer(AkSigner::from_spki(external_spki.clone())).unwrap();
        builder.add_signer(AkSigner::from_spki(spki_of(&local)).with_key(&local)).unwrap();
        let mut signed = builder.sign().unwrap();

        assert_eq!(signed.pending_signers(), vec![Ak::Spki(external_spki.clone())]);
        assert_eq!(signed.encode(), Err(PkixAttestError::PendingSigners));
        assert_eq!(signed.evidence().map(|_| ()), Err(PkixAttestError::PendingSigners));
        assert!(matches!(EvidenceFormat::encode(&signed), Err(FormatError::PkixAttestError(PkixAttestError::PendingSigners))));

        let message = signed.to_be_signed(&external_spki).unwrap();
        assert_eq!(message, signed.tbs_der().unwrap());
        let value = external.sign(&message).unwrap();
        let algorithm = external.algorithm_identifier_der();
        let ak = Ak::Spki(external_spki.clone());

        // Bad attempts leave the object unchanged.
        let before = signed.pending_signers();
        assert_eq!(signed.add_external_signature(&ak, &algorithm, &[]), Err(PkixAttestError::EmptySignature));
        assert_eq!(signed.add_external_signature(&ak, &[1, 2], &value), Err(PkixAttestError::InvalidDerValue));
        assert_eq!(
            signed.add_external_signature(&Ak::Spki(spki_of(&local)), &algorithm, &value),
            Err(PkixAttestError::UnknownSigner),
            "the local signer is not pending"
        );
        assert_eq!(signed.to_be_signed(&[1, 2]), Err(PkixAttestError::InvalidClaimValue));
        assert_eq!(signed.pending_signers(), before);

        signed.add_external_signature(&ak, &algorithm, &value).unwrap();
        assert!(signed.pending_signers().is_empty());
        assert_eq!(
            signed.add_external_signature(&ak, &algorithm, &value),
            Err(PkixAttestError::UnknownSigner),
            "a signer can be completed only once"
        );

        // Registration order, not arrival order.
        let first_spki = signed.signatures()[0].sid.subject_public_key_info.as_ref().unwrap();
        assert_eq!(rasn::der::encode(first_spki).unwrap(), external_spki);

        // The result encodes and the existing verifier accepts both signatures.
        let der = signed.encode().unwrap();
        let decoded = SignedPkixEvidence::from_der(&der, None, None).unwrap();
        let keys: Vec<_> = [&external, &local]
            .iter()
            .map(|key| SubjectPublicKey { spki_der: spki_of(key), public_key: PublicKey::from_spki_der(&spki_of(key)).unwrap() })
            .collect();
        let trust = TrustedKeysAndCerts { ak_keys: &keys, ak_certificates: &[], trust_anchors: &[] };
        let (passed, reports) = decoded.verify(&trust, None, 0);
        assert!(passed, "{reports:?}");
        assert_eq!(reports.len(), 2);
    }

    #[test]
    fn evidence_format_json_round_trip() {
        use crate::formats::EvidenceFormat;
        let json = r#"{"platform":{"vendor":"Acme"},"key":[{"key_identifier":"1","key_extractable":false},{"key_identifier":"2"}]}"#;

        let builder = <PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::from_json(json).unwrap();
        let out = builder.to_json().unwrap();
        let a: serde_json::Value = serde_json::from_str(json).unwrap();
        let b: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(a, b);

        // Signed Evidence is not built from JSON.
        assert!(<SignedPkixEvidence<'static> as EvidenceFormat>::from_json(json).is_err());

        assert!(!<PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::x509_ak_extensions().extended_key_usage.is_empty());
        assert!(<PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::from_json("{\"bogus\":{}}").is_err());
    }

    #[test]
    fn from_json_base64_decodes_bytes_claims() {
        let pkix = PkixEvidenceBuilder::from_json(r#"{ "transaction": { "nonce": "AAEC" } }"#).unwrap();
        let claim = &pkix.elements()[0].claims()[0];
        assert_eq!(claim.value.as_bytes(), [0x04, 0x03, 0x00, 0x01, 0x02]); // OCTET STRING 00 01 02
        assert!(PkixEvidenceBuilder::from_json(r#"{ "transaction": { "nonce": "!!!" } }"#).is_err());
    }

    #[test]
    fn signed_to_json_has_tbs_element_and_signatures() {
        use crate::formats::EvidenceFormat;
        let json = r#"{"platform":{"hwmodel":"eA=="},"transaction":{"nonce":"AAEC"}}"#;
        let (key, cert) = signing_fixtures("CN=AK");
        let mut builder = <PkixEvidenceBuilder<'static, '_> as EvidenceFormat>::from_json(json).unwrap();
        add_certified(&mut builder, &key, &cert, Some(b"kid")).unwrap();
        let signed = builder.sign().unwrap();

        let out: serde_json::Value = serde_json::from_str(&signed.to_json().unwrap()).unwrap();
        // The TBS is the builder's, now with the signer's ak-spki claim.
        let mut expected: serde_json::Value = serde_json::from_str(
            &<PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::from_json(json).unwrap().to_json().unwrap(),
        )
        .unwrap();
        assert_eq!(out["TbsEvidence"]["platform"], expected["platform"]);
        assert_eq!(out["TbsEvidence"]["transaction"]["nonce"], expected["transaction"]["nonce"]);
        assert!(out["TbsEvidence"]["transaction"]["ak-spki"].is_string(), "{out}");
        expected["transaction"]["ak-spki"] = out["TbsEvidence"]["transaction"]["ak-spki"].clone();
        assert_eq!(out["TbsEvidence"], expected);
        assert_eq!(out["signatures"].as_array().unwrap().len(), 1);
        let block = &out["signatures"][0];
        assert_eq!(block["sid"]["keyId"], "a2lk"); // base64("kid")
        assert!(block["sid"]["certificate"].is_string());
        assert!(block["signatureAlgorithm"]["algorithm"].is_string());
        assert!(block["signatureValue"].is_string());

        // Signed Evidence is never read back from JSON.
        assert!(<SignedPkixEvidence<'static> as EvidenceFormat>::from_json(&signed.to_json().unwrap()).is_err());
    }

    #[test]
    fn from_json_parses_time_claims() {
        use crate::formats::EvidenceFormat;
        // Integer seconds and RFC 3339 are equivalent.
        let a = PkixEvidenceBuilder::from_json(r#"{ "transaction": { "timestamp": 1763726400 } }"#).unwrap();
        let b = PkixEvidenceBuilder::from_json(r#"{ "transaction": { "timestamp": "2025-11-21T12:00:00Z" } }"#).unwrap();
        let c = PkixEvidenceBuilder::from_json(r#"{ "transaction": { "timestamp": "2025-11-21T07:00:00-05:00" } }"#).unwrap();
        assert_eq!(a.elements(), b.elements());
        assert_eq!(a.elements(), c.elements());
        // The "iat" alias works too.
        assert!(PkixEvidenceBuilder::from_json(r#"{ "transaction": { "iat": 1763726400 } }"#).is_ok());

        // to_json writes integer seconds, which round-trips.
        let out = <PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::to_json(&a).unwrap();
        assert_eq!(out, r#"{"transaction":{"timestamp":1763726400}}"#);
        let again = PkixEvidenceBuilder::from_json(&out).unwrap();
        assert_eq!(again.elements(), a.elements());

        for bad in [
            r#"{ "transaction": { "timestamp": -1 } }"#,
            r#"{ "transaction": { "timestamp": 1.5 } }"#,
            r#"{ "transaction": { "timestamp": "yesterday" } }"#,
            r#"{ "transaction": { "timestamp": "1969-12-31T23:59:59Z" } }"#,
            r#"{ "transaction": { "timestamp": true } }"#,
        ] {
            assert!(PkixEvidenceBuilder::from_json(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn evidence_format_encode_decode_round_trips() {
        use crate::formats::EvidenceFormat;
        let json = r#"{"platform":{"vendor":"Acme"},"transaction":{"nonce":"AAEC"},"key":[{"key_identifier":"1"}]}"#;

        // Builder <-> TbsEvidence DER.
        let builder = <PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::from_json(json).unwrap();
        let tbs_der = EvidenceFormat::encode(&builder).unwrap();
        assert_eq!(tbs_der, rasn::der::encode(&builder.to_tbs_evidence().unwrap()).unwrap());
        let decoded = <PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::decode(&tbs_der).unwrap();
        assert_eq!(decoded.elements(), builder.elements());
        assert!(<PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::decode(&tbs_der[..tbs_der.len() - 1]).is_err());
        let mut trailing = tbs_der.clone();
        trailing.push(0);
        assert!(<PkixEvidenceBuilder<'static, 'static> as EvidenceFormat>::decode(&trailing).is_err());
        // Empty evidence can't be encoded.
        assert!(EvidenceFormat::encode(&PkixEvidenceBuilder::new()).is_err());

        // Signed <-> Evidence DER.
        let (key, cert) = signing_fixtures("CN=AK");
        let mut builder = <PkixEvidenceBuilder<'static, '_> as EvidenceFormat>::from_json(json).unwrap();
        add_certified(&mut builder, &key, &cert, None).unwrap();
        let signed = builder.sign().unwrap();
        let der = EvidenceFormat::encode(&signed).unwrap();
        assert_eq!(der, signed.encode().unwrap());
        let back = <SignedPkixEvidence<'static> as EvidenceFormat>::decode(&der).unwrap();
        assert_eq!(back.signature_count(), 1);
        assert_eq!(back.tbs(), signed.tbs());
        assert!(<SignedPkixEvidence<'static> as EvidenceFormat>::decode(&der[..der.len() - 1]).is_err());
    }

    #[test]
    fn verify_signature_checks_the_signature_over_the_tbs() {
        use crate::crypto::Signer;
        let (key, cert) = signing_fixtures("CN=AK");
        let public_key = PublicKey::from_spki_der(&key.subject_public_key_info_der().unwrap()).unwrap();
        let signed = signed_by(&key, &cert, Some(b"kid"));
        let block = signed.signatures()[0].clone();

        // Right key, untouched evidence.
        assert_eq!(signed.verify_signature_block(&block, &public_key), Ok(()));

        // A different key.
        let (other_key, _) = signing_fixtures("CN=Other");
        let other_public = PublicKey::from_spki_der(&other_key.subject_public_key_info_der().unwrap()).unwrap();
        assert!(matches!(
            signed.verify_signature_block(&block, &other_public),
            Err(PkixAttestError::Crypto(_))
        ));

        // The same block over a different TBS.
        let (other_signer, other_cert) = signing_fixtures("CN=AK");
        let mut other_builder = PkixEvidenceBuilder::from_json(r#"{"platform":{"vendor":"other"}}"#).unwrap();
        add_certified(&mut other_builder, &other_signer, &other_cert, None).unwrap();
        let other_evidence = other_builder.sign().unwrap();
        assert!(matches!(
            other_evidence.verify_signature_block(&block, &public_key),
            Err(PkixAttestError::Crypto(_))
        ));

        // A flipped bit in the signature value.
        let mut value = block.signature_value.to_vec();
        value[0] ^= 1;
        let tampered = asn1::SignatureBlock::new(block.sid.clone(), block.signature_algorithm.clone(), value.into());
        assert!(matches!(
            signed.verify_signature_block(&tampered, &public_key),
            Err(PkixAttestError::Crypto(_))
        ));
    }

    #[test]
    fn key_purpose_takes_capability_names_asn1_names_and_dotted_oids() {
        use crate::formats::EvidenceFormat;
        let sign_dotted = oids::ID_EVIDENCE_KEY_CAPABILITY_SIGN.to_string();
        let json = format!(
            r#"{{ "key": [ {{ "key_identifier": "k",
                 "key_purpose": ["sign", "VERIFY", "id-evidence-key-capability-derive", "{sign_dotted}", "1.2.3.4"] }} ] }}"#
        );
        let builder = PkixEvidenceBuilder::from_json(&json).unwrap();

        // What went on the wire: the capability OIDs, plus the custom one the draft allows.
        let claim = builder.elements()[0].claims().iter().find(|c| c.claim_type == *oids::ID_EVIDENCE_CLAIM_KEY_PURPOSE).unwrap();
        let purposes: asn1::KeyPurposes = rasn::der::decode(claim.value.as_bytes()).unwrap();
        let expected = [
            oids::ID_EVIDENCE_KEY_CAPABILITY_SIGN.clone(),
            oids::ID_EVIDENCE_KEY_CAPABILITY_VERIFY.clone(),
            oids::ID_EVIDENCE_KEY_CAPABILITY_DERIVE.clone(),
            oids::ID_EVIDENCE_KEY_CAPABILITY_SIGN.clone(),
            oids::parse_oid("1.2.3.4").unwrap(),
        ];
        assert_eq!(purposes.0, expected);

        // On the way out the draft's names are used, and OIDs the draft does not define stay dotted.
        let out: serde_json::Value = serde_json::from_str(&EvidenceFormat::to_json(&builder).unwrap()).unwrap();
        assert_eq!(
            out["key"][0]["key_purpose"],
            serde_json::json!(["sign", "verify", "derive", "sign", "1.2.3.4"])
        );

        // ... and what comes out can be read back to the same evidence.
        let again = PkixEvidenceBuilder::from_json(&EvidenceFormat::to_json(&builder).unwrap()).unwrap();
        assert_eq!(again.elements(), builder.elements());
    }

    #[test]
    fn key_purpose_rejects_unknown_names_and_non_strings() {
        for bad in [
            r#"{ "key": [ { "key_identifier": "k", "key_purpose": ["not-a-capability"] } ] }"#,
            r#"{ "key": [ { "key_identifier": "k", "key_purpose": ["CKA_SIGN"] } ] }"#,
            r#"{ "key": [ { "key_identifier": "k", "key_purpose": [4] } ] }"#,
            r#"{ "key": [ { "key_identifier": "k", "key_purpose": "sign" } ] }"#,
        ] {
            assert!(PkixEvidenceBuilder::from_json(bad).is_err(), "{bad}");
        }
        // An empty list is a valid, empty SEQUENCE OF.
        assert!(PkixEvidenceBuilder::from_json(r#"{ "key": [ { "key_identifier": "k", "key_purpose": [] } ] }"#).is_ok());
    }
}
