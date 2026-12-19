use crate::codecs;
use chrono::Datelike;
use rasn::prelude::{Any, GeneralizedTime, Integer, ObjectIdentifier, OctetString, Utf8String};
use rasn_pkix::{AlgorithmIdentifier, Certificate, SubjectPublicKeyInfo};
use crate::attester::ClaimValue;
use crate::formats::{FormatError, FormatMetadata};
#[cfg(feature = "allow_lenient_parsing")]
use crate::formats::Strictness;
use crate::{formats, Signer};
use crate::formats::pkixattest::known_claims::{ClaimConfig, KnownClaimTypes, BUILTIN_CLAIM_TYPES};
use crate::formats::pkixattest::known_elements::{KnownElementTypes, BUILTIN_ELEMENT_TYPES};
use crate::formats::pkixattest::{PkixAttestError, asn1, validate_claim_der, oids};

use oids::{parse_oid, valid_oid_arcs};
use bouncycastle_utils::ct;
use crate::crypto::{CryptoError, ExtensionRequests, PublicKey};
use crate::codecs::der::{decode_der_exact, encode_any, is_canonical_der};
use crate::crypto::x509::Certificate as CryptoCertificate;
use crate::formats::pkixattest::asn1::ReportedClaim;
use crate::formats::pkixattest::parser::unrecognized_items;

#[cfg(feature = "allow_lenient_parsing")]
mod lenient;

const PKIX_ATTEST_METADATA: FormatMetadata = FormatMetadata {
    name: "PkixAttest",
    description: "A key attestation evidence format standardized by the IETF in draft-ietf-rats-pkix-key-attestation-08 for an HSM to describe keys it holds as well as the platform environment.",
    pem_label: None,
};

/// Metadata of signed Evidence, which has a PEM form; [`PKIX_ATTEST_METADATA`] describes the unsigned payload.
const PKIX_ATTEST_SIGNED_METADATA: FormatMetadata = FormatMetadata {
    pem_label: Some(formats::EVIDENCE_PEM_LABEL),
    ..PKIX_ATTEST_METADATA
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
            return Err(PkixAttestError::invalid_object_identifier());
        }
        if element.claims.is_empty() {
            return Err(PkixAttestError::empty_element());
        }

        let duplicate_exists = self.elements.iter().any(|existing| existing.oid == element.oid);
        let duplicates_allowed = self.known_element_types.get_by_oid(&element.oid)
            .map_or(true, |config| config.duplicates_allowed);
        if duplicate_exists && !duplicates_allowed {
            if self.replace_if_dup {
                self.elements.retain(|existing| existing.oid != element.oid);
            } else {
                return Err(PkixAttestError::duplicate_not_allowed());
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
            None => Err(PkixAttestError::claim_type_unknown()),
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
            None => Err(PkixAttestError::claim_type_unknown()),
        }
    }

    /// Add a claim with a provided [ClaimConfig].
    /// Works even if the claim type is not in the known list: claims are an extension point of the draft. A
    /// receiver recognizes the claim, also when decoding Strict, if its own registry has the same config (see
    /// [`SignedPkixEvidence::from_der`]).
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
                None => return Err(PkixAttestError::element_type_unknown()),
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
            .ok_or_else(PkixAttestError::element_type_unknown)?;
        let mut element = Element::new(element_config.oid.clone(), self.known_claim_types);
        for (name, value) in claims {
            let claim_config = self
                .known_claim_types
                .get_by_name(name.as_str())
                .ok_or_else(PkixAttestError::claim_type_unknown)?;
            if claim_config.element_type != element_config.oid {
                return Err(PkixAttestError::claim_element_mismatch());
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
            return Err(PkixAttestError::no_reported_elements());
        }
        let mut elements = Vec::with_capacity(self.elements.len());
        for element in &self.elements {
            if element.claims.is_empty() {
                return Err(PkixAttestError::empty_element());
            }
            elements.push(asn1::ReportedElement::new(element.oid.clone(), element.claims.clone()));
        }
        let tbs = asn1::TbsEvidence::new(Integer::from(1), elements);
        tbs.validate()?;
        Ok(tbs)
    }

    /// Registers one Attestation Key that will sign the Evidence.
    /// Can be called multiple times to produce multiple signatures.
    ///
    /// Runs every check that does not need a signature, then adds one `ak-spki` claim (the AK's
    /// SPKI) to the transaction element, creating the element if needed.
    ///
    /// The checks are:
    /// - this builder's element registry defines the transaction element, which holds the
    ///   `ak-spki` claim ([`PkixAttestError::InvalidInput`]);
    /// - the key ID, if given, is not empty ([`PkixAttestError::InvalidInput`]);
    /// - the SPKI is a well-formed DER SubjectPublicKeyInfo ([`PkixAttestError::InvalidInput`]);
    ///   its algorithm is not checked, so an AK of a type LibAttest does not support can still be
    ///   signed for with [`SignedPkixEvidence::add_external_signature`];
    /// - with a key and a certificate, the certificate matches the key
    ///   (`Certificate::check_matches_signer`, giving [`PkixAttestError::InvalidInput`]);
    /// - with a key and an SPKI, the key's SPKI equals it ([`PkixAttestError::InvalidInput`]);
    /// - with a certificate, its subject matches that of every previously registered certificate
    ///   ([`PkixAttestError::InvalidInput`]);
    /// - the SPKI differs from the value of every `ak-spki` claim already in this builder,
    ///   whether it came from an earlier `add_signer`, from the claim methods, from JSON or from
    ///   a decoded builder ([`PkixAttestError::InvalidInput`]).
    ///
    /// On any error, `self` is unchanged.
    pub fn add_signer(&mut self, signer: AkSigner<'k>) -> Result<(), PkixAttestError> {
        let AkSigner { ak, key_id, key } = signer;
        // The ak-spki claim goes in the transaction element, so the registry must know it.
        if self.known_element_types.get_by_oid(&oids::ID_EVIDENCE_ELEMENT_TRANSACTION).is_none() {
            return Err(PkixAttestError::element_type_unknown());
        }
        if matches!(key_id.as_deref(), Some([])) {
            return Err(PkixAttestError::empty_key_id());
        }
        let spki = ak_spki_der(&ak)?;
        let ak = match ak {
            Ak::Spki(_) => Ak::Spki(spki.clone()),
            certificate => certificate,
        };

        if let Ak::Certificate { certificate, chain } = &ak {
            certificate.to_rasn_certificate().map_err(PkixAttestError::crypto_input)?;
            for intermediate in chain {
                intermediate.to_rasn_certificate().map_err(PkixAttestError::crypto_input)?;
            }
            if let Some(key) = key {
                certificate.check_matches_signer(key).map_err(PkixAttestError::crypto_input)?;
            }
            super::check_signer_subject(self.signers.iter().filter_map(|s| s.ak.leaf_certificate()), certificate)?;
        } else if let Some(key) = key {
            let key_spki = key.subject_public_key_info_der().map_err(PkixAttestError::crypto_input)?;
            if !ct::ct_eq_bytes(&canonical_spki(&key_spki)?, &spki) {
                return Err(PkixAttestError::signer_key_mismatch());
            }
        }

        // Compare against every claim, rather than stopping at the first match.
        let mut duplicate = false;
        for existing in self.ak_spki_claim_values() {
            duplicate |= ct::ct_eq_bytes(&existing, &spki);
        }
        if duplicate {
            return Err(PkixAttestError::duplicate_signer());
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

    /// Freezes the To-Be-Signed Evidence (which must already contain one `ak-spki` claim per registered signer) and
    /// signs it, in registration order, with every signer that has a key. A signer without a key
    /// is pending in the result: see [`SignedPkixEvidence::pending_signers`].
    ///
    /// Consumes the builder, so the frozen TBS cannot be changed afterwards, and the keys are not
    /// kept. On any error nothing is produced, and the builder is gone either way.
    ///
    /// The signer identifier written for each signer carries the key ID if one was given, and the
    /// AK certificate if there is one; the SPKI only when there is neither.
    pub fn sign(self) -> Result<SignedPkixEvidence<'a>, PkixAttestError> {
        // Guard to prevent producing a no-signers SignedPkixEvidence
        if self.signers.is_empty() {
            return Err(PkixAttestError::no_signers());
        }
        // Freeze the TBS, which already holds one ak-spki claim per signer; every signer signs these bytes.
        let tbs = self.to_tbs_evidence()?;
        let tbs_der = codecs::der::encode(&tbs).map_err(|_| PkixAttestError::tbs_encoding())?;

        let mut signers = Vec::with_capacity(self.signers.len());
        let mut signatures = Vec::new();
        let mut intermediates: Vec<Certificate> = Vec::new();
        // The DER of each entry of `intermediates`, to carry each distinct certificate once.
        let mut intermediate_ders: Vec<Vec<u8>> = Vec::new();
        // Visit signers in registration order, which is also the order of the signature blocks.
        for signer in self.signers {
            // A certified AK: carry its certificate in the sid and its chain in intermediateCertificates.
            let certificate = match &signer.ak {
                Ak::Certificate { certificate, chain } => {
                    for intermediate in chain {
                        // Several signers may share intermediates; carry each one once.
                        let mut carried = false;
                        for existing in &intermediate_ders {
                            carried |= ct::ct_eq_bytes(existing, intermediate.der());
                        }
                        if !carried {
                            intermediates.push(intermediate.to_rasn_certificate().map_err(PkixAttestError::crypto_input)?);
                            intermediate_ders.push(intermediate.der().to_vec());
                        }
                    }
                    Some(certificate.to_rasn_certificate().map_err(PkixAttestError::crypto_input)?)
                }
                Ak::Spki(_) => None,
            };

            // The SPKI goes in the sid only when there is neither a key ID nor a certificate.
            let subject_public_key_info = if signer.key_id.is_none() && certificate.is_none() {
                Some(decode_der_exact::<SubjectPublicKeyInfo>(&ak_spki_der(&signer.ak)?).map_err(|_| PkixAttestError::invalid_claim_value())?)
            } else {
                None
            };
            let sid = asn1::SignerIdentifier::new(
                signer.key_id.as_deref().map(OctetString::from_slice),
                subject_public_key_info,
                certificate,
            );

            // Sign locally if a key is attached; otherwise the signer stays pending for add_external_signature.
            if let Some(key) = signer.key {
                let algorithm = codecs::der::decode_der_exact::<AlgorithmIdentifier>(&key.algorithm_identifier_der())
                    .map_err(|_| PkixAttestError::evidence_encoding())?;
                let signature_value = key.sign(&tbs_der).map_err(PkixAttestError::crypto_signer)?;
                if signature_value.is_empty() {
                    return Err(PkixAttestError::Signer("The signer returned an empty signature.".into()));
                }
                signatures.push(asn1::SignatureBlock::new(sid.clone(), algorithm, OctetString::from(signature_value)));
            }
            // Keep the sid, so an external signature added later uses the same signer identifier.
            signers.push(SignerSlot { ak: signer.ak, sid, completed: signer.key.is_some() });
        }

        // The keys are not kept: SignerSlot holds only the AK, its sid and whether it has signed.
        let signed = SignedPkixEvidence::new(
            tbs,
            signatures,
            intermediates,
            signers,
            self.known_element_types,
            self.known_claim_types,
        );
        #[cfg(debug_assertions)]
        signed.debug_check_complete()?;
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
        ak_spki_der(&self.ak).is_ok_and(|spki| ct::ct_eq_bytes(&spki, canonical_spki))
    }
}

/// Canonical DER of a SubjectPublicKeyInfo: decoded, then re-encoded.
fn canonical_spki(der: &[u8]) -> Result<Vec<u8>, PkixAttestError> {
    let spki = decode_der_exact::<SubjectPublicKeyInfo>(der).map_err(|_| PkixAttestError::invalid_claim_value())?;
    codecs::der::encode(&spki).map_err(|_| PkixAttestError::invalid_claim_value())
}

/// The canonical DER SPKI of an AK.
fn ak_spki_der(ak: &Ak) -> Result<Vec<u8>, PkixAttestError> {
    match ak {
        Ak::Certificate { certificate, .. } => canonical_spki(
            &certificate.subject_public_key_info_der().map_err(PkixAttestError::crypto_input)?,
        ),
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

    /// The mode this Evidence was decoded with; Strict for Evidence that was built, not decoded.
    #[cfg(feature = "allow_lenient_parsing")]
    strictness: Strictness,
}

impl<'a> SignedPkixEvidence<'a> {
    /// The one place a `SignedPkixEvidence` is constructed. Evidence that was built, or decoded by a Strict
    /// decoder, is Strict.
    fn new(
        tbs: asn1::TbsEvidence,
        signatures: Vec<asn1::SignatureBlock>,
        intermediates_certs: Vec<Certificate>,
        signers: Vec<SignerSlot>,
        known_element_types: &'a KnownElementTypes,
        known_claim_types: &'a KnownClaimTypes,
    ) -> Self {
        Self {
            tbs,
            signatures,
            intermediates_certs,
            signers,
            known_element_types,
            known_claim_types,
            #[cfg(feature = "allow_lenient_parsing")]
            strictness: Strictness::Strict,
        }
    }

    /// Decodes received PKIX Evidence. This is Strict: an element or claim that is not in the registries is
    /// [`PkixAttestError::Unrecognized`].
    ///
    /// The input must be canonical DER with no trailing data, and must validate.
    ///
    /// `None` for either registry will use the built-in list.
    pub fn from_der(
        der: &[u8],
        known_element_types: Option<&'a KnownElementTypes>,
        known_claim_types: Option<&'a KnownClaimTypes>,
    ) -> Result<Self, PkixAttestError> {
        let evidence = Self::decode_checked(der)?;
        let known_element_types = known_element_types.unwrap_or(&BUILTIN_ELEMENT_TYPES);
        let known_claim_types = known_claim_types.unwrap_or(&BUILTIN_CLAIM_TYPES);
        if let Some(item) = unrecognized_items(&evidence.tbs, known_element_types, known_claim_types).next() {
            return Err(PkixAttestError::Unrecognized(item));
        }
        Ok(Self::from_checked(evidence, known_element_types, known_claim_types))
    }

    /// Everything that every decoding mode requires of received Evidence: canonical DER with no trailing data,
    /// a valid structure, and certificates that parse.
    fn decode_checked(der: &[u8]) -> Result<asn1::Evidence, PkixAttestError> {
        let invalid_encoding = |message: String| PkixAttestError::InvalidEncoding(message);
        let (evidence, remainder) = codecs::der::decode_with_remainder::<asn1::Evidence>(der)
            .map_err(|error| invalid_encoding(format!("invalid PKIX Evidence DER: {error}")))?;
        if !remainder.is_empty() {
            return Err(invalid_encoding("trailing data after PKIX Evidence".to_string()));
        }

        let canonical = codecs::der::encode(&evidence)
            .map_err(|error| invalid_encoding(format!("invalid PKIX Evidence DER: {error}")))?;
        if !ct::ct_eq_bytes(&canonical, der) {
            return Err(invalid_encoding("PKIX Evidence is not canonical DER".to_string()));
        }

        evidence.validate().map_err(PkixAttestError::profile_violation)?;

        // Intermediates must be canonical, decodable certificates.
        for (index, certificate) in evidence.intermediate_certificates.iter().flatten().enumerate() {
            let invalid_certificate =
                || invalid_encoding(format!("intermediate certificate {index} is invalid or non-canonical"));
            let certificate_der =
                codecs::der::encode::<Certificate>(certificate).map_err(|_| invalid_certificate())?;
            CryptoCertificate::from_der(&certificate_der).map_err(|_| invalid_certificate())?;
        }
        Ok(evidence)
    }

    /// Evidence that passed [`Self::decode_checked`], and whatever the caller's mode allows of its unrecognized
    /// items.
    fn from_checked(
        evidence: asn1::Evidence,
        known_element_types: &'a KnownElementTypes,
        known_claim_types: &'a KnownClaimTypes,
    ) -> Self {
        Self::new(
            evidence.tbs,
            evidence.signatures,
            evidence.intermediate_certificates.unwrap_or_default(),
            Vec::new(),
            known_element_types,
            known_claim_types,
        )
    }

    /// Decodes received PKIX Evidence from PEM: one block labelled `EVIDENCE` (see
    /// [`formats::EVIDENCE_PEM_LABEL`] and [`codecs::pem`]), holding what [`Self::from_der`] accepts. Anything else is [`PkixAttestError::InvalidEncoding`].
    pub fn from_pem(
        text: &str,
        known_element_types: Option<&'a KnownElementTypes>,
        known_claim_types: Option<&'a KnownClaimTypes>,
    ) -> Result<Self, PkixAttestError> {
        let der = Self::unwrap_pem(text)?;
        Self::from_der(&der, known_element_types, known_claim_types)
    }

    /// The DER inside one `EVIDENCE` PEM block.
    fn unwrap_pem(text: &str) -> Result<Vec<u8>, PkixAttestError> {
        formats::unwrap_evidence_pem(text.as_bytes())
            .map_err(|error| PkixAttestError::InvalidEncoding(error.0))
    }

    /// The Evidence as PEM: one block labelled `EVIDENCE`, with [`Self::encode`]'s DER inside. Fails with
    /// [`PkixAttestError::Incomplete`] while any signer is still waiting for a signature.
    pub fn to_pem(&self) -> Result<String, PkixAttestError> {
        codecs::pem::encode(formats::EVIDENCE_PEM_LABEL, &self.encode()?)
            .map_err(|error| PkixAttestError::InvalidInput(error.0))
    }

    pub fn known_element_types(&self) -> &'a KnownElementTypes {
        self.known_element_types
    }

    pub fn known_claim_types(&self) -> &'a KnownClaimTypes {
        self.known_claim_types
    }

    /// The Evidence's elements, in document order, as the [`Element`]s that
    /// [`PkixEvidenceBuilder::elements`] gives for a builder, so claims are read the same way
    /// from both, for example to appraise a nonce after verification.
    ///
    /// Elements and claims that this evidence's registries do not recognize are included as
    /// decoded (only the decoders that accept them, which need the `allow_lenient_parsing` feature, can
    /// produce such Evidence). Each element is a copy: changing it does not change the Evidence.
    pub fn elements(&self) -> Vec<Element<'a>> {
        self.tbs
            .reported_elements
            .iter()
            .map(|reported| Element {
                oid: reported.element_type.clone(),
                claims: reported.claims.clone(),
                known_claim_types: self.known_claim_types,
            })
            .collect()
    }

    /// DER encoding of the TBS; the bytes that are signed.
    pub fn tbs_der(&self) -> Result<Vec<u8>, PkixAttestError> {
        codecs::der::encode(&self.tbs).map_err(|_| PkixAttestError::tbs_encoding())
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
            .filter_map(|certificate| codecs::der::encode(certificate).ok())
            .filter_map(|der| CryptoCertificate::from_der(&der).ok())
            .collect()
    }

    pub fn signature_count(&self) -> usize {
        self.signatures.len()
    }

    /// Signers still waiting for a signature, each as registered (with its SPKI in canonical DER).
    pub fn pending_signers(&self) -> Vec<Ak> {
        self.signers.iter().filter(|slot| !slot.completed).map(|slot| slot.ak.clone()).collect()
    }

    /// Attach a signature made elsewhere for a pending signer.
    ///
    /// This is a supported pathway for signatures whose algorithm LibAttest doesn't implement or
    /// whose private key is not available to LibAttest; for example when the signature needs to be
    /// performed in an offboard HSM or TPM.
    ///The signature is not verified: it is recorded as given.
    ///
    /// `ak` names the pending signer by its SPKI (from the certificate for [`Ak::Certificate`]),
    /// compared in canonical DER; the rest of the `Ak` is not compared. `signature_algorithm_der`
    /// is the DER `AlgorithmIdentifier` to record.
    ///
    /// # Errors
    /// Fails with [`PkixAttestError::InvalidInput`] if `ak` is not a pending signer of this object,
    /// the value is empty, or the algorithm identifier is malformed.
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
            .ok_or_else(PkixAttestError::unknown_signer)?;
        if signature_value.is_empty() {
            return Err(PkixAttestError::empty_signature());
        }
        let algorithm = decode_der_exact::<AlgorithmIdentifier>(signature_algorithm_der)
            .map_err(|_| PkixAttestError::invalid_der_value())?;
        let block = asn1::SignatureBlock::new(
            self.signers[index].sid.clone(),
            algorithm,
            OctetString::from(signature_value.to_vec()),
        );

        // Every check is done, so nothing below can fail: `self` is changed only on success.
        let position = self.signers[..index].iter().filter(|slot| slot.completed).count();
        self.signatures.insert(position, block);
        self.signers[index].completed = true;
        #[cfg(debug_assertions)]
        self.debug_check_complete()?;
        Ok(())
    }

    /// Cryptographically verifies the signature in `block` over this evidence's TBS, using `key`.
    ///
    /// This checks only the signature; trust in `key` is [`SignedPkixEvidence::verify`]'s concern.
    /// `block` need not even be one of this evidence's own blocks.
    pub(super) fn verify_signature_block(&self, block: &asn1::SignatureBlock, key: &PublicKey) -> Result<(), CryptoError> {
        let encoding_error = |error: codecs::CodecError| CryptoError::Encoding(error.to_string());
        let algorithm_der = codecs::der::encode(&block.signature_algorithm).map_err(encoding_error)?;
        let tbs_der = codecs::der::encode(&self.tbs).map_err(encoding_error)?;
        key.verify(&algorithm_der, &tbs_der, block.signature_value.as_ref())
    }

    /// The assembled Evidence. Fails with [`PkixAttestError::Incomplete`] while any signer
    /// is still waiting for a signature.
    pub fn evidence(&self) -> Result<asn1::Evidence, PkixAttestError> {
        if self.signers.iter().any(|slot| !slot.completed) {
            return Err(PkixAttestError::pending_signers());
        }
        Ok(asn1::Evidence::new(
            self.tbs.clone(),
            self.signatures.clone(),
            (!self.intermediates_certs.is_empty()).then(|| self.intermediates_certs.clone()),
        ))
    }

    /// DER-encode the complete Evidence. Repeatable; reuses the frozen TBS. Fails with
    /// [`PkixAttestError::Incomplete`] while any signer is still waiting for a signature.
    pub fn encode(&self) -> Result<Vec<u8>, PkixAttestError> {
        let der = codecs::der::encode(&self.evidence()?).map_err(|_| PkixAttestError::evidence_encoding())?;
        #[cfg(debug_assertions)]
        self.debug_check_der(&der)?;
        Ok(der)
    }

    /// Debug-build check (`cfg(debug_assertions)`) of Evidence that is complete, that is, has no pending signer:
    /// it must encode, and pass every check of [`Self::from_der`] except that its elements and claims are in the
    /// registries. Everything that this checks is already guaranteed by the code that built the Evidence, so it
    /// only catches a future change that breaks one of those guarantees.
    ///
    /// Elements and claims are an extension point of the draft: a caller may add ones of its own, for example with
    /// [`PkixEvidenceBuilder::add_claim_by_config`], that the registries do not have.
    #[cfg(debug_assertions)]
    fn debug_check_complete(&self) -> Result<(), PkixAttestError> {
        if !self.pending_signers().is_empty() {
            return Ok(());
        }
        let der = codecs::der::encode(&self.evidence()?).map_err(|_| PkixAttestError::evidence_encoding())?;
        self.debug_check_der(&der)
    }

    /// The decoding half of [`Self::debug_check_complete`], for DER that has been encoded already.
    #[cfg(debug_assertions)]
    fn debug_check_der(&self, der: &[u8]) -> Result<(), PkixAttestError> {
        Self::decode_checked(der).map(|_| ())
    }
}

/// Everything that every decoding mode requires of received `TbsEvidence`: canonical DER with no trailing data
/// and a valid structure.
fn decode_tbs(data: &[u8]) -> Result<asn1::TbsEvidence, FormatError> {
    if !is_canonical_der::<asn1::TbsEvidence>(data) {
        return Err(FormatError::InvalidEncoding("TbsEvidence is not canonical DER".to_string()));
    }
    let tbs = decode_der_exact::<asn1::TbsEvidence>(data)
        .map_err(|_| FormatError::InvalidEncoding("TbsEvidence could not be decoded".to_string()))?;
    tbs.validate().map_err(PkixAttestError::profile_violation)?;
    Ok(tbs)
}

impl<'a, 'k> PkixEvidenceBuilder<'a, 'k> {
    /// A builder with the built-in types, holding the elements of `tbs` as they are.
    fn from_checked_tbs(tbs: asn1::TbsEvidence) -> Result<Self, FormatError> {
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
}

impl<'a, 'k> formats::EvidenceFormat for PkixEvidenceBuilder<'a, 'k> {
    /// Parses structured PkixAttest JSON with the built-in types. See
    /// [`PkixEvidenceBuilder::from_json_with_types`] for the JSON form and for custom registries.
    fn from_json(json_blob: &str) -> Result<Self, FormatError> {
        PkixEvidenceBuilder::from_json_with_types(json_blob, None, None)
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
        codecs::der::encode(&self.to_tbs_evidence()?).map_err(|_| PkixAttestError::tbs_encoding().into())
    }

    /// Decodes canonical-DER `TbsEvidence` (with no trailing data) into a builder that uses the
    /// built-in types. This is Strict: an element or claim that is not in the built-in registries is
    /// [`PkixAttestError::Unrecognized`].
    fn decode(data: &[u8]) -> Result<Self, FormatError> {
        let tbs = decode_tbs(data)?;
        if let Some(item) = unrecognized_items(&tbs, &BUILTIN_ELEMENT_TYPES, &BUILTIN_CLAIM_TYPES).next() {
            return Err(PkixAttestError::Unrecognized(item).into());
        }
        PkixEvidenceBuilder::from_checked_tbs(tbs)
    }

    /// Strict is `decode`. With `StrictIgnoreUnrecognized` or `Lenient`, elements and claims that are
    /// not in the built-in registries are kept as-is.
    #[cfg(feature = "allow_lenient_parsing")]
    fn decode_with(data: &[u8], strictness: Strictness) -> Result<Self, FormatError> {
        PkixEvidenceBuilder::decode_tbs_with(data, strictness)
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
        Err(FormatError::InvalidEncoding(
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

    /// Decodes received `Evidence` using the built-in types, from one PEM block labelled `EVIDENCE` when `data`
    /// decodes as PEM (see `codecs::pem`), and otherwise from canonical DER. This is Strict. Decoding
    /// failures are returned as [`FormatError::PkixAttestError`]; a PEM block with another label, or that holds an
    /// unsigned payload, is [`FormatError::InvalidEncoding`]. Input that isn't valid PEM is decoded as DER, so a
    /// damaged PEM block is reported as invalid DER. Use [`SignedPkixEvidence::from_der`] or
    /// [`SignedPkixEvidence::from_pem`] for custom registries.
    fn decode(data: &[u8]) -> Result<Self, FormatError> {
        decode_der_or_pem(
            data,
            |der| Ok(SignedPkixEvidence::from_der(der, None, None)?),
            |der| PkixEvidenceBuilder::decode(der).is_ok(),
        )
    }

    /// Like `decode`, DER or PEM, with the caller's choice of strictness; see `SignedPkixEvidence::from_der_with`.
    #[cfg(feature = "allow_lenient_parsing")]
    fn decode_with(data: &[u8], strictness: Strictness) -> Result<Self, FormatError> {
        decode_der_or_pem(
            data,
            |der| Ok(SignedPkixEvidence::from_der_with(der, strictness, None, None)?),
            |der| PkixEvidenceBuilder::decode_with(der, strictness).is_ok(),
        )
    }


    fn x509_ak_extensions() -> ExtensionRequests {
        super::x509_extensions()
    }

    fn format_metadata() -> FormatMetadata<'static> {
        PKIX_ATTEST_SIGNED_METADATA
    }
}

/// Decodes signed Evidence with `decode_signed`, from the DER inside `data` when it decodes as PEM, and otherwise
/// from `data` itself. A PEM block must be labelled `EVIDENCE`, and holds signed Evidence only: when its content
/// doesn't decode as signed Evidence but `is_payload` accepts it, the error says so. Shared by the Strict and
/// choice-of-strictness decoders.
fn decode_der_or_pem<T>(
    data: &[u8],
    decode_signed: impl Fn(&[u8]) -> Result<T, FormatError>,
    is_payload: impl Fn(&[u8]) -> bool,
) -> Result<T, FormatError> {
    let Ok((label, der)) = codecs::pem::decode(data) else {
        return decode_signed(data);
    };
    if label != formats::EVIDENCE_PEM_LABEL {
        return Err(FormatError::InvalidEncoding(format!(
            "PEM: the block is labelled {label}, expected {}",
            formats::EVIDENCE_PEM_LABEL
        )));
    }
    decode_signed(&der).map_err(|signed_error| {
        if is_payload(&der) {
            FormatError::InvalidEncoding(format!(
                "the PEM block holds an unsigned payload; {} PEM holds signed Evidence",
                formats::EVIDENCE_PEM_LABEL
            ))
        } else {
            signed_error
        }
    })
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
            return Err(PkixAttestError::invalid_object_identifier());
        }
        let claim_config = self.known_claim_types.get_by_oid(&claim.claim_type);
        if let Some(config) = &claim_config {
            if config.element_type != self.oid {
                return Err(PkixAttestError::claim_element_mismatch());
            }
            if !validate_claim_der(&config.valuetype, &claim.value) {
                return Err(PkixAttestError::invalid_claim_value());
            }
        } else if decode_der_exact::<Any>(claim.value.as_bytes()).is_err() {
            return Err(PkixAttestError::invalid_der_value());
        }

        if claim.claim_type == oids::ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI.clone()
            // Compare against every claim, rather than stopping at the first match.
            && self.claims.iter().fold(false, |found, existing| {
                found | (existing.claim_type == claim.claim_type
                    && ct::ct_eq_bytes(existing.value.as_bytes(), claim.value.as_bytes()))
            })
        {
            return Err(PkixAttestError::duplicate_not_allowed());
        }

        if !claim_config.as_ref().map_or(true, |config| config.allow_duplicates) {
            if let Some(index) = self.claims.iter().position(|existing| existing.claim_type == claim.claim_type) {
                if replace_if_dup {
                    self.claims.remove(index);
                } else {
                    return Err(PkixAttestError::duplicate_not_allowed());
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
        // Every claim value is compared, rather than stopping at the first difference.
        let mut claims_equal = self.claims.len() == other.claims.len();
        for (mine, theirs) in self.claims.iter().zip(&other.claims) {
            claims_equal &= mine.claim_type == theirs.claim_type
                && ct::ct_eq_bytes(mine.value.as_bytes(), theirs.value.as_bytes());
        }
        self.oid == other.oid && claims_equal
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
        value.ok_or_else(PkixAttestError::missing_claim_value)?
    };
    let value = match value {
        ClaimValue::String(b64) if claim_config.oid == *oids::ID_EVIDENCE_CLAIM_TRANSACTION_NONCE => {
            ClaimValue::Bytes(codecs::base64::decode(&b64).map_err(|_| PkixAttestError::invalid_claim_value())?)
        }
        other => other,
    };
    let der_value = encode_claim_value(&claim_config.valuetype, value)?;
    Ok(asn1::ReportedClaim::new(claim_config.oid.clone(), der_value))
}

/// DER-encodes a claim value as an `ANY`; any encoding failure means the claim value was invalid.
fn encode_claim_any<T: rasn::Encode>(value: &T) -> Result<Any, PkixAttestError> {
    encode_any(value).map_err(|_| PkixAttestError::invalid_claim_value())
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
            let seconds = i64::try_from(seconds).map_err(|_| PkixAttestError::invalid_claim_value())?;
            let time = chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, 0)
                .ok_or_else(PkixAttestError::invalid_claim_value)?;
            if time.year() > 9999 {
                return Err(PkixAttestError::invalid_claim_value());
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
                    _ => Err(PkixAttestError::invalid_claim_value()),
                })
                .collect::<Result<Vec<_>, _>>()?;
            encode_claim_any(&asn1::KeyPurposes(purposes))
        }
        (ClaimValueType::SubjectPublicKeyInfo, ClaimValue::String(b64)) => {
            let bytes = codecs::base64::decode(&b64).map_err(|_| PkixAttestError::invalid_claim_value())?;
            encode_claim_value(value_type, ClaimValue::Bytes(bytes))
        }
        (ClaimValueType::SubjectPublicKeyInfo, ClaimValue::Bytes(bytes)) => {
            if !is_canonical_der::<SubjectPublicKeyInfo>(&bytes) {
                return Err(PkixAttestError::invalid_claim_value());
            }
            let spki =
                decode_der_exact::<SubjectPublicKeyInfo>(&bytes).map_err(|_| PkixAttestError::invalid_claim_value())?;
            encode_claim_any(&spki)
        }
        (ClaimValueType::Null, ClaimValue::Null) => Ok(Any::new(vec![0x05, 0x00])),
        _ => Err(PkixAttestError::invalid_claim_value()),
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
    /// Lifetime of the test certificates: long enough for any test run. They start 5 minutes in the past.
    const CERT_LIFETIME: std::time::Duration = std::time::Duration::from_secs(60 * 60);

    // Tests of the public API are in tests/test_pkix_evidence.rs. What is left here needs
    // crate-private access: `verify_signature_block` and `asn1::SignatureBlock::new`.
    use super::*;
    use crate::formats::EvidenceFormat;

    fn signing_fixtures(dn: &str) -> (crate::crypto::SigningKey, crate::crypto::x509::Certificate) {
        use crate::crypto::x509::{create_test_ca_certificate, issue_certificate};
        use crate::crypto::{Signer, SigningAlg, SigningKey};
        let ca_key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        let ca = create_test_ca_certificate(&ca_key, "CN=CA", CERT_LIFETIME).unwrap();
        let key = SigningKey::generate(SigningAlg::Ecdsa(256)).unwrap();
        let cert = issue_certificate(
            &ca,
            &ca_key,
            dn,
            &key.subject_public_key_info_der().unwrap(),
            &crate::formats::pkixattest::x509_extensions(),
            CERT_LIFETIME,
        )
        .unwrap();
        (key, cert)
    }

    /// A signed Evidence over `json`, with one certificate-and-key signer.
    fn signed_by<'k>(json: &str, key: &'k crate::crypto::SigningKey, cert: &CryptoCertificate) -> SignedPkixEvidence<'static> {
        let mut builder: PkixEvidenceBuilder<'static, 'k> = PkixEvidenceBuilder::from_json(json).unwrap();
        builder.add_signer(AkSigner::from_certificate(cert.clone(), Vec::new()).with_key(key)).unwrap();
        builder.sign().unwrap()
    }

    #[test]
    fn verify_signature_checks_the_signature_over_the_tbs() {
        use crate::crypto::Signer;
        let (key, cert) = signing_fixtures("CN=AK");
        let public_key = PublicKey::from_spki_der(&key.subject_public_key_info_der().unwrap()).unwrap();
        let signed = signed_by(r#"{"key":[{"key_identifier":"k"}]}"#, &key, &cert);
        let block = signed.signatures()[0].clone();

        // Right key, untouched evidence.
        assert_eq!(signed.verify_signature_block(&block, &public_key), Ok(()));

        // A different key.
        let (other_key, _) = signing_fixtures("CN=Other");
        let other_public = PublicKey::from_spki_der(&other_key.subject_public_key_info_der().unwrap()).unwrap();
        assert!(matches!(
            signed.verify_signature_block(&block, &other_public),
            Err(CryptoError::InvalidSignature)
        ));

        // The same block over a different TBS.
        let (other_signer, other_cert) = signing_fixtures("CN=AK");
        let other_evidence = signed_by(r#"{"platform":{"vendor":"other"}}"#, &other_signer, &other_cert);
        assert!(matches!(
            other_evidence.verify_signature_block(&block, &public_key),
            Err(CryptoError::InvalidSignature)
        ));

        // A flipped bit in the signature value.
        let mut value = block.signature_value.to_vec();
        value[0] ^= 1;
        let tampered = asn1::SignatureBlock::new(block.sid.clone(), block.signature_algorithm.clone(), value.into());
        assert!(matches!(
            signed.verify_signature_block(&tampered, &public_key),
            Err(CryptoError::InvalidSignature)
        ));
    }
}
