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
#[derive(Clone)]
pub struct PkixEvidenceBuilder<'a> {
    elements: Vec<Element<'a>>,

    known_element_types: &'a KnownElementTypes,
    known_claim_types: &'a KnownClaimTypes,

    /// How to handle the case where a second claim is added of a claim type that does not
    /// allow duplicates.
    /// false: an error of type PkixErrorCode::DuplicateNotAllowed is returned.
    /// true: the original Claim is replaced with the new Claim.
    /// Defaults to false.
    pub replace_if_dup: bool,
}

impl PkixEvidenceBuilder<'static> {
    /// Evidence that recognizes only the built-in element and claim types.
    ///
    /// To create an instance with customized Element and Claim registries, use [PkixEvidenceBuilder::new_with_types].
    pub fn new() -> PkixEvidenceBuilder<'static> {
        PkixEvidenceBuilder::new_with_types(None, None)
    }

    /// Parses structured PkixAttest JSON using only the built-in element and claim types.
    ///
    /// To use customized registries, see [PkixEvidenceBuilder::from_json_with_types].
    fn from_json(json: &str) -> Result<PkixEvidenceBuilder<'static>, FormatError> {
        PkixEvidenceBuilder::from_json_with_types(json, None, None)
    }
}

impl<'a> PkixEvidenceBuilder<'a> {
    /// Evidence that recognizes the given (possibly customized) element and claim types.
    /// `None` for either parameter will use the built-in list.
    pub fn new_with_types(
        known_element_types: Option<&'a KnownElementTypes>,
        known_claim_types: Option<&'a KnownClaimTypes>,
    ) -> PkixEvidenceBuilder<'a> {
        PkixEvidenceBuilder {
            elements: Vec::new(),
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
    ) -> Result<PkixEvidenceBuilder<'a>, FormatError> {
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

    /// Append one signature block.
    /// 
    /// Consumes self and returns a [SignedPkixEvidence] so that the TBSEvidence can no longer be
    /// modified (which would break the signature).
    ///
    /// The signer identifier carries the supplied `key_id` (exact octets) and the AK certificate
    /// when present; a derived SPKI is included only when neither is available. The key ID
    /// suppresses only the SPKI. When a certificate is supplied, its key and algorithm must match
    /// the signing key, and its subject must match every previously included leaf subject.
    /// On any error, `self` is unchanged.
    pub fn sign(
        self,
        key: &dyn Signer,
        ak_cert: Option<&CryptoCertificate>,
        ak_cert_chain: Option<&[&CryptoCertificate]>,
        key_id: Option<&[u8]>,
    ) -> Result<SignedPkixEvidence<'a>, PkixAttestError> {
        let tbs = self.to_tbs_evidence()?;
        let mut signed = SignedPkixEvidence::new(tbs, Some(self.known_element_types), Some(self.known_claim_types))?;
        signed.sign(key, ak_cert, ak_cert_chain, key_id)?;
        Ok(signed)
    }
}

/// PKIX Evidence with a frozen TBS plus zero or more signature blocks.
///
/// There are two ways to get one: freeze and sign evidence you built with a
/// [`PkixEvidenceBuilder`] ([`PkixEvidenceBuilder::sign`] or [`SignedPkixEvidence::new`]), or decode
/// evidence you received ([`SignedPkixEvidence::from_der`]). Either way the TBS cannot change;
/// signatures can only be appended.
///
/// `'a` is the lifetime of the [`KnownElementTypes`] / [`KnownClaimTypes`] registries that this
/// evidence borrows, used to decide which elements and claims are recognized.
#[derive(Debug, Clone)]
pub struct SignedPkixEvidence<'a> {
    tbs: asn1::TbsEvidence,
    signatures: Vec<asn1::SignatureBlock>,
    intermediates_certs: Vec<Certificate>,
    /// Leaf certificates included in signer identifiers, kept for subject comparison.
    leaf_certs: Vec<crate::crypto::x509::Certificate>,

    known_element_types: &'a KnownElementTypes,
    known_claim_types: &'a KnownClaimTypes,
}

impl<'a> SignedPkixEvidence<'a> {
    /// Freeze `tbs` (which is validated and DER-encoded exactly once). No signatures yet.
    ///
    /// `None` for either registry will use the built-in list.
    pub fn new(
        tbs: asn1::TbsEvidence,
        known_element_types: Option<&'a KnownElementTypes>,
        known_claim_types: Option<&'a KnownClaimTypes>,
    ) -> Result<Self, PkixAttestError> {
        tbs.validate()?;
        rasn::der::encode(&tbs).map_err(|_| PkixAttestError::TbsEncoding)?;
        Ok(Self {
            tbs,
            signatures: Vec::new(),
            intermediates_certs: Vec::new(),
            leaf_certs: Vec::new(),
            known_element_types: known_element_types.unwrap_or(&BUILTIN_ELEMENT_TYPES),
            known_claim_types: known_claim_types.unwrap_or(&BUILTIN_CLAIM_TYPES),
        })
    }

    /// Decodes received PKIX Evidence.
    ///
    /// The input must be canonical DER with no trailing data, and must validate. Elements and
    /// claims that are not in the registries are not an error; see [`Self::unrecognized`].
    ///
    /// Leaf certificates already in the signature blocks are not tracked for the subject-matching
    /// check of [`Self::sign`], which only compares against leaf certificates added through `sign`.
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
            leaf_certs: Vec::new(),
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
        // Both ways of getting certificates in here ([`Self::from_der`] and [`Self::sign`]) check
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

    /// Append one signature block over the frozen TBS DER.
    ///
    /// The signer identifier carries the supplied `key_id` (exact octets) and the AK certificate
    /// when present; a derived SPKI is included only when neither is available. The key ID
    /// suppresses only the SPKI. When a certificate is supplied, its key and algorithm must match
    /// the signing key, and its subject must match every previously included leaf subject.
    /// On any error, `self` is unchanged.
    pub fn sign(
        &mut self,
        key: &dyn Signer,
        ak_cert: Option<&CryptoCertificate>,
        ak_cert_chain: Option<&[&CryptoCertificate]>,
        key_id: Option<&[u8]>,
    ) -> Result<(), PkixAttestError> {
        if matches!(key_id, Some([])) {
            return Err(PkixAttestError::EmptyKeyId);
        }
        if let Some(certificate) = ak_cert {
            certificate.check_matches_signer(key)?;
            super::check_signer_subject(&self.leaf_certs, certificate)?;
        }

        let mut intermediates = self.intermediates_certs.clone();
        for certificate in ak_cert_chain.unwrap_or(&[]) {
            let certificate = certificate.to_rasn_certificate()?;
            if !intermediates.contains(&certificate) {
                intermediates.push(certificate);
            }
        }

        let certificate = if let Some(ak_cert) = ak_cert { Some(ak_cert.to_rasn_certificate()?) } else { None } ;
        let subject_public_key_info = if key_id.is_none() && certificate.is_none() {
            let der = key.subject_public_key_info_der()?;
            Some(rasn::der::decode::<SubjectPublicKeyInfo>(&der).map_err(|_| PkixAttestError::InvalidCertificate)?)
        } else {
            None
        };
        let algorithm = rasn::der::decode::<AlgorithmIdentifier>(&key.algorithm_identifier_der())
            .map_err(|_| PkixAttestError::EvidenceEncoding)?;

        let tbs_der = rasn::der::encode(&self.tbs).map_err(|_| PkixAttestError::TbsEncoding)?;
        let signature_value = key.sign(&tbs_der)?;
        if signature_value.is_empty() {
            return Err(PkixAttestError::EmptySignature);
        }
        let sid = asn1::SignerIdentifier::new(
            key_id.map(OctetString::from_slice),
            subject_public_key_info,
            certificate,
        );
        let block = asn1::SignatureBlock::new(sid, algorithm, OctetString::from(signature_value));

        let mut signatures = self.signatures.clone();
        signatures.push(block);
        let candidate = asn1::Evidence::new(
            self.tbs.clone(),
            signatures.clone(),
            (!intermediates.is_empty()).then(|| intermediates.clone()),
        );
        candidate.validate()?;
        rasn::der::encode(&candidate).map_err(|_| PkixAttestError::EvidenceEncoding)?;

        self.signatures = signatures;
        self.intermediates_certs = intermediates;
        if let Some(certificate) = ak_cert {
            self.leaf_certs.push(certificate.clone());
        }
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

    /// The assembled Evidence.
    pub fn evidence(&self) -> asn1::Evidence {
        asn1::Evidence::new(
            self.tbs.clone(),
            self.signatures.clone(),
            (!self.intermediates_certs.is_empty()).then(|| self.intermediates_certs.clone()),
        )
    }

    /// DER-encode the complete Evidence. Repeatable; reuses the frozen TBS.
    fn encode(&self) -> Result<Vec<u8>, PkixAttestError> {
        let evidence = self.evidence();
        
        // In debug mode, check all the signatures. Useful for debugging unit tests.
        debug_assert_eq!(evidence.validate()?, ());
        
        rasn::der::encode(&evidence).map_err(|_| PkixAttestError::EvidenceEncoding)
    }
}

impl<'a> formats::EvidenceFormat for PkixEvidenceBuilder<'a> {
    /// Parses structured PkixAttest JSON with the built-in types; see [`PkixEvidenceBuilder::from_json`].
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
    /// Builds *unsigned* evidence (frozen TBS, no signature blocks) from structured PkixAttest
    /// JSON with the built-in types. Add signatures with [`SignedPkixEvidence::sign`].
    ///
    /// Accepts either the bare structured form (what [`PkixEvidenceBuilder`] writes) or the
    /// `{"TbsEvidence": {...}}` wrapper that `to_json` writes. Signatures cannot be rebuilt from
    /// JSON, so a wrapper with a non-empty `"signatures"` array is an error.
    fn from_json(json_blob: &str) -> Result<Self, FormatError> {
        let value: serde_json::Value =
            serde_json::from_str(json_blob).map_err(|e| FormatError::EncodingError(e.to_string()))?;
        let tbs_json = match value.get("TbsEvidence") {
            Some(tbs) => {
                let has_signatures = value
                    .get("signatures")
                    .and_then(|s| s.as_array())
                    .is_some_and(|s| !s.is_empty());
                if has_signatures {
                    return Err(FormatError::EncodingError(
                        "signatures cannot be reconstructed from JSON".to_string(),
                    ));
                }
                tbs.to_string()
            }
            None => json_blob.to_string(),
        };
        let tbs = PkixEvidenceBuilder::from_json(&tbs_json)?.to_tbs_evidence()?;
        Ok(SignedPkixEvidence::new(tbs, None, None)?)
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

    fn unsigned() -> SignedPkixEvidence<'static> {
        let mut pkix = PkixEvidenceBuilder::new();
        pkix.add_claim_by_name("key_identifier".to_string(), Some(ClaimValue::String("k".to_string())))
            .unwrap();
        SignedPkixEvidence::new(pkix.to_tbs_evidence().unwrap(), None, None).unwrap()
    }

    #[test]
    fn test_sign_rejects_mismatched_ak_subjects_and_bad_inputs() {
        use crate::crypto::CryptoError;
        let (k1, c1) = signing_fixtures("CN=AK");
        let (k2, c2) = signing_fixtures("CN=Different");

        let mut signed = unsigned();
        signed.sign(&k1, Some(&c1), None, Some(b"id1")).unwrap();
        let before = signed.encode().unwrap();
        assert_eq!(
            signed.sign(&k2, Some(&c2), None, None),
            Err(PkixAttestError::MultipleAKCertificateDNsMustMatch)
        );
        assert_eq!(signed.encode().unwrap(), before, "a failed sign leaves the evidence unchanged");
        assert_eq!(
            signed.sign(&k1, Some(&c1), None, None).map(|_| ()),
            Ok(()),
            "the same AK may sign again"
        );
        assert_eq!(
            signed.sign(&k2, Some(&c1), None, None),
            Err(PkixAttestError::Crypto(CryptoError::CertificateKeyMismatch))
        );
        assert_eq!(signed.sign(&k1, None, None, Some(&[])), Err(PkixAttestError::EmptyKeyId));
    }

    #[test]
    fn test_signer_identifier_forms() {
        let (key, _) = signing_fixtures("CN=AK");
        let mut signed = unsigned();
        signed.sign(&key, None, None, None).unwrap();
        signed.sign(&key, None, None, Some(b"kid")).unwrap();
        let evidence = signed.evidence();
        assert!(evidence.signatures[0].sid.subject_public_key_info.is_some());
        assert!(evidence.signatures[1].sid.subject_public_key_info.is_none());
        assert_eq!(evidence.signatures[1].sid.key_id.as_ref().unwrap().as_ref(), b"kid");
        // No signatures yet: not valid evidence.
        assert!(unsigned().encode().is_err());
    }

    #[test]
    fn evidence_format_json_round_trip() {
        use crate::formats::EvidenceFormat;
        let json = r#"{"platform":{"vendor":"Acme"},"key":[{"key_identifier":"1","key_extractable":false},{"key_identifier":"2"}]}"#;

        let builder = <PkixEvidenceBuilder<'static> as EvidenceFormat>::from_json(json).unwrap();
        let out = builder.to_json().unwrap();
        let a: serde_json::Value = serde_json::from_str(json).unwrap();
        let b: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(a, b);

        let signed = <SignedPkixEvidence<'static> as EvidenceFormat>::from_json(json).unwrap();
        assert_eq!(signed.signature_count(), 0);
        let signed_json: serde_json::Value = serde_json::from_str(&signed.to_json().unwrap()).unwrap();
        assert_eq!(signed_json["TbsEvidence"], a);
        assert_eq!(signed_json["signatures"], serde_json::json!([]));

        assert!(!<PkixEvidenceBuilder<'static> as EvidenceFormat>::x509_ak_extensions().extended_key_usage.is_empty());
        assert!(<PkixEvidenceBuilder<'static> as EvidenceFormat>::from_json("{\"bogus\":{}}").is_err());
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
        let mut signed = <SignedPkixEvidence<'static> as EvidenceFormat>::from_json(json).unwrap();
        signed.sign(&key, Some(&cert), None, Some(b"kid")).unwrap();

        let out: serde_json::Value = serde_json::from_str(&signed.to_json().unwrap()).unwrap();
        let builder_json: serde_json::Value = serde_json::from_str(
            &<PkixEvidenceBuilder<'static> as EvidenceFormat>::from_json(json).unwrap().to_json().unwrap(),
        )
        .unwrap();
        assert_eq!(out["TbsEvidence"], builder_json);
        assert_eq!(out["signatures"].as_array().unwrap().len(), 1);
        let block = &out["signatures"][0];
        assert_eq!(block["sid"]["keyId"], "a2lk"); // base64("kid")
        assert!(block["sid"]["certificate"].is_string());
        assert!(block["signatureAlgorithm"]["algorithm"].is_string());
        assert!(block["signatureValue"].is_string());

        // The wrapper is accepted back only when it carries no signatures.
        let unsigned_json = <SignedPkixEvidence<'static> as EvidenceFormat>::from_json(json).unwrap().to_json().unwrap();
        assert!(<SignedPkixEvidence<'static> as EvidenceFormat>::from_json(&unsigned_json).is_ok());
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
        let out = <PkixEvidenceBuilder<'static> as EvidenceFormat>::to_json(&a).unwrap();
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
        let builder = <PkixEvidenceBuilder<'static> as EvidenceFormat>::from_json(json).unwrap();
        let tbs_der = EvidenceFormat::encode(&builder).unwrap();
        assert_eq!(tbs_der, rasn::der::encode(&builder.to_tbs_evidence().unwrap()).unwrap());
        let decoded = <PkixEvidenceBuilder<'static> as EvidenceFormat>::decode(&tbs_der).unwrap();
        assert_eq!(decoded.elements(), builder.elements());
        assert!(<PkixEvidenceBuilder<'static> as EvidenceFormat>::decode(&tbs_der[..tbs_der.len() - 1]).is_err());
        let mut trailing = tbs_der.clone();
        trailing.push(0);
        assert!(<PkixEvidenceBuilder<'static> as EvidenceFormat>::decode(&trailing).is_err());
        // Empty evidence can't be encoded.
        assert!(EvidenceFormat::encode(&PkixEvidenceBuilder::new()).is_err());

        // Signed <-> Evidence DER.
        let (key, cert) = signing_fixtures("CN=AK");
        let mut signed = <SignedPkixEvidence<'static> as EvidenceFormat>::from_json(json).unwrap();
        signed.sign(&key, Some(&cert), None, None).unwrap();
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
        let (key, _) = signing_fixtures("CN=AK");
        let public_key = PublicKey::from_spki_der(&key.subject_public_key_info_der().unwrap()).unwrap();
        let mut signed = unsigned();
        signed.sign(&key, None, None, Some(b"kid")).unwrap();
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
        let other_tbs = PkixEvidenceBuilder::from_json(r#"{"platform":{"vendor":"other"}}"#).unwrap();
        let other_evidence = SignedPkixEvidence::new(other_tbs.to_tbs_evidence().unwrap(), None, None).unwrap();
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
