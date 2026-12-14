use crate::codecs;
use chrono::Datelike;
use rasn::prelude::{Any, GeneralizedTime, Integer, ObjectIdentifier, OctetString, Utf8String};
use rasn_pkix::SubjectPublicKeyInfo;
use crate::attester::ClaimValue;
use crate::formats::{FormatError, FormatMetadata};
use crate::{formats, Signer};
use crate::formats::pkixattest_cms::known_claims::{ClaimConfig, KnownClaimTypes, BUILTIN_CLAIM_TYPES};
use crate::formats::pkixattest_cms::known_elements::{KnownElementTypes, BUILTIN_ELEMENT_TYPES};
use crate::formats::pkixattest_cms::{PkixAttestError, asn1, validate_claim_der, oids};

use oids::{parse_oid, valid_oid_arcs};
use bouncycastle_utils::ct;
use crate::crypto::ExtensionRequests;
use crate::codecs::der::{decode_der_exact, encode_any, is_canonical_der};
use crate::crypto::x509::Certificate as CryptoCertificate;
use crate::formats::pkixattest_cms::asn1::ReportedClaim;

const PKIX_ATTEST_CMS_METADATA: FormatMetadata = FormatMetadata {
    name: "PkixAttestCms",
    description: "A key attestation evidence format being standardized by the IETF in draft-ietf-rats-pkix-key-attestation, in which the claims are the content of a CMS SignedData with one SignerInfo, for an HSM to describe keys it holds as well as the platform environment.",
    pem_label: None,
};

/// The builder of the Evidence payload for the CMS-based PkixAttest format.
///
/// `'a` is the lifetime of the [`KnownElementTypes`] / [`KnownClaimTypes`] registries that this
/// evidence (and every [`Element`] created from it) borrows. Build any custom types into the
/// registries first, then create the evidence.
///
/// `'k` is the lifetime of the private key borrowed by the signer registered with
/// [`PkixEvidenceBuilder::add_signer`] and [`AkSigner::with_key`]. A builder that holds no key can
/// use any `'k`; [`PkixEvidenceBuilder::new`] does not constrain it.
///
/// The Evidence has exactly one signer, the Attester's Attestation Key: register it with
/// [`PkixEvidenceBuilder::add_signer`].
#[derive(Clone)]
pub struct PkixEvidenceBuilder<'a, 'k> {
    elements: Vec<Element<'a>>,

    /// The signer registered with `add_signer`; the Evidence has exactly one.
    signer: Option<AkSigner<'k>>,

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
            signer: None,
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

    /// Build the payload structure.
    /// Largely for internal use, but exposed publicly for callers who want the raw, unsigned `PkixEvidence`.
    pub fn to_payload_evidence(&self) -> Result<asn1::PkixEvidence, PkixAttestError> {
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
        let payload = asn1::PkixEvidence::new(Integer::from(1), elements);
        payload.validate()?;
        Ok(payload)
    }

    /// Registers the Attestation Key that will sign the Evidence. The Evidence has exactly one
    /// signer, so a second call fails.
    ///
    /// Runs every check that does not need a signature:
    /// - no signer is registered yet ([`PkixAttestError::InvalidInput`]);
    /// - the key ID, if given, is not empty ([`PkixAttestError::InvalidInput`]);
    /// - the SPKI is a well-formed DER SubjectPublicKeyInfo ([`PkixAttestError::InvalidInput`]);
    ///   its algorithm is not checked here;
    /// - with a key and a certificate, the certificate matches the key
    ///   (`Certificate::check_matches_signer`, giving [`PkixAttestError::InvalidInput`]);
    /// - with a key and an SPKI, the key's SPKI equals it ([`PkixAttestError::InvalidInput`]).
    ///
    /// The payload is not changed: the AK is not named in a claim. On any error, `self` is
    /// unchanged.
    pub fn add_signer(&mut self, signer: AkSigner<'k>) -> Result<(), PkixAttestError> {
        if self.signer.is_some() {
            return Err(PkixAttestError::InvalidInput(
                "A signer is already registered; the Evidence has exactly one SignerInfo.".into(),
            ));
        }
        let AkSigner { ak, key_id, key } = signer;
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
        } else if let Some(key) = key {
            let key_spki = key.subject_public_key_info_der().map_err(PkixAttestError::crypto_input)?;
            if !ct::ct_eq_bytes(&canonical_spki(&key_spki)?, &spki) {
                return Err(PkixAttestError::signer_key_mismatch());
            }
        }

        // For `Ak::Spki`, `ak` already holds the canonical SPKI.
        self.signer = Some(AkSigner { ak, key_id, key });
        Ok(())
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

/// An Attestation Key: the key that signs the Evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ak {
    /// A certified AK. `chain` holds intermediates to carry in the Evidence's `certificates`.
    Certificate {
        certificate: CryptoCertificate,
        chain: Vec<CryptoCertificate>,
    },
    /// An uncertified AK, as a DER SubjectPublicKeyInfo.
    Spki(Vec<u8>),
}

impl<'k> AkSigner<'k> {
    /// A certified AK. `chain` holds intermediate CA certificates to carry in the Evidence's
    /// `certificates`; don't include the trust anchor.
    pub fn from_certificate(certificate: CryptoCertificate, chain: Vec<CryptoCertificate>) -> Self {
        AkSigner { ak: Ak::Certificate { certificate, chain }, key_id: None, key: None }
    }

    /// An uncertified AK, given as its DER SubjectPublicKeyInfo.
    pub fn from_spki(spki_der: Vec<u8>) -> Self {
        AkSigner { ak: Ak::Spki(spki_der), key_id: None, key: None }
    }

    /// The key ID that identifies this signer, instead of one derived from the AK. It must not be
    /// empty; [`PkixEvidenceBuilder::add_signer`] checks.
    pub fn with_key_id(mut self, key_id: Vec<u8>) -> Self {
        self.key_id = Some(key_id);
        self
    }

    /// Attaches the private key of this AK. [`PkixEvidenceBuilder::add_signer`] checks that it matches
    /// the AK's certificate or SPKI.
    pub fn with_key(mut self, key: &'k dyn Signer) -> Self {
        self.key = Some(key);
        self
    }
}

/// The registered signer of an Evidence, and whether its signature has been made.
// Phase 2: the signed type holds this while a signature is pending.
#[allow(dead_code)]
#[derive(Debug, Clone)]
struct SignerSlot {
    ak: Ak,
    /// True once this signer's signature is in the `SignerInfo`.
    completed: bool,
}

#[allow(dead_code)] // Phase 2: `add_external_signature` finds the pending signer with this.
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

    /// DER of the unsigned `PkixEvidence` payload (see [`PkixEvidenceBuilder::to_payload_evidence`]),
    /// which is what the CMS `SignedData` encapsulates.
    fn encode(&self) -> Result<Vec<u8>, FormatError> {
        codecs::der::encode(&self.to_payload_evidence()?).map_err(|_| PkixAttestError::payload_encoding().into())
    }

    /// Decodes canonical-DER `PkixEvidence` (with no trailing data) into a builder that uses the
    /// built-in types. Elements and claims that are not in the registries are kept as-is.
    fn decode(data: &[u8]) -> Result<Self, FormatError> {
        if !is_canonical_der::<asn1::PkixEvidence>(data) {
            return Err(FormatError::EncodingError("PkixEvidence is not canonical DER".to_string()));
        }
        let payload = decode_der_exact::<asn1::PkixEvidence>(data)
            .map_err(|_| FormatError::EncodingError("PkixEvidence could not be decoded".to_string()))?;
        payload.validate().map_err(PkixAttestError::profile_violation)?;

        let mut builder = PkixEvidenceBuilder::new();
        for reported in payload.reported_elements {
            let mut element = Element::new(reported.element_type, builder.known_claim_types);
            for claim in reported.claims {
                element.add_claim(claim, false)?;
            }
            builder.add_element(element)?;
        }
        Ok(builder)
    }

    /// Stands in until this module gets its own Strict / Lenient decoding (Phase 1): every mode is `decode`.
    #[cfg(feature = "allow_lenient_parsing")]
    fn decode_with(data: &[u8], _strictness: formats::Strictness) -> Result<Self, FormatError> {
        <Self as formats::EvidenceFormat>::decode(data)
    }

    fn x509_ak_extensions() -> ExtensionRequests {
        super::x509_extensions()
    }

    fn format_metadata() -> FormatMetadata<'static> {
        PKIX_ATTEST_CMS_METADATA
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
