use crate::codecs;
use std::time::SystemTime;

use chrono::Datelike;
use rasn::prelude::{Any, GeneralizedTime, Integer, ObjectIdentifier, OctetString, SetOf, Utf8String};
use rasn_pkix::{AlgorithmIdentifier, SubjectPublicKeyInfo};
use crate::formats::{ClaimValue, FormatError, FormatMetadata};
#[cfg(feature = "allow_lenient_parsing")]
use crate::formats::ParsingMode;
use crate::formats;
use crate::formats::pkixevidence::known_claims::{
    ClaimConfig, KnownClaimTypes, BUILTIN_CLAIM_TYPES, CLAIM_TRANSACTION_TIMESTAMP,
};
use crate::formats::pkixevidence::known_elements::{KnownElementTypes, BUILTIN_ELEMENT_TYPES};
use crate::formats::pkixevidence::{asn1, validate_claim_der, oids};
use crate::formats::pkixevidence::errors::{PkixEvidenceError};
use crate::formats::pkixevidence::errors::EvidenceValidationError as Invalid;

use oids::{parse_oid, valid_oid_arcs};
use bouncycastle_utils::ct;
use crate::crypto::{ExtensionRequests, KeyUsageBit};
use crate::codecs::der::{check_tlv, decode_der_exact, encode_any, is_canonical_der};
use crate::crypto::ak::{Ak, AkSigner};
use crate::crypto::x509::{rfc5280_key_identifier, Certificate as CryptoCertificate};
use crate::formats::pkixevidence::asn1::ReportedClaim;
use crate::formats::pkixevidence::parser::UnrecognizedItem;
use crate::formats::pkixevidence::{profile, signed_attrs, Unverified, VerificationState, Verified};

/// The PEM label of signed Evidence, as defined by the draft: `-----BEGIN EVIDENCE-----`. The
/// unsigned payload has no PEM form.
pub const EVIDENCE_PEM_LABEL: &str = "EVIDENCE";

const PKIX_EVIDENCE_METADATA: FormatMetadata = FormatMetadata {
    name: "PkixEvidence",
    description: "A key attestation evidence format being standardized by the IETF in draft-ietf-rats-pkix-key-attestation-09.",
    pem_label: Some(EVIDENCE_PEM_LABEL),
};

/// A builder for the Evidence payload for the PkixEvidence format.
///
/// # Signing
///
/// Register the Attester's Attestation Key with [`PkixEvidenceBuilder::add_signer`], then call
/// [`PkixEvidenceBuilder::sign`]. With a private key, `sign()` makes the signature. Without one,
/// the signer is pending: sign [`PkixEvidence::to_be_signed`] elsewhere and attach the result with
/// [`PkixEvidence::add_external_signature`].
///
/// # Lifetimes
/// `'reg` is the lifetime of the [`KnownElementTypes`] / [`KnownClaimTypes`] registries that this
/// evidence (and every [`Element`] created from it) borrows. Build any custom types into the
/// registries first, then create the evidence.
///
/// `'ak` is the lifetime of the private key borrowed by the signer registered with
/// [`PkixEvidenceBuilder::add_signer`] and
/// [`AkSigner::with_key`](crate::crypto::ak::AkSigner::with_key). A builder that holds no key can
/// use any `'ak`; [`PkixEvidenceBuilder::new`] does not constrain it.
#[derive(Clone)]
pub struct PkixEvidenceBuilder<'reg, 'ak> {
    elements: Vec<Element<'reg>>,

    /// The signer registered with `add_signer`; the Evidence has exactly one.
    signer: Option<AkSigner<'ak>>,

    known_element_types: &'reg KnownElementTypes,
    known_claim_types: &'reg KnownClaimTypes,

    /// How to handle the case where a second claim is added of a claim type that does not
    /// allow duplicates.
    /// false: an error of type PkixErrorCode::DuplicateNotAllowed is returned.
    /// true: the original Claim is replaced with the new Claim.
    /// Defaults to false.
    pub replace_if_dup: bool,

    /// When creating the signed evidence, should a timestamp be auto-added if no timestamp claim
    /// was provided during building?
    /// Defaults to true. Set to false to obtain evidence without a timestamp.
    /// [`get_tbs`](Self::get_tbs) adds one to what it returns, but not to the builder.
    // TODO: This will need to be feature-gated in a no_std build.
    pub auto_add_timestamp: bool,
}

impl<'ak> PkixEvidenceBuilder<'static, 'ak> {
    /// Evidence that recognizes only the built-in element and claim types.
    ///
    /// To create an instance with customized Element and Claim registries, use
    /// [PkixEvidenceBuilder::new_with_types].
    pub fn new() -> PkixEvidenceBuilder<'static, 'ak> {
        PkixEvidenceBuilder::new_with_types(None, None)
    }
}

impl<'reg, 'ak> PkixEvidenceBuilder<'reg, 'ak> {
    /// Evidence that recognizes the given (possibly customized) element and claim types.
    /// `None` for either parameter will use the built-in list.
    pub fn new_with_types(
        known_element_types: Option<&'reg KnownElementTypes>,
        known_claim_types: Option<&'reg KnownClaimTypes>,
    ) -> PkixEvidenceBuilder<'reg, 'ak> {
        PkixEvidenceBuilder {
            elements: Vec::new(),
            signer: None,
            known_element_types: if let Some(known_element_types) = known_element_types {
                known_element_types } else { &BUILTIN_ELEMENT_TYPES },
            known_claim_types: if let Some(known_claim_types) = known_claim_types {
                known_claim_types } else { &BUILTIN_CLAIM_TYPES },
            replace_if_dup: false,
            auto_add_timestamp: true,
        }
    }

    /// Parses structured PkixEvidence JSON, in which elements are explicit:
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
        known_element_types: Option<&'reg KnownElementTypes>,
        known_claim_types: Option<&'reg KnownClaimTypes>,
    ) -> Result<PkixEvidenceBuilder<'reg, 'ak>, FormatError> {
        let mut evidence = PkixEvidenceBuilder::new_with_types(known_element_types, known_claim_types);
        super::json::parse_structured(json, &mut evidence)?;
        Ok(evidence)
    }

    /// Parses structured PkixEvidence JSON with the built-in types. See
    /// [`Self::from_json_with_types`] for the JSON form and for custom registries.
    pub fn from_json(json: &str) -> Result<PkixEvidenceBuilder<'reg, 'ak>, FormatError>
    where
        'static: 'reg,
    {
        Self::from_json_with_types(json, None, None)
    }

    /// Renders the elements in the structured JSON form that [`Self::from_json`] accepts.
    pub fn to_json(&self) -> Result<String, FormatError> {
        let elements = super::json::render_structured(
            self.elements.iter().map(|e| (&e.oid, e.claims.as_slice())),
            self.known_element_types,
            self.known_claim_types,
            super::json::Unknown::Reject,
        )?;
        super::json::to_json_string(&elements)
    }

    /// The DER of the `PkixEvidence` structure, the payload that [`Self::sign`] encapsulates in the
    /// CMS `SignedData`, as it would be if the builder were signed right now: with a
    /// `transaction.timestamp` of the current time added, unless
    /// [`auto_add_timestamp`](Self::auto_add_timestamp) is false or there is a timestamp claim
    /// already. The builder is not changed, and may be called at any point of building. The time
    /// differs from the one a later `sign()` adds.
    ///
    /// For debugging claims, since it needs no signer. This is not Evidence: nothing signs it, and
    /// it cannot be decoded or verified. [`PkixEvidenceError`] if there is nothing to encode, or if
    /// a claim does not validate.
    pub fn get_tbs(&self) -> Result<Vec<u8>, PkixEvidenceError> {
        codecs::der::encode(&self.get_tbs_decoded()?).map_err(|_| Invalid::InvalidEncoding.into())
    }

    /// [`Self::get_tbs`] before it is encoded: the payload structure as [`Self::sign`] signs it.
    fn get_tbs_decoded(&self) -> Result<asn1::PkixEvidence, PkixEvidenceError> {
        let mut payload = self.payload_unchecked();
        if self.auto_add_timestamp && !self.has_claim(&oids::ID_EVIDENCE_CLAIM_TRANSACTION_TIMESTAMP) {
            let claim = timestamp_claim()?;
            let element_type = &CLAIM_TRANSACTION_TIMESTAMP.element_type;
            match payload.reported_elements.iter_mut().find(|element| element.element_type == *element_type) {
                Some(element) => element.claims.push(claim),
                None => payload.reported_elements.push(asn1::ReportedElement::new(element_type.clone(), vec![claim])),
            }
        }
        payload.validate()?;
        Ok(payload)
    }

    /// The claim registry this evidence uses.
    pub(super) fn known_claim_types(&self) -> &'reg KnownClaimTypes {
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

    pub fn elements(&self) -> &Vec<Element<'reg>> {
        &self.elements
    }

    /// The element of the type with this canonical name or one of its configured alternate names,
    /// if there is one. Uses this object's list of known element types.
    ///
    /// For an element type that may repeat, this is the first one; [`Self::elements`] has all of
    /// them. [`PkixEvidenceError::UnregisteredType`] if the name is not a known element type.
    pub fn get_element_by_name(&self, name: impl AsRef<str>) -> Result<Option<&Element<'reg>>, PkixEvidenceError> {
        let name = name.as_ref();
        match self.known_element_types.get_by_name(name) {
            Some(element_config) => Ok(self.get_element_by_oid(&element_config.oid)),
            None => Err(PkixEvidenceError::UnregisteredType(format!("element \"{name}\""))),
        }
    }

    /// The element of the type with this OID, if there is one. See [`Self::get_element_by_name`].
    pub fn get_element_by_oid(&self, oid: &ObjectIdentifier) -> Option<&Element<'reg>> {
        self.elements.iter().find(|element| element.oid == *oid)
    }

    pub fn add_element(&mut self, element: Element<'reg>) -> Result<(), PkixEvidenceError> {
        if !valid_oid_arcs(element.oid.as_ref()) {
            return Err(Invalid::InvalidObjectIdentifier.into());
        }
        if element.claims.is_empty() {
            return Err(Invalid::EmptyElement.into());
        }

        let duplicate_exists = self.elements.iter().any(|existing| existing.oid == element.oid);
        let duplicates_allowed = self.known_element_types.get_by_oid(&element.oid)
            .map_or(true, |config| config.duplicates_allowed);
        if duplicate_exists && !duplicates_allowed {
            if self.replace_if_dup {
                self.elements.retain(|existing| existing.oid != element.oid);
            } else {
                return Err(Invalid::DuplicateElement.into());
            }
        }
        self.elements.push(element);
        Ok(())
    }

    /// Creates a new Element from the friendly name.
    ///
    /// Uses this object's list of known element types.
    pub fn new_element_from_string(&self, name: String) -> Result<Element<'reg>, ()> {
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
        element: &mut Element<'reg>,
        claim: asn1::ReportedClaim,
    ) -> Result<(), PkixEvidenceError> {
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
    /// For more complex control over assigning claims to elements, manually construct the Element
    /// and then add it with [`PkixEvidenceBuilder::add_element`].
    ///
    /// `value` is a string (`&str` or `String`) or any [`ClaimValue`]. A claim type that takes no
    /// value (a flag) ignores whatever is given; for code clarity it is recommended to pass
    /// [`ClaimValue::Null`], as in:
    /// ```ignore
    /// builder.add_claim_by_name(name, ClaimValue::Null)?;
    /// ```
    pub fn add_claim_by_name(
        &mut self,
        claim_name: impl AsRef<str>,
        value: impl Into<ClaimValue>,
    ) -> Result<(), PkixEvidenceError> {
        let claim_name = claim_name.as_ref();
        match self.known_claim_types.get_by_name(claim_name) {
            Some(claim_config) => self.add_claim_by_config(&claim_config, value, self.replace_if_dup),
            None => Err(PkixEvidenceError::UnregisteredType(format!("claim \"{claim_name}\""))),
        }
    }

    /// Adds a claim of the type with this OID.
    ///
    /// Uses this object's list of known claim types and known element types.
    ///
    /// This function automatically assigns claims to an elements.
    /// Inserts into an existing element of the appropriate type if there already is one
    /// in this instance, or else creates a new element.
    ///
    /// For more complex control over assigning claims to elements, manually construct the Element
    /// and then add it with [`PkixEvidenceBuilder::add_element`].
    ///
    /// `value` is a string (`&str` or `String`) or any [`ClaimValue`]. A claim type that takes no
    /// value (a flag) ignores whatever is given: pass [`ClaimValue::Null`].
    pub fn add_claim_by_oid(
        &mut self,
        oid: &ObjectIdentifier,
        value: impl Into<ClaimValue>,
    ) -> Result<(), PkixEvidenceError> {
        match self.known_claim_types.get_by_oid(oid) {
            Some(claim_config) => self.add_claim_by_config(&claim_config, value, self.replace_if_dup),
            None => Err(PkixEvidenceError::UnregisteredType(format!("claim {oid}"))),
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
    /// For more complex control over assigning claims to elements, manually construct the Element
    /// and then add it with [`PkixEvidenceBuilder::add_element`].
    pub fn add_claim_by_config(
        &mut self,
        claim_config: &ClaimConfig,
        value: impl Into<ClaimValue>,
        replace_if_dup: bool,
    ) -> Result<(), PkixEvidenceError> {
        let element_config =
            match self.known_element_types.get_by_oid(&claim_config.element_type) {
                Some(config) => config,
                None => return Err(PkixEvidenceError::UnregisteredType(format!("element {}", claim_config.element_type))),
            };
        let claim = make_claim(claim_config, value.into())?;

        match self.elements.iter_mut().find(|e| e.oid == element_config.oid) {
            Some(element) => element.add_claim_with_config(claim, Some(claim_config), replace_if_dup)?,
            None => {
                let mut element_to_add = Element::new(element_config.oid.clone(), self.known_claim_types);
                element_to_add.add_claim_with_config(claim, Some(claim_config), replace_if_dup)?;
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
    ) -> Result<(), PkixEvidenceError> {
        let element_config = self.known_element_types.get_by_name(element_name)
            .ok_or_else(|| PkixEvidenceError::UnregisteredType(format!("element \"{element_name}\"")))?;
        let mut element = Element::new(element_config.oid.clone(), self.known_claim_types);
        for (name, value) in claims {
            let claim_config = self
                .known_claim_types
                .get_by_name(name.as_str())
                .ok_or_else(|| PkixEvidenceError::UnregisteredType(format!("claim \"{name}\"")))?;
            if claim_config.element_type != element_config.oid {
                return Err(Invalid::ClaimElementMismatch.into());
            }
            let claim = make_claim(&claim_config, value)?;
            element.add_claim(claim, self.replace_if_dup)?;
        }

        self.add_element(element)?;

        Ok(())
    }

    /// Adds a `transaction.timestamp` claim holding the current time. If there is one already, it
    /// is replaced when `replace_existing` is true and kept otherwise. This doesn't depend on
    /// [`Self::auto_add_timestamp`] or [`Self::replace_if_dup`].
    ///
    /// [`Self::sign`] and [`Self::get_tbs`] do this by themselves.
    // TODO: The use of SystemTime will require this to be feature-gated when we add a no_std build.
    pub fn add_timestamp(&mut self, replace_existing: bool) -> Result<(), PkixEvidenceError> {
        let timestamp_oid = &oids::ID_EVIDENCE_CLAIM_TRANSACTION_TIMESTAMP;
        if !replace_existing && self.has_claim(timestamp_oid) {
            return Ok(());
        }
        let claim = timestamp_claim()?;
        let transaction_element_type = &CLAIM_TRANSACTION_TIMESTAMP.element_type;
        match self.elements.iter_mut().find(|element| element.oid == *transaction_element_type) {
            Some(element) => element.add_claim_with_config(claim, Some(&CLAIM_TRANSACTION_TIMESTAMP), replace_existing),
            None => {
                let mut element = Element::new(transaction_element_type.clone(), self.known_claim_types);
                element.add_claim_with_config(claim, Some(&CLAIM_TRANSACTION_TIMESTAMP), replace_existing)?;
                self.add_element(element)
            }
        }
    }

    /// Build the payload structure. Largely for internal use, but exposed publicly for callers who
    /// want the raw, unsigned `PkixEvidence`.
    pub fn to_payload_evidence(&self) -> Result<asn1::PkixEvidence, PkixEvidenceError> {
        let payload = self.payload_unchecked();
        payload.validate()?;
        Ok(payload)
    }

    /// The payload structure of the elements as they are, with no timestamp added and no
    /// validation.
    // TODO: This copies every claim into a new `asn1::PkixEvidence`, which is close to cloning the
    //       builder. Take a closer look at whether the in-memory representation of
    //       `PkixEvidenceBuilder` can hold an `asn1::PkixEvidence` (or its elements) directly, to
    //       reduce the duplication.
    fn payload_unchecked(&self) -> asn1::PkixEvidence {
        let elements = self
            .elements
            .iter()
            .map(|element| asn1::ReportedElement::new(element.oid.clone(), element.claims.clone()))
            .collect();
        asn1::PkixEvidence::new(Integer::from(1), elements)
    }

    /// Registers the Attestation Key that will sign the Evidence. The Evidence has exactly one
    /// signer, so a second call fails.
    ///
    /// Runs every check that does not need a signature:
    /// - no signer is registered yet ([`Invalid::SignerInfoCount`]);
    /// - the key ID, if given, is not empty ([`Invalid::EmptyKeyId`]);
    /// - the key ID of a certified AK, if given, is its certificate's Subject Key Identifier
    ///   ([`Invalid::SignerKeyIdMismatch`]), so a certificate without that extension takes no key
    ///   ID. An AK given as an SPKI takes any;
    /// - the SPKI is a well-formed DER SubjectPublicKeyInfo ([`Invalid::InvalidClaimValue`]);
    ///   its algorithm is not checked here;
    /// - with a key and a certificate, the certificate matches the key
    ///   (`Certificate::check_matches_signer`, giving [`PkixEvidenceError::Signer`]);
    /// - with a key and an SPKI, the key's SPKI equals it ([`Invalid::SignerKeyMismatch`]);
    /// - the AK is of a key type with a known CMS digest algorithm ([`PkixEvidenceError::Signer`]):
    ///   the signed attributes hold a digest of the payload, also when the signature is made
    ///   elsewhere. These are the key types that LibAttest supports.
    ///
    /// The key ID and SPKI checks, a second signer and the key mismatch are
    /// [`PkixEvidenceError::InvalidEvidence`].
    ///
    /// The payload is not changed: the AK is not named in a claim. On any error, `self` is
    /// unchanged.
    pub fn add_signer(&mut self, signer: AkSigner<'ak>) -> Result<(), PkixEvidenceError> {
        if self.signer.is_some() {
            return Err(Invalid::SignerInfoCount.into());
        }
        let AkSigner { ak, key_id, priv_key: key } = signer;
        if matches!(key_id.as_deref(), Some([])) {
            return Err(Invalid::EmptyKeyId.into());
        }
        match &ak {
            Ak::Certificate { certificate, chain } => {
                certificate.to_rasn_certificate()?;
                for intermediate in chain {
                    intermediate.to_rasn_certificate()?;
                }
                if let Some(key) = key {
                    certificate.check_matches_signer(key)?;
                }
                // The draft says that the `sid` identifies the AK certificate.
                if let Some(key_id) = &key_id {
                    check_certificate_key_id(certificate, key_id)?;
                }
            }
            Ak::Spki(spki) => {
                decode_der_exact::<SubjectPublicKeyInfo>(spki).map_err(|_| Invalid::InvalidClaimValue)?;
                if let Some(key) = key {
                    if !ct::ct_eq_bytes(&key.subject_public_key_info_der()?, spki) {
                        return Err(Invalid::SignerKeyMismatch.into());
                    }
                }
            }
        }

        signed_attrs::signer_digest(&ak)?;

        self.signer = Some(AkSigner { ak, key_id, priv_key: key });
        Ok(())
    }

    /// Fixes the payload and the signer's `SignerInfo`, and signs it if the signer has a private
    /// key.
    ///
    /// The `SignerInfo` names a certified AK by `issuerAndSerialNumber`, or by
    /// `subjectKeyIdentifier` if a key ID, which is then the certificate's Subject Key Identifier,
    /// was given. An AK given as an SPKI is named by `subjectKeyIdentifier`: the key ID, or, if
    /// none was given, the one derived from the key by RFC 5280 method (1). The signed attributes
    /// are `content-type`, `message-digest` and, for a certified AK, `signing-certificate-v2`.
    /// `certificates` holds the AK certificate and its intermediates, each once.
    ///
    /// Without a private key the signer is pending: see [`PkixEvidence::to_be_signed`] and
    /// [`PkixEvidence::add_external_signature`]. The Evidence cannot be encoded until then.
    ///
    /// Elements and claims that are not in the registries, such as ones added with
    /// [`PkixEvidenceBuilder::add_claim_by_config`], are signed like any other.
    ///
    /// Unless [`auto_add_timestamp`](Self::auto_add_timestamp) is false, the current time is added
    /// as the `transaction.timestamp` claim, if there is no such claim yet.
    ///
    /// With no signer registered this is [`Invalid::SignerInfoCount`].
    pub fn sign(self) -> Result<PkixEvidence<'reg, Unverified>, PkixEvidenceError> {
        let Some(AkSigner { ak, key_id, priv_key }) = &self.signer else {
            return Err(Invalid::SignerInfoCount.into());
        };
        // What is signed is exactly what `get_tbs` gives, timestamp included.
        let payload = self.get_tbs_decoded()?;
        let payload_der = codecs::der::encode(&payload).map_err(|_| Invalid::InvalidEncoding)?;

        let digest = signed_attrs::signer_digest(ak)?;
        let digest_algorithm = decode_der_exact::<AlgorithmIdentifier>(&digest.algorithm_identifier_der())
            .map_err(|_| Invalid::InvalidEncoding)?;
        let (certificate, certificates) = match ak {
            Ak::Certificate { certificate, chain } => (Some(certificate), distinct_certificates(certificate, chain)),
            Ak::Spki(_) => (None, Vec::new()),
        };
        let sid = signer_identifier(ak, key_id.as_deref())?;
        let version = match sid {
            asn1::SignerIdentifier::IssuerAndSerialNumber(_) => 1,
            asn1::SignerIdentifier::SubjectKeyIdentifier(_) => 3,
        };

        let mut signer_info = asn1::SignerInfo {
            version: Integer::from(version),
            sid,
            digest_algorithm: digest_algorithm.clone(),
            signed_attrs: Some(signed_attrs::build(digest, &payload_der, certificate)?),
            // A placeholder, with the empty signature, until the signer signs. Neither is ever
            // returned or encoded while the signer is pending.
            signature_algorithm: digest_algorithm.clone(),
            signature: OctetString::from(Vec::new()),
            unsigned_attrs: None,
        };
        if let Some(key) = priv_key {
            let message = signed_attrs::signed_attrs_tbs(&signer_info)?;
            let algorithm = signature_algorithm(&key.algorithm_identifier_der()).ok_or_else(|| {
                PkixEvidenceError::Signer("The signer's signature AlgorithmIdentifier is not DER.".to_string())
            })?;
            let signature = key.sign(&message)?;
            if signature.is_empty() {
                return Err(PkixEvidenceError::Signer("The signer returned an empty signature.".to_string()));
            }
            signer_info.signature_algorithm = algorithm;
            signer_info.signature = OctetString::from(signature);
        }

        let signed_data = asn1::SignedData {
            version: Integer::from(3),
            digest_algorithms: SetOf::from_vec(vec![digest_algorithm]),
            encap_content_info: asn1::EncapsulatedContentInfo {
                e_content_type: oids::ID_CT_PKIX_EVIDENCE.clone(),
                e_content: Some(OctetString::from(payload_der.clone())),
            },
            certificates: (!certificates.is_empty()).then(|| {
                SetOf::from_vec(certificates.iter().map(|certificate| Any::new(certificate.der().to_vec())).collect())
            }),
            crls: None,
            signer_infos: SetOf::from_vec(vec![signer_info]),
        };
        let evidence = PkixEvidence {
            signed_data,
            payload,
            payload_der,
            certificates,
            pending: priv_key.is_none(),
            known_element_types: self.known_element_types,
            known_claim_types: self.known_claim_types,
            #[cfg(feature = "allow_lenient_parsing")]
            parsing_mode: ParsingMode::Strict,
            unrecognized: Vec::new(),
            state: Unverified,
        };
        #[cfg(debug_assertions)]
        evidence.debug_check_complete()?;
        Ok(evidence)
    }
}

/// The main data structure for a PKIX Evidence in a CMS envelope: a `ContentInfo` holding a
/// `SignedData` with exactly one `SignerInfo`, which encapsulates a `PkixEvidence`.
///
/// This object has no public constructor, so the ways to get one are:
/// * By constructing one with [`PkixEvidenceBuilder`] and signing it with
///   [`PkixEvidenceBuilder::sign`].
/// * By parsing one with [`PkixEvidence::from_der`] or [`PkixEvidence::from_pem`].
///
/// # Lifetimes
/// `'reg` is the lifetime of the [`KnownElementTypes`] / [`KnownClaimTypes`] registries that this
/// evidence borrows, used to decide which elements and claims are recognized.
///
/// `S` is the [`VerificationState`]. Decoded and built Evidence is [`Unverified`], and has no claim
/// accessors: only the `PkixEvidence<'reg, Verified>` that [`PkixEvidence::verify`] returns gives
/// the claims.
///
/// The fields are `pub(super)` so that `profile.rs`, which checks decoded Evidence, can build one.
#[derive(Debug, Clone)]
pub struct PkixEvidence<'reg, S: VerificationState> {
    pub(super) signed_data: asn1::SignedData,
    pub(super) payload: asn1::PkixEvidence,
    /// The `eContent` bytes, which are the DER of `payload`.
    // TODO: (re-evaluate after Phase 3) This copies `signed_data.encap_content_info.e_content`,
    //   which is kept as well. Its only reader is `payload_der()`, for the Phase 3 `message-digest`
    //   check. Consider dropping the field and having `payload_der()` read `eContent` from
    //   `signed_data`.
    pub(super) payload_der: Vec<u8>,
    /// The certificates of `SignedData.certificates`, in the order they were read; for built
    /// Evidence, the AK certificate and then its intermediates, until it is countersigned, which
    /// puts them in their DER order.
    pub(super) certificates: Vec<CryptoCertificate>,
    /// Whether the signer's signature is still to be attached. False once it is, and for decoded
    /// Evidence.
    pub(super) pending: bool,

    pub(super) known_element_types: &'reg KnownElementTypes,
    pub(super) known_claim_types: &'reg KnownClaimTypes,

    /// The mode this Evidence was decoded with; Strict for Evidence that was built, not decoded.
    #[cfg(feature = "allow_lenient_parsing")]
    pub(super) parsing_mode: ParsingMode,

    /// What the profile does not list or the registries do not know, in document order: elements
    /// and claims, then signed and unsigned attributes. The claims of an unrecognized element are
    /// not listed separately. Empty for Evidence that was built, not decoded.
    ///
    /// `profile.rs` fills it in every build, and the decoders reject what their mode does not
    /// accept, so it holds only what was accepted: always empty after a Strict decode.
    pub(super) unrecognized: Vec<UnrecognizedItem>,

    pub(super) state: S,
}

impl<'reg> PkixEvidence<'reg, Unverified> {

    /// Decodes received PKIX Evidence.
    ///
    /// `None` for either registry will use the built-in list.
    ///
    /// This is a Strict decoder: a CMS SignerInfo attribute that the profile does not list, or an
    /// element or claim that the registries do not know, is [`PkixEvidenceError::Unrecognized`].
    ///
    /// The input must be canonical DER with no trailing data, and must satisfy the draft's CMS
    /// profile, including exactly one `SignerInfo` and a valid `PkixEvidence`.
    ///
    /// The signature is not verified: see [`PkixEvidence::verify`].
    pub fn from_der(
        der: &[u8],
        known_element_types: Option<&'reg KnownElementTypes>,
        known_claim_types: Option<&'reg KnownClaimTypes>,
    ) -> Result<Self, PkixEvidenceError> {
        let known_element_types = known_element_types.unwrap_or(&BUILTIN_ELEMENT_TYPES);
        let known_claim_types = known_claim_types.unwrap_or(&BUILTIN_CLAIM_TYPES);
        let decoded = Self::decode_checked(der, known_element_types, known_claim_types)?;
        // Strict rejects the first unrecognized item.
        if let Some(item) = decoded.unrecognized.first() {
            return Err(item.clone().into());
        }
        Ok(decoded)
    }

    /// Decodes received PKIX Evidence from PEM: one block labelled `EVIDENCE` (see
    /// [`EVIDENCE_PEM_LABEL`] and [`codecs::pem`]), holding what [`Self::from_der`] accepts.
    /// Anything else is [`Invalid::InvalidEncoding`].
    pub fn from_pem(
        pem: &str,
        known_element_types: Option<&'reg KnownElementTypes>,
        known_claim_types: Option<&'reg KnownClaimTypes>,
    ) -> Result<Self, PkixEvidenceError> {
        let der = codecs::pem::decode_as(pem.as_bytes(), EVIDENCE_PEM_LABEL).map_err(|_| Invalid::InvalidEncoding)?;
        Self::from_der(&der, known_element_types, known_claim_types)
    }

    /// Internal constructor.
    /// This backs both `from_der` and `from_der_with`.
    ///
    /// Everything that every decoding mode requires of received Evidence: canonical DER with no
    /// trailing data, and every rule of the CMS profile (see `profile.rs`). Anything skipped is
    /// listed in `unrecognized`, for the caller to decide on; `parsing_mode` is `Strict`.
    pub(super) fn decode_checked(
        der: &[u8],
        known_element_types: &'reg KnownElementTypes,
        known_claim_types: &'reg KnownClaimTypes,
    ) -> Result<Self, PkixEvidenceError> {
        // Canonical: the DER decoder by itself accepts, for one, a length that is longer than it
        // needs to be.
        let content_info = profile::decode_canonical::<asn1::ContentInfo>(der)?;

        profile::decode_and_validate_profile(&content_info, known_element_types, known_claim_types)
    }

    /// Whether the signature is still to be attached with [`Self::add_external_signature`]: true
    /// for Evidence built by a signer without a private key, until then.
    pub fn is_signature_pending(&self) -> bool {
        self.pending
    }

    /// The message that an external signer signs: the pending signer's signed attributes,
    /// DER-encoded with the `SET OF` tag (RFC 5652 section 5.4). It depends on the AK:
    /// `message-digest` uses the digest algorithm of the AK's key type, and
    /// `signing-certificate-v2` holds the hash of a certified AK's certificate.
    ///
    /// [`PkixEvidenceError::Signer`] if no signer is pending.
    pub fn to_be_signed(&self) -> Result<Vec<u8>, PkixEvidenceError> {
        match (self.pending, profile::only_signer_info(&self.signed_data)) {
            (true, Some(signer_info)) => signed_attrs::signed_attrs_tbs(signer_info),
            _ => Err(no_pending_signer()),
        }
    }

    /// Attaches a signature made elsewhere, over [`Self::to_be_signed`]. The Evidence has exactly
    /// one signer, so there is nothing to choose: this is for the one that is pending.
    /// The signature is not verified, and the algorithm is not checked against the AK: both are
    /// recorded as given.
    ///
    /// `digestAlgorithm` and `message-digest` are fixed by the AK's key (for RSA, by its modulus
    /// size) and don't follow the signature. **The signature must use that hash**: an ECDSA or
    /// RSA-PSS signature made with another is recorded as given, and then fails verification as
    /// `Malformed`.
    ///
    /// `signature_algorithm_der` is the DER `AlgorithmIdentifier` to record.
    ///
    /// # Errors
    /// - [`PkixEvidenceError::Signer`] if no signer is pending, or the signature is empty;
    /// - [`Invalid::InvalidEncoding`] if the algorithm identifier is not DER.
    ///
    /// On any error, `self` is unchanged.
    pub fn add_external_signature(
        &mut self,
        signature_algorithm_der: &[u8],
        signature_value: &[u8],
    ) -> Result<(), PkixEvidenceError> {
        let (true, Some(signer_info)) = (self.pending, profile::only_signer_info(&self.signed_data)) else {
            return Err(no_pending_signer());
        };
        if signature_value.is_empty() {
            return Err(PkixEvidenceError::Signer("The external signature is empty.".to_string()));
        }
        let mut signer_info = signer_info.clone();
        signer_info.signature_algorithm =
            signature_algorithm(signature_algorithm_der).ok_or(Invalid::InvalidEncoding)?;
        signer_info.signature = OctetString::from(signature_value.to_vec());

        // Every check is done: `self` is changed only on success.
        self.signed_data.signer_infos = SetOf::from_vec(vec![signer_info]);
        self.pending = false;
        #[cfg(debug_assertions)]
        self.debug_check_complete()?;
        Ok(())
    }

    /// Debug-build check (`cfg(debug_assertions)`) of Evidence that is complete, that is, has no
    /// pending signer: [`Self::to_der`] encodes it and checks the result.
    #[cfg(debug_assertions)]
    fn debug_check_complete(&self) -> Result<(), PkixEvidenceError> {
        if !self.pending {
            self.to_der()?;
        }
        Ok(())
    }
}

impl<'reg, S: VerificationState> PkixEvidence<'reg, S> {
    /// The Evidence as PEM: one block labelled `EVIDENCE`, with [`Self::to_der`]'s DER inside.
    pub fn to_pem(&self) -> Result<String, PkixEvidenceError> {
        codecs::pem::encode(EVIDENCE_PEM_LABEL, &self.to_der()?)
            .map_err(|_| Invalid::InvalidEncoding.into())
    }

    pub fn known_element_types(&self) -> &'reg KnownElementTypes {
        self.known_element_types
    }

    pub fn known_claim_types(&self) -> &'reg KnownClaimTypes {
        self.known_claim_types
    }

    /// The `eContent`: the DER of the `PkixEvidence` that the `SignerInfo` signs, through its
    /// `message-digest`.
    pub(crate) fn payload_der(&self) -> &[u8] {
        &self.payload_der
    }

    /// The `SignerInfo`: the signature by the Attester's Attestation Key. Decoded Evidence always
    /// has it.
    ///
    /// `None` while the signer of built Evidence is pending: a pending `SignerInfo` is never
    /// returned, since it does not hold a signature yet.
    pub fn signer_info(&self) -> Option<&asn1::SignerInfo> {
        if self.pending {
            None
        } else {
            profile::only_signer_info(&self.signed_data)
        }
    }

    /// The certificates of `SignedData.certificates`, in the order they were read: the AK
    /// certificate, if there is one, and any intermediates and countersigners' certificates. None
    /// of them is trusted for being included.
    pub fn certificates(&self) -> &[CryptoCertificate] {
        &self.certificates
    }

    /// The assembled Evidence, as the `ContentInfo` that [`Self::to_der`] encodes. Fails with
    /// [`PkixEvidenceError::Incomplete`] while the signer is pending.
    pub fn evidence(&self) -> Result<asn1::ContentInfo, PkixEvidenceError> {
        if self.pending {
            return Err(PkixEvidenceError::Incomplete(
                "The signer is still waiting for its signature; see add_external_signature.".to_string(),
            ));
        }
        let content = codecs::der::encode_any(&self.signed_data).map_err(|_| Invalid::InvalidEncoding)?;
        Ok(asn1::ContentInfo { content_type: oids::ID_SIGNED_DATA.clone(), content })
    }

    /// DER-encodes the complete Evidence. Repeatable. Fails with [`PkixEvidenceError::Incomplete`]
    /// while the signer is pending.
    pub fn to_der(&self) -> Result<Vec<u8>, PkixEvidenceError> {
        let der = codecs::der::encode(&self.evidence()?).map_err(|_| Invalid::InvalidEncoding)?;
        // Every check of `from_der` except that the elements and claims are in the registries:
        // those are an extension point of the draft, and a caller may add ones of its own.
        #[cfg(debug_assertions)]
        PkixEvidence::decode_checked(&der, self.known_element_types, self.known_claim_types)?;
        Ok(der)
    }
}

impl<'reg> PkixEvidence<'reg, Verified> {
    /// The Evidence's elements, in document order, as the [`Element`]s that
    /// [`PkixEvidenceBuilder::elements`] gives for a builder, so claims are read the same way from
    /// both, for example to appraise a nonce after verification.
    ///
    /// Elements and claims that this evidence's registries do not recognize are included as decoded
    /// (only the decoders that accept them, which need the `allow_lenient_parsing` feature, can
    /// produce such Evidence). Each element is a copy: changing it does not change the Evidence.
    ///
    /// Only verified Evidence has claims. Decoding alone does not give them:
    ///
    /// ```compile_fail,E0599
    /// use attest::formats::pkixevidence::PkixEvidence;
    /// let evidence = PkixEvidence::from_der(&[], None, None).unwrap();
    /// evidence.elements();
    /// ```
    pub fn elements(&self) -> Vec<Element<'reg>> {
        self.payload
            .reported_elements
            .iter()
            .map(|reported| Element {
                oid: reported.element_type.clone(),
                claims: reported.claims.clone(),
                known_claim_types: self.known_claim_types,
            })
            .collect()
    }

    /// The element of the type with this canonical name or one of its configured alternate names,
    /// if there is one, as [`PkixEvidenceBuilder::get_element_by_name`] gives it for a builder.
    /// Uses this Evidence's list of known element types.
    ///
    /// For an element type that may repeat, this is the first one; [`Self::elements`] has all of
    /// them. [`PkixEvidenceError::UnregisteredType`] if the name is not a known element type.
    pub fn get_element_by_name(&self, name: impl AsRef<str>) -> Result<Option<Element<'reg>>, PkixEvidenceError> {
        let name = name.as_ref();
        match self.known_element_types.get_by_name(name) {
            Some(element_config) => Ok(self.get_element_by_oid(&element_config.oid)),
            None => Err(PkixEvidenceError::UnregisteredType(format!("element \"{name}\""))),
        }
    }

    /// The element of the type with this OID, if there is one. See [`Self::get_element_by_name`].
    pub fn get_element_by_oid(&self, oid: &ObjectIdentifier) -> Option<Element<'reg>> {
        self.payload.reported_elements.iter().find(|reported| reported.element_type == *oid).map(|reported| Element {
            oid: reported.element_type.clone(),
            claims: reported.claims.clone(),
            known_claim_types: self.known_claim_types,
        })
    }

    /// For display: the form that [`EvidenceFormat::to_json`](formats::EvidenceFormat::to_json)
    /// gives for unverified Evidence, with `"verified": true` and the
    /// [`PkixEvidenceVerificationReport`](super::PkixEvidenceVerificationReport) of the
    /// verification under `"report"`. "Verified" holds for the trust and time that the report
    /// records.
    pub fn to_json(&self) -> Result<String, FormatError> {
        super::json::render_signed(self, Some(self.report()))
    }
}

impl<'reg> formats::EvidenceFormat for PkixEvidence<'reg, Unverified> {
    /// Always an error: signed Evidence cannot be built from JSON. Build a [`PkixEvidenceBuilder`]
    /// from JSON and sign it.
    fn from_json(_json_blob: &str) -> Result<Self, FormatError> {
        Err(FormatError::InvalidEncoding(
            "signed Evidence cannot be built from JSON; build a PkixEvidenceBuilder from JSON and sign it".to_string(),
        ))
    }

    /// For display and debugging only:
    ///
    /// # 🚨 Security Considerations 🚨
    ///
    /// **This JSON contains claims that have not been verified.** The signature has not been
    /// checked and anyone could have made this Evidence, so nothing in it is to be believed.
    /// `"verified": false` marks that, but only a person or a program that reads the marker will
    /// notice. An application must not act on, store as trusted, or forward the claims, `signerInfo`
    /// or `certificates` that this returns. Verify the Evidence with [`PkixEvidence::verify`] first
    /// and take claims from the [`PkixEvidence<Verified>`] that it returns.
    ///
    /// ```json
    /// {
    ///   "verified": false,
    ///   "PkixEvidence": { "platform": { … }, "key": [ … ] },
    ///   "signerInfo": { "sid": { … }, "digestAlgorithm": "…", "signatureAlgorithm": { … },
    ///                   "signedAttrs": [ … ], "unsignedAttrs": [ … ],
    ///                   "countersignatures": [ … ] },
    ///   "certificates": [ "…" ],
    ///   "ignored": [ … ]
    /// }
    /// ```
    ///
    /// Verified Evidence has its own [`to_json`](PkixEvidence::to_json).
    ///
    /// `PkixEvidence` has the builder's structured form, except that an element or claim that the
    /// registries don't know is shown under its dotted OID, in an array, with the base64 of a claim
    /// value's DER. Binary values are base64. `unsignedAttrs` holds those other than
    /// countersignatures. Fails with [`PkixEvidenceError::Incomplete`] while the signer is pending.
    fn to_json(&self) -> Result<String, FormatError> {
        super::json::render_signed(self, None)
    }

    /// The DER of the complete Evidence; see [`PkixEvidence::to_der`]. For PEM, see
    /// [`PkixEvidence::to_pem`].
    fn encode(&self) -> Result<Vec<u8>, FormatError> {
        Ok(self.to_der()?)
    }

    /// Decodes received Evidence with the built-in types: from one PEM block labelled `EVIDENCE`
    /// when `data` decodes as PEM with that label, and otherwise from DER (see
    /// [`PkixEvidence::from_der`]). This is Strict. Anything that isn't an `EVIDENCE` PEM block,
    /// including a PEM block with another label or a damaged one, is decoded as DER, and so is
    /// reported as invalid DER.
    fn decode(data: &[u8]) -> Result<Self, FormatError> {
        let der = codecs::pem::decode_as(data, EVIDENCE_PEM_LABEL);
        Ok(PkixEvidence::from_der(der.as_deref().unwrap_or(data), None, None)?)
    }

    /// Like `decode`, DER or PEM, with the caller's choice of parsing mode; see
    /// `PkixEvidence::from_der_with`.
    #[cfg(feature = "allow_lenient_parsing")]
    fn decode_with(data: &[u8], parsing_mode: ParsingMode) -> Result<Self, FormatError> {
        let der = codecs::pem::decode_as(data, EVIDENCE_PEM_LABEL);
        Ok(PkixEvidence::from_der_with(der.as_deref().unwrap_or(data), parsing_mode, None, None)?)
    }

    /// Certificate extensions that the draft's section "Attestation Key Certificate Chain" requires
    /// of the AK certificate:
    ///
    /// > "the certificate MUST include the Extended Key Usage (EKU) certificate extension;
    /// > containing `id-kp-attestationKey`, as defined in this specification; and, the `KeyUsage`
    /// > extension (KU) MUST have the `digitalSignature` bit set." "An EKU that includes only a
    /// > single KeyPurposeId of `id-kp-attestationKey` SHOULD be marked as `critical`." Along with
    /// > other attestation-related KeyPurposeIds, it SHOULD NOT be critical.
    ///
    /// (Quoted from the draft; consult it for the normative text when adding profiles.) The
    /// constraints apply to the AK that signs the `SignerInfo`, not to countersigners.
    fn x509_ak_extensions() -> ExtensionRequests {
        ExtensionRequests {
            key_usage: vec![KeyUsageBit::DigitalSignature],
            extended_key_usage: vec![oids::ATTESTATION_KEY_EKU_OID.to_string()],
            extended_key_usage_critical: true,
        }
    }

    fn format_metadata() -> FormatMetadata<'static> {
        PKIX_EVIDENCE_METADATA
    }
}

#[derive(Clone, Debug)]
pub struct Element<'reg> {
    oid: ObjectIdentifier,
    claims: Vec<ReportedClaim>,
    /// The claim types of the PkixEvidenceBuilder that this Element was created from.
    known_claim_types: &'reg KnownClaimTypes,
}

/// Note that Element does not define a ::from_string() because this should be done through
/// PkixEvidence.new_element_from_string() so that it can search the custom types as well as the
/// statically-known types.
impl<'reg> Element<'reg> {
    /// Private constructor; has to be constructed via a PkixEvidenceBuilder
    fn new(oid: ObjectIdentifier, known_claim_types: &'reg KnownClaimTypes) -> Element<'reg> {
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

    /// Reads a claim by its canonical name or one of its configured alternate names, the way
    /// [`PkixEvidenceBuilder::add_claim_by_name`] adds one.
    ///
    /// Uses this element's list of known claim types. `Ok(None)` if the element has no such claim.
    /// For a claim type that may repeat, this is the first one; [`Self::claims`] has all of them.
    ///
    /// The value is as [`PkixEvidenceBuilder::add_claim_by_name`] takes it, except that the
    /// `nonce` claim is [`ClaimValue::Bytes`], and an SPKI is [`ClaimValue::Bytes`] of its DER.
    ///
    /// # Errors
    /// - [`PkixEvidenceError::UnregisteredType`] if the name is not a known claim type, or the
    ///   claim is present and its type is not known, so its value cannot be decoded;
    /// - [`Invalid::InvalidClaimValue`] if the value does not decode as its claim type's value.
    pub fn get_claim_by_name(&self, name: impl AsRef<str>) -> Result<Option<ClaimValue>, PkixEvidenceError> {
        let name = name.as_ref();
        match self.known_claim_types.get_by_name(name) {
            Some(claim_config) => self.get_claim_by_oid(&claim_config.oid),
            None => Err(PkixEvidenceError::UnregisteredType(format!("claim \"{name}\""))),
        }
    }

    /// Reads a claim of the type with this OID, the way [`PkixEvidenceBuilder::add_claim_by_oid`]
    /// adds one. See [`Self::get_claim_by_name`].
    pub fn get_claim_by_oid(&self, oid: &ObjectIdentifier) -> Result<Option<ClaimValue>, PkixEvidenceError> {
        let Some(claim) = self.claims.iter().find(|claim| claim.claim_type == *oid) else {
            return Ok(None);
        };
        match self.known_claim_types.get_by_oid(oid) {
            Some(claim_config) => decode_claim_value(&claim_config.valuetype, &claim.value).map(Some),
            None => Err(PkixEvidenceError::UnregisteredType(format!("claim {oid}"))),
        }
    }

    /// Validate a claim against the owning PkixEvidenceBuilder's known claim configs and insert it.
    ///
    /// If the element already has a claim of this type:
    ///
    /// | the registry says the type | `replace_if_dup` true | `replace_if_dup` false |
    /// |---|---|---|
    /// | may repeat | appends | appends |
    /// | may not repeat | replaces | [`Invalid::DuplicateClaim`] |
    /// | nothing (it is not registered) | replaces | appends |
    pub fn add_claim(&mut self, claim: ReportedClaim, replace_if_dup: bool) -> Result<(), PkixEvidenceError> {
        self.add_claim_with_config(claim, None, replace_if_dup)
    }

    /// [`Self::add_claim`], where `config`, if given, says whether the type may repeat, in place of
    /// the registry.
    fn add_claim_with_config(
        &mut self,
        claim: ReportedClaim,
        config: Option<&ClaimConfig>,
        replace_if_dup: bool,
    ) -> Result<(), PkixEvidenceError> {
        if !valid_oid_arcs(self.oid.as_ref()) || !valid_oid_arcs(claim.claim_type.as_ref()) {
            return Err(Invalid::InvalidObjectIdentifier.into());
        }
        let claim_config = self.known_claim_types.get_by_oid(&claim.claim_type);
        if let Some(config) = &claim_config {
            if config.element_type != self.oid {
                return Err(Invalid::ClaimElementMismatch.into());
            }
            if !validate_claim_der(&config.valuetype, &claim.value) {
                return Err(Invalid::InvalidClaimValue.into());
            }
        } else if decode_der_exact::<Any>(claim.value.as_bytes()).is_err() {
            return Err(Invalid::InvalidClaimValue.into());
        }

        let may_repeat = config.or(claim_config.as_ref()).map(|config| config.allow_duplicates);
        if may_repeat != Some(true) {
            let is_dup = |existing: &ReportedClaim| existing.claim_type == claim.claim_type;
            if replace_if_dup {
                self.claims.retain(|existing| !is_dup(existing));
            } else if may_repeat == Some(false) && self.claims.iter().any(is_dup) {
                return Err(Invalid::DuplicateClaim.into());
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

/// A key ID for a certified signer must be its certificate's Subject Key Identifier, so that the
/// `sid` identifies the certificate.
pub(super) fn check_certificate_key_id(certificate: &CryptoCertificate, key_id: &[u8]) -> Result<(), PkixEvidenceError> {
    let identifier = certificate.subject_key_identifier().ok().flatten();
    if !identifier.is_some_and(|identifier| ct::ct_eq_bytes(identifier.0.as_bytes(), key_id)) {
        return Err(Invalid::SignerKeyIdMismatch.into());
    }
    Ok(())
}

/// The `sid` that names `ak`; see [`PkixEvidenceBuilder::sign`].
pub(super) fn signer_identifier(ak: &Ak, key_id: Option<&[u8]>) -> Result<asn1::SignerIdentifier, PkixEvidenceError> {
    let subject_key_identifier = match (key_id, ak) {
        (Some(key_id), _) => key_id.to_vec(),
        (None, Ak::Spki(spki)) => rfc5280_key_identifier(spki)?,
        (None, Ak::Certificate { certificate, .. }) => {
            return Ok(asn1::SignerIdentifier::IssuerAndSerialNumber(asn1::IssuerAndSerialNumber {
                issuer: Any::new(certificate.issuer_der()?),
                serial_number: decode_der_exact::<Integer>(&certificate.serial_number_der()?)
                    .map_err(|_| Invalid::InvalidEncoding)?,
            }));
        }
    };
    Ok(asn1::SignerIdentifier::SubjectKeyIdentifier(OctetString::from(subject_key_identifier)))
}

/// The AK certificate and its chain, each distinct certificate once.
fn distinct_certificates(leaf: &CryptoCertificate, chain: &[CryptoCertificate]) -> Vec<CryptoCertificate> {
    let mut certificates = vec![leaf.clone()];
    for intermediate in chain {
        // Compared against every certificate, rather than stopping at the first match.
        let carried = certificates
            .iter()
            .fold(false, |found, existing| found | ct::ct_eq_bytes(existing.der(), intermediate.der()));
        if !carried {
            certificates.push(intermediate.clone());
        }
    }
    certificates
}

/// The signature `AlgorithmIdentifier` in `der`, or `None` if it is not DER: LibAttest never emits
/// anything else.
pub(super) fn signature_algorithm(der: &[u8]) -> Option<AlgorithmIdentifier> {
    // The parameters are opaque to the type, so comparing a re-encoding alone does not see inside
    // them.
    check_tlv(der).ok()?;
    if !is_canonical_der::<AlgorithmIdentifier>(der) {
        return None;
    }
    decode_der_exact(der).ok()
}

fn no_pending_signer() -> PkixEvidenceError {
    PkixEvidenceError::Signer("No signer is waiting for a signature.".to_string())
}

/// A `transaction.timestamp` claim holding the current time. A clock before 1970 is read as 1970.
/// Not looked up in the registries: a caller's own need not hold the built-in types.
fn timestamp_claim() -> Result<ReportedClaim, PkixEvidenceError> {
    let now = ClaimValue::try_from(SystemTime::now()).unwrap_or(ClaimValue::Time(0));
    make_claim(&CLAIM_TRANSACTION_TIMESTAMP, now)
}

fn make_claim(
    claim_config: &ClaimConfig,
    value: ClaimValue,
) -> Result<ReportedClaim, PkixEvidenceError> {
    let value = if claim_config.valuetype == ClaimValueType::Null {
        // If this claim doesn't take a value, then ignore one, even if it was provided.
        ClaimValue::Null
    } else if value == ClaimValue::Null {
        // Otherwise the claim is supposed to have a value, and this is an error.
        return Err(Invalid::MissingClaimValue.into());
    } else {
        value
    };
    let value = match value {
        ClaimValue::String(b64) if claim_config.oid == *oids::ID_EVIDENCE_CLAIM_TRANSACTION_NONCE => {
            ClaimValue::Bytes(codecs::base64::decode(&b64).map_err(|_| PkixEvidenceError::from(Invalid::InvalidClaimValue))?)
        }
        other => other,
    };
    let der_value = encode_claim_value(&claim_config.valuetype, value)?;
    Ok(asn1::ReportedClaim::new(claim_config.oid.clone(), der_value))
}

/// DER-encodes a claim value as an `ANY`; any encoding failure means the claim value was invalid.
fn encode_claim_any<T: rasn::Encode>(value: &T) -> Result<Any, PkixEvidenceError> {
    encode_any(value).map_err(|_| PkixEvidenceError::from(Invalid::InvalidClaimValue))
}

/// The inverse of [`encode_claim_value`]: the value of a DER-encoded claim.
fn decode_claim_value(value_type: &ClaimValueType, value: &Any) -> Result<ClaimValue, PkixEvidenceError> {
    let invalid = || PkixEvidenceError::from(Invalid::InvalidClaimValue);
    let der = value.as_bytes();
    Ok(match value_type {
        ClaimValueType::Bytes => {
            ClaimValue::Bytes(decode_der_exact::<OctetString>(der).map_err(|_| invalid())?.to_vec())
        }
        ClaimValueType::Utf8String => {
            ClaimValue::String(decode_der_exact::<Utf8String>(der).map_err(|_| invalid())?.to_string())
        }
        ClaimValueType::Bool => ClaimValue::Bool(decode_der_exact::<bool>(der).map_err(|_| invalid())?),
        ClaimValueType::Int => {
            let integer = decode_der_exact::<Integer>(der).map_err(|_| invalid())?;
            ClaimValue::Int(integer.to_string().parse::<i64>().map_err(|_| invalid())?)
        }
        ClaimValueType::Time => {
            let time = decode_der_exact::<GeneralizedTime>(der).map_err(|_| invalid())?;
            ClaimValue::Time(u64::try_from(time.timestamp()).map_err(|_| invalid())?)
        }
        ClaimValueType::Oid => {
            ClaimValue::String(decode_der_exact::<ObjectIdentifier>(der).map_err(|_| invalid())?.to_string())
        }
        ClaimValueType::KeyPurposes => {
            let purposes = decode_der_exact::<asn1::KeyPurposes>(der).map_err(|_| invalid())?;
            // The draft's capability name where it defines one, otherwise the dotted OID.
            ClaimValue::Array(
                purposes
                    .0
                    .iter()
                    .map(|oid| ClaimValue::String(oids::key_capability_name(oid).map_or_else(|| oid.to_string(), str::to_string)))
                    .collect(),
            )
        }
        ClaimValueType::SubjectPublicKeyInfo => {
            decode_der_exact::<SubjectPublicKeyInfo>(der).map_err(|_| invalid())?;
            ClaimValue::Bytes(der.to_vec())
        }
        ClaimValueType::Null => ClaimValue::Null,
    })
}

fn encode_claim_value(value_type: &ClaimValueType, value: formats::ClaimValue) -> Result<Any, PkixEvidenceError> {
    use formats::ClaimValue;

    match (value_type, value) {
        (ClaimValueType::Bytes, ClaimValue::Bytes(bytes)) => encode_claim_any(&OctetString::from(bytes)),
        (ClaimValueType::Bytes, ClaimValue::String(value)) => encode_claim_any(&OctetString::from(value.as_bytes())),
        (ClaimValueType::Utf8String, ClaimValue::String(value)) => encode_claim_any(&Utf8String::from(value)),
        (ClaimValueType::Bool, ClaimValue::Bool(value)) => encode_claim_any(&value),
        (ClaimValueType::Int, ClaimValue::Int(value)) => encode_claim_any(&Integer::from(value)),
        (ClaimValueType::Time, ClaimValue::Time(seconds)) => {
            let seconds = i64::try_from(seconds).map_err(|_| PkixEvidenceError::from(Invalid::InvalidClaimValue))?;
            let time = chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, 0)
                .ok_or(PkixEvidenceError::from(Invalid::InvalidClaimValue))?;
            if time.year() > 9999 {
                return Err(Invalid::InvalidClaimValue.into());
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
                    _ => Err(Invalid::InvalidClaimValue.into()),
                })
                .collect::<Result<Vec<_>, _>>()?;
            encode_claim_any(&asn1::KeyPurposes(purposes))
        }
        (ClaimValueType::SubjectPublicKeyInfo, ClaimValue::String(b64)) => {
            let bytes = codecs::base64::decode(&b64).map_err(|_| PkixEvidenceError::from(Invalid::InvalidClaimValue))?;
            encode_claim_value(value_type, ClaimValue::Bytes(bytes))
        }
        (ClaimValueType::SubjectPublicKeyInfo, ClaimValue::Bytes(bytes)) => {
            if !is_canonical_der::<SubjectPublicKeyInfo>(&bytes) {
                return Err(Invalid::InvalidClaimValue.into());
            }
            let spki =
                decode_der_exact::<SubjectPublicKeyInfo>(&bytes).map_err(|_| PkixEvidenceError::from(Invalid::InvalidClaimValue))?;
            encode_claim_any(&spki)
        }
        (ClaimValueType::Null, ClaimValue::Null) => Ok(Any::new(vec![0x05, 0x00])),
        _ => Err(Invalid::InvalidClaimValue.into()),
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

#[cfg(feature = "allow_lenient_parsing")]
mod lenient {
    //! The choice-of-[`ParsingMode`] decoders of `pkixevidence`. This whole module exists only with
    //! the `allow_lenient_parsing` feature; the Strict decoders it parallels are in
    //! `pkix_evidence.rs`.
    //!
    //! What each mode does with what the draft lets a receiver skip:
    //!
    //! | | unrecognized signed or unsigned attribute, `signing-time` | unrecognized element or claim |
    //! |---|---|---|
    //! | `Strict` | rejected | rejected |
    //! | `StrictIgnoreUnrecognized` | rejected | accepted, reported |
    //! | `Lenient` | accepted, reported | accepted, reported |
    //!
    //! An unused `digestAlgorithms` entry is ignored, and not reported, in every mode. A
    //! countersignature without `signedAttrs` is verified only after `Lenient` decoding
    //! (`countersign.rs`); it never affects the Evidence. Every other rule is the same in every
    //! mode.

    use crate::formats;
    use crate::formats::pkixevidence::known_claims::{KnownClaimTypes, BUILTIN_CLAIM_TYPES};
    use crate::formats::pkixevidence::known_elements::{KnownElementTypes, BUILTIN_ELEMENT_TYPES};
    use crate::formats::pkixevidence::parser::UnrecognizedItem;
    use crate::formats::pkixevidence::errors::PkixEvidenceError;
    use crate::formats::ParsingMode;

    use super::{PkixEvidence, Unverified, VerificationState};

    impl<'reg> PkixEvidence<'reg, Unverified> {
        /// Like [`Self::from_der`], with the caller's choice of [`ParsingMode`]. The signature is
        /// not verified: see [`PkixEvidence::verify`].
        ///
        /// `Strict` is exactly [`Self::from_der`]. `StrictIgnoreUnrecognized` accepts elements and
        /// claims that are not in the registries, and [`Self::unrecognized`] lists them. `Lenient`
        /// also accepts the attributes that the profile does not list, including `signing-time`,
        /// and [`PkixEvidence::verify`] then accepts a countersignature without `signedAttrs`,
        /// which it otherwise reports as `Malformed`. Every other check is the same in every mode.
        ///
        /// Only available with the `allow_lenient_parsing` feature.
        pub fn from_der_with(
            der: &[u8],
            parsing_mode: ParsingMode,
            known_element_types: Option<&'reg KnownElementTypes>,
            known_claim_types: Option<&'reg KnownClaimTypes>,
        ) -> Result<Self, PkixEvidenceError> {
            if parsing_mode == ParsingMode::Strict {
                return Self::from_der(der, known_element_types, known_claim_types);
            }
            let known_element_types = known_element_types.unwrap_or(&BUILTIN_ELEMENT_TYPES);
            let known_claim_types = known_claim_types.unwrap_or(&BUILTIN_CLAIM_TYPES);
            let mut decoded = Self::decode_checked(der, known_element_types, known_claim_types)?;
            // StrictIgnoreUnrecognized accepts unrecognized elements and claims, but not
            // attributes.
            if parsing_mode == ParsingMode::StrictIgnoreUnrecognized {
                let attribute = decoded.unrecognized.iter().find(|item| {
                    matches!(item, UnrecognizedItem::SignedAttribute(_) | UnrecognizedItem::UnsignedAttribute(_))
                });
                if let Some(item) = attribute {
                    return Err(item.clone().into());
                }
            }
            decoded.parsing_mode = parsing_mode;
            Ok(decoded)
        }

        /// Like [`Self::from_pem`], with the caller's choice of [`ParsingMode`]; see
        /// [`Self::from_der_with`].
        ///
        /// Only available with the `allow_lenient_parsing` feature.
        pub fn from_pem_with(
            pem: &str,
            parsing_mode: ParsingMode,
            known_element_types: Option<&'reg KnownElementTypes>,
            known_claim_types: Option<&'reg KnownClaimTypes>,
        ) -> Result<Self, PkixEvidenceError> {
            let der = crate::codecs::pem::decode_as(pem.as_bytes(), super::EVIDENCE_PEM_LABEL)
                    .map_err(|_| formats::pkixevidence::errors::EvidenceValidationError::InvalidEncoding)?;
            Self::from_der_with(&der, parsing_mode, known_element_types, known_claim_types)
        }
    }

    impl<S: VerificationState> PkixEvidence<'_, S> {
        /// The mode this Evidence was decoded with. Evidence that was built, not decoded, is
        /// `Strict`.
        ///
        /// Only available with the `allow_lenient_parsing` feature.
        pub fn parsing_mode(&self) -> ParsingMode {
            self.parsing_mode
        }

        /// What this Evidence has that the profile does not list or the registries do not know, and
        /// that its decoding mode accepted, in document order: elements and claims, then signed and
        /// unsigned attributes (`signing-time` among them).
        ///
        /// The claims of an unrecognized element are not listed separately. Evidence decoded
        /// `Strict` has none.
        ///
        /// Only available with the `allow_lenient_parsing` feature.
        pub fn unrecognized(&self) -> &[UnrecognizedItem] {
            &self.unrecognized
        }
    }
}
