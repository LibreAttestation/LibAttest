//! Implements:
//! draft-ietf-rats-pkix-key-attestation-08

// extern crate alloc;

pub mod asn1;
mod config;
pub mod json;
mod known_claims;
mod known_elements;
pub mod oids;
pub mod parser;
pub mod signing;

pub use signing::{SignedEvidence, SigningError, extension_requests};

use chrono::Datelike;
use rasn::prelude::{Any, GeneralizedTime, Integer, ObjectIdentifier, OctetString, Oid, Utf8String};
use rasn_pkix::SubjectPublicKeyInfo;
use std::collections::HashSet;

use crate::formats;
use crate::formats::ClaimValue;
use crate::formats::pkixattest::known_claims::KNOWN_CLAIMS;
use crate::formats::pkixattest::known_elements::KNOWN_ELEMENTS;
use std::sync::LazyLock;

pub(crate) fn claim_config_by_oid(oid: &ObjectIdentifier) -> Option<&'static ClaimConfig> {
    KNOWN_CLAIMS.iter().find(|config| config.oid == *oid).copied()
}

fn encode_any<T: rasn::Encode>(value: &T) -> Result<Any, PkixAttestErrorCode> {
    rasn::der::encode(value)
        .map(Any::new)
        .map_err(|_| PkixAttestErrorCode::InvalidClaimValue)
}

fn decode_der_exact<T: rasn::Decode>(der: &[u8]) -> Option<T> {
    let (value, remainder) = rasn::der::decode_with_remainder::<T>(der).ok()?;
    if remainder.is_empty() { Some(value) } else { None }
}

fn is_canonical_der<T: rasn::Decode + rasn::Encode>(der: &[u8]) -> bool {
    decode_der_exact::<T>(der)
        .and_then(|value| rasn::der::encode(&value).ok())
        .is_some_and(|encoded| encoded == der)
}

fn valid_oid_arcs(arcs: &[u32]) -> bool {
    arcs.len() >= 2 && arcs[0] <= 2 && (arcs[0] == 2 || arcs[1] < 40)
}

pub(crate) fn parse_oid(value: &str) -> Result<ObjectIdentifier, PkixAttestErrorCode> {
    let arcs = value
        .split('.')
        .map(|arc| arc.parse::<u32>().map_err(|_| PkixAttestErrorCode::InvalidClaimValue))
        .collect::<Result<Vec<_>, _>>()?;
    if !valid_oid_arcs(&arcs) {
        return Err(PkixAttestErrorCode::InvalidClaimValue);
    }
    Oid::new(&arcs)
        .map(|oid| oid.to_owned())
        .ok_or(PkixAttestErrorCode::InvalidClaimValue)
}

fn encode_claim_value(value_type: &ClaimValueType, value: formats::ClaimValue) -> Result<Any, PkixAttestErrorCode> {
    use formats::ClaimValue;

    match (value_type, value) {
        (ClaimValueType::Bytes, ClaimValue::Bytes(bytes)) => encode_any(&OctetString::from(bytes)),
        (ClaimValueType::Bytes, ClaimValue::String(value)) => encode_any(&OctetString::from(value.as_bytes())),
        (ClaimValueType::Utf8String, ClaimValue::String(value)) => encode_any(&Utf8String::from(value)),
        (ClaimValueType::Bool, ClaimValue::Bool(value)) => encode_any(&value),
        (ClaimValueType::Int, ClaimValue::Int(value)) => encode_any(&Integer::from(value)),
        (ClaimValueType::Time, ClaimValue::Time(seconds)) => {
            let seconds = i64::try_from(seconds).map_err(|_| PkixAttestErrorCode::InvalidClaimValue)?;
            let time = chrono::DateTime::<chrono::Utc>::from_timestamp(seconds, 0)
                .ok_or(PkixAttestErrorCode::InvalidClaimValue)?;
            if time.year() > 9999 {
                return Err(PkixAttestErrorCode::InvalidClaimValue);
            }
            encode_any(&GeneralizedTime::from(time))
        }
        (ClaimValueType::Oid, ClaimValue::String(value)) => encode_any(&parse_oid(&value)?),
        (ClaimValueType::KeyPurposes, ClaimValue::Array(values)) => {
            let purposes = values
                .iter()
                .map(|value| match value {
                    ClaimValue::String(oid) => parse_oid(oid),
                    _ => Err(PkixAttestErrorCode::InvalidClaimValue),
                })
                .collect::<Result<Vec<_>, _>>()?;
            encode_any(&asn1::KeyPurposes(purposes))
        }
        (ClaimValueType::SubjectPublicKeyInfo, ClaimValue::String(b64)) => {
            use base64::Engine;
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64.as_bytes())
                .map_err(|_| PkixAttestErrorCode::InvalidClaimValue)?;
            encode_claim_value(value_type, ClaimValue::Bytes(bytes))
        }
        (ClaimValueType::SubjectPublicKeyInfo, ClaimValue::Bytes(bytes)) => {
            if !is_canonical_der::<SubjectPublicKeyInfo>(&bytes) {
                return Err(PkixAttestErrorCode::InvalidClaimValue);
            }
            let spki =
                decode_der_exact::<SubjectPublicKeyInfo>(&bytes).ok_or(PkixAttestErrorCode::InvalidClaimValue)?;
            encode_any(&spki)
        }
        (ClaimValueType::Null, ClaimValue::Null) => Ok(Any::new(vec![0x05, 0x00])),
        _ => Err(PkixAttestErrorCode::InvalidClaimValue),
    }
}

fn validate_claim_der(value_type: &ClaimValueType, value: &Any) -> bool {
    let der = value.as_bytes();
    match value_type {
        ClaimValueType::Bytes => is_canonical_der::<OctetString>(der),
        ClaimValueType::Utf8String => is_canonical_der::<Utf8String>(der),
        ClaimValueType::Bool => is_canonical_der::<bool>(der),
        ClaimValueType::Time => is_canonical_der::<GeneralizedTime>(der),
        ClaimValueType::Int => is_canonical_der::<Integer>(der),
        ClaimValueType::Oid => is_canonical_der::<ObjectIdentifier>(der),
        ClaimValueType::KeyPurposes => is_canonical_der::<asn1::KeyPurposes>(der),
        ClaimValueType::SubjectPublicKeyInfo => is_canonical_der::<SubjectPublicKeyInfo>(der),
        ClaimValueType::Array => is_canonical_der::<Vec<Any>>(der),
        ClaimValueType::Null => der == [0x05, 0x00],
    }
}

fn validate_tbs(tbs: &asn1::TbsEvidence) -> Result<(), asn1::EvidenceValidationError> {
    use asn1::EvidenceValidationError as Error;

    if tbs.version != Integer::from(1) {
        return Err(Error::UnsupportedVersion);
    }
    if tbs.reported_elements.is_empty() {
        return Err(Error::NoReportedElements);
    }

    let transaction = oids::ID_EVIDENCE_ELEMENT_TRANSACTION.clone();
    let platform = oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone();
    let key = oids::ID_EVIDENCE_ELEMENT_KEY.clone();
    let identifier = oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER.clone();
    let ak_spki = oids::ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI.clone();
    let mut singleton_elements = HashSet::new();
    let mut previous_key_identifiers = HashSet::new();

    for element in &tbs.reported_elements {
        if !valid_oid_arcs(element.element_type.as_ref()) {
            return Err(Error::InvalidObjectIdentifier);
        }
        if element.claims.is_empty() {
            return Err(Error::EmptyElement);
        }
        if (element.element_type == transaction || element.element_type == platform)
            && !singleton_elements.insert(element.element_type.clone())
        {
            return Err(Error::DuplicateElement);
        }
        let mut seen_claims = HashSet::new();
        let mut key_identifiers = HashSet::new();
        let mut attestation_keys = HashSet::new();
        for claim in &element.claims {
            if !valid_oid_arcs(claim.claim_type.as_ref()) {
                return Err(Error::InvalidObjectIdentifier);
            }
            let config = KNOWN_CLAIMS
                .iter()
                .find(|config| config.oid == claim.claim_type)
                .copied();
            if let Some(config) = config {
                if element.element_type != config.element_type {
                    return Err(Error::ClaimElementMismatch);
                }
                if !validate_claim_der(&config.valuetype, &claim.value) {
                    return Err(Error::InvalidClaimValue);
                }
                if !config.allow_duplicates && !seen_claims.insert(claim.claim_type.clone()) {
                    return Err(Error::DuplicateClaim);
                }
            } else if decode_der_exact::<Any>(claim.value.as_bytes()).is_none() {
                return Err(Error::InvalidClaimValue);
            }

            if element.element_type == key && claim.claim_type == identifier {
                let id = decode_der_exact::<Utf8String>(claim.value.as_bytes()).ok_or(Error::InvalidClaimValue)?;
                key_identifiers.insert(id);
            }
            if element.element_type == transaction
                && claim.claim_type == ak_spki
                && !attestation_keys.insert(claim.value.as_bytes().to_vec())
            {
                return Err(Error::DuplicateClaim);
            }
        }
        if element.element_type == platform {
            let fips_level = element
                .claims
                .iter()
                .find(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSLEVEL);
            if let Some(claim) = fips_level {
                let value = decode_der_exact::<Integer>(claim.value.as_bytes()).ok_or(Error::InvalidClaimValue)?;
                if value < Integer::from(1) || value > Integer::from(4) {
                    return Err(Error::InvalidFipsLevel);
                }
            }

            let cc_scheme = element
                .claims
                .iter()
                .find(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_PLATFORM_CCSCHEME)
                .and_then(|claim| decode_der_exact::<Utf8String>(claim.value.as_bytes()));
            let cc_eal_level = element
                .claims
                .iter()
                .find(|claim| claim.claim_type == *oids::ID_EVIDENCE_CLAIM_PLATFORM_CCEALLEVEL)
                .and_then(|claim| decode_der_exact::<Utf8String>(claim.value.as_bytes()));
            if cc_scheme.is_some_and(|scheme| {
                let scheme = scheme.to_string();
                (scheme.starts_with("ISO15408") || scheme.starts_with("CCRA") || scheme.starts_with("EUCC"))
                    && cc_eal_level.is_some_and(|level| !valid_cc_eal_level(&level.to_string()))
            }) {
                return Err(Error::InvalidCcEalLevel);
            }
        }
        if element.element_type == key {
            if key_identifiers.is_empty() {
                return Err(Error::MissingKeyIdentifier);
            }
            if key_identifiers.iter().any(|id| previous_key_identifiers.contains(id)) {
                return Err(Error::DuplicateKeyIdentifier);
            }
            previous_key_identifiers.extend(key_identifiers);

            let mut device_bound = false;
            let mut local = None;
            let mut extractable = None;
            let mut never_extractable = None;
            for claim in &element.claims {
                let target = if claim.claim_type == *oids::ID_EVIDENCE_CLAIM_KEY_DEVICE_BOUND {
                    Some(&mut device_bound)
                } else if claim.claim_type == *oids::ID_EVIDENCE_CLAIM_KEY_LOCAL {
                    Some(local.get_or_insert(false))
                } else if claim.claim_type == *oids::ID_EVIDENCE_CLAIM_KEY_EXTRACTABLE {
                    Some(extractable.get_or_insert(false))
                } else if claim.claim_type == *oids::ID_EVIDENCE_CLAIM_KEY_NEVER_EXTRACTABLE {
                    Some(never_extractable.get_or_insert(false))
                } else {
                    None
                };
                if let Some(target) = target {
                    *target = decode_der_exact::<bool>(claim.value.as_bytes()).ok_or(Error::InvalidClaimValue)?;
                }
            }
            if device_bound
                && (local.is_some_and(|value| !value)
                    || extractable.is_some_and(|value| value)
                    || never_extractable.is_some_and(|value| !value))
            {
                return Err(Error::ContradictoryDeviceBound);
            }
        }
    }
    Ok(())
}

fn valid_cc_eal_level(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 4 || &bytes[..3] != b"EAL" || !(b'1'..=b'7').contains(&bytes[3]) {
        return false;
    }
    if bytes.len() == 4 {
        return true;
    }
    if bytes.get(4) != Some(&b'+') {
        return false;
    }

    let mut index = 5;
    loop {
        if index + 7 > bytes.len()
            || !bytes[index..index + 3].iter().all(u8::is_ascii_uppercase)
            || bytes[index + 3] != b'_'
            || !bytes[index + 4..index + 7].iter().all(u8::is_ascii_uppercase)
            || bytes.get(index + 7) != Some(&b'.')
        {
            return false;
        }
        index += 8;
        let digits_start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        if index == digits_start {
            return false;
        }
        if index == bytes.len() {
            return true;
        }
        if bytes[index] != b',' {
            return false;
        }
        index += 1;
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Element {
    oid: ObjectIdentifier,
    claims: Vec<asn1::ReportedClaim>,

    /// How to handle the case where a second claim is added of a claim type that does not
    /// allow duplicates.
    /// false: an error of type PkixErrorCode::DuplicateNotAllowed is returned.
    /// true: the original Claim is replaced with the new Claim.
    /// Defaults to false.
    pub replace_if_dup: bool,
}

/// Note that Element does not define a ::from_string() because this should be done through
/// PkixAttest.new_element_from_string() so that it can search the custom types as well as the
/// statically-known types.
impl Element {
    pub fn new(oid: ObjectIdentifier, replace_if_dup: bool) -> Element {
        Element {
            oid,
            claims: Vec::new(),
            replace_if_dup,
        }
    }
    pub fn new_from_oid(oid: ObjectIdentifier) -> Element {
        Element {
            oid,
            claims: Vec::new(),
            replace_if_dup: false,
        }
    }

    pub fn set_oid(&mut self, oid: ObjectIdentifier) {
        self.oid = oid;
    }

    pub fn get_oid(&self) -> ObjectIdentifier {
        self.oid.clone()
    }

    pub fn claims(&self) -> &[asn1::ReportedClaim] {
        &self.claims
    }
}

pub type Entity = Element;

/// The main public interface for the PkixAttest format
pub struct PkixAttest {
    elements: Vec<Element>,

    // LazyLock so that
    known_elements: LazyLock<Vec<ElementConfig>>,
    known_claims: LazyLock<Vec<ClaimConfig>>,

    /// How to handle the case where a second claim is added of a claim type that does not
    /// allow duplicates.
    /// false: an error of type PkixErrorCode::DuplicateNotAllowed is returned.
    /// true: the original Claim is replaced with the new Claim.
    /// Defaults to false.
    pub replace_if_dup: bool,
}

impl PkixAttest {
    pub fn new() -> PkixAttest {
        PkixAttest {
            elements: Vec::new(),

            // Provide a LazyLock that will load the statically known element types on first use.
            known_elements: LazyLock::new(|| {
                let mut elements: Vec<ElementConfig> = Vec::new();
                for &element in KNOWN_ELEMENTS.iter() {
                    elements.push(element.clone());
                }
                elements
            }),

            // Provide a LazyLock that will load the statically known claims on first use.
            known_claims: LazyLock::new(|| {
                let mut claims: Vec<ClaimConfig> = Vec::new();
                for &claim in KNOWN_CLAIMS.iter() {
                    claims.push(claim.clone());
                }
                claims
            }),

            replace_if_dup: false,
        }
    }

    pub fn set_replace_if_dup(&mut self, replace_if_dup: bool) {
        self.replace_if_dup = replace_if_dup;
    }

    /// This is idempotent and will replace any known or custom Element that
    /// shares the same OID.
    pub fn add_known_element_config(&mut self, element_config: ElementConfig) {
        match self.known_elements.iter().position(|e| e.oid == element_config.oid) {
            Some(index) => {
                self.known_elements[index] = element_config;
            }
            None => {
                self.known_elements.push(element_config);
            }
        }
    }

    #[deprecated(note = "use add_known_element_config")]
    pub fn add_known_entity_config(&mut self, entity_config: EntityConfig) {
        self.add_known_element_config(entity_config);
    }

    /// Replaces a Claim config with the same OID or adds a new one, provided
    /// that its canonical and alternate names are unique.
    pub fn add_known_claim_config(&mut self, claim_config: ClaimConfig) -> Result<(), PkixAttestErrorCode> {
        let replacing_index = self
            .known_claims
            .iter()
            .position(|existing| existing.oid == claim_config.oid);
        if known_claims::claim_config_names_collide(&self.known_claims, &claim_config, replacing_index) {
            return Err(PkixAttestErrorCode::DuplicateClaimName);
        }

        match replacing_index {
            Some(index) => self.known_claims[index] = claim_config,
            None => self.known_claims.push(claim_config),
        }
        Ok(())
    }

    #[deprecated(note = "use add_known_claim_config")]
    pub fn add_known_attribute_config(&mut self, attribute_config: AttributeConfig) -> Result<(), PkixAttestErrorCode> {
        self.add_known_claim_config(attribute_config)
    }

    /// Creates a new Element from the friendly name.
    /// Searches both the known element types and any custom element types that have been loaded.
    pub fn new_element_from_string(&self, name: String) -> Result<Element, ()> {
        for element_config in self.known_elements.iter() {
            if element_config.name == name {
                return Ok(Element::new_from_oid(element_config.oid.clone()));
            }
        }
        Err(())
    }

    #[deprecated(note = "use new_element_from_string")]
    pub fn new_entity_from_string(&self, name: String) -> Result<Entity, ()> {
        self.new_element_from_string(name)
    }

    pub fn add_claim_to_element(
        &self,
        element: &mut Element,
        claim: asn1::ReportedClaim,
    ) -> Result<(), PkixAttestErrorCode> {
        Self::insert_claim_into_element(
            &self.known_claims,
            element,
            claim,
            self.replace_if_dup || element.replace_if_dup,
        )
    }

    fn insert_claim_into_element(
        known_claims: &Vec<ClaimConfig>,
        element: &mut Element,
        claim: asn1::ReportedClaim,
        replace_if_dup: bool,
    ) -> Result<(), PkixAttestErrorCode> {
        if !valid_oid_arcs(element.oid.as_ref()) || !valid_oid_arcs(claim.claim_type.as_ref()) {
            return Err(PkixAttestErrorCode::InvalidObjectIdentifier);
        }
        let claim_config = known_claims::get_claim_config_by_oid(known_claims, &claim.claim_type);
        if let Some(config) = &claim_config {
            if config.element_type != element.oid {
                return Err(PkixAttestErrorCode::ClaimElementMismatch);
            }
            if !validate_claim_der(&config.valuetype, &claim.value) {
                return Err(PkixAttestErrorCode::InvalidClaimValue);
            }
        } else if decode_der_exact::<Any>(claim.value.as_bytes()).is_none() {
            return Err(PkixAttestErrorCode::InvalidDerValue);
        }

        if claim.claim_type == oids::ID_EVIDENCE_CLAIM_TRANSACTION_AK_SPKI.clone()
            && element
                .claims
                .iter()
                .any(|existing| existing.claim_type == claim.claim_type && existing.value == claim.value)
        {
            return Err(PkixAttestErrorCode::DuplicateNotAllowed);
        }

        if !claim_config.as_ref().map_or(true, |config| config.allow_duplicates) {
            if let Some(index) = element
                .claims
                .iter()
                .position(|existing| existing.claim_type == claim.claim_type)
            {
                if replace_if_dup {
                    element.claims.remove(index);
                } else {
                    return Err(PkixAttestErrorCode::DuplicateNotAllowed);
                }
            }
        }

        element.claims.push(claim);
        Ok(())
    }

    #[deprecated(note = "use add_claim_to_element")]
    pub fn add_attribute_to_entity(
        &self,
        entity: &mut Entity,
        attribute: asn1::ReportedAttribute,
    ) -> Result<(), PkixAttestErrorCode> {
        self.add_claim_to_element(entity, attribute)
    }

    /// Add a Claim using its canonical name or one of its configured alternate names.
    /// The proper OID value will be looked up in the internal mapping tables.
    ///
    /// This function automatically assigns claims to elements.
    /// To explicitly specify an OID, use add_claim_by_oid().
    /// For more complex control over assigning claims to elements, manually construct the Element and then
    /// add it with PkixAttest.add_element().
    pub fn add_claim_by_name(
        &mut self,
        claim_name: String,
        value: Option<formats::ClaimValue>,
    ) -> Result<(), PkixAttestErrorCode> {
        match known_claims::get_claim_config_by_name(&*self.known_claims, claim_name.as_str()) {
            Some(claim_config) => self.add_claim_by_config(&claim_config, value, self.replace_if_dup),
            None => Err(PkixAttestErrorCode::ClaimTypeUnknown),
        }
    }

    /// A simple method for adding Claims based on the String name of the claim;
    /// the proper OID value will be looked up in internal mapping tables.
    ///
    /// This function automatically assigns claims to elements.
    /// To explicitly specify an OID, use add_claim_by_oid().
    /// For more complex control over assigning claims to elements, manually construct the Element and then
    /// add it with PkixAttest.add_element().
    pub fn add_claim_by_oid(
        &mut self,
        oid: &ObjectIdentifier,
        value: Option<formats::ClaimValue>,
    ) -> Result<(), PkixAttestErrorCode> {
        match known_claims::get_claim_config_by_oid(&*self.known_claims, oid) {
            Some(claim_config) => self.add_claim_by_config(&claim_config, value, self.replace_if_dup),
            None => Err(PkixAttestErrorCode::ClaimTypeUnknown),
        }
    }

    #[deprecated(note = "use add_claim_by_name")]
    pub fn add_attribute_by_name(
        &mut self,
        attribute_name: String,
        value: Option<formats::ClaimValue>,
    ) -> Result<(), PkixAttestErrorCode> {
        self.add_claim_by_name(attribute_name, value)
    }

    /// General method for adding Claims based on OID.
    /// If this is a standard OID from the internal table, its element type is inferred.
    /// For a custom OID, the element type must be configured as well.
    fn add_claim_by_config(
        &mut self,
        claim_config: &ClaimConfig,
        value: Option<formats::ClaimValue>,
        replace_if_dup: bool,
    ) -> Result<(), PkixAttestErrorCode> {
        let element_config =
            match known_elements::get_element_config_by_oid(&*self.known_elements, &claim_config.element_type) {
                Some(config) => config,
                None => return Err(PkixAttestErrorCode::ElementTypeUnknown),
            };
        let claim = Self::make_claim(claim_config, value)?;

        match self.elements.iter_mut().find(|e| e.oid == element_config.oid) {
            Some(element) => Self::insert_claim_into_element(&self.known_claims, element, claim, replace_if_dup)?,
            None => {
                let mut element_to_add = Element::new_from_oid(element_config.oid.clone());
                Self::insert_claim_into_element(&self.known_claims, &mut element_to_add, claim, replace_if_dup)?;
                self.add_element(element_to_add)?;
            }
        }
        Ok(())
    }

    /// Builds a complete Element of the named known type (`platform`, `key`, `transaction`) from
    /// claims given by name. Does not add it to this PkixAttest; pass it to `add_element`.
    pub fn new_element_with_claims(
        &self,
        element_name: &str,
        claims: Vec<(String, formats::ClaimValue)>,
    ) -> Result<Element, PkixAttestErrorCode> {
        let element_config = known_elements::get_element_config_by_name(&*self.known_elements, element_name)
            .ok_or(PkixAttestErrorCode::ElementTypeUnknown)?;
        let mut element = Element::new_from_oid(element_config.oid.clone());
        for (name, value) in claims {
            let claim_config = known_claims::get_claim_config_by_name(&*self.known_claims, name.as_str())
                .ok_or(PkixAttestErrorCode::ClaimTypeUnknown)?;
            if claim_config.element_type != element_config.oid {
                return Err(PkixAttestErrorCode::ClaimElementMismatch);
            }
            let claim = Self::make_claim(&claim_config, Some(value))?;
            Self::insert_claim_into_element(&self.known_claims, &mut element, claim, self.replace_if_dup)?;
        }
        Ok(element)
    }

    fn make_claim(
        claim_config: &ClaimConfig,
        value: Option<formats::ClaimValue>,
    ) -> Result<asn1::ReportedClaim, PkixAttestErrorCode> {
        // todo: isn't it ok for some claims to have no value?
        let value = if claim_config.valuetype == ClaimValueType::Null {
            // If this claim doesn't take a value, then ignore one, even if it was provided.
            ClaimValue::Null
        } else {
            value.ok_or(PkixAttestErrorCode::MissingClaimValue)?
        };
        // A nonce given as a string (e.g. from JSON) is base64 text for the raw nonce bytes.
        let value = match value {
            ClaimValue::String(b64) if claim_config.oid == *oids::ID_EVIDENCE_CLAIM_TRANSACTION_NONCE => {
                use base64::Engine;
                ClaimValue::Bytes(
                    base64::engine::general_purpose::STANDARD
                        .decode(b64.as_bytes())
                        .map_err(|_| PkixAttestErrorCode::InvalidClaimValue)?,
                )
            }
            other => other,
        };
        let der_value = encode_claim_value(&claim_config.valuetype, value)?;
        Ok(asn1::ReportedClaim::new(claim_config.oid.clone(), der_value))
    }

    #[deprecated(note = "use add_claim_by_oid")]
    pub fn add_attribute_by_oid(
        &mut self,
        oid: &ObjectIdentifier,
        value: Option<formats::ClaimValue>,
        replace_if_dup: bool,
    ) -> Result<(), PkixAttestErrorCode> {
        self.add_claim_by_oid(oid, value)
    }

    /// Add a custom claim whose value is already encoded as one complete DER value.
    pub fn add_custom_claim_der(
        &mut self,
        element_type: ObjectIdentifier,
        claim_type: ObjectIdentifier,
        der_value: Vec<u8>,
    ) -> Result<(), PkixAttestErrorCode> {
        let claim = asn1::ReportedClaim::new(claim_type, Any::new(der_value));
        if let Some(element) = self.elements.iter_mut().find(|element| element.oid == element_type) {
            Self::insert_claim_into_element(&self.known_claims, element, claim, self.replace_if_dup)
        } else {
            let mut element = Element::new_from_oid(element_type);
            Self::insert_claim_into_element(&self.known_claims, &mut element, claim, self.replace_if_dup)?;
            self.add_element(element)
        }
    }

    /// Build the version-1 TBS structure.
    pub fn to_tbs_evidence(&self) -> Result<asn1::TbsEvidence, PkixAttestErrorCode> {
        if self.elements.is_empty() {
            return Err(PkixAttestErrorCode::NoReportedElements);
        }
        let mut elements = Vec::with_capacity(self.elements.len());
        for element in &self.elements {
            if element.claims.is_empty() {
                return Err(PkixAttestErrorCode::EmptyElement);
            }
            elements.push(asn1::ReportedElement::new(element.oid.clone(), element.claims.clone()));
        }
        let tbs = asn1::TbsEvidence::new(Integer::from(1), elements);
        tbs.validate().map_err(|error| match error {
            asn1::EvidenceValidationError::NoReportedElements => PkixAttestErrorCode::NoReportedElements,
            asn1::EvidenceValidationError::EmptyElement => PkixAttestErrorCode::EmptyElement,
            asn1::EvidenceValidationError::InvalidObjectIdentifier => PkixAttestErrorCode::InvalidObjectIdentifier,
            asn1::EvidenceValidationError::InvalidClaimValue => PkixAttestErrorCode::InvalidClaimValue,
            asn1::EvidenceValidationError::ClaimElementMismatch => PkixAttestErrorCode::ClaimElementMismatch,
            asn1::EvidenceValidationError::InvalidFipsLevel => PkixAttestErrorCode::InvalidFipsLevel,
            asn1::EvidenceValidationError::InvalidCcEalLevel => PkixAttestErrorCode::InvalidCcEalLevel,
            asn1::EvidenceValidationError::ContradictoryDeviceBound => PkixAttestErrorCode::ContradictoryDeviceBound,
            asn1::EvidenceValidationError::MissingKeyIdentifier => PkixAttestErrorCode::MissingKeyIdentifier,
            asn1::EvidenceValidationError::DuplicateKeyIdentifier => PkixAttestErrorCode::DuplicateKeyIdentifier,
            asn1::EvidenceValidationError::DuplicateElement | asn1::EvidenceValidationError::DuplicateClaim => {
                PkixAttestErrorCode::DuplicateNotAllowed
            }
            other => PkixAttestErrorCode::OtherError(format!("{other:?}")),
        })?;
        Ok(tbs)
    }

    /// Freeze the current claims into a TBS ready for signing. Signing, which may be repeated to
    /// add signatures, is done through [`SignedEvidence::sign`].
    pub fn start_signing(&self) -> Result<SignedEvidence, SigningError> {
        let tbs = self.to_tbs_evidence().map_err(SigningError::InvalidTbs)?;
        SignedEvidence::new(tbs)
    }

    pub fn add_element(&mut self, element: Element) -> Result<(), PkixAttestErrorCode> {
        if !valid_oid_arcs(element.oid.as_ref()) {
            return Err(PkixAttestErrorCode::InvalidObjectIdentifier);
        }
        if element.claims.is_empty() {
            return Err(PkixAttestErrorCode::EmptyElement);
        }

        let duplicate_exists = self.elements.iter().any(|existing| existing.oid == element.oid);
        let duplicates_allowed = known_elements::get_element_config_by_oid(&*self.known_elements, &element.oid)
            .map_or(true, |config| config.duplicates_allowed);
        if duplicate_exists && !duplicates_allowed {
            if self.replace_if_dup || element.replace_if_dup {
                self.elements.retain(|existing| existing.oid != element.oid);
            } else {
                return Err(PkixAttestErrorCode::DuplicateNotAllowed);
            }
        }
        self.elements.push(element);
        Ok(())
    }

    #[deprecated(note = "use add_element")]
    pub fn add_entity(&mut self, entity: Entity) -> Result<(), PkixAttestErrorCode> {
        self.add_element(entity)
    }
}

/// Static config for describing an Element of a given type.
#[derive(Debug, Clone)]
pub struct ElementConfig {
    pub name: String,
    pub oid: ObjectIdentifier,

    /// Whether multiple copies of this element type are allowed.
    pub duplicates_allowed: bool,
}

impl ElementConfig {
    pub fn new(name: impl Into<String>, oid: ObjectIdentifier, duplicates_allowed: bool) -> Self {
        Self {
            name: name.into(),
            oid,
            duplicates_allowed,
        }
    }
}

pub type EntityConfig = ElementConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimValueType {
    Bytes,
    Utf8String,
    Bool,
    Time,
    Int,
    Oid,
    Array, // It would be nice to do this with a generic "Array<T>", but Rust enums don't seem to allow that.
    KeyPurposes,
    SubjectPublicKeyInfo,
    Null,
}

/// Static config for describing a claim of a given type.
#[derive(Debug, Clone)]
pub struct ClaimConfig {
    /// The String name by which the claim is known, for example when serializing to and from JSON.
    /// Where this is a port of an EAT claim, this is the EAT name of the claim.
    pub name: String,

    /// Alternative names by which the claim is known, for example as known in different specifications.
    pub alt_names: Vec<String>,

    /// OID of this claim.
    pub oid: ObjectIdentifier,

    /// OID of the element type under which this claim must be placed.
    pub element_type: ObjectIdentifier,

    /// The type of the value that this claim can hold.
    pub valuetype: ClaimValueType,

    /// Whether multiple copies of this claim type are allowed.
    pub allow_duplicates: bool,
}

impl ClaimConfig {
    pub fn new(
        name: impl Into<String>,
        oid: ObjectIdentifier,
        element_type: ObjectIdentifier,
        valuetype: ClaimValueType,
        allow_duplicates: bool,
    ) -> Self {
        Self {
            name: name.into(),
            alt_names: Vec::new(),
            oid,
            element_type,
            valuetype,
            allow_duplicates,
        }
    }
}

pub type AttributeConfig = ClaimConfig;
pub type AttributeValueType = ClaimValueType;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkixAttestErrorCode {
    /// The library does not support the thing you requested.
    NotImplemented,

    /// The Element or Claim type that you attempted to add already exists and duplicates are not allowed.
    DuplicateNotAllowed,

    /// A Claim config's canonical or alternate name conflicts with another known Claim name.
    DuplicateClaimName,

    #[deprecated(note = "use ClaimElementMismatch")]
    AttributeEntityMismatch,

    /// An Claim was attempted to be added to an Element type to which it cannot belong.
    ClaimElementMismatch,

    #[deprecated(note = "use ElementTypeUnknown")]
    EntityTypeUnknown,

    /// The provided element type is not known; its configuration may need to be loaded first.
    ElementTypeUnknown,

    #[deprecated(note = "use ClaimTypeUnknown")]
    AttributeTypeUnknown,

    /// The provided Claim is not in the list of known Claims, perhaps you need to load its config first?
    ClaimTypeUnknown,

    /// A claim has no value, or its DER does not match the type registered for its OID.
    MissingClaimValue,
    InvalidClaimValue,
    InvalidDerValue,
    InvalidObjectIdentifier,
    InvalidFipsLevel,
    InvalidCcEalLevel,
    ContradictoryDeviceBound,
    EmptyElement,
    NoReportedElements,
    MissingKeyIdentifier,
    DuplicateKeyIdentifier,

    /// Every AK leaf certificate included in the Evidence must have the same subject DN (RFC 5280 §7.1 matching).
    MultipleAKCertificateDNsMustMatch,

    /// Some other error occured, description contained inside.
    OtherError(String),
}

#[cfg(test)]
#[path = "tests/draft08_tests.rs"]
mod draft08_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add_claim_by_name() {
        let mut pkix = PkixAttest::new();
        let res = pkix.add_claim_by_name(
            "key_identifier".to_string(),
            Some(formats::ClaimValue::String("test-key".to_string())),
        );
        assert!(res.is_ok());
        assert_eq!(pkix.elements.len(), 1);
        assert_eq!(pkix.elements[0].claims.len(), 1);
    }

    #[test]
    fn test_reject_duplicate_claim() {
        let mut pkix = PkixAttest::new();
        let res1 = pkix.add_claim_by_name("key_extractable".to_string(), Some(formats::ClaimValue::Bool(false)));
        assert!(res1.is_ok());
        let res2 = pkix.add_claim_by_name("key_extractable".to_string(), Some(formats::ClaimValue::Bool(true)));
        assert!(matches!(res2, Err(PkixAttestErrorCode::DuplicateNotAllowed)));
        assert_eq!(pkix.elements.len(), 1);
        assert_eq!(pkix.elements[0].claims.len(), 1);
    }

    #[test]
    fn test_add_claim_unknown_name() {
        let mut pkix = PkixAttest::new();
        let res = pkix.add_claim_by_name("nonexistent_claim".to_string(), None);
        assert!(matches!(res, Err(PkixAttestErrorCode::ClaimTypeUnknown)));
    }

    #[test]
    fn test_add_claim_various_claim_values() {
        let mut pkix = PkixAttest::new();
        assert!(
            pkix.add_claim_by_name("key_extractable".to_string(), Some(formats::ClaimValue::Bool(false)))
                .is_ok()
        );
        assert!(
            pkix.add_claim_by_name("key_expiry".to_string(), Some(formats::ClaimValue::Time(1700000000)))
                .is_ok()
        );
        assert!(
            pkix.add_claim_by_name("key_device_bound".to_string(), Some(formats::ClaimValue::Bool(true)))
                .is_ok()
        );
    }

    #[test]
    fn test_add_claim_by_oid() {
        let mut pkix = PkixAttest::new();
        let res = pkix.add_claim_by_oid(
            &oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER,
            Some(formats::ClaimValue::String("my-key".to_string())),
        );
        assert!(res.is_ok());
        assert_eq!(pkix.elements.len(), 1);
        assert_eq!(pkix.elements[0].claims.len(), 1);
    }
}
