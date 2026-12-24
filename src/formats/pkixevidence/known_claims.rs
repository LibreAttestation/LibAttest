use crate::formats::pkixevidence::oids;
use crate::formats::pkixevidence::pkix_evidence::ClaimValueType;
use rasn::prelude::ObjectIdentifier;
use std::sync::LazyLock;

/// Static config for describing a claim of a given type.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ClaimConfig {
    /// The String name by which the claim is known, for example when serializing to and from JSON.
    /// Where this is a port of an EAT claim, this is the EAT name of the claim.
    pub name: String,

    /// Alternative names by which the claim is known, for example as known in different
    /// specifications.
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

#[derive(Clone, Copy)]
pub(super) struct ClaimNameMetadata {
    pub(super) name: &'static str,
    pub(super) alt_names: &'static [&'static str],
}


/// The set of claim types that a [`PkixEvidenceBuilder`](super::PkixEvidenceBuilder) and its
/// Elements recognize: the built-in ones plus any custom ones.
///
/// This is built up front and then borrowed immutably (`&'reg KnownClaimTypes`) by every
/// PkixEvidenceBuilder and Element that uses it, so it cannot change while they exist.
#[derive(Debug, Clone)]
pub struct KnownClaimTypes {
    configs: Vec<ClaimConfig>,
}

impl KnownClaimTypes {
    /// An empty registry: no claim types at all, not even the built-in ones. To extend the built-in
    /// types instead of replacing them, start from [`KnownClaimTypes::builtin`].
    pub fn new() -> Self {
        KnownClaimTypes { configs: vec![] }
    }

    /// Only the claim types statically known to this library.
    pub fn builtin() -> Self {
        KnownClaimTypes {
            configs: KNOWN_CLAIMS.iter().map(|&c| c.clone()).collect(),
        }
    }

    /// Add a custom claim type.
    ///
    /// Idempotent: replaces a claim config with the same OID, or adds a new one (even a built-in
    /// one).
    ///
    /// Returns [`PkixEvidenceError::RegistryConflict`](super::errors::PkixEvidenceError::RegistryConflict)
    /// if its canonical or alternate names collide with an existing known claim.
    pub fn add(&mut self, claim_config: ClaimConfig) -> Result<(), super::errors::PkixEvidenceError> {
        let replacing_index = self.configs.iter().position(|c| c.oid == claim_config.oid);
        if self.names_collide(&claim_config, replacing_index) {
            return Err(super::errors::PkixEvidenceError::RegistryConflict(
                "The claim name conflicts with the name of another known claim.".to_string(),
            ));
        }
        match replacing_index {
            Some(index) => self.configs[index] = claim_config,
            None => self.configs.push(claim_config),
        }
        Ok(())
    }

    /// Look up by canonical name or one of the alternate names. A canonical name wins over an
    /// alternate name of another claim.
    pub fn get_by_name(&self, name: &str) -> Option<ClaimConfig> {
        self.configs
            .iter()
            .find(|claim| claim.name == name)
            .or_else(|| self.configs.iter().find(|claim| claim.alt_names.iter().any(|alt_name| alt_name == name)))
            .cloned()
    }

    pub fn get_by_oid(&self, oid: &ObjectIdentifier) -> Option<ClaimConfig> {
        self.configs.iter().find(|claim| claim.oid == *oid).cloned()
    }

    /// Whether `candidate`'s name or alternate names equal one of those of the other claims, apart
    /// from the claim at `replacing_index`, which `candidate` is about to replace.
    fn names_collide(&self, candidate: &ClaimConfig, replacing_index: Option<usize>) -> bool {
        let mut names = Vec::new();
        for (index, claim) in self.configs.iter().enumerate() {
            if Some(index) == replacing_index {
                continue;
            }
            names.push(claim.name.as_str());
            names.extend(claim.alt_names.iter().map(String::as_str));
        }
        names.push(candidate.name.as_str());
        names.extend(candidate.alt_names.iter().map(String::as_str));
        has_duplicate_names(&names)
    }
}

impl Default for KnownClaimTypes {
    fn default() -> Self {
        Self::builtin()
    }
}

/// Registry of built-in claim types, for evidence that uses no custom types.
pub(crate) static BUILTIN_CLAIM_TYPES: LazyLock<KnownClaimTypes> = LazyLock::new(KnownClaimTypes::builtin);

/// Whether two strings are equal. This is `left == right`, written out byte by byte because it has
/// to be a `const fn`: [`has_duplicate_names`] uses it in a `const` assertion that fails the build
/// if two built-in claim names or alternate names collide, and `PartialEq` can't yet be called in a
/// `const fn` on stable Rust. Once it can, this becomes `left == right`.
/// We also want this to be a lazy evaluation, so we're not using bc-rust's `ct_eq_bytes()`.
const fn names_are_equal(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// Whether any two of `names` are equal. It is a `const fn` so that the built-in names can be
/// checked at compile time (see `names_are_equal`); it is also used at run time, to check a
/// custom claim's names against the registry.
pub(super) const fn has_duplicate_names(names: &[&str]) -> bool {
    let mut left = 0;
    while left < names.len() {
        let mut right = left + 1;
        while right < names.len() {
            if names_are_equal(names[left], names[right]) {
                return true;
            }
            right += 1;
        }
        left += 1;
    }
    false
}

macro_rules! define_claim_name_metadata {
    ($(
        $claim:ident => $metadata:ident {
            $name:literal,
            [$($alt_name:expr),* $(,)?]
        }
    ),+ $(,)?) => {
        $(
            const $metadata: ClaimNameMetadata = ClaimNameMetadata {
                name: $name,
                alt_names: &[$($alt_name),*],
            };
        )+

        const KNOWN_CLAIM_NAMES: &[&str] = &[$($name $(, $alt_name)*),+];
        const _: () = assert!(
            !has_duplicate_names(KNOWN_CLAIM_NAMES),
            "duplicate built-in PKIX claim name or alternate name"
        );

        pub static KNOWN_CLAIMS: LazyLock<Vec<&ClaimConfig>> = LazyLock::new(|| {
            vec![$(&*$claim),+]
        });
    };
}

define_claim_name_metadata! {
    CLAIM_KEY_IDENTIFIER => CLAIM_KEY_IDENTIFIER_NAMES { "key_identifier", [] },
    CLAIM_KEY_EXPIRY => CLAIM_KEY_EXPIRY_NAMES { "key_expiry", [] },
    CLAIM_KEY_EXTRACTABLE => CLAIM_KEY_EXTRACTABLE_NAMES { "key_extractable", [] },
    CLAIM_KEY_LOCAL => CLAIM_KEY_LOCAL_NAMES { "key_local", [] },
    CLAIM_KEY_NEVER_EXTRACTABLE => CLAIM_KEY_NEVER_EXTRACTABLE_NAMES { "key_never_extractable", [] },
    CLAIM_KEY_DEVICE_BOUND => CLAIM_KEY_DEVICE_BOUND_NAMES { "key_device_bound", [] },
    CLAIM_KEY_PURPOSE => CLAIM_KEY_PURPOSE_NAMES { "key_purpose", [] },
    CLAIM_KEY_SENSITIVE => CLAIM_KEY_SENSITIVE_NAMES { "key_sensitive", [] },
    CLAIM_KEY_SPKI => CLAIM_KEY_SPKI_NAMES { "key_spki", [] },
    CLAIM_PLATFORM_VENDOR => CLAIM_PLATFORM_VENDOR_NAMES { "vendor", [] },
    CLAIM_PLATFORM_OEMID => CLAIM_PLATFORM_OEMID_NAMES { "oemid", [] },
    CLAIM_PLATFORM_HWMODEL => CLAIM_PLATFORM_HWMODEL_NAMES { "hwmodel", [] },
    CLAIM_PLATFORM_HWVERSION => CLAIM_PLATFORM_HWVERSION_NAMES { "hwversion", [] },
    CLAIM_PLATFORM_HWSERIAL => CLAIM_PLATFORM_HWSERIAL_NAMES { "hwserial", [] },
    CLAIM_PLATFORM_BOOTCOUNT => CLAIM_PLATFORM_BOOTCOUNT_NAMES { "bootcount", [] },
    CLAIM_PLATFORM_DBGSTAT => CLAIM_PLATFORM_DBGSTAT_NAMES { "dbgstat", [] },
    CLAIM_PLATFORM_FIPSBOOT => CLAIM_PLATFORM_FIPSBOOT_NAMES { "fipsboot", [] },
    CLAIM_PLATFORM_FIPSLEVEL => CLAIM_PLATFORM_FIPSLEVEL_NAMES { "fipslevel", [] },
    CLAIM_PLATFORM_FIPSMODULE => CLAIM_PLATFORM_FIPSMODULE_NAMES { "fipsmodule", [] },
    CLAIM_PLATFORM_FIPSVER => CLAIM_PLATFORM_FIPSVER_NAMES { "fipsver", [] },
    CLAIM_PLATFORM_CCMODULEID => CLAIM_PLATFORM_CCMODULEID_NAMES { "ccmoduleid", [] },
    CLAIM_PLATFORM_CCBOOT => CLAIM_PLATFORM_CCBOOT_NAMES { "ccboot", [] },
    CLAIM_PLATFORM_CCSCHEME => CLAIM_PLATFORM_CCSCHEME_NAMES { "ccscheme", [] },
    CLAIM_PLATFORM_CCREQUIREMENT => CLAIM_PLATFORM_CCREQUIREMENT_NAMES { "ccrequirement", [] },
    CLAIM_PLATFORM_CCEALLEVEL => CLAIM_PLATFORM_CCEALLEVEL_NAMES { "cceallevel", [] },
    CLAIM_PLATFORM_SWNAME => CLAIM_PLATFORM_SWNAME_NAMES { "swname", [] },
    CLAIM_PLATFORM_SWVERSION => CLAIM_PLATFORM_SWVERSION_NAMES { "swversion", [] },
    CLAIM_PLATFORM_UPTIME => CLAIM_PLATFORM_UPTIME_NAMES { "uptime", [] },
    // `{ id-evidence-claim-transaction 2 }` (the `ak-spki` claim of earlier drafts) is
    // reserved and must not be reassigned, so no claim is defined for it here.
    CLAIM_TRANSACTION_NONCE => CLAIM_TRANSACTION_NONCE_NAMES { "nonce", [] },
    CLAIM_TRANSACTION_TIMESTAMP => CLAIM_TRANSACTION_TIMESTAMP_NAMES {
        "timestamp",
        ["iat"]
    },
}

fn owned_alt_names(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_string()).collect()
}

pub static CLAIM_KEY_IDENTIFIER: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_KEY_IDENTIFIER_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_KEY_IDENTIFIER_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_IDENTIFIER.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: true,
});

pub static CLAIM_KEY_EXPIRY: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_KEY_EXPIRY_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_KEY_EXPIRY_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_EXPIRY.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Time,
    allow_duplicates: false,
});

pub static CLAIM_KEY_EXTRACTABLE: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_KEY_EXTRACTABLE_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_KEY_EXTRACTABLE_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_EXTRACTABLE.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_KEY_LOCAL: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_KEY_LOCAL_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_KEY_LOCAL_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_LOCAL.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_KEY_NEVER_EXTRACTABLE: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_KEY_NEVER_EXTRACTABLE_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_KEY_NEVER_EXTRACTABLE_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_NEVER_EXTRACTABLE.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_KEY_DEVICE_BOUND: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_KEY_DEVICE_BOUND_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_KEY_DEVICE_BOUND_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_DEVICE_BOUND.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_KEY_PURPOSE: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_KEY_PURPOSE_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_KEY_PURPOSE_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_PURPOSE.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::KeyPurposes,
    allow_duplicates: false,
});

pub static CLAIM_KEY_SENSITIVE: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_KEY_SENSITIVE_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_KEY_SENSITIVE_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_SENSITIVE.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_KEY_SPKI: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_KEY_SPKI_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_KEY_SPKI_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_KEY_SPKI.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_KEY.clone(),
    valuetype: ClaimValueType::SubjectPublicKeyInfo,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_VENDOR: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_VENDOR_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_VENDOR_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_VENDOR.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_OEMID: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_OEMID_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_OEMID_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_OEMID.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Bytes,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_HWMODEL: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_HWMODEL_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_HWMODEL_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_HWMODEL.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Bytes,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_HWVERSION: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_HWVERSION_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_HWVERSION_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_HWVERSION.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_HWSERIAL: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_HWSERIAL_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_HWSERIAL_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_HWSERIAL.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_BOOTCOUNT: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_BOOTCOUNT_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_BOOTCOUNT_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_BOOTCOUNT.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Int,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_DBGSTAT: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_DBGSTAT_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_DBGSTAT_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_DBGSTAT.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Int,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_FIPSBOOT: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_FIPSBOOT_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_FIPSBOOT_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSBOOT.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_FIPSLEVEL: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_FIPSLEVEL_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_FIPSLEVEL_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSLEVEL.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Int,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_FIPSMODULE: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_FIPSMODULE_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_FIPSMODULE_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSMODULE.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_FIPSVER: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_FIPSVER_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_FIPSVER_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_FIPSVER.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_CCMODULEID: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_CCMODULEID_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_CCMODULEID_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_CCMODULEID.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_CCBOOT: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_CCBOOT_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_CCBOOT_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_CCBOOT.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Bool,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_CCSCHEME: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_CCSCHEME_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_CCSCHEME_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_CCSCHEME.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_CCREQUIREMENT: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_CCREQUIREMENT_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_CCREQUIREMENT_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_CCREQUIREMENT.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_CCEALLEVEL: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_CCEALLEVEL_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_CCEALLEVEL_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_CCEALLEVEL.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_SWNAME: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_SWNAME_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_SWNAME_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_SWNAME.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_SWVERSION: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_SWVERSION_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_SWVERSION_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_SWVERSION.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Utf8String,
    allow_duplicates: false,
});

pub static CLAIM_PLATFORM_UPTIME: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_PLATFORM_UPTIME_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_PLATFORM_UPTIME_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_PLATFORM_UPTIME.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_PLATFORM.clone(),
    valuetype: ClaimValueType::Int,
    allow_duplicates: false,
});

pub static CLAIM_TRANSACTION_NONCE: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_TRANSACTION_NONCE_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_TRANSACTION_NONCE_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_TRANSACTION_NONCE.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_TRANSACTION.clone(),
    valuetype: ClaimValueType::Bytes,
    allow_duplicates: false,
});

pub static CLAIM_TRANSACTION_TIMESTAMP: LazyLock<ClaimConfig> = LazyLock::new(|| ClaimConfig {
    name: CLAIM_TRANSACTION_TIMESTAMP_NAMES.name.to_string(),
    alt_names: owned_alt_names(CLAIM_TRANSACTION_TIMESTAMP_NAMES.alt_names),
    oid: oids::ID_EVIDENCE_CLAIM_TRANSACTION_TIMESTAMP.clone(),
    element_type: oids::ID_EVIDENCE_ELEMENT_TRANSACTION.clone(),
    valuetype: ClaimValueType::Time,
    allow_duplicates: false,
});
