mod build;
mod name_constraints;
mod policy;

use std::fmt;

use super::{Certificate, CryptoError};

#[derive(Debug, Clone)]
pub struct PathValidationOptions {
    pub time: u64,
    pub initial_policy_set: Vec<String>,
    pub explicit_policy: bool,
    pub inhibit_policy_mapping: bool,
    pub inhibit_any_policy: bool,
    pub required_leaf_eku: Option<String>,
    pub max_depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPath {
    /// Certificates in target-to-trust-anchor order, including the trust anchor.
    pub certificates: Vec<Certificate>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathError {
    NoPath,
    MaxDepthExceeded,
    TooManyPaths,
    InvalidOptions(String),
    InvalidCertificate(String),
    InvalidSignature(String),
    NotYetValid(usize),
    Expired(usize),
    NotCa(usize),
    MissingKeyCertSign(usize),
    PathLenExceeded(usize),
    MissingLeafEku,
    MissingRequiredLeafEku(String),
    ExtendedKeyUsageNotPermitted(usize, String),
    UnknownCriticalExtension(usize, String),
    NameConstraintViolation(String),
    UnsupportedNameConstraint(String),
    PolicyViolation(String),
}

impl fmt::Display for PathError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPath => formatter.write_str("no certificate path reaches a configured trust anchor"),
            Self::MaxDepthExceeded => formatter.write_str("certificate path exceeds the configured depth limit"),
            Self::TooManyPaths => formatter.write_str("certificate path builder produced too many candidate paths"),
            Self::InvalidOptions(error) => write!(formatter, "invalid path validation options: {error}"),
            Self::InvalidCertificate(error) => write!(formatter, "invalid certificate in path: {error}"),
            Self::InvalidSignature(error) => write!(formatter, "certificate signature is invalid: {error}"),
            Self::NotYetValid(index) => write!(formatter, "certificate {index} is not yet valid"),
            Self::Expired(index) => write!(formatter, "certificate {index} has expired"),
            Self::NotCa(index) => write!(formatter, "issuer certificate {index} is not a CA"),
            Self::MissingKeyCertSign(index) => write!(formatter, "issuer certificate {index} lacks keyCertSign"),
            Self::PathLenExceeded(index) => write!(formatter, "certificate {index} path length constraint is exceeded"),
            Self::MissingLeafEku => formatter.write_str("target certificate has no Extended Key Usage extension"),
            Self::MissingRequiredLeafEku(oid) => write!(formatter, "target certificate lacks required EKU {oid}"),
            Self::ExtendedKeyUsageNotPermitted(index, oid) => {
                write!(formatter, "certificate {index} EKU does not permit purpose {oid}")
            }
            Self::UnknownCriticalExtension(index, oid) => {
                write!(
                    formatter,
                    "certificate {index} has unsupported critical extension {oid}"
                )
            }
            Self::NameConstraintViolation(name) => write!(formatter, "name constraint violation: {name}"),
            Self::UnsupportedNameConstraint(name) => write!(formatter, "unsupported name constraint: {name}"),
            Self::PolicyViolation(reason) => write!(formatter, "certificate policy validation failed: {reason}"),
        }
    }
}

impl std::error::Error for PathError {}

pub fn validate_path(
    leaf: &Certificate,
    intermediates: &[Certificate],
    trust_anchors: &[Certificate],
    options: &PathValidationOptions,
) -> Result<ValidatedPath, PathError> {
    if trust_anchors.is_empty() {
        return Err(PathError::InvalidOptions(
            "at least one trust anchor is required".into(),
        ));
    }
    if options.max_depth == 0 || options.max_depth > 64 {
        return Err(PathError::InvalidOptions("max_depth must be between 1 and 64".into()));
    }

    let paths = build::build_paths(leaf, intermediates, trust_anchors, options.max_depth)?;
    let mut last_error = PathError::NoPath;
    for path in paths {
        match validate_candidate(&path, options) {
            Ok(()) => return Ok(ValidatedPath { certificates: path }),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

fn validate_candidate(path: &[Certificate], options: &PathValidationOptions) -> Result<(), PathError> {
    let anchor_index = path.len().saturating_sub(1);
    let checked_len = if path.len() == 1 { 1 } else { anchor_index };
    for (index, certificate) in path.iter().take(checked_len).enumerate() {
        let (not_before, not_after) = certificate.validity_unix_seconds();
        if options.time < not_before {
            return Err(PathError::NotYetValid(index));
        }
        if options.time > not_after {
            return Err(PathError::Expired(index));
        }
        validate_known_extensions(certificate)?;
        for extension in certificate.extensions() {
            let oid = extension.extn_id.to_string();
            if extension.critical && !is_supported_critical_extension(&oid) {
                return Err(PathError::UnknownCriticalExtension(index, oid));
            }
        }
        if index < anchor_index {
            let issuer = &path[index + 1];
            if !certificate.issuer_matches(issuer).map_err(invalid_certificate)? {
                return Err(PathError::InvalidCertificate(format!(
                    "issuer name mismatch at certificate {index}"
                )));
            }
            certificate.verify_signed_by(issuer).map_err(map_signature_error)?;
        }
    }

    for index in 1..anchor_index {
        let certificate = &path[index];
        let constraints = certificate
            .basic_constraints()
            .map_err(invalid_certificate)?
            .ok_or(PathError::NotCa(index))?;
        if !constraints.ca {
            return Err(PathError::NotCa(index));
        }
        if certificate
            .key_usage()
            .map_err(invalid_certificate)?
            .is_some_and(|usage| !usage.key_cert_sign())
        {
            return Err(PathError::MissingKeyCertSign(index));
        }
        if let Some(path_len) = constraints.path_len_constraint {
            let mut subordinate_ca_count = 0;
            for subordinate in &path[1..index] {
                let is_ca = subordinate
                    .basic_constraints()
                    .map_err(invalid_certificate)?
                    .is_some_and(|basic_constraints| basic_constraints.ca);
                if is_ca && !subordinate.is_self_issued().map_err(invalid_certificate)? {
                    subordinate_ca_count += 1;
                }
            }
            if subordinate_ca_count > usize::from(path_len) {
                return Err(PathError::PathLenExceeded(index));
            }
        }
    }

    if let Some(required_eku) = &options.required_leaf_eku {
        let any_extended_key_usage = "2.5.29.37.0";
        let eku = path[0]
            .extended_key_usage()
            .map_err(invalid_certificate)?
            .ok_or(PathError::MissingLeafEku)?;
        if !eku.0.iter().any(|oid| oid.to_string() == *required_eku) {
            return Err(PathError::MissingRequiredLeafEku(required_eku.clone()));
        }
        for (index, certificate) in path.iter().take(checked_len).enumerate() {
            if certificate
                .extended_key_usage()
                .map_err(invalid_certificate)?
                .is_some_and(|eku| {
                    !eku.0.iter().any(|oid| {
                        let oid = oid.to_string();
                        oid == *required_eku || oid == any_extended_key_usage
                    })
                })
            {
                return Err(PathError::ExtendedKeyUsageNotPermitted(index, required_eku.clone()));
            }
        }
    }

    name_constraints::validate_path_name_constraints(path)?;
    policy::validate_path_policies(path, options)?;
    Ok(())
}

fn validate_known_extensions(certificate: &Certificate) -> Result<(), PathError> {
    let basic_constraints = certificate.basic_constraints().map_err(invalid_certificate)?;
    let key_usage = certificate.key_usage().map_err(invalid_certificate)?;
    if basic_constraints
        .as_ref()
        .is_some_and(|constraints| !constraints.ca && constraints.path_len_constraint.is_some())
    {
        return Err(PathError::InvalidCertificate(
            "pathLenConstraint is present when cA is false".into(),
        ));
    }
    if basic_constraints.as_ref().is_none_or(|constraints| !constraints.ca)
        && key_usage.as_ref().is_some_and(|usage| usage.key_cert_sign())
    {
        return Err(PathError::InvalidCertificate(
            "keyCertSign is asserted while cA is false".into(),
        ));
    }
    if certificate
        .extended_key_usage()
        .map_err(invalid_certificate)?
        .is_some_and(|eku| eku.0.is_empty())
    {
        return Err(PathError::InvalidCertificate("extendedKeyUsage is empty".into()));
    }
    let subject_alt_names = certificate.subject_alt_names().map_err(invalid_certificate)?;
    if subject_alt_names.as_ref().is_some_and(|san| san.0.is_empty()) {
        return Err(PathError::InvalidCertificate("subjectAltName is empty".into()));
    }
    if certificate.subject_is_empty() {
        let Some(critical) = certificate
            .extension_critical("2.5.29.17")
            .map_err(invalid_certificate)?
        else {
            return Err(PathError::InvalidCertificate(
                "an empty subject name requires subjectAltName".into(),
            ));
        };
        if !critical {
            return Err(PathError::InvalidCertificate(
                "subjectAltName must be critical when the subject name is empty".into(),
            ));
        }
    }
    certificate.subject_key_identifier().map_err(invalid_certificate)?;
    certificate.authority_key_identifier().map_err(invalid_certificate)?;
    if let Some((critical, constraints)) = certificate.name_constraints().map_err(invalid_certificate)? {
        if !critical {
            return Err(PathError::InvalidCertificate(
                "nameConstraints extension is not critical".into(),
            ));
        }
        if basic_constraints
            .as_ref()
            .is_none_or(|basic_constraints| !basic_constraints.ca)
        {
            return Err(PathError::InvalidCertificate(
                "nameConstraints is present on a non-CA certificate".into(),
            ));
        }
        if constraints.permitted_subtrees.as_ref().is_some_and(Vec::is_empty)
            || constraints.excluded_subtrees.as_ref().is_some_and(Vec::is_empty)
        {
            return Err(PathError::InvalidCertificate(
                "nameConstraints contains an empty GeneralSubtrees".into(),
            ));
        }
    }
    certificate.certificate_policies().map_err(invalid_certificate)?;
    certificate.policy_mappings().map_err(invalid_certificate)?;
    if let Some((critical, constraints)) = certificate.policy_constraints().map_err(invalid_certificate)? {
        if !critical {
            return Err(PathError::InvalidCertificate(
                "policyConstraints extension is not critical".into(),
            ));
        }
        if constraints.require_explicit_policy.is_none() && constraints.inhibit_policy_mapping.is_none() {
            return Err(PathError::InvalidCertificate("policyConstraints is empty".into()));
        }
    }
    if let Some((critical, _)) = certificate.inhibit_any_policy().map_err(invalid_certificate)? {
        if !critical {
            return Err(PathError::InvalidCertificate(
                "inhibitAnyPolicy extension is not critical".into(),
            ));
        }
    }
    Ok(())
}

fn is_supported_critical_extension(oid: &str) -> bool {
    matches!(
        oid,
        "2.5.29.14" // subjectKeyIdentifier
            | "2.5.29.15" // keyUsage
            | "2.5.29.17" // subjectAltName
            | "2.5.29.19" // basicConstraints
            | "2.5.29.30" // nameConstraints
            | "2.5.29.32" // certificatePolicies
            | "2.5.29.33" // policyMappings
            | "2.5.29.35" // authorityKeyIdentifier
            | "2.5.29.36" // policyConstraints
            | "2.5.29.37" // extendedKeyUsage
            | "2.5.29.54" // inhibitAnyPolicy
    )
}

fn invalid_certificate(error: CryptoError) -> PathError {
    PathError::InvalidCertificate(error.to_string())
}

fn map_signature_error(error: CryptoError) -> PathError {
    match error {
        CryptoError::InvalidSignature => PathError::InvalidSignature(error.to_string()),
        _ => PathError::InvalidCertificate(error.to_string()),
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
