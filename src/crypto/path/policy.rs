use std::collections::HashSet;
use std::str::FromStr;

use der::asn1::{AnyRef, ObjectIdentifier};
use der::{Decode, Encode, Error, ErrorKind, Reader, Tag, Tagged};
use x509_cert::ext::pkix::certpolicy::CpsUri;

use super::{Certificate, PathError, PathValidationOptions};

const ANY_POLICY: &str = "2.5.29.32.0";

pub(super) fn validate_path_policies(path: &[Certificate], options: &PathValidationOptions) -> Result<(), PathError> {
    let anchor_index = path.len().saturating_sub(1);
    let initial_policies = parse_initial_policy_set(&options.initial_policy_set)?;
    let mut valid_policies: Option<HashSet<String>> = None;
    let mut explicit_policy = if options.explicit_policy {
        0
    } else {
        path.len() as u32 + 1
    };
    let mut inhibit_mapping = if options.inhibit_policy_mapping {
        0
    } else {
        path.len() as u32 + 1
    };
    let mut inhibit_any = if options.inhibit_any_policy {
        0
    } else {
        path.len() as u32 + 1
    };

    for index in (0..anchor_index).rev() {
        let certificate = &path[index];
        match certificate.certificate_policies().map_err(invalid_certificate)? {
            Some((critical, policies)) => {
                validate_certificate_policies(&policies, critical)?;
                let mut certificate_policies: HashSet<_> = policies
                    .0
                    .iter()
                    .map(|policy| policy.policy_identifier.to_string())
                    .collect();
                let has_any_policy = certificate_policies.remove(ANY_POLICY);
                match &mut valid_policies {
                    Some(_) if has_any_policy && inhibit_any > 0 => {}
                    Some(valid) => valid.retain(|policy| certificate_policies.contains(policy)),
                    None if has_any_policy && inhibit_any > 0 => {}
                    None => valid_policies = Some(certificate_policies),
                }
            }
            None => valid_policies = Some(HashSet::new()),
        }

        let policy_mappings = certificate.policy_mappings().map_err(invalid_certificate)?;
        if index == 0 && policy_mappings.is_some() {
            return Err(PathError::PolicyViolation(
                "policyMappings is present in the target certificate".into(),
            ));
        }
        if let Some((_, mappings)) = policy_mappings {
            if mappings.0.is_empty() {
                return Err(PathError::PolicyViolation("policyMappings is empty".into()));
            }
            for mapping in mappings.0 {
                let issuer_policy = mapping.issuer_domain_policy.to_string();
                let subject_policy = mapping.subject_domain_policy.to_string();
                if issuer_policy == ANY_POLICY || subject_policy == ANY_POLICY {
                    return Err(PathError::PolicyViolation(
                        "policyMappings must not contain anyPolicy".into(),
                    ));
                }
                if let Some(valid) = &mut valid_policies {
                    if inhibit_mapping == 0 {
                        valid.remove(&issuer_policy);
                    } else if valid.remove(&issuer_policy) {
                        valid.insert(subject_policy);
                    }
                }
            }
        }

        if explicit_policy == 0 && matches!(&valid_policies, Some(valid) if valid.is_empty()) {
            return Err(PathError::PolicyViolation(
                "an explicit policy is required but no valid policy remains".into(),
            ));
        }
        if index > 0 && !certificate.is_self_issued().map_err(invalid_certificate)? {
            explicit_policy = explicit_policy.saturating_sub(1);
            inhibit_mapping = inhibit_mapping.saturating_sub(1);
            inhibit_any = inhibit_any.saturating_sub(1);
        }

        let policy_constraints = certificate.policy_constraints().map_err(invalid_certificate)?;
        if index == 0 && policy_constraints.is_some() {
            return Err(PathError::PolicyViolation(
                "policyConstraints is present in the target certificate".into(),
            ));
        }
        if let Some((_, constraints)) = policy_constraints {
            if let Some(skip_certs) = constraints.require_explicit_policy {
                explicit_policy = explicit_policy.min(skip_certs);
            }
            if let Some(skip_certs) = constraints.inhibit_policy_mapping {
                inhibit_mapping = inhibit_mapping.min(skip_certs);
            }
        }
        let inhibit_any_policy = certificate.inhibit_any_policy().map_err(invalid_certificate)?;
        if index == 0 && inhibit_any_policy.is_some() {
            return Err(PathError::PolicyViolation(
                "inhibitAnyPolicy is present in the target certificate".into(),
            ));
        }
        if let Some((_, skip_certs)) = inhibit_any_policy {
            inhibit_any = inhibit_any.min(skip_certs.0);
        }
    }

    if let Some(initial_policies) = initial_policies {
        match &mut valid_policies {
            Some(valid) => valid.retain(|policy| initial_policies.contains(policy)),
            None => valid_policies = Some(initial_policies),
        }
        if valid_policies.as_ref().is_none_or(HashSet::is_empty) {
            return Err(PathError::PolicyViolation(
                "no path policy matches the initial policy set".into(),
            ));
        }
    }
    Ok(())
}

fn validate_certificate_policies(
    policies: &x509_cert::ext::pkix::CertificatePolicies,
    critical: bool,
) -> Result<(), PathError> {
    if policies.0.is_empty() {
        return Err(PathError::PolicyViolation("certificatePolicies is empty".into()));
    }
    let mut policy_oids = HashSet::new();
    for policy in &policies.0 {
        let policy_oid = policy.policy_identifier.to_string();
        if !policy_oids.insert(policy_oid.clone()) {
            return Err(PathError::PolicyViolation(format!(
                "duplicate policy identifier {policy_oid}"
            )));
        }
        if let Some(qualifiers) = &policy.policy_qualifiers {
            if qualifiers.is_empty() {
                return Err(PathError::PolicyViolation(format!(
                    "policy {policy_oid} has an empty qualifier list"
                )));
            }
            for qualifier in qualifiers {
                let qualifier_der = qualifier
                    .qualifier
                    .as_ref()
                    .ok_or_else(|| PathError::PolicyViolation("policy qualifier has no value".into()))?
                    .to_der()
                    .map_err(|error| PathError::PolicyViolation(error.to_string()))?;
                match qualifier.policy_qualifier_id.to_string().as_str() {
                    "1.3.6.1.5.5.7.2.1" => {
                        let uri = CpsUri::from_der(&qualifier_der)
                            .map_err(|error| PathError::PolicyViolation(error.to_string()))?;
                        if uri.as_str().is_empty() {
                            return Err(PathError::PolicyViolation("CPS URI qualifier is empty".into()));
                        }
                    }
                    "1.3.6.1.5.5.7.2.2" => {
                        validate_user_notice(&qualifier_der)
                            .map_err(|error| PathError::PolicyViolation(error.to_string()))?;
                    }
                    oid if critical || policy_oid == ANY_POLICY => {
                        return Err(PathError::PolicyViolation(format!(
                            "unsupported policy qualifier {oid}"
                        )));
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

fn validate_user_notice(der: &[u8]) -> Result<(), Error> {
    AnyRef::from_der(der)?.sequence(|reader| {
        if reader.is_finished() {
            return Ok(());
        }
        let first = AnyRef::decode(reader)?;
        if first.tag() == Tag::Sequence {
            validate_notice_reference(first)?;
            if !reader.is_finished() {
                validate_display_text(AnyRef::decode(reader)?)?;
            }
        } else {
            validate_display_text(first)?;
        }
        if reader.is_finished() {
            Ok(())
        } else {
            Err(ErrorKind::Failed.into())
        }
    })
}

fn validate_notice_reference(value: AnyRef<'_>) -> Result<(), Error> {
    value.sequence(|reader| {
        validate_display_text(AnyRef::decode(reader)?)?;
        let notice_numbers = AnyRef::decode(reader)?;
        notice_numbers.sequence(|reader| {
            while !reader.is_finished() {
                if AnyRef::decode(reader)?.tag() != Tag::Integer {
                    return Err(ErrorKind::Failed.into());
                }
            }
            Ok(())
        })?;
        if reader.is_finished() {
            Ok(())
        } else {
            Err(ErrorKind::Failed.into())
        }
    })
}

fn validate_display_text(value: AnyRef<'_>) -> Result<(), Error> {
    let bytes = value.value();
    let text_length = match value.tag() {
        Tag::Ia5String if bytes.is_ascii() => bytes.len(),
        Tag::VisibleString if bytes.iter().all(|byte| (0x20..=0x7e).contains(byte)) => bytes.len(),
        Tag::BmpString if bytes.len() % 2 == 0 => {
            let units: Vec<_> = bytes
                .chunks_exact(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect();
            String::from_utf16(&units)
                .map_err(|_| ErrorKind::Failed)?
                .chars()
                .count()
        }
        Tag::Utf8String => std::str::from_utf8(bytes)
            .map_err(|_| ErrorKind::Failed)?
            .chars()
            .count(),
        _ => return Err(ErrorKind::Failed.into()),
    };
    if (1..=200).contains(&text_length) {
        Ok(())
    } else {
        Err(ErrorKind::Failed.into())
    }
}

fn parse_initial_policy_set(policies: &[String]) -> Result<Option<HashSet<String>>, PathError> {
    if policies.is_empty() {
        return Ok(None);
    }
    let mut parsed = HashSet::new();
    for policy in policies {
        ObjectIdentifier::from_str(policy)
            .map_err(|error| PathError::PolicyViolation(format!("invalid initial policy OID {policy}: {error}")))?;
        if policy == ANY_POLICY {
            return Ok(None);
        }
        parsed.insert(policy.clone());
    }
    Ok(Some(parsed))
}

fn invalid_certificate(error: crate::crypto::CryptoError) -> PathError {
    PathError::InvalidCertificate(error.to_string())
}
