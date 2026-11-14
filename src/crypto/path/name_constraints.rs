use x509_cert::ext::pkix::NameConstraints;
use x509_cert::ext::pkix::constraints::name::GeneralSubtree;
use x509_cert::ext::pkix::name::GeneralName;

use super::{Certificate, CryptoError, PathError};

pub(super) fn validate_path_name_constraints(path: &[Certificate]) -> Result<(), PathError> {
    if path.len() < 3 {
        return Ok(());
    }
    let anchor_index = path.len() - 1;
    for issuer_index in (1..anchor_index).rev() {
        let Some((critical, constraints)) = path[issuer_index].name_constraints().map_err(invalid_certificate)? else {
            continue;
        };
        if !critical {
            return Err(PathError::InvalidCertificate(
                "nameConstraints extension is not critical".into(),
            ));
        }
        validate_constraints(&constraints)?;
        for (subject_index, subject) in path[..issuer_index].iter().enumerate() {
            if subject_index > 0 && subject.is_self_issued().map_err(invalid_certificate)? {
                continue;
            }
            validate_subject_names(subject, subject_index, &constraints)?;
        }
    }
    Ok(())
}

fn validate_constraints(constraints: &NameConstraints) -> Result<(), PathError> {
    if constraints.permitted_subtrees.as_ref().is_some_and(Vec::is_empty)
        || constraints.excluded_subtrees.as_ref().is_some_and(Vec::is_empty)
    {
        return Err(PathError::InvalidCertificate(
            "nameConstraints contains an empty GeneralSubtrees".into(),
        ));
    }
    for subtree in constraints
        .permitted_subtrees
        .iter()
        .flatten()
        .chain(constraints.excluded_subtrees.iter().flatten())
    {
        if subtree.minimum != 0 || subtree.maximum.is_some() {
            return Err(PathError::UnsupportedNameConstraint(
                "non-zero minimum or a maximum distance".into(),
            ));
        }
        if !matches!(
            &subtree.base,
            GeneralName::Rfc822Name(_)
                | GeneralName::DnsName(_)
                | GeneralName::DirectoryName(_)
                | GeneralName::UniformResourceIdentifier(_)
                | GeneralName::IpAddress(_)
        ) {
            return Err(PathError::UnsupportedNameConstraint(format!(
                "name form {:?}",
                subtree.base
            )));
        }
        if let GeneralName::IpAddress(masked_address) = &subtree.base {
            let bytes = masked_address.as_bytes();
            if !matches!(bytes.len(), 8 | 32) || !is_contiguous_mask(&bytes[bytes.len() / 2..]) {
                return Err(PathError::UnsupportedNameConstraint(
                    "invalid IP address/mask subtree".into(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_subject_names(
    subject: &Certificate,
    subject_index: usize,
    constraints: &NameConstraints,
) -> Result<(), PathError> {
    let mut names = vec![GeneralName::DirectoryName(subject.subject_name().clone())];
    if let Some(san) = subject.subject_alt_names().map_err(invalid_certificate)? {
        names.extend(san.0);
    }

    for name in &names {
        if let Some(excluded) = &constraints.excluded_subtrees {
            for subtree in excluded {
                if same_name_form(name, &subtree.base) && subtree_matches(name, subtree)? {
                    return Err(PathError::NameConstraintViolation(format!(
                        "certificate {subject_index} contains excluded name {name:?}"
                    )));
                }
            }
        }
        if let Some(permitted) = &constraints.permitted_subtrees {
            let applicable: Vec<_> = permitted
                .iter()
                .filter(|subtree| same_name_form(name, &subtree.base))
                .collect();
            if !applicable.is_empty() {
                let mut matches = false;
                for subtree in applicable {
                    matches |= subtree_matches(name, subtree)?;
                }
                if !matches {
                    return Err(PathError::NameConstraintViolation(format!(
                        "certificate {subject_index} contains name outside permitted subtrees: {name:?}"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn same_name_form(name: &GeneralName, base: &GeneralName) -> bool {
    matches!(
        (name, base),
        (GeneralName::Rfc822Name(_), GeneralName::Rfc822Name(_))
            | (GeneralName::DnsName(_), GeneralName::DnsName(_))
            | (GeneralName::DirectoryName(_), GeneralName::DirectoryName(_))
            | (
                GeneralName::UniformResourceIdentifier(_),
                GeneralName::UniformResourceIdentifier(_)
            )
            | (GeneralName::IpAddress(_), GeneralName::IpAddress(_))
    )
}

fn subtree_matches(name: &GeneralName, subtree: &GeneralSubtree) -> Result<bool, PathError> {
    let matched = match (name, &subtree.base) {
        (GeneralName::DirectoryName(name), GeneralName::DirectoryName(base)) => {
            crate::crypto::x509::name_is_within(name, base).map_err(invalid_certificate)?
        }
        (GeneralName::DnsName(name), GeneralName::DnsName(base)) => domain_within(name.as_str(), base.as_str()),
        (GeneralName::Rfc822Name(name), GeneralName::Rfc822Name(base)) => email_within(name.as_str(), base.as_str()),
        (GeneralName::UniformResourceIdentifier(name), GeneralName::UniformResourceIdentifier(base)) => {
            let host = uri_host(name.as_str())
                .ok_or_else(|| PathError::NameConstraintViolation(format!("URI has no host component: {name}")))?;
            uri_host_within(host, base.as_str())
        }
        (GeneralName::IpAddress(name), GeneralName::IpAddress(base)) => ip_within(name.as_bytes(), base.as_bytes()),
        _ => false,
    };
    Ok(matched)
}

fn domain_within(name: &str, constraint: &str) -> bool {
    let name = normalize_domain(name);
    let (subdomains_only, constraint) = match constraint.strip_prefix('.') {
        Some(constraint) => (true, normalize_domain(constraint)),
        None => (false, normalize_domain(constraint)),
    };
    if name.is_empty() || constraint.is_empty() {
        return false;
    }
    (name == constraint && !subdomains_only) || name.ends_with(&format!(".{constraint}"))
}

fn normalize_domain(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

fn email_within(email: &str, constraint: &str) -> bool {
    if let Some((constraint_mailbox, constraint_domain)) = constraint.rsplit_once('@') {
        let Some((mailbox, domain)) = email.rsplit_once('@') else {
            return false;
        };
        return mailbox == constraint_mailbox && domain.eq_ignore_ascii_case(constraint_domain);
    }
    let Some((_, domain)) = email.rsplit_once('@') else {
        return false;
    };
    if let Some(constraint) = constraint.strip_prefix('.') {
        let domain = normalize_domain(domain);
        let constraint = normalize_domain(constraint);
        domain != constraint && domain.ends_with(&format!(".{constraint}"))
    } else {
        normalize_domain(domain) == normalize_domain(constraint)
    }
}

fn uri_host_within(host: &str, constraint: &str) -> bool {
    let host = normalize_domain(host);
    if let Some(constraint) = constraint.strip_prefix('.') {
        let constraint = normalize_domain(constraint);
        host != constraint && host.ends_with(&format!(".{constraint}"))
    } else {
        host == normalize_domain(constraint)
    }
}

fn uri_host(uri: &str) -> Option<&str> {
    let (_, after_scheme) = uri.split_once("://")?;
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    if let Some(bracketed) = host_port.strip_prefix('[') {
        return bracketed.split_once(']').map(|(host, _)| host);
    }
    Some(host_port.split(':').next()?)
}

fn ip_within(address: &[u8], constraint: &[u8]) -> bool {
    if !matches!(constraint.len(), 8 | 32) || address.len() * 2 != constraint.len() {
        return false;
    }
    let (subnet, mask) = constraint.split_at(address.len());
    address
        .iter()
        .zip(subnet.iter().zip(mask))
        .all(|(address, (subnet, mask))| address & mask == subnet & mask)
}

fn is_contiguous_mask(mask: &[u8]) -> bool {
    let mut saw_zero = false;
    for bit in mask
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |bit| byte & (1 << bit) != 0))
    {
        if saw_zero && bit {
            return false;
        }
        saw_zero |= !bit;
    }
    true
}

fn invalid_certificate(error: CryptoError) -> PathError {
    PathError::InvalidCertificate(error.to_string())
}
