use bouncycastle_utils::ct;

use super::{Certificate, CryptoError, PathError};

const MAX_CANDIDATE_PATHS: usize = 1024;

pub(super) fn build_paths(
    leaf: &Certificate,
    intermediates: &[Certificate],
    trust_anchors: &[Certificate],
    max_depth: usize,
) -> Result<Vec<Vec<Certificate>>, PathError> {
    let mut paths = Vec::new();
    let mut path = vec![leaf.clone()];
    let mut visited = vec![leaf.der().to_vec()];
    let mut exceeded_depth = false;
    collect_paths(
        leaf,
        intermediates,
        trust_anchors,
        max_depth,
        &mut path,
        &mut visited,
        &mut paths,
        &mut exceeded_depth,
    )?;
    if paths.is_empty() && exceeded_depth {
        return Err(PathError::MaxDepthExceeded);
    }
    if paths.is_empty() {
        return Err(PathError::NoPath);
    }
    Ok(paths)
}

fn collect_paths(
    current: &Certificate,
    intermediates: &[Certificate],
    trust_anchors: &[Certificate],
    max_depth: usize,
    path: &mut Vec<Certificate>,
    visited: &mut Vec<Vec<u8>>,
    paths: &mut Vec<Vec<Certificate>>,
    exceeded_depth: &mut bool,
) -> Result<(), PathError> {
    // Compare against every anchor, rather than stopping at the first match.
    if trust_anchors.iter().fold(false, |found, anchor| found | ct::ct_eq_bytes(anchor.der(), current.der())) {
        paths.push(path.clone());
        return Ok(());
    }
    if path.len() >= max_depth {
        *exceeded_depth = true;
        return Ok(());
    }

    let mut candidates = Vec::new();
    for (certificate, is_anchor) in intermediates
        .iter()
        .map(|cert| (cert, false))
        .chain(trust_anchors.iter().map(|cert| (cert, true)))
    {
        if is_visited(visited, certificate) {
            continue;
        }
        if let Some(preference) = candidate_preference(current, certificate)? {
            candidates.push((preference, is_anchor, certificate));
        }
    }
    candidates.sort_by_key(|(preference, is_anchor, _)| (std::cmp::Reverse(*preference), !*is_anchor));

    for (_, is_anchor, issuer) in candidates {
        if paths.len() >= MAX_CANDIDATE_PATHS {
            return Err(PathError::TooManyPaths);
        }
        visited.push(issuer.der().to_vec());
        path.push(issuer.clone());
        if is_anchor {
            paths.push(path.clone());
        } else {
            collect_paths(
                issuer,
                intermediates,
                trust_anchors,
                max_depth,
                path,
                visited,
                paths,
                exceeded_depth,
            )?;
        }
        path.pop();
        visited.retain(|der| !ct::ct_eq_bytes(der, issuer.der()));
    }
    Ok(())
}

/// Whether `certificate` is already on the path being built. Compares against every visited
/// certificate, rather than stopping at the first match.
fn is_visited(visited: &[Vec<u8>], certificate: &Certificate) -> bool {
    visited.iter().fold(false, |found, der| found | ct::ct_eq_bytes(der, certificate.der()))
}

fn candidate_preference(child: &Certificate, parent: &Certificate) -> Result<Option<u8>, PathError> {
    let authority_key_identifier = child.authority_key_identifier().map_err(invalid_certificate)?;
    if authority_key_identifier.as_ref().is_some_and(|identifier| {
        identifier.authority_cert_issuer.is_some() != identifier.authority_cert_serial_number.is_some()
    }) {
        return Err(PathError::InvalidCertificate(
            "AuthorityKeyIdentifier issuer and serial number must be present together".into(),
        ));
    }
    if !child.issuer_matches(parent).map_err(invalid_certificate)? {
        return Ok(None);
    }
    let Some(authority_key_identifier) = authority_key_identifier else {
        return Ok(Some(0));
    };

    if let Some(serial) = &authority_key_identifier.authority_cert_serial_number {
        if !parent.serial_number_matches(serial) {
            return Ok(None);
        }
    }
    if let Some(issuer_names) = &authority_key_identifier.authority_cert_issuer {
        if !parent
            .authority_issuer_matches(issuer_names)
            .map_err(invalid_certificate)?
        {
            return Ok(None);
        }
    }

    let mut preference = 0;
    if let Some(key_identifier) = &authority_key_identifier.key_identifier {
        if let Some(subject_key_identifier) = parent.subject_key_identifier().map_err(invalid_certificate)? {
            if !ct::ct_eq_bytes(key_identifier.as_bytes(), subject_key_identifier.0.as_bytes()) {
                return Ok(None);
            }
            preference += 1;
        }
    }
    Ok(Some(preference))
}

fn invalid_certificate(error: CryptoError) -> PathError {
    PathError::InvalidCertificate(error.to_string())
}
