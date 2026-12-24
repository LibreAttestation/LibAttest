use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use der::Decode;
use der::asn1::{Any, Ia5String, ObjectIdentifier, OctetString};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::CertificatePolicies;
use x509_cert::ext::pkix::ExtendedKeyUsage;
use x509_cert::ext::pkix::InhibitAnyPolicy;
use x509_cert::ext::pkix::NameConstraints;
use x509_cert::ext::pkix::PolicyConstraints;
use x509_cert::ext::pkix::PolicyMapping;
use x509_cert::ext::pkix::PolicyMappings;
use x509_cert::ext::pkix::certpolicy::PolicyInformation;
use x509_cert::ext::pkix::certpolicy::PolicyQualifierInfo;
use x509_cert::ext::pkix::constraints::name::GeneralSubtree;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::name::Name;

use super::*;
use crate::crypto::x509::{create_test_ca_certificate, issue_test_certificate, test_extension};
use crate::crypto::{Signer, SigningAlg, SigningKey};

/// Lifetime of the test certificates: long enough for any test run. They start 5 minutes in the
/// past.
const CERT_LIFETIME: std::time::Duration = std::time::Duration::from_secs(60 * 60);

struct TestChain {
    root: Certificate,
    intermediate: Certificate,
    intermediate_key: SigningKey,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn options(time: u64) -> PathValidationOptions {
    PathValidationOptions {
        time,
        initial_policy_set: Vec::new(),
        explicit_policy: false,
        inhibit_policy_mapping: false,
        inhibit_any_policy: false,
        required_leaf_eku: None,
        max_depth: 8,
    }
}

fn build_chain(intermediate_path_len: Option<u8>, intermediate_extensions: Vec<Extension>) -> TestChain {
    let root_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let root = create_test_ca_certificate(&root_key, "CN=Path Root", CERT_LIFETIME).unwrap();
    let intermediate_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let intermediate = issue_test_certificate(
        &root,
        &root_key,
        "CN=Path Intermediate",
        &intermediate_key.subject_public_key_info_der().unwrap(),
        true,
        intermediate_path_len,
        intermediate_extensions,
    )
    .unwrap();
    TestChain {
        root,
        intermediate,
        intermediate_key,
    }
}

fn issue_leaf(chain: &TestChain, subject: &str, extensions: Vec<Extension>) -> Certificate {
    let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    issue_test_certificate(
        &chain.intermediate,
        &chain.intermediate_key,
        subject,
        &key.subject_public_key_info_der().unwrap(),
        false,
        None,
        extensions,
    )
    .unwrap()
}

fn validate(
    chain: &TestChain,
    leaf: &Certificate,
    options: &PathValidationOptions,
) -> Result<ValidatedPath, PathError> {
    validate_path(
        leaf,
        std::slice::from_ref(&chain.intermediate),
        std::slice::from_ref(&chain.root),
        options,
    )
}

fn dns_constraint(name: &str) -> GeneralSubtree {
    GeneralSubtree {
        base: GeneralName::DnsName(Ia5String::new(name).unwrap()),
        minimum: 0,
        maximum: None,
    }
}

fn policies(oids: &[&str]) -> CertificatePolicies {
    CertificatePolicies(
        oids.iter()
            .map(|oid| PolicyInformation {
                policy_identifier: ObjectIdentifier::new_unwrap(oid),
                policy_qualifiers: None,
            })
            .collect(),
    )
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    assert!(value.len() < 128);
    let mut der = vec![tag, value.len() as u8];
    der.extend_from_slice(value);
    der
}

#[test]
fn validates_a_signed_leaf_to_intermediate_to_anchor_path() {
    let chain = build_chain(None, Vec::new());
    let leaf = issue_leaf(&chain, "CN=Attestation Key", Vec::new());
    let path = validate(&chain, &leaf, &options(now())).unwrap();
    assert_eq!(path.certificates.len(), 3);
    assert_eq!(path.certificates[0].der(), leaf.der());
    assert_eq!(path.certificates[2].der(), chain.root.der());

    let path = validate_path(
        &leaf,
        &[chain.intermediate.clone(), chain.intermediate.clone()],
        std::slice::from_ref(&chain.root),
        &options(now()),
    )
    .unwrap();
    assert_eq!(path.certificates.len(), 3);
}

#[test]
fn terminates_on_a_loop_in_the_intermediate_set() {
    let a_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let a_root = create_test_ca_certificate(&a_key, "CN=Loop A", CERT_LIFETIME).unwrap();
    let b_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let b = issue_test_certificate(
        &a_root,
        &a_key,
        "CN=Loop B",
        &b_key.subject_public_key_info_der().unwrap(),
        true,
        None,
        Vec::new(),
    )
    .unwrap();
    let a_cross = issue_test_certificate(
        &b,
        &b_key,
        "CN=Loop A",
        &a_key.subject_public_key_info_der().unwrap(),
        true,
        None,
        Vec::new(),
    )
    .unwrap();
    let leaf_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let leaf = issue_test_certificate(
        &a_cross,
        &a_key,
        "CN=Loop Leaf",
        &leaf_key.subject_public_key_info_der().unwrap(),
        false,
        None,
        Vec::new(),
    )
    .unwrap();
    let unrelated_anchor_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let unrelated_anchor = create_test_ca_certificate(&unrelated_anchor_key, "CN=Unrelated", CERT_LIFETIME).unwrap();

    assert_eq!(
        validate_path(&leaf, &[a_cross, b], &[unrelated_anchor], &options(now()),),
        Err(PathError::NoPath)
    );
}

#[test]
fn rejects_bad_signatures_expired_certificates_and_over_depth_paths() {
    let chain = build_chain(None, Vec::new());
    let leaf = issue_leaf(&chain, "CN=Attestation Key", Vec::new());

    let wrong_root_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let wrong_root = create_test_ca_certificate(&wrong_root_key, "CN=Path Root", CERT_LIFETIME).unwrap();
    assert!(matches!(
        validate_path(
            &leaf,
            std::slice::from_ref(&chain.intermediate),
            std::slice::from_ref(&wrong_root),
            &options(now()),
        ),
        Err(PathError::InvalidSignature(_))
    ));

    let (_, not_after) = leaf.validity_unix_seconds();
    assert_eq!(
        validate(&chain, &leaf, &options(not_after + 1)),
        Err(PathError::Expired(0))
    );

    let mut shallow = options(now());
    shallow.max_depth = 2;
    assert_eq!(validate(&chain, &leaf, &shallow), Err(PathError::MaxDepthExceeded));
}

#[test]
fn enforces_ca_basic_constraints_key_usage_and_path_length() {
    let root_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let root = create_test_ca_certificate(&root_key, "CN=Path Root", CERT_LIFETIME).unwrap();
    let intermediate_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let intermediate = issue_test_certificate(
        &root,
        &root_key,
        "CN=Path Intermediate",
        &intermediate_key.subject_public_key_info_der().unwrap(),
        true,
        Some(0),
        Vec::new(),
    )
    .unwrap();
    let subordinate_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let subordinate = issue_test_certificate(
        &intermediate,
        &intermediate_key,
        "CN=Path Subordinate",
        &subordinate_key.subject_public_key_info_der().unwrap(),
        true,
        None,
        Vec::new(),
    )
    .unwrap();
    let leaf_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
    let leaf = issue_test_certificate(
        &subordinate,
        &subordinate_key,
        "CN=Attestation Key",
        &leaf_key.subject_public_key_info_der().unwrap(),
        false,
        None,
        Vec::new(),
    )
    .unwrap();

    assert_eq!(
        validate_path(
            &leaf,
            &[subordinate, intermediate],
            std::slice::from_ref(&root),
            &options(now()),
        ),
        Err(PathError::PathLenExceeded(2))
    );
}

#[test]
fn enforces_permitted_dns_email_uri_ip_and_directory_names() {
    let mut permitted = vec![
        dns_constraint(".trusted.example"),
        GeneralSubtree {
            base: GeneralName::Rfc822Name(Ia5String::new("trusted.example").unwrap()),
            minimum: 0,
            maximum: None,
        },
        GeneralSubtree {
            base: GeneralName::UniformResourceIdentifier(Ia5String::new(".trusted.example").unwrap()),
            minimum: 0,
            maximum: None,
        },
        GeneralSubtree {
            base: GeneralName::IpAddress(OctetString::new(&[10, 0, 0, 0, 255, 0, 0, 0]).unwrap()),
            minimum: 0,
            maximum: None,
        },
    ];
    let directory_base = Name::from_str("O=Trusted").unwrap();
    permitted.push(GeneralSubtree {
        base: GeneralName::DirectoryName(directory_base),
        minimum: 0,
        maximum: None,
    });
    let constraints = test_extension(
        "2.5.29.30",
        true,
        &NameConstraints {
            permitted_subtrees: Some(permitted),
            excluded_subtrees: None,
        },
    )
    .unwrap();
    let chain = build_chain(None, vec![constraints]);
    let names = vec![
        GeneralName::DnsName(Ia5String::new("api.trusted.example").unwrap()),
        GeneralName::Rfc822Name(Ia5String::new("key@trusted.example").unwrap()),
        GeneralName::UniformResourceIdentifier(Ia5String::new("https://api.trusted.example/key").unwrap()),
        GeneralName::IpAddress(OctetString::new(&[10, 14, 2, 1]).unwrap()),
    ];
    let san = test_extension("2.5.29.17", false, &x509_cert::ext::pkix::SubjectAltName(names)).unwrap();
    let leaf = issue_leaf(&chain, "CN=Attestation Key,O=Trusted", vec![san]);
    assert!(validate(&chain, &leaf, &options(now())).is_ok());

    let bad_san = test_extension(
        "2.5.29.17",
        false,
        &x509_cert::ext::pkix::SubjectAltName(vec![GeneralName::DnsName(Ia5String::new("attacker.invalid").unwrap())]),
    )
    .unwrap();
    let bad_leaf = issue_leaf(&chain, "CN=Attestation Key,O=Trusted", vec![bad_san]);
    assert!(matches!(
        validate(&chain, &bad_leaf, &options(now())),
        Err(PathError::NameConstraintViolation(_))
    ));

    let bad_email = test_extension(
        "2.5.29.17",
        false,
        &x509_cert::ext::pkix::SubjectAltName(vec![GeneralName::Rfc822Name(
            Ia5String::new("key@api.trusted.example").unwrap(),
        )]),
    )
    .unwrap();
    let bad_email_leaf = issue_leaf(&chain, "CN=Attestation Key,O=Trusted", vec![bad_email]);
    assert!(matches!(
        validate(&chain, &bad_email_leaf, &options(now())),
        Err(PathError::NameConstraintViolation(_))
    ));

    let bad_uri = test_extension(
        "2.5.29.17",
        false,
        &x509_cert::ext::pkix::SubjectAltName(vec![GeneralName::UniformResourceIdentifier(
            Ia5String::new("https://trusted.example/key").unwrap(),
        )]),
    )
    .unwrap();
    let bad_uri_leaf = issue_leaf(&chain, "CN=Attestation Key,O=Trusted", vec![bad_uri]);
    assert!(matches!(
        validate(&chain, &bad_uri_leaf, &options(now())),
        Err(PathError::NameConstraintViolation(_))
    ));
}

#[test]
fn rejects_unknown_critical_extensions_and_enforces_leaf_eku() {
    let unknown = test_extension("1.2.3.4.5", true, &true).unwrap();
    let chain = build_chain(None, vec![unknown]);
    let leaf = issue_leaf(&chain, "CN=Attestation Key", Vec::new());
    assert!(matches!(
        validate(&chain, &leaf, &options(now())),
        Err(PathError::UnknownCriticalExtension(1, oid)) if oid == "1.2.3.4.5"
    ));

    let chain = build_chain(None, Vec::new());
    let leaf = issue_leaf(&chain, "CN=Attestation Key", Vec::new());
    let mut options = options(now());
    options.required_leaf_eku = Some("1.2.3.4".into());
    assert_eq!(validate(&chain, &leaf, &options), Err(PathError::MissingLeafEku));

    let eku = test_extension(
        "2.5.29.37",
        false,
        &ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.2.3.4")]),
    )
    .unwrap();
    let leaf = issue_leaf(&chain, "CN=Attestation Key", vec![eku]);
    assert!(validate(&chain, &leaf, &options).is_ok());
}

#[test]
fn validates_initial_policies_mappings_and_inhibition_counters() {
    let issuer_policy = "1.2.3.4";
    let subject_policy = "1.2.3.5";
    let policies_extension = test_extension("2.5.29.32", false, &policies(&[issuer_policy])).unwrap();
    let mappings_extension = test_extension(
        "2.5.29.33",
        true,
        &PolicyMappings(vec![PolicyMapping {
            issuer_domain_policy: ObjectIdentifier::new_unwrap(issuer_policy),
            subject_domain_policy: ObjectIdentifier::new_unwrap(subject_policy),
        }]),
    )
    .unwrap();
    let chain = build_chain(None, vec![policies_extension, mappings_extension]);
    let leaf_policies = test_extension("2.5.29.32", false, &policies(&[subject_policy])).unwrap();
    let leaf = issue_leaf(&chain, "CN=Attestation Key", vec![leaf_policies]);
    let mut path_options = options(now());
    path_options.initial_policy_set = vec![subject_policy.into()];
    assert!(validate(&chain, &leaf, &path_options).is_ok());

    path_options.inhibit_policy_mapping = true;
    assert!(matches!(
        validate(&chain, &leaf, &path_options),
        Err(PathError::PolicyViolation(_))
    ));

    let any_policy = "2.5.29.32.0";
    let chain = build_chain(
        None,
        vec![test_extension("2.5.29.32", false, &policies(&[any_policy])).unwrap()],
    );
    let leaf_policies = test_extension("2.5.29.32", false, &policies(&[any_policy])).unwrap();
    let leaf = issue_leaf(&chain, "CN=Attestation Key", vec![leaf_policies]);
    let mut path_options = options(now());
    path_options.initial_policy_set = vec![subject_policy.into()];
    assert!(validate(&chain, &leaf, &path_options).is_ok());
    path_options.inhibit_any_policy = true;
    assert!(matches!(
        validate(&chain, &leaf, &path_options),
        Err(PathError::PolicyViolation(_))
    ));
}

#[test]
fn enforces_explicit_policy_constraints() {
    let policy_constraints = test_extension(
        "2.5.29.36",
        true,
        &PolicyConstraints {
            require_explicit_policy: Some(0),
            inhibit_policy_mapping: None,
        },
    )
    .unwrap();
    let chain = build_chain(None, vec![policy_constraints]);
    let leaf = issue_leaf(&chain, "CN=Attestation Key", Vec::new());
    assert!(matches!(
        validate(&chain, &leaf, &options(now())),
        Err(PathError::PolicyViolation(_))
    ));

    let chain = build_chain(None, Vec::new());
    let leaf = issue_leaf(&chain, "CN=Attestation Key", Vec::new());
    let mut options = options(now());
    options.explicit_policy = true;
    assert!(matches!(
        validate(&chain, &leaf, &options),
        Err(PathError::PolicyViolation(_))
    ));
}

#[test]
fn inhibit_any_policy_extension_must_be_critical_and_is_applied_to_children() {
    let any_policy = "2.5.29.32.0";
    let policies_extension = test_extension("2.5.29.32", false, &policies(&[any_policy])).unwrap();
    let inhibit_extension = test_extension("2.5.29.54", true, &InhibitAnyPolicy(0)).unwrap();
    let chain = build_chain(None, vec![policies_extension, inhibit_extension]);
    let leaf_policies = test_extension("2.5.29.32", false, &policies(&[any_policy])).unwrap();
    let leaf = issue_leaf(&chain, "CN=Attestation Key", vec![leaf_policies]);
    let mut options = options(now());
    options.initial_policy_set = vec!["1.2.3.4".into()];
    assert!(matches!(
        validate(&chain, &leaf, &options),
        Err(PathError::PolicyViolation(_))
    ));
}

#[test]
fn enforces_eku_restrictions_on_intermediate_certificates() {
    let intermediate_eku = test_extension(
        "2.5.29.37",
        false,
        &ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.2.3.5")]),
    )
    .unwrap();
    let chain = build_chain(None, vec![intermediate_eku]);
    let leaf_eku = test_extension(
        "2.5.29.37",
        false,
        &ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.2.3.4")]),
    )
    .unwrap();
    let leaf = issue_leaf(&chain, "CN=Attestation Key", vec![leaf_eku]);
    let mut options = options(now());
    options.required_leaf_eku = Some("1.2.3.4".into());
    assert_eq!(
        validate(&chain, &leaf, &options),
        Err(PathError::ExtendedKeyUsageNotPermitted(1, "1.2.3.4".into()))
    );
}

#[test]
fn validates_user_notice_policy_qualifiers_and_rejects_unknown_critical_qualifiers() {
    let policy = "1.2.3.4";
    let organization = der_tlv(0x0c, b"Example Org");
    let number = der_tlv(0x02, &[1]);
    let notice_numbers = der_tlv(0x30, &number);
    let notice_reference = der_tlv(0x30, &[organization, notice_numbers].concat());
    let explicit_text = der_tlv(0x0c, b"Read the policy");
    let user_notice = der_tlv(0x30, &[notice_reference, explicit_text].concat());
    let qualifier = PolicyQualifierInfo {
        policy_qualifier_id: ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.2.2"),
        qualifier: Some(Any::from_der(&user_notice).unwrap()),
    };
    let certificate_policies = CertificatePolicies(vec![PolicyInformation {
        policy_identifier: ObjectIdentifier::new_unwrap(policy),
        policy_qualifiers: Some(vec![qualifier]),
    }]);
    let extension = test_extension("2.5.29.32", true, &certificate_policies).unwrap();
    let chain = build_chain(None, vec![extension]);
    let leaf_policies = test_extension("2.5.29.32", false, &policies(&[policy])).unwrap();
    let leaf = issue_leaf(&chain, "CN=Attestation Key", vec![leaf_policies]);
    let mut options = options(now());
    options.initial_policy_set = vec![policy.into()];
    assert!(validate(&chain, &leaf, &options).is_ok());

    let unknown_qualifier = PolicyQualifierInfo {
        policy_qualifier_id: ObjectIdentifier::new_unwrap("1.2.3.5"),
        qualifier: Some(Any::from_der(&der_tlv(0x01, &[0xff])).unwrap()),
    };
    let certificate_policies = CertificatePolicies(vec![PolicyInformation {
        policy_identifier: ObjectIdentifier::new_unwrap(policy),
        policy_qualifiers: Some(vec![unknown_qualifier]),
    }]);
    let extension = test_extension("2.5.29.32", true, &certificate_policies).unwrap();
    let chain = build_chain(None, vec![extension]);
    let leaf_policies = test_extension("2.5.29.32", false, &policies(&[policy])).unwrap();
    let leaf = issue_leaf(&chain, "CN=Attestation Key", vec![leaf_policies]);
    assert!(matches!(
        validate(&chain, &leaf, &options),
        Err(PathError::PolicyViolation(_))
    ));
}
