// use crate::crypto::x509::{Certificate, create_test_ca_certificate, issue_certificate};
// use crate::crypto::{Signer, SigningAlg, SigningKey};
// use crate::formats::pkixattest::{PkixEvidenceBuilder, asn1, signing};
// use crate::formats::{ClaimValue, SupportedFormat};
//
// use super::*;
//
// struct Ak {
//     root_key: SigningKey,
//     root: Certificate,
//     key: SigningKey,
//     certificate: Certificate,
// }
//
// fn create_ak(subject: &str) -> Ak {
//     let root_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
//     let root = create_test_ca_certificate(&root_key, "CN=Verifier Root").unwrap();
//     let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
//     let certificate = issue_certificate(
//         &root,
//         &root_key,
//         subject,
//         &key.subject_public_key_info_der().unwrap(),
//         &signing::extension_requests(),
//     )
//     .unwrap();
//     Ak {
//         root_key,
//         root,
//         key,
//         certificate,
//     }
// }
//
// fn make_evidence(
//     signer: &dyn Signer,
//     certificate: Option<&Certificate>,
//     key_id: Option<&[u8]>,
//     ak_spki: Option<Vec<u8>>,
// ) -> asn1::Evidence {
//     let mut builder = PkixEvidenceBuilder::new();
//     builder
//         .add_claim_by_name("vendor".into(), Some(ClaimValue::String("Example".into())))
//         .unwrap();
//     if let Some(spki) = ak_spki {
//         builder
//             .add_claim_by_name("ak-spki".into(), Some(ClaimValue::Bytes(spki)))
//             .unwrap();
//     }
//     let mut signed = builder.start_signing().unwrap();
//     signed.sign(signer, certificate, None, key_id).unwrap();
//     signed.evidence()
// }
//
// fn make_verifier(evidence: &asn1::Evidence) -> Verifier {
//     Verifier::new(rasn::der::encode(evidence).unwrap(), Some(SupportedFormat::PkixAttest)).unwrap()
// }
//
// #[test]
// fn verifies_a_signed_attestation_with_a_trusted_ak_certificate() {
//     let ak = create_ak("CN=Verifier AK");
//     let evidence = make_evidence(&ak.key, Some(&ak.certificate), None, None);
//     let mut verifier = make_verifier(&evidence);
//     verifier.add_trust_anchors(vec![ak.root]).unwrap();
//
//     let (passed, report) = verifier.verify();
//     assert!(passed, "{report:?}");
//     assert_eq!(report.signatures[0].status, SignatureStatus::Ok);
//     assert_eq!(report.signatures[0].signer.as_deref(), Some("CN=Verifier AK"));
//     assert_eq!(report.signatures[0].trust_anchor.as_deref(), Some("CN=Verifier Root"));
// }
//
// #[test]
// fn rejects_untrusted_and_expired_signer_certificates() {
//     let ak = create_ak("CN=Verifier AK");
//     let evidence = make_evidence(&ak.key, Some(&ak.certificate), None, None);
//     let (passed, report) = make_verifier(&evidence).verify();
//     assert!(!passed);
//     assert_eq!(report.signatures[0].status, SignatureStatus::ValidButUntrusted);
//
//     let mut verifier = make_verifier(&evidence);
//     verifier.add_trust_anchors(vec![ak.root]).unwrap();
//     let (_, not_after) = ak.certificate.validity_unix_seconds();
//     verifier.set_verification_time(not_after + 1);
//     let (passed, report) = verifier.verify();
//     assert!(!passed);
//     assert_eq!(report.signatures[0].status, SignatureStatus::ValidButUntrusted);
//     assert!(report.signatures[0].status_msg.as_deref().unwrap().contains("Path validation failed"), "{report:?}");
// }
//
// #[test]
// fn rejects_attestation_certificates_without_required_key_usage_or_eku() {
//     let root_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
//     let root = create_test_ca_certificate(&root_key, "CN=Verifier Root").unwrap();
//     let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
//     let mut extensions = signing::extension_requests();
//     extensions.extended_key_usage.clear();
//     let certificate = issue_certificate(
//         &root,
//         &root_key,
//         "CN=Missing EKU",
//         &key.subject_public_key_info_der().unwrap(),
//         &extensions,
//     )
//     .unwrap();
//     let evidence = make_evidence(&key, Some(&certificate), None, None);
//     let mut verifier = make_verifier(&evidence);
//     verifier.add_trust_anchors(vec![root]).unwrap();
//     let (passed, report) = verifier.verify();
//     assert!(!passed);
//     assert_eq!(report.signatures[0].status, SignatureStatus::Malformed);
//     assert!(report.signatures[0].status_msg.as_deref().unwrap().contains("unacceptable"), "{report:?}");
//
//     // issue_certificate always sets digitalSignature, so build the certificate without it by hand.
//     let requests = signing::extension_requests();
//     let eku_oids = requests
//         .extended_key_usage
//         .iter()
//         .map(|oid| der::asn1::ObjectIdentifier::new(oid).unwrap())
//         .collect::<Vec<_>>();
//     let root_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
//     let root = create_test_ca_certificate(&root_key, "CN=Verifier Root").unwrap();
//     let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
//     let certificate = crate::crypto::x509::issue_test_certificate(
//         &root,
//         &root_key,
//         "CN=Missing KU digitalSignature",
//         &key.subject_public_key_info_der().unwrap(),
//         false,
//         None,
//         vec![
//             crate::crypto::x509::test_extension(
//                 "2.5.29.15",
//                 true,
//                 &x509_cert::ext::pkix::KeyUsage(der::flagset::FlagSet::from(
//                     x509_cert::ext::pkix::KeyUsages::KeyEncipherment,
//                 )),
//             )
//             .unwrap(),
//             crate::crypto::x509::test_extension(
//                 "2.5.29.37",
//                 requests.extended_key_usage_critical,
//                 &x509_cert::ext::pkix::ExtendedKeyUsage(eku_oids),
//             )
//             .unwrap(),
//         ],
//         10,
//     )
//     .unwrap();
//     let evidence = make_evidence(&key, Some(&certificate), None, None);
//     let mut verifier = make_verifier(&evidence);
//     verifier.add_trust_anchors(vec![root]).unwrap();
//     let (passed, report) = verifier.verify();
//     assert!(!passed);
//     assert_eq!(report.signatures[0].status, SignatureStatus::Malformed);
//     assert!(report.signatures[0].status_msg.as_deref().unwrap().contains("unacceptable"), "{report:?}");
// }
//
// /// An AK certificate signed by its own key, with the PKIX attestation KU/EKU.
// fn create_self_signed_ak(subject: &str) -> (SigningKey, Certificate) {
//     let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
//     let issuer = create_test_ca_certificate(&key, subject).unwrap();
//     let certificate = issue_certificate(
//         &issuer,
//         &key,
//         subject,
//         &key.subject_public_key_info_der().unwrap(),
//         &signing::extension_requests(),
//     )
//     .unwrap();
//     assert!(certificate.is_self_signed());
//     (key, certificate)
// }
//
// #[test]
// fn pinned_ak_keys_verify_spki_signers() {
//     let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
//     let spki = key.subject_public_key_info_der().unwrap();
//     let other = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
//     let evidence = make_evidence(&key, None, None, None);
//
//     let mut verifier = make_verifier(&evidence);
//     verifier
//         .add_ak_key(other.subject_public_key_info_der().unwrap())
//         .unwrap();
//     verifier.add_ak_key(spki.clone()).unwrap();
//     let (passed, report) = verifier.verify();
//     assert!(passed, "{report:?}");
//     assert_eq!(report.signatures[0].status, SignatureStatus::Ok);
//     assert!(report.signatures[0].trust_anchor.is_none());
//
//     // Correctly signed, but the pinned key is a different one.
//     let mut verifier = make_verifier(&evidence);
//     verifier
//         .add_ak_key(other.subject_public_key_info_der().unwrap())
//         .unwrap();
//     let (passed, report) = verifier.verify();
//     assert!(!passed);
//     assert_eq!(report.signatures[0].status, SignatureStatus::ValidButUntrusted);
// }
//
// /// Without a resolver, a signer identified only by key ID has no public key to verify with.
// #[test]
// fn key_id_only_signers_without_a_resolver_are_malformed() {
//     let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
//     let evidence = make_evidence(&key, None, Some(b"kid"), None);
//     let (passed, report) = make_verifier(&evidence).verify();
//     assert!(!passed);
//     assert_eq!(report.signatures[0].status, SignatureStatus::Malformed);
//     assert!(report.signatures[0].status_msg.as_deref().unwrap().contains("no key ID resolver"));
// }
//
// #[test]
// fn key_id_resolver_supplies_a_trusted_key_or_certificate() {
//     let ak = create_ak("CN=Verifier AK");
//     let spki = ak.key.subject_public_key_info_der().unwrap();
//     let evidence = make_evidence(&ak.key, None, Some(b"kid"), None);
//
//     // Key only.
//     let mut verifier = make_verifier(&evidence);
//     let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
//     let (seen_in_cb, spki_in_cb) = (seen.clone(), spki.clone());
//     verifier.set_key_id_resolver(move |kid| {
//         seen_in_cb.borrow_mut().push(kid.to_vec());
//         (Some(PublicKey::from_spki_der(&spki_in_cb).unwrap()), None)
//     });
//     let (passed, report) = verifier.verify();
//     assert!(passed, "{report:?}");
//     assert_eq!(report.signatures[0].status, SignatureStatus::Ok);
//     assert_eq!(*seen.borrow(), vec![b"kid".to_vec()]);
//
//     // Certificate only: trusted without a trust anchor, and names the signer.
//     let mut verifier = make_verifier(&evidence);
//     let cert = ak.certificate.clone();
//     verifier.set_key_id_resolver(move |_| (None, Some(cert.clone())));
//     let (passed, report) = verifier.verify();
//     assert!(passed, "{report:?}");
//     assert_eq!(report.signatures[0].signer.as_deref(), Some("CN=Verifier AK"));
//
//     // Unknown key ID.
//     let mut verifier = make_verifier(&evidence);
//     verifier.set_key_id_resolver(|_| (None, None));
//     let (passed, report) = verifier.verify();
//     assert!(!passed);
//     assert_eq!(report.signatures[0].status, SignatureStatus::Malformed);
//
//     // A resolved key that did not make the signature is not valid.
//     let other = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
//     let other_spki = other.subject_public_key_info_der().unwrap();
//     let mut verifier = make_verifier(&evidence);
//     verifier.set_key_id_resolver(move |_| (Some(PublicKey::from_spki_der(&other_spki).unwrap()), None));
//     let (passed, _) = verifier.verify();
//     assert!(!passed);
//
//     // Key and certificate must agree.
//     let mut verifier = make_verifier(&evidence);
//     let (other_spki, cert) = (other.subject_public_key_info_der().unwrap(), ak.certificate.clone());
//     verifier.set_key_id_resolver(move |_| (Some(PublicKey::from_spki_der(&other_spki).unwrap()), Some(cert.clone())));
//     let (passed, report) = verifier.verify();
//     assert!(!passed);
//     assert!(report.signatures[0].status_msg.as_deref().unwrap().contains("do not match"));
// }
//
// #[test]
// fn key_id_resolver_is_not_consulted_when_the_block_has_an_spki() {
//     let key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
//     let evidence = make_evidence(&key, None, None, None);
//     let mut verifier = make_verifier(&evidence);
//     verifier.set_key_id_resolver(|_| panic!("resolver must not be called"));
//     let (passed, _) = verifier.verify();
//     assert!(!passed); // untrusted SPKI, but no resolver call
// }
//
// #[test]
// fn a_pinned_ak_key_trusts_a_certificate_signer_for_that_key() {
//     let ak = create_ak("CN=Verifier AK");
//     let evidence = make_evidence(&ak.key, Some(&ak.certificate), None, None);
//     let mut verifier = make_verifier(&evidence);
//     verifier
//         .add_ak_key(ak.key.subject_public_key_info_der().unwrap())
//         .unwrap();
//     let (passed, report) = verifier.verify();
//     assert!(passed, "{report:?}");
// }
//
// #[test]
// fn ak_keys_must_be_bare_keys() {
//     // Mixing --ak-key with --ak-cert / --ca-certs is rejected by the CLI (clap), not the library.
//     let ak = create_ak("CN=Verifier AK");
//     let evidence = make_evidence(&ak.key, Some(&ak.certificate), None, None);
//     let mut verifier = make_verifier(&evidence);
//     assert!(matches!(
//         verifier.add_ak_key(ak.certificate.der().to_vec()),
//         Err(VerifierError::InvalidAkKey(_))
//     ));
// }
//
// #[test]
// fn ak_certificates_supplied_out_of_band_are_path_validated() {
//     let ak = create_ak("CN=Verifier AK");
//     let other = create_ak("CN=Other AK");
//     // The SignatureBlock carries only the SPKI; the certificate is supplied to the verifier.
//     let evidence = make_evidence(&ak.key, None, None, None);
//
//     let mut verifier = make_verifier(&evidence);
//     verifier
//         .add_ak_certificates(vec![other.certificate.clone(), ak.certificate.clone()])
//         .unwrap();
//     verifier.add_trust_anchors(vec![ak.root.clone()]).unwrap();
//     let (passed, report) = verifier.verify();
//     assert!(passed, "{report:?}");
//     assert_eq!(report.signatures[0].signer.as_deref(), Some("CN=Verifier AK"));
//     assert_eq!(report.signatures[0].trust_anchor.as_deref(), Some("CN=Verifier Root"));
//
//     // Correctly signed, but the AK certificate does not chain to the configured root.
//     let mut verifier = make_verifier(&evidence);
//     verifier.add_ak_certificates(vec![ak.certificate.clone()]).unwrap();
//     verifier.add_trust_anchors(vec![other.root.clone()]).unwrap();
//     let (passed, report) = verifier.verify();
//     assert!(!passed);
//     assert_eq!(report.signatures[0].status, SignatureStatus::ValidButUntrusted);
//
//     // No CA certificates: untrusted.
//     let mut verifier = make_verifier(&evidence);
//     verifier.add_ak_certificates(vec![ak.certificate.clone()]).unwrap();
//     let (passed, report) = verifier.verify();
//     assert!(!passed);
//     assert_eq!(report.signatures[0].status, SignatureStatus::ValidButUntrusted);
//
//     // Expired.
//     let mut verifier = make_verifier(&evidence);
//     verifier.add_ak_certificates(vec![ak.certificate.clone()]).unwrap();
//     verifier.add_trust_anchors(vec![ak.root.clone()]).unwrap();
//     let (_, not_after) = ak.certificate.validity_unix_seconds();
//     verifier.set_verification_time(not_after + 1);
//     let (passed, report) = verifier.verify();
//     assert!(!passed);
//     assert_eq!(report.signatures[0].status, SignatureStatus::ValidButUntrusted);
// }
//
// /// `verify_v2` does not yet treat a self-signed AK certificate supplied via `add_ak_certificates`
// /// as its own trust anchor (as `Verifier::add_ak_certificates` documents), so it is untrusted.
// #[test]
// #[ignore = "self-signed AK certificates as their own trust anchor are not implemented in verify_v2"]
// fn a_self_signed_ak_certificate_is_its_own_trust_anchor() {
//     let (key, certificate) = create_self_signed_ak("CN=Self-signed AK");
//     let evidence = make_evidence(&key, None, None, None);
//     let mut verifier = make_verifier(&evidence);
//     verifier.add_ak_certificates(vec![certificate.clone()]).unwrap();
//     let (passed, report) = verifier.verify();
//     assert!(passed, "{report:?}");
//
//     // Carried in the Evidence without being supplied out of band, it is not trusted.
//     let evidence = make_evidence(&key, Some(&certificate), None, None);
//     let (passed, report) = make_verifier(&evidence).verify();
//     assert!(!passed);
//     assert_eq!(report.signatures[0].status, SignatureStatus::ValidButUntrusted);
// }
//
// #[test]
// fn a_bare_spki_signer_is_not_trusted_through_a_trust_anchor_key() {
//     let root_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
//     let root = create_test_ca_certificate(&root_key, "CN=SPKI Trust Anchor").unwrap();
//     let evidence = make_evidence(&root_key, None, None, None);
//     let mut verifier = make_verifier(&evidence);
//     verifier.add_trust_anchors(vec![root]).unwrap();
//     let (passed, report) = verifier.verify();
//     assert!(!passed, "{report:?}");
//     assert_eq!(report.signatures[0].status, SignatureStatus::ValidButUntrusted);
// }
//
// #[test]
// fn fails_closed_when_a_certificate_and_spki_identify_different_keys() {
//     let ak = create_ak("CN=Verifier AK");
//     let mut matching_evidence = make_evidence(&ak.key, Some(&ak.certificate), None, None);
//     matching_evidence.signatures[0].sid.subject_public_key_info = Some(
//         rasn::der::decode::<rasn_pkix::SubjectPublicKeyInfo>(&ak.key.subject_public_key_info_der().unwrap()).unwrap(),
//     );
//     let mut verifier = make_verifier(&matching_evidence);
//     verifier.add_trust_anchors(vec![ak.root.clone()]).unwrap();
//     assert!(verifier.verify().0);
//
//     let mut evidence = make_evidence(&ak.key, Some(&ak.certificate), None, None);
//     let other_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
//     let spki = rasn::der::decode::<rasn_pkix::SubjectPublicKeyInfo>(&other_key.subject_public_key_info_der().unwrap())
//         .unwrap();
//     evidence.signatures[0].sid.subject_public_key_info = Some(spki);
//
//     let mut verifier = make_verifier(&evidence);
//     verifier.add_trust_anchors(vec![ak.root]).unwrap();
//     let (passed, report) = verifier.verify();
//     assert!(!passed);
//     assert_eq!(report.signatures[0].status, SignatureStatus::Malformed);
//     assert!(report.signatures[0].status_msg.as_deref().unwrap().contains("do not match"), "{report:?}");
// }
//
// #[test]
// fn signer_certificates_must_represent_the_same_attester() {
//     let ak = create_ak("CN=Verifier AK");
//     let same_subject_key = SigningKey::generate(SigningAlg::MlDsa44).unwrap();
//     let same_subject_certificate = issue_certificate(
//         &ak.root,
//         &ak.root_key,
//         "CN=Verifier AK",
//         &same_subject_key.subject_public_key_info_der().unwrap(),
//         &signing::extension_requests(),
//     )
//     .unwrap();
//     let first = make_evidence(&ak.key, Some(&ak.certificate), None, None);
//     let same_subject = make_evidence(&same_subject_key, Some(&same_subject_certificate), None, None);
//     let mut same_subject_evidence = first.clone();
//     same_subject_evidence
//         .signatures
//         .push(same_subject.signatures[0].clone());
//     let mut verifier = make_verifier(&same_subject_evidence);
//     verifier.add_trust_anchors(vec![ak.root.clone()]).unwrap();
//     assert!(verifier.verify().0);
//
//     let second_certificate = issue_certificate(
//         &ak.root,
//         &ak.root_key,
//         "CN=Different Attester",
//         &ak.key.subject_public_key_info_der().unwrap(),
//         &signing::extension_requests(),
//     )
//     .unwrap();
//     let second = make_evidence(&ak.key, Some(&second_certificate), None, None);
//     let mut evidence = first;
//     evidence.signatures.push(second.signatures[0].clone());
//
//     let mut verifier = make_verifier(&evidence);
//     verifier.add_trust_anchors(vec![ak.root]).unwrap();
//     let (passed, report) = verifier.verify();
//     assert!(!passed);
//     assert_eq!(report.signatures[1].status, SignatureStatus::SignerIdentityMismatch);
// }
//
// /// `verify_v2` currently reports a block with an unsupported algorithm as `Malformed` (the
// /// signature fails to validate) rather than `Unsupported`, so it invalidates the Evidence.
// #[test]
// #[ignore = "SignatureStatus::Unsupported is not produced by verify_v2 yet"]
// fn unsupported_signature_blocks_do_not_invalidate_a_valid_block() {
//     let ak = create_ak("CN=Verifier AK");
//     let mut evidence = make_evidence(&ak.key, Some(&ak.certificate), None, None);
//     let spki =
//         rasn::der::decode::<rasn_pkix::SubjectPublicKeyInfo>(&ak.key.subject_public_key_info_der().unwrap()).unwrap();
//     let algorithm = rasn::der::decode::<rasn_pkix::AlgorithmIdentifier>(&[
//         0x30, 0x09, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x01,
//     ])
//     .unwrap();
//     let unsupported = asn1::SignatureBlock::new(
//         asn1::SignerIdentifier::new(None, Some(spki), None),
//         algorithm,
//         vec![0x01].into(),
//     );
//     evidence.signatures.insert(0, unsupported);
//
//     let mut verifier = make_verifier(&evidence);
//     verifier.add_trust_anchors(vec![ak.root]).unwrap();
//     let (passed, report) = verifier.verify();
//     assert!(passed, "{report:?}");
//     assert_eq!(report.signatures[0].status, SignatureStatus::Unsupported);
//     assert_eq!(report.signatures[1].status, SignatureStatus::Ok);
// }
//
// #[test]
// fn a_bad_signature_block_invalidates_evidence_even_if_another_is_valid() {
//     let ak = create_ak("CN=Verifier AK");
//     let valid = make_evidence(&ak.key, Some(&ak.certificate), None, None);
//     let mut invalid = valid.signatures[0].clone();
//     invalid.signature_value = vec![0x01].into();
//     let mut evidence = valid;
//     evidence.signatures.insert(0, invalid);
//
//     let mut verifier = make_verifier(&evidence);
//     verifier.add_trust_anchors(vec![ak.root]).unwrap();
//     let (passed, report) = verifier.verify();
//     assert!(!passed);
//     assert_eq!(report.signatures[0].status, SignatureStatus::Malformed);
//     assert_eq!(report.signatures[1].status, SignatureStatus::Ok);
// }
//
// #[test]
// fn encodes_json_and_bool_results_and_rejects_other_formats() {
//     let ak = create_ak("CN=Verifier AK");
//     let evidence = make_evidence(&ak.key, Some(&ak.certificate), None, None);
//     assert!(matches!(
//         Verifier::new(rasn::der::encode(&evidence).unwrap(), Some(SupportedFormat::PlainJSON)),
//         Err(VerifierError::UnsupportedFormat)
//     ));
//
//     let mut verifier = make_verifier(&evidence);
//     verifier.add_trust_anchors(vec![ak.root]).unwrap();
//     let (passed, report) = verifier.verify();
//     assert!(passed);
//     assert_eq!(report.encode(ResultEncoding::Bool).unwrap(), b"true");
//     let result: serde_json::Value = serde_json::from_slice(&report.encode(ResultEncoding::Json).unwrap()).unwrap();
//     assert_eq!(result["success"], true);
//     assert!(result["signatures"].is_array());
// }
