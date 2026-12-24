use super::*;
use crate::crypto::x509::parse_certificates;

const CERTIFICATE: &[u8] = include_bytes!("../../formats/pkixevidence/tests/fixtures/ak-ecdsa.crt");
const INTERMEDIATE: &[u8] = include_bytes!("../../formats/pkixevidence/tests/fixtures/int.crt");

#[test]
fn a_pinned_key_must_be_a_bare_key() {
    let certificate = parse_certificates(CERTIFICATE).unwrap().remove(0);
    let spki = certificate.subject_public_key_info_der().unwrap();
    assert_eq!(pinned_key(&spki).unwrap().spki_der, spki);
    assert!(pinned_key(certificate.der()).is_err());
}

#[test]
fn repeated_certificates_are_added_once() {
    let parse = |pem| parse_certificates(pem).unwrap();
    let mut list = parse(CERTIFICATE);
    add_distinct_certificate(&mut list, [parse(INTERMEDIATE), parse(CERTIFICATE), parse(INTERMEDIATE)].concat());
    assert_eq!(list.len(), 2);
}
