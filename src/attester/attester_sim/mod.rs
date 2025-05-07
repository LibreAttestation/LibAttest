use crate::formats::dummyattest::DummyAttest;
use crate::formats::AttestationFormat;


use der::asn1::OctetString;


pub fn produce_dummyattest() -> Option<Vec<u8>> {
  let mut attr = DummyAttest {
    vendor: String::from("LibAttest"),
    model: String::from("Attester Simulator"),
    secure_boot: false,
    signature: OctetString::new(b"").unwrap()
    };

  attr.sign();

  AttestationFormat::encode(&attr).ok()
}