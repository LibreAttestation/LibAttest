// use crate::formats::dummyattest::DummyAttest;
use crate::formats::AttestationFormat;

// use der::asn1::OctetString;


// pub fn produce_dummyattest() -> Option<Vec<u8>> {
  // let mut attr = DummyAttest {
  //   vendor: String::from("LibAttest"),
  //   model: String::from("Attester Simulator"),
  //   secure_boot: false,
  //   timestamp: GeneralizedTime::from_system_time(SystemTime::now()),
  //   signature: OctetString::new(b"").unwrap()
  //   };

  // attr.sign();

  // let mut attr = DummyAttest::new();
  // attr.vendor = String::from("LibAttest");
  // attr.model = String::from("Attester Simulator");
  // attr.sign();

  // AttestationFormat::encode(&attr).ok()
// }