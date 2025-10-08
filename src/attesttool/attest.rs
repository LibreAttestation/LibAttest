use attest::attester::attester_sim;

use base64::prelude::*;

pub fn perform_sim(sim: &str) {
  match sim {
    "dummyattest" => {
      // let res = attester_sim::produce_dummyattest().unwrap();
      // println!("{}", BASE64_STANDARD.encode(res));
    }
    _ => println!("Simulator \"{}\" not supported.", sim),
  }
}