
use crate::{attester, formats};
use crate::attester::Attester;


// Add some claims, then export to plainjson
#[test]
fn test_json_encode() {
    let mut attester: Attester = Attester::new();
    attester.add_claim( attester::Claim {
        t: attester::ClaimType::String(String::from(formats::eat::EAT_HWMODEL_NAME)),
        v: attester::ClaimValue::String("AttestTool HSM Simulator 3000".to_string()),
    });

    attester.add_claim( attester::Claim {
        t: attester::ClaimType::String(String::from(formats::eat::EAT_SWNAME_NAME)),
        v: attester::ClaimValue::String("mod attester unit tests".to_string()),
    });

    // Disable the auto-timestamp because that would mess up the hard-coded expected result.
    attester.no_auto_timestamp();

    // attester.set_signing_key(...);

    let r: Vec<u8> = attester.encode(&formats::SupportedFormat::PlainJSON).unwrap();

    let expected_result: &str = r#"{"claims":{"hwmodel":"AttestTool HSM Simulator 3000","swname":"mod attester unit tests"},"signature":null}"#;
    assert_eq!(String::from_utf8(r).unwrap(), expected_result);
}


// test attester::from_json(..)
#[test]
fn test_json_decode() {
    let testjson = r#"{"claims":{"hwmodel":"AttestTool Sample Input","swname":"attesttool cli","iat":1760318334},"signature":null}"#;

    let mut attester = attester::Attester::from_json(testjson.to_string());

    match attester.encode(&formats::SupportedFormat::PlainJSON) {
        Ok(r) => {
            assert_eq!(String::from_utf8(r).unwrap(), testjson);
        },
        Err(_) => {
            panic!("Failed to encode attester");
        }
    }
}
