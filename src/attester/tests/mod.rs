
#[cfg(test)]
mod tests {
    use crate::{attester, formats};
    use crate::attester::Attester;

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

        let r: Vec<u8> = attester.encode(&formats::SupportedFormat::JSON).unwrap();

        let expected_result: &str = r#"{"claims":{"hwmodel":"AttestTool HSM Simulator 3000","swname":"mod attester unit tests"}}"#;
        assert_eq!(String::from_utf8(r).unwrap(), expected_result);
    }
}
