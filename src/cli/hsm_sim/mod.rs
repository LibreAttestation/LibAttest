use ::attest::attester;
use ::attest::attester::Attester;
use attest::formats;
use attest::formats::FormatError;

pub fn do_basic_attest(format: &formats::SupportedFormat) -> Result<Vec<u8>, FormatError> {
    let mut attester: Attester = Attester::new();
    attester.add_claim( attester::Claim {
        t: attester::ClaimType::String(String::from(formats::eat::EAT_HWMODEL_NAME)),
        v: attester::ClaimValue::String("AttestTool HSM Simulator 3000".to_string()),
    });


    let verstr = format!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
    attester.add_claim( attester::Claim {
        t: attester::ClaimType::String(String::from(formats::eat::EAT_SWNAME_NAME)),
        v: attester::ClaimValue::String(verstr),
    });

    // attester.set_signing_key(...);

    attester.encode(format)
}

pub fn do_advanced_pkix_attest() {
    
}

/// Make a self-signed root cert and AK cert.
/// Just do it in memory so that it's unique to each invocation,
/// and nobody is tempted to go trust this CA key in production ... don't laugh, it's happened to Secure Boot keys.
fn produce_ak_chain() -> () {

}