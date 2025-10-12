use ::attest::attester;
use ::attest::attester::Attester;
use attest::formats;

pub fn doBasicAttest(format: formats::SupportedFormat) -> Vec<u8> {
    let mut attester: Attester = Attester::new();
    attester.add_claim( attester::Claim {
        t: attester::ClaimType::String("hwmodel".to_string()),
        v: attester::ClaimValue::String("AttestTool HSM Simulator 3000".to_string()
    }));

    // attester.set_signing_key(...);

    attester.encode(format)
    // TODO: complete implementation of Attester::encode()
    // TODO: plumb this through to the CLI

}

pub fn doAdvancedPkixAttest() {
    
}

/// Make a self-signed root cert and AK cert.
/// Just do it in memory so that it's unique to each invocation,
/// and nobody is tempted to go trust this CA key in production ... don't laugh, it's happened to Secure Boot keys.
fn produceAkChain() -> () {

}