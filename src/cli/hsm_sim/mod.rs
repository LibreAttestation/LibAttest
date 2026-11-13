use ::attest::attester;
use ::attest::attester::Attester;
use attest::formats;

mod hsm_sim_const_data {
    pub const HWMODEL_NAME: &str = "AttestTool HSM Simulator";
    pub const VERSION: &str = concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION"));
}

pub fn basic_attester() -> Attester {
    let mut attester: Attester = Attester::new();
    attester.add_claim(attester::Claim {
        t: attester::ClaimType::String(String::from(formats::eat::EAT_HWMODEL_NAME)),
        v: attester::ClaimValue::String(String::from(hsm_sim_const_data::HWMODEL_NAME)),
    });

    attester.add_claim(attester::Claim {
        t: attester::ClaimType::String(String::from(formats::eat::EAT_SWNAME_NAME)),
        v: attester::ClaimValue::String(String::from(hsm_sim_const_data::VERSION)),
    });

    attester
}

pub fn do_pkix_attest() {}
