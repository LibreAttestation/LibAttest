use ::attest::attester;
use ::attest::attester::Attester;
use attest::formats;

mod hsm_sim_const_data {
    pub const HWMODEL_CLAIM: &str = "hwmodel";
    pub const SWNAME_CLAIM: &str = "swname";
    pub const HWMODEL_NAME: &str = "AttestTool HSM Simulator";
    pub const VERSION: &str = concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION"));
}

pub fn basic_attester() -> Attester {
    let mut attester: Attester = Attester::new();
    attester.add_claim(attester::Claim {
        t: attester::ClaimType::String(String::from(hsm_sim_const_data::HWMODEL_CLAIM)),
        v: attester::ClaimValue::String(String::from(hsm_sim_const_data::HWMODEL_NAME)),
    });

    attester.add_claim(attester::Claim {
        t: attester::ClaimType::String(String::from(hsm_sim_const_data::SWNAME_CLAIM)),
        v: attester::ClaimValue::String(String::from(hsm_sim_const_data::VERSION)),
    });

    attester
}

pub fn do_pkix_attest() {}
