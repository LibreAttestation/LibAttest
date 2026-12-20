use ::attest::attester::ClaimValue;
use ::attest::formats::pkixevidence::PkixEvidenceBuilder;
use ::attest::formats::plainjson::PlainJsonBlob;

mod hsm_sim_const_data {
    pub const HWMODEL_CLAIM: &str = "hwmodel";
    pub const SWNAME_CLAIM: &str = "swname";
    pub const HWMODEL_NAME: &str = "AttestTool HSM Simulator";
    pub const VERSION: &str = concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION"));
}

/// The simulated measurements: names and values.
const CLAIMS: [(&str, &str); 2] = [
    (hsm_sim_const_data::HWMODEL_CLAIM, hsm_sim_const_data::HWMODEL_NAME),
    (hsm_sim_const_data::SWNAME_CLAIM, hsm_sim_const_data::VERSION),
];

pub fn plain_json() -> PlainJsonBlob {
    let mut blob = PlainJsonBlob::new();
    for (name, value) in CLAIMS {
        blob.add_key_value(name.to_string(), value.into());
    }
    blob
}

pub fn pkix_builder<'ak>() -> PkixEvidenceBuilder<'static, 'ak> {
    let mut builder = PkixEvidenceBuilder::new();
    for (name, value) in CLAIMS {
        builder
            .add_claim_by_name(name.to_string(), Some(ClaimValue::String(value.to_string())))
            .expect("the simulator's claims are built-in ones");
    }
    builder
}
