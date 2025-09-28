// TODO build up a `struct Verifier` that you can interrogate



/// Indicates why the verification failed.
pub enum FailReason {
  /// The cryptographic signature failed to verify.
  Signature,

  /// The listed field failed the appraisal policy.
  FieldMatch(String),
}


struct Verifier {
  // some private members
  
  attr: formats::SupportedFormat,

  // ak_key,

  ap: Option<AppraisalPolicy>,
  
}


impl Verifier {

  /// Create a new instance of Verifier on some attestation data.
  /// If a format is provided, then the data will be parsed into that format, otherwise the
  /// format sniffer will be used.
  pub fn new(bytes: Vec<u8>, Option<formats::SupportedFormat>) -> Self {

  }

  /// Set the Attestation Key used to verify the attestation data.
  pub fn set_ak(&mut self, /*some kind of pubkey*/) {

  }

  /// Set the Appraisal Policy used to verify the attestation data.
  pub fn set_appraisal_policy(&mut self, ap: AppraisalPolicy) {

  }


  /// Returns whether or not the attestation data being verified is cryptographically valid,
  /// taking into account the appraisal policy, if set.
  /// On success, returns Ok(()).
  /// On failure, returns a vector of RailReason indicating one or more reasons for the failure.
  /// Note that if the signature fails to verify, then no further checking is done.
  pub fn verify(self) -> Result<(), Vec<FailReason>> {
    Ok(())
  }

  /// Produce Attestation Results
  /// Supports outputting JSON and AR4SI
  pub fn get_results(self, encoding: formats::SupportedEncoding) -> Vec<u8> {

  }
}
