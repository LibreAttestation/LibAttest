use std::error::Error;
use std::fmt;
use std::fmt::{Display, Formatter};
use crate::formats::pkixattest::PkixAttestError;

#[non_exhaustive]
#[derive(Debug, Eq, PartialEq)]
pub enum FormatError {
    /// The input is not valid in its encoding (DER, JSON or PEM), or breaks one of the format's rules for it, such
    /// as an unsigned payload in a PEM block. Also the failure to produce output, such as asking for the PEM form
    /// of data that has none.
    InvalidEncoding(String),
    /// An error of the `pkixattest` module.
    PkixAttestError(PkixAttestError),
}

impl From<PkixAttestError> for FormatError {
    fn from(error: PkixAttestError) -> Self {
        Self::PkixAttestError(error)
    }
}

impl Display for FormatError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEncoding(msg) => write!(f, "invalid encoding: {msg}"),
            Self::PkixAttestError(e) => write!(f, "{e}"),
        }
    }
}

impl Error for FormatError {}