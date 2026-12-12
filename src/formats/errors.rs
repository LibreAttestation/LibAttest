use std::error::Error;
use std::fmt;
use std::fmt::{Display, Formatter};
use crate::formats::pkixattest::{ParseError, PkixAttestError};

#[derive(Debug, Eq, PartialEq)]
pub enum FormatError {
    EncodingError(String),
    PkixAttestError(PkixAttestError),
    /// Received PKIX Evidence could not be parsed.
    PkixParseError(ParseError),
}

impl From<PkixAttestError> for FormatError {
    fn from(error: PkixAttestError) -> Self {
        Self::PkixAttestError(error)
    }
}

impl Display for FormatError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncodingError(msg) => write!(f, "encoding error: {msg}"),
            Self::PkixAttestError(e) => write!(f, "{e}"),
            Self::PkixParseError(e) => write!(f, "{e}"),
        }
    }
}

impl Error for FormatError {}