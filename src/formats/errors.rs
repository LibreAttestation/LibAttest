use std::error::Error;
use std::fmt;
use std::fmt::{Display, Formatter};
use crate::formats::pkixattest::PkixAttestError;
use crate::formats::pkixattest_cms::PkixAttestError as PkixAttestCmsError;

#[non_exhaustive]
#[derive(Debug, Eq, PartialEq)]
pub enum FormatError {
    EncodingError(String),
    /// PEM input or output is invalid: not exactly one block labelled `EVIDENCE`, a malformed block,
    /// or a block that doesn't hold signed Evidence. The message says which. Applies in every mode.
    Pem(String),
    PkixAttestError(PkixAttestError),
    /// An error of the `pkixattest_cms` module.
    PkixAttestCmsError(PkixAttestCmsError),
}

impl From<PkixAttestError> for FormatError {
    fn from(error: PkixAttestError) -> Self {
        Self::PkixAttestError(error)
    }
}

impl From<PkixAttestCmsError> for FormatError {
    fn from(error: PkixAttestCmsError) -> Self {
        Self::PkixAttestCmsError(error)
    }
}

impl Display for FormatError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncodingError(msg) => write!(f, "encoding error: {msg}"),
            Self::Pem(msg) => write!(f, "PEM error: {msg}"),
            Self::PkixAttestError(e) => write!(f, "{e}"),
            Self::PkixAttestCmsError(e) => write!(f, "{e}"),
        }
    }
}

impl Error for FormatError {}