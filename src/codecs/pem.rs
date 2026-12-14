//! PEM (RFC 7468), on the `der` crate's `pem` feature.
//!
//! This codec knows nothing about Evidence: the label is a parameter, and errors are [`CodecError`].

use der::pem::{self, LineEnding};

use super::CodecError;

const BEGIN: &str = "-----BEGIN ";

/// Encodes `der` as one PEM block: the `-----BEGIN label-----` line, Base64 in lines of 64 characters, the
/// `-----END label-----` line, LF line endings and a final newline.
///
/// # Panics
///
/// If `label` is not a valid RFC 7468 label. Labels are constants chosen by the caller, not input.
pub fn encode(label: &str, der: &[u8]) -> String {
    pem::encode_string(label, LineEnding::LF, der).expect("PEM label must be valid per RFC 7468")
}

/// True if `input`, after any leading whitespace, starts with `-----BEGIN `: it is meant to be PEM, whether or not
/// it is well formed. A caller that guesses the encoding uses this to choose [`decode`], so that a broken PEM
/// file is reported as broken PEM, not as something else.
pub fn is_pem(input: &[u8]) -> bool {
    input.trim_ascii_start().starts_with(BEGIN.as_bytes())
}

/// Decodes exactly one PEM block labelled `label`, with optional whitespace around it.
///
/// Anything else is an error whose message says which: text outside the block, more than one block, a different
/// label, or a malformed block.
pub fn decode(input: &[u8], label: &str) -> Result<Vec<u8>, CodecError> {
    // TODO: a lenient variant (explanatory text around the block, several blocks, other labels) would go
    // here, behind `allow_lenient_parsing`.
    let error = |message: String| Err(CodecError(message));
    let text = std::str::from_utf8(input).map_err(|_| CodecError("PEM input is not text".to_string()))?;
    let text = text.trim_matches(|c: char| c.is_ascii_whitespace());

    let begin_lines = text.lines().filter(|line| line.starts_with(BEGIN)).count();
    if begin_lines == 0 {
        return error(format!("no PEM block found, expected one labelled {label}"));
    }
    if !text.starts_with(BEGIN) {
        return error("text outside the PEM block, before its BEGIN line".to_string());
    }
    let first_line = text.lines().next().unwrap_or_default();
    let Some(found) = first_line.trim_end().strip_prefix(BEGIN).and_then(|rest| rest.strip_suffix("-----")) else {
        return error("malformed PEM BEGIN line".to_string());
    };
    if found != label {
        return error(format!("the block is labelled {found}, expected {label}"));
    }
    if begin_lines > 1 {
        return error(format!("more than one PEM block, expected exactly one labelled {label}"));
    }
    let end_line = format!("-----END {label}-----");
    let Some(end) = text.find(&end_line) else {
        return error(format!("no matching {end_line} line"));
    };
    if !text[end + end_line.len()..].trim().is_empty() {
        return error("text outside the PEM block, after its END line".to_string());
    }

    let (_, der) = pem::decode_vec(text.as_bytes()).map_err(|e| CodecError(format!("malformed PEM block: {e}")))?;
    Ok(der)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vector_round_trips_and_malformed_blocks_are_rejected() {
        let der: Vec<u8> = (0..60).collect();
        let text = "-----BEGIN EVIDENCE-----\n\
                    AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v\n\
                    MDEyMzQ1Njc4OTo7\n\
                    -----END EVIDENCE-----\n";
        assert_eq!(encode("EVIDENCE", &der), text);
        assert_eq!(decode(text.as_bytes(), "EVIDENCE").unwrap(), der);
        assert_eq!(decode(format!("\n  {text}\n\n").as_bytes(), "EVIDENCE").unwrap(), der);

        let rejected = [
            (text.replace("EVIDENCE", "CERTIFICATE"), "labelled CERTIFICATE"),
            (format!("{text}{text}"), "more than one"),
            (format!("see below\n{text}"), "outside"),
            (format!("{text}trailing\n"), "outside"),
            (text.replace("AAEC", "AA*C"), "malformed"),
            ("not pem".to_string(), "no PEM block"),
        ];
        for (input, expected) in rejected {
            let error = decode(input.as_bytes(), "EVIDENCE").unwrap_err();
            assert!(error.0.contains(expected), "{input:?}: {error}");
        }
    }
}
