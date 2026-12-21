//! Generic behaviour tests for anything that implements [`EvidenceFormat`].
//!
//! A format's integration tests supply a sample and call [`EvidenceFormatTestFramework`], which checks the
//! behaviour that every [`EvidenceFormat`] must share.

use attest::formats::{EvidenceData, EvidenceFormat, SupportedFormat, decode_as};
#[cfg(feature = "allow_lenient_parsing")]
use attest::formats::{ParsingMode, decode_as_with};

/// How a format is reached through [`decode_as`]: its [`SupportedFormat`], and how to take a decoded `F` out of the
/// [`EvidenceData`] that holds it, or `None` if it holds another format.
pub type ViaDecodeAs<F> = (SupportedFormat, fn(EvidenceData<'static>) -> Option<F>);

/// Instance of the test framework.
pub struct EvidenceFormatTestFramework {
    /// Input that no format decodes, which `decode` must reject without panicking.
    pub garbage_inputs: Vec<Vec<u8>>,
}

impl Default for EvidenceFormatTestFramework {
    fn default() -> Self {
        Self::new()
    }
}

impl EvidenceFormatTestFramework {
    /// The suite with its default settings.
    pub fn new() -> Self {
        Self {
            garbage_inputs: vec![
                Vec::new(),
                vec![0x00],
                vec![0xFF; 16],
                b"not evidence".to_vec(),
                // A SEQUENCE that claims more content than it has.
                vec![0x30, 0x82, 0xFF, 0xFF, 0x01],
            ],
        }
    }

    /// Runs every check below.
    ///
    /// - `json`: a sample in the format's JSON input form, or `None` if the format can't be built from JSON.
    /// - `sample`: an instance of the format that can be encoded.
    /// - `format`: how `F` is reached through `decode_as`, or `None` for a type that is not a format of its own,
    ///   such as an unsigned payload that only exists inside another format. The `decode_as` checks are skipped
    ///   for it.
    pub fn test_evidence_format<F: EvidenceFormat>(
        &self,
        json: Option<&str>,
        sample: &F,
        format: Option<ViaDecodeAs<F>>,
    ) {
        match json {
            Some(json) => self.test_json_round_trip::<F>(json),
            None => self.test_from_json_rejected::<F>(),
        }
        self.test_to_json_is_json(sample);
        self.test_encode_decode_round_trip(sample);
        self.test_decode_is_strict(sample, format);
        self.test_decode_rejects_garbage::<F>(format);
        self.test_format_metadata::<F>();
    }

    /// `from_json` then `to_json` gives JSON that `from_json` accepts again and that `to_json` reproduces exactly.
    pub fn test_json_round_trip<F: EvidenceFormat>(&self, json: &str) {
        let first = F::from_json(json).unwrap_or_else(|e| panic!("from_json rejected the sample: {e:?}"));
        let first_json = first.to_json().expect("to_json failed");
        let second = F::from_json(&first_json)
            .unwrap_or_else(|e| panic!("from_json rejected the output of to_json: {e:?}\n{first_json}"));
        let second_json = second.to_json().expect("to_json failed on the second pass");
        assert_eq!(first_json, second_json, "to_json / from_json must round trip");
    }

    /// For a format that can't be built from JSON: `from_json` is an error, not a panic.
    pub fn test_from_json_rejected<F: EvidenceFormat>(&self) {
        assert!(F::from_json("{}").is_err(), "this format has no JSON input form, so from_json must fail");
    }

    /// `to_json` gives a JSON object.
    pub fn test_to_json_is_json<F: EvidenceFormat>(&self, sample: &F) {
        let json = sample.to_json().expect("to_json failed");
        let value: serde_json::Value = serde_json::from_str(&json).expect("to_json must give valid JSON");
        assert!(value.is_object(), "to_json must give a JSON object, got: {json}");
    }

    /// `encode` then `decode` then `encode` gives the same bytes, and the same JSON.
    pub fn test_encode_decode_round_trip<F: EvidenceFormat>(&self, sample: &F) {
        let encoded = sample.encode().expect("encode failed");
        assert!(!encoded.is_empty(), "encode must not produce empty output");

        let decoded = F::decode(&encoded).unwrap_or_else(|e| panic!("decode rejected the output of encode: {e:?}"));
        assert_eq!(decoded.encode().expect("re-encode failed"), encoded, "encode / decode must round trip");
        assert_eq!(
            decoded.to_json().expect("to_json failed on decoded data"),
            sample.to_json().expect("to_json failed"),
            "decoded data must have the same JSON as what was encoded"
        );
    }

    /// `decode` is the same as decoding strictly through the format-selecting functions: `decode_as`, and
    /// (with the `allow_lenient_parsing` feature) `decode_as_with` and `F::decode_with` given
    /// `ParsingMode::Strict`.
    pub fn test_decode_is_strict<F: EvidenceFormat>(&self, sample: &F, format: Option<ViaDecodeAs<F>>) {
        let encoded = sample.encode().expect("encode failed");
        let direct = F::decode(&encoded).expect("decode failed").to_json().expect("to_json failed");

        if let Some((format, unwrap)) = &format {
            let data = decode_as(&encoded, *format).expect("decode_as failed");
            let via_decode_as = unwrap(data).expect("decode_as gave another format").to_json().expect("to_json failed");
            assert_eq!(direct, via_decode_as, "decode and decode_as must agree");
        }

        #[cfg(feature = "allow_lenient_parsing")]
        {
            if let Some((format, unwrap)) = &format {
                let data = decode_as_with(&encoded, *format, ParsingMode::Strict).expect("decode_as_with(Strict) failed");
                let via_decode_as_with =
                    unwrap(data).expect("decode_as_with gave another format").to_json().expect("to_json failed");
                assert_eq!(direct, via_decode_as_with, "decode and decode_as_with(Strict) must agree");
            }

            let via_decode_with = F::decode_with(&encoded, ParsingMode::Strict)
                .expect("decode_with(Strict) failed")
                .to_json()
                .expect("to_json failed");
            assert_eq!(direct, via_decode_with, "decode and decode_with(Strict) must agree");
        }
    }

    /// Bad input is an error from every decoder, never a panic, and the decoders agree.
    pub fn test_decode_rejects_garbage<F: EvidenceFormat>(&self, format: Option<ViaDecodeAs<F>>) {
        for input in &self.garbage_inputs {
            assert!(F::decode(input).is_err(), "decode must reject {input:02x?}");
            if let Some((format, _)) = &format {
                let format = *format;
                assert!(decode_as(input, format).is_err(), "decode_as must reject {input:02x?}");
                #[cfg(feature = "allow_lenient_parsing")]
                assert!(
                    decode_as_with(input, format, ParsingMode::Strict).is_err(),
                    "decode_as_with(Strict) must reject {input:02x?}"
                );
            }
            #[cfg(feature = "allow_lenient_parsing")]
            {
                assert!(
                    F::decode_with(input, ParsingMode::Strict).is_err(),
                    "decode_with(Strict) must reject {input:02x?}"
                );
            }
        }
    }

    /// `format_metadata` has a name and a description, and a PEM label if it has one is not empty.
    pub fn test_format_metadata<F: EvidenceFormat>(&self) {
        let metadata = F::format_metadata();
        assert!(!metadata.name.trim().is_empty(), "the format must have a name");
        assert!(!metadata.description.trim().is_empty(), "the format must have a description");
        if let Some(label) = metadata.pem_label {
            assert!(!label.trim().is_empty(), "a PEM label, if there is one, must not be empty");
        }

        let json: serde_json::Value = serde_json::from_str(&metadata.to_json()).expect("metadata JSON must parse");
        assert_eq!(json["name"], metadata.name);
        assert_eq!(json["description"], metadata.description);
        assert!(!json["name"].is_null() && !json["description"].is_null(), "metadata JSON must not hold nulls");
    }
}
