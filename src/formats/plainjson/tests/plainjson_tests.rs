//! Integration tests for the `plainjson` format, written against the public API only.

/// The sniffer exists only with the `allow_lenient_parsing` feature.
#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn encoded_plain_json_is_sniffed_as_plain_json() {
    use attest::formats::format_sniffer::decode_with_sniffer;
    use attest::formats::plainjson::PlainJsonBlob;
    use attest::formats::{AttestationData, EvidenceFormat};

    let mut blob = PlainJsonBlob::new();
    blob.add_key_value("hwmodel".into(), serde_json::Value::String("m".into()));
    blob.add_binary_value("nonce".into(), &[1, 2, 3]);

    let Some(AttestationData::PlainJSON(sniffed)) = decode_with_sniffer(EvidenceFormat::encode(&blob).unwrap()) else {
        panic!("encoded plain JSON was not sniffed as plain JSON");
    };
    assert_eq!(sniffed.claims, blob.claims);
}

#[cfg(feature = "allow_lenient_parsing")]
#[test]
fn the_sniffer_recognizes_plain_json() {
    use attest::formats::format_sniffer::decode_with_sniffer;
    use attest::formats::AttestationData;

    let blob = br#"{"claims":{"hwmodel":"m"},"signature":null}"#.to_vec();
    assert!(matches!(decode_with_sniffer(blob), Some(AttestationData::PlainJSON(_))));
}
