//! # Plain JSON
//!
//! A format proprietary to this library, mainly useful for debugging and testing:
//! [`PlainJsonBlob`].

use crate::codecs;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::formats;
use crate::formats::FormatMetadata;

const PLAIN_JSON_METADATA: FormatMetadata = FormatMetadata {
    name: "PlainJson",
    description: "A simple unsigned data format, mainly for debugging.",
    pem_label: None,
};

#[derive(Deserialize, Serialize)]
pub struct PlainJsonBlob {
    // Using IndexMap rather than HashMap so that the insertion order is preserved.
    // Otherwise (using HashMap), the output order of the claims is totally random (based on the hash value of the entry).
    /// An array of json (key: String, value: serde_json::Value) pairs.
    pub claims: IndexMap<String, serde_json::Value>,
    // TODO: To support PkixAttest Entities, probably need to make an enum which contains serde_json and an IndexMap, or something.
    // TODO: serde_json::Value supports the Array type, which is probably the thing I want.
    /// A detatched base64-encoded signature over the raw JSON-encoded contents of the claims.
    pub signature: Option<String>,

    /// An array of base64-encoded certificates needed to verify the signature.
    /// By convention, the first certificate is the signer's certificate, followed by a chain up to a trusted root.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certs: Option<Vec<String>>,
}

impl PlainJsonBlob {
    pub fn new() -> PlainJsonBlob {
        PlainJsonBlob {
            claims: IndexMap::new(),
            signature: None,
            certs: None,
        }
    }

    pub fn add_key_value(&mut self, key: String, value: serde_json::Value) {
        self.claims.insert(key, value);

        // TODO: once this supports .sign(), probably want to clear the signature any time you're making changes to the claims.
    }

    /// JSON does not natively handle binary values.
    /// This helper function will base64 encode the binary value and add it to the claims as a String.
    pub fn add_binary_value(&mut self, key: String, value: &[u8]) {
        // self.claims.insert(key, serde_json::Value::String(BASE64_STANDARD::encode(value)));
        self.claims
            .insert(key, serde_json::Value::String(codecs::base64::encode(value)));

        // TODO: once this supports .sign(), probably want to clear the signature any time you're making changes to the claims.
    }

    /// JSON does not natively handle binary values.
    /// This helper function will base64 encode the binary value and add it to the claims as a String.
    // pub fn decode_binary_value(value: serde_json::Value) -> Result<Vec<u8>, base64::DecodeError> {
    //     // TODO: finish this
    //      match value {
    //         serde_json::Value::String(s) => Ok(BASE64_STANDARD::decode(s)),
    //         _ => Err(base64::DecodeError::,
    //     }
    // }

    /// Private function that
    // fn sign(&mut self, privkey, certchain) {
    //     // TODO
    //     // TODO: do a serde_json encode of the claims, and sign that,
    //     // TODO: placing the signature and certchain into the structure
    // }

    /// Encodes the PlainJson object, including performing a cryptographic signature.
    fn encode(&self) -> Result<Vec<u8>, serde_json::error::Error> {
        // TODO:
        // TODO: this will require &mut self
        // self.sign(privkey, certchain);

        match serde_json::to_string(&self) {
            Ok(result) => Ok(result.into_bytes()),
            Err(err) => Err(err),
        }
    }
}

impl formats::EvidenceFormat for PlainJsonBlob {
    /// Parses the same JSON shape that `to_json` and `encode` produce:
    /// `{"claims": {...}, "signature": ..., "certs": [...]}`.
    fn from_json(json_blob: &str) -> Result<Self, formats::FormatError> {
        serde_json::from_str(json_blob).map_err(|e| formats::FormatError::InvalidEncoding(e.to_string()))
    }

    fn to_json(&self) -> Result<String, formats::FormatError> {
        serde_json::to_string(self).map_err(|e| formats::FormatError::InvalidEncoding(e.to_string()))
    }

    /// The JSON that `to_json` produces, as UTF-8 bytes.
    fn encode(&self) -> Result<Vec<u8>, formats::FormatError> {
        PlainJsonBlob::encode(self).map_err(|e| formats::FormatError::InvalidEncoding(e.to_string()))
    }

    fn decode(data: &[u8]) -> Result<Self, formats::FormatError> {
        serde_json::from_slice(data).map_err(|e| formats::FormatError::InvalidEncoding(e.to_string()))
    }

    /// Plain JSON has no unrecognized items to skip, so this is `decode` in every mode.
    #[cfg(feature = "allow_lenient_parsing")]
    fn decode_with(data: &[u8], _strictness: formats::Strictness) -> Result<Self, formats::FormatError> {
        <Self as formats::EvidenceFormat>::decode(data)
    }

    /// Plain JSON places no requirements on the signing certificate.
    fn x509_ak_extensions() -> crate::crypto::ExtensionRequests {
        crate::crypto::ExtensionRequests::default()
    }

    fn format_metadata() -> FormatMetadata<'static> {
        PLAIN_JSON_METADATA
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::EvidenceFormat;

    #[test]
    fn evidence_format_encode_decode_round_trips() {
        let mut blob = PlainJsonBlob::new();
        blob.add_key_value("hwmodel".into(), serde_json::Value::String("m".into()));
        blob.add_binary_value("nonce".into(), &[1, 2, 3]);

        let bytes = EvidenceFormat::encode(&blob).unwrap();
        assert_eq!(bytes, blob.encode().unwrap());
        let back = <PlainJsonBlob as EvidenceFormat>::decode(&bytes).unwrap();
        assert_eq!(back.claims, blob.claims);
        assert!(<PlainJsonBlob as EvidenceFormat>::decode(b"not json").is_err());
    }
}
