
der::{ObjectIdentifier}

/// A lookup table of the OID values of every supported format.
/// ... or would it be better to hold these within each format module? 
pub const Vec<ObjectIdentifier> OID_TABLE = {

}
// TODO: would this be better as an enum?



// TODO: create structs / enums to hold all the data



/// Options to use when creating a CSR
struct CreateOptions {

    /// The subject DN to use when creating the CSR.
    /// Is ignored when creating only a P10 Attr or CRMF Extn.
    subject_dn: Option<String>,  // TODO: figure out the proper DN object.

    /// The subject public key to use in the CSR.
    /// Is ignored when creating only a P10 Attr or CRMF Extn.
    subject_pub_key: Option<&Something>,

    /// The subject private key to use when signing the CSR.
    /// Is ignored when creating only a P10 Attr or CRMF Extn.
    subject_priv_key: Option<&Something>,

    /// The OID to use when tagging the payload in the CSR Attr / Extn.
    /// If not provided, the format::sniffer will be invoked to guess at the attestation data format.
    /// This OID MAY be unknown to the library, in which case the binary attestation data will be placed
    /// in the CSR verbatim.
    oid: Option<&ObjectIdentifier>,
}

/// Options to use when parsing a CSR
struct ParseOptions {
    
    /// When true: check that the subject public key of the CSR matches the subject public key of the attestation data.
    /// Will fail if a subject public key cannot be extracted from the attestation data.
    /// In particular, will fail if the attestation is a platform attestation and does not contain
    /// easily-parsed key attestation data.
    /// This flag has no effect when parsing a raw P10 Attr or CRMF Extn without the surrounding CSR.
    /// TODO: on by default. ... figure out default values in Rust
    check_pub_key: bool,
}





pub fn createP12Attr(attestationData: &[u8],opts: &CreateOptions);

// TODO: if no OID provided, use formats::sniffer to figure it out.

pub fn createP12(attestationData: &[u8], oid, pubkey, privkey, subjectDN, opts: &ParseOptions);

pub fn createCRMFExtn(attestationData: &[u8], oid, opts: &CreateOptions);

pub fn createCRMF(attestationData: &[u8], oid, pubkey, privkey, subjectDN, opts: &ParseOptions);

