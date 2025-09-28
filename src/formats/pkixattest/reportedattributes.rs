
/// PKIX Key Attestation :: ReportedAttribute
///
/// ReportedAttribute ::= SEQUENCE {
///   attributeType      OBJECT IDENTIFIER,
///   value              OPTIONAL AttributeValue
/// }
struct ReportedAttribute {
  attributeType: oid,

  #[asn1(optional = "true")]
  value: Option(AttributeValue),
}

// Define all the OIDs that we know about.
// Should probably also have a way to specify additional ones via a config file.

/// PKIX Key Attestation :: AttributeValue
///
/// AttributeValue :== CHOICE {
///  bytes       [0] IMPLICIT OCTET STRING
///  utf8String  [1] IMPLICIT UTF8String,
///  bool        [2] IMPLICIT BOOLEAN,
///  time        [3] IMPLICIT GeneralizedTime,
///  int         [4] IMPLICIT INTEGER,
///  oid         [5] IMPLICIT OBJECT IDENTIFIER
/// }
///
/// Note: because I'm lazy, I'm going to support 'int' is a u128 and not the
/// unbounded DER INTEGER type. Can fix this in the future if and when someone
/// decides to carry an integer larger than 2^128.
#[derive(Choice, Copy, Clone, Debug, Eq, PartialEq, ValueOrd)]
pub enum AttributeValue {
  #[asn1(context_specific = "0", tag_mode = "IMPLICIT")]
  pub(crate) bytes: OctetString,

  #[asn1(context_specific = "1", tag_mode = "IMPLICIT")]
  pub(create) utf8String: UTF8String,

  #[asn1(context_specific = "2", tag_mode = "IMPLICIT")]
  pub(crate) boolean: bool,

  #[asn1(context_specific = "3", tag_mode = "IMPLICIT")]
  pub(crate) time: GeneralizedTime,

  #[asn1(context_specific = "4", tag_mode = "IMPLICIT")]
  pub(crate) integer: u128,

  #[asn1(context_specific = "5", tag_mode = "IMPLICIT")]
  pub(crate) objectId: oid
} 
