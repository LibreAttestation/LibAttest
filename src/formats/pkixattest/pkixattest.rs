// TODO: remove this as the code matures
// An attribute to hide warnings for unused code.
#![allow(dead_code)]
#![allow(unused_imports)]

extern crate alloc;

use core::borrow::Borrow;
use rasn::prelude::*;
use rasn_pkix::{AlgorithmIdentifier, Certificate, SubjectPublicKeyInfo};
use std::sync::LazyLock;

/// Maximum size of ASN.1 SEQUENCEs
/// This is a compiled constant to facilitate fixed-size
/// memory allocation.
/// Intentionally not runtime-configurable and requires re-compile to change.
const ASN1MAX: usize = 32;

#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
#[rasn(choice)]
pub enum AttributeValue {
    #[rasn(tag(context, 0))]
    bytes(OctetString),
    #[rasn(tag(context, 1))]
    utf8String(Utf8String),
    #[rasn(tag(context, 2))]
    bool(bool),
    #[rasn(tag(context, 3))]
    time(GeneralizedTime),
    #[rasn(tag(context, 4))]
    int(Integer),
    #[rasn(tag(context, 5))]
    oid(ObjectIdentifier),
    #[rasn(tag(context, 6))]
    null(()),
}
impl From<OctetString> for AttributeValue {
    fn from(value: OctetString) -> Self {
        Self::bytes(value)
    }
}
impl From<Utf8String> for AttributeValue {
    fn from(value: Utf8String) -> Self {
        Self::utf8String(value)
    }
}
impl From<bool> for AttributeValue {
    fn from(value: bool) -> Self {
        Self::bool(value)
    }
}
impl From<GeneralizedTime> for AttributeValue {
    fn from(value: GeneralizedTime) -> Self {
        Self::time(value)
    }
}
impl From<Integer> for AttributeValue {
    fn from(value: Integer) -> Self {
        Self::int(value)
    }
}
impl From<ObjectIdentifier> for AttributeValue {
    fn from(value: ObjectIdentifier) -> Self {
        Self::oid(value)
    }
}
impl From<()> for AttributeValue {
    fn from(value: ()) -> Self {
        Self::null(value)
    }
}
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct PkixEvidence {
    pub tbs: TbsPkixEvidence,
    pub signatures: SequenceOf<SignatureBlock>,
    #[rasn(tag(context, 0), identifier = "intermediateCertificates")]
    pub intermediate_certificates: Option<SequenceOf<Certificate>>,
}
impl PkixEvidence {
    pub fn new(
        tbs: TbsPkixEvidence,
        signatures: SequenceOf<SignatureBlock>,
        intermediate_certificates: Option<SequenceOf<Certificate>>,
    ) -> Self {
        Self {
            tbs,
            signatures,
            intermediate_certificates,
        }
    }
}
#[doc = " Anonymous SEQUENCE OF member "]
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
#[rasn(delegate, identifier = "OBJECT_IDENTIFIER")]
pub struct AnonymousPkixEvidenceKeyCapabilities(pub ObjectIdentifier);
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
#[rasn(delegate)]
pub struct PkixEvidenceKeyCapabilities(pub SequenceOf<AnonymousPkixEvidenceKeyCapabilities>);
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct ReportedAttribute {
    #[rasn(identifier = "attributeType")]
    pub attribute_type: ObjectIdentifier,
    pub value: Option<AttributeValue>,
}
impl ReportedAttribute {
    pub fn new(attribute_type: ObjectIdentifier, value: Option<AttributeValue>) -> Self {
        Self {
            attribute_type,
            value,
        }
    }
}
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct ReportedEntity {
    #[rasn(identifier = "entityType")]
    pub entity_type: ObjectIdentifier,
    #[rasn(size("1.."), identifier = "reportedAttributes")]
    pub reported_attributes: SequenceOf<ReportedAttribute>,
}
impl ReportedEntity {
    pub fn new(
        entity_type: ObjectIdentifier,
        reported_attributes: SequenceOf<ReportedAttribute>,
    ) -> Self {
        Self {
            entity_type,
            reported_attributes,
        }
    }
}
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct SignatureBlock {
    pub sid: SignerIdentifier,
    #[rasn(identifier = "signatureAlgorithm")]
    pub signature_algorithm: AlgorithmIdentifier,
    #[rasn(identifier = "signatureValue")]
    pub signature_value: OctetString,
}
impl SignatureBlock {
    pub fn new(
        sid: SignerIdentifier,
        signature_algorithm: AlgorithmIdentifier,
        signature_value: OctetString,
    ) -> Self {
        Self {
            sid,
            signature_algorithm,
            signature_value,
        }
    }
}
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct SignerIdentifier {
    #[rasn(tag(explicit(context, 0)), identifier = "keyId")]
    pub key_id: Option<OctetString>,
    #[rasn(tag(explicit(context, 1)), identifier = "subjectKeyIdentifier")]
    pub subject_key_identifier: Option<SubjectPublicKeyInfo>,
    #[rasn(tag(explicit(context, 2)))]
    pub certificate: Option<Certificate>,
}
impl SignerIdentifier {
    pub fn new(
        key_id: Option<OctetString>,
        subject_key_identifier: Option<SubjectPublicKeyInfo>,
        certificate: Option<Certificate>,
    ) -> Self {
        Self {
            key_id,
            subject_key_identifier,
            certificate,
        }
    }
}
#[derive(AsnType, Debug, Clone, Decode, Encode, PartialEq, Eq, Hash)]
pub struct TbsPkixEvidence {
    pub version: Integer,
    #[rasn(identifier = "reportedEntities")]
    pub reported_entities: SequenceOf<ReportedEntity>,
}
impl TbsPkixEvidence {
    pub fn new(version: Integer, reported_entities: SequenceOf<ReportedEntity>) -> Self {
        Self {
            version,
            reported_entities,
        }
    }
}
pub static ID_PKIX_EVIDENCE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| Oid::const_new(&[1u32, 2u32, 3u32, 999u32]).to_owned());
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_KEY: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_TYPE, &[2u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_EXPIRY: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_KEY, &[6u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_EXTRACTABLE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_KEY, &[2u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_IDENTIFIER: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_KEY, &[0u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_LOCAL: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_KEY, &[5u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_NEVER_EXTRACTABLE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_KEY, &[4u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_PURPOSE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_KEY, &[7u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_SENSITIVE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_KEY, &[3u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_KEY_SPKI: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_KEY, &[1u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_TYPE, &[1u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_BOOTCOUNT: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[9u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_DEBUGSTAT: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[7u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSBOOT: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[11u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSLEVEL: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[13u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSMODULE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[14u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_FIPSVER: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[12u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWMODEL: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[2u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWSERIAL: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[4u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_HWVERSION: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[3u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_OEMID: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[1u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_SWNAME: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[5u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_SWVERSION: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[6u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_UPTIME: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[8u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_USERMODS: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[10u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM_VENDOR: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_PLATFORM, &[0u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_TYPE, &[0u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_AK_SPKI: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION, &[2u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_NONCE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION, &[0u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION_TIMESTAMP: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_ATTRIBUTE_TRANSACTION, &[1u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_ATTRIBUTE_TYPE: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE, &[1u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_ENTITY_KEY: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE_ENTITY_TYPE, &[2u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_ENTITY_PLATFORM: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE_ENTITY_TYPE, &[1u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_ENTITY_TRANSACTION: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE_ENTITY_TYPE, &[0u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_ENTITY_TYPE: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE, &[0u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE, &[2u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY_DECRYPT: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_KEY_CAPABILITY, &[1u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY_DERIVE: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_KEY_CAPABILITY, &[8u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY_ENCRYPT: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_KEY_CAPABILITY, &[0u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY_SIGN: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE_KEY_CAPABILITY, &[4u32]].concat())
        .unwrap()
        .to_owned()
});
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY_SIGN_RECOVER: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_KEY_CAPABILITY, &[5u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY_UNWRAP: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_KEY_CAPABILITY, &[3u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY_VERIFY: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_KEY_CAPABILITY, &[6u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY_VERIFY_RECOVER: LazyLock<ObjectIdentifier> =
    LazyLock::new(|| {
        Oid::new(&[&***ID_PKIX_EVIDENCE_KEY_CAPABILITY, &[7u32]].concat())
            .unwrap()
            .to_owned()
    });
pub static ID_PKIX_EVIDENCE_KEY_CAPABILITY_WRAP: LazyLock<ObjectIdentifier> = LazyLock::new(|| {
    Oid::new(&[&***ID_PKIX_EVIDENCE_KEY_CAPABILITY, &[2u32]].concat())
        .unwrap()
        .to_owned()
});
