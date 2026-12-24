//! Generates the out-of-profile PKIX Evidence samples for the RFC draft: Evidence that a Strict
//! decoder rejects and that a more tolerant one accepts, because of what it carries that the profile
//! does not list. `attesttool` cannot make them, since it only knows the registered element and
//! claim types, and always signs the same signed attributes.
//!
//!   cargo run --example generate_out_of_profile_samples [OUT_DIR]
//!
//! OUT_DIR defaults to `target/rfc_samples`, and must be the directory that
//! `generate_in_profile_samples.sh` filled: the samples are signed by that script's AK, which its
//! CA certified, so that all of the samples share one CA and verify against its `ca.crt`. This
//! program reads `ca.crt`, `ak.crt` and `work/ak.priv` there, and writes the samples as PEM.
//!
//! All of the samples have the claims of `single_key_attestation.json`, and add one thing each:
//!
//!   1  unregistered_element.pem      an Element of an unregistered type, holding an unregistered
//!                                    claim
//!   2  unregistered_claims.pem       an unregistered claim in the Platform Element, and another in
//!                                    the Key Element
//!   3  unregistered_signed_attr.pem  an unregistered signed attribute on the Attester's
//!                                    `SignerInfo`
//!
//! Everything unregistered is under 1.3.6.1.4.1.32473, the IANA documentation arc, numbered .1,
//! .2 and so on within each sample, and each unregistered claim and attribute value is the OCTET
//! STRING `DEADBEEF`.
//!
//! Each sample is checked before it is written: Strict decoding must reject it, the first mode that
//! accepts it must be the one named below, and it must verify against `ca.crt` in that mode.

use std::error::Error;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use attest::crypto::ak::AkSigner;
use attest::crypto::x509::{parse_certificates, Certificate, TrustedKeysAndCerts};
use attest::formats::pkixevidence::asn1;
use attest::formats::pkixevidence::known_claims::{ClaimConfig, KnownClaimTypes};
use attest::formats::pkixevidence::known_elements::{ElementConfig, KnownElementTypes};
use attest::formats::pkixevidence::{oids, ClaimValueType, PkixEvidence, PkixEvidenceBuilder, Unverified};
use attest::formats::ParsingMode;
use attest::{AlgSource, Signer, SigningKey};
use rasn::prelude::{Any, ObjectIdentifier, Oid, OctetString, SetOf};

/// The claims of every sample.
const CLAIMS: &str = include_str!("../single_key_attestation.json");

/// The value of every unregistered claim and attribute, as the base64 that the claims JSON takes.
const DEADBEEF_BASE64: &str = "3q2+7w==";
const DEADBEEF: [u8; 4] = [0xDE, 0xAD, 0xBE, 0xEF];

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// `1.3.6.1.4.1.32473.n`, under the documentation arc.
fn documentation_oid(n: u32) -> ObjectIdentifier {
    Oid::new(&[1, 3, 6, 1, 4, 1, 32473, n]).expect("a valid OID").to_owned()
}

/// What signs the samples: the AK and its certificate, and the CA that its certificate is from.
struct Signing {
    key: SigningKey,
    ak_certificate: Certificate,
    ca: Certificate,
}

impl Signing {
    fn load(dir: &Path) -> Result<Self> {
        let certificate = |name: &str| -> Result<Certificate> {
            let path = dir.join(name);
            let data = std::fs::read(&path).map_err(|e| format!("{}: {e} (run generate_in_profile_samples.sh first)", path.display()))?;
            parse_certificates(&data)?.into_iter().next().ok_or_else(|| format!("{}: no certificate", path.display()).into())
        };
        let ak_certificate = certificate("ak.crt")?;
        let ca = certificate("ca.crt")?;
        let key = SigningKey::import_with(AlgSource::FromCertificate(&ak_certificate), &std::fs::read(dir.join("work/ak.priv"))?)?;
        Ok(Self { key, ak_certificate, ca })
    }
}

/// The claims of every sample, with `edit` applied, signed with registries that know what `edit`
/// added. Returns the DER of the Evidence.
fn signed_evidence(
    signing: &Signing,
    elements: &KnownElementTypes,
    claims: &KnownClaimTypes,
    edit: impl FnOnce(&mut serde_json::Value),
) -> Result<Vec<u8>> {
    let mut json: serde_json::Value = serde_json::from_str(CLAIMS)?;
    edit(&mut json);
    let mut builder = PkixEvidenceBuilder::from_json_with_registries(&json.to_string(), Some(elements), Some(claims))?;
    builder.add_signer(AkSigner::from_certificate(signing.ak_certificate.clone(), Vec::new()).with_key(&signing.key))?;
    Ok(builder.sign()?.to_der()?)
}

/// Sample 1: an Element of a type that is not registered, holding a claim that is not registered.
fn unregistered_element(signing: &Signing) -> Result<Vec<u8>> {
    let mut elements = KnownElementTypes::builtin();
    elements.add(ElementConfig::new("unregistered_element", documentation_oid(1), false))?;
    let mut claims = KnownClaimTypes::builtin();
    claims.add(ClaimConfig::new("unregistered_claim", documentation_oid(2), documentation_oid(1), ClaimValueType::Bytes, false))?;
    signed_evidence(signing, &elements, &claims, |json| {
        json["unregistered_element"] = serde_json::json!({ "unregistered_claim": DEADBEEF_BASE64 });
    })
}

/// Sample 2: a claim that is not registered, in the Platform Element, and another in the Key
/// Element.
fn unregistered_claims(signing: &Signing) -> Result<Vec<u8>> {
    let elements = KnownElementTypes::builtin();
    let mut claims = KnownClaimTypes::builtin();
    let platform = (*oids::ID_EVIDENCE_ELEMENT_PLATFORM).clone();
    let key = (*oids::ID_EVIDENCE_ELEMENT_KEY).clone();
    claims.add(ClaimConfig::new("unregistered_platform_claim", documentation_oid(1), platform, ClaimValueType::Bytes, false))?;
    claims.add(ClaimConfig::new("unregistered_key_claim", documentation_oid(2), key, ClaimValueType::Bytes, false))?;
    signed_evidence(signing, &elements, &claims, |json| {
        json["platform"]["unregistered_platform_claim"] = DEADBEEF_BASE64.into();
        json["key"][0]["unregistered_key_claim"] = DEADBEEF_BASE64.into();
    })
}

/// Sample 3: a signed attribute that the profile does not list, on the Attester's `SignerInfo`.
///
/// LibAttest always signs the same three attributes, so this takes valid Evidence apart: it adds
/// the attribute, signs the signed attributes again with the AK, and puts the `SignerInfo` back.
fn unregistered_signed_attr(signing: &Signing) -> Result<Vec<u8>> {
    let valid = signed_evidence(signing, &KnownElementTypes::builtin(), &KnownClaimTypes::builtin(), |_| {})?;
    let mut content_info: asn1::ContentInfo = rasn::der::decode(&valid)?;
    let mut signed_data: asn1::SignedData = rasn::der::decode(content_info.content.as_bytes())?;
    let mut signer_info = signed_data.signer_infos.to_vec().first().ok_or("no SignerInfo")?.to_owned().clone();

    let mut attributes: Vec<asn1::Attribute> =
        signer_info.signed_attrs.iter().flat_map(|attributes| attributes.to_vec()).cloned().collect();
    attributes.push(asn1::Attribute {
        attr_type: documentation_oid(1),
        attr_values: SetOf::from_vec(vec![Any::new(rasn::der::encode(&OctetString::from(DEADBEEF.to_vec()))?)]),
    });
    let attributes = SetOf::from_vec(attributes);
    // What is signed is the DER of the whole set of signed attributes.
    signer_info.signature = OctetString::from(signing.key.sign(&rasn::der::encode(&attributes)?)?);
    signer_info.signed_attrs = Some(attributes);

    signed_data.signer_infos = SetOf::from_vec(vec![signer_info]);
    content_info.content = Any::new(rasn::der::encode(&signed_data)?);
    Ok(rasn::der::encode(&content_info)?)
}

/// Checks that `der` is rejected by every mode below `accepted_from`, accepted by it and by every
/// mode above, with `unrecognized` items reported, and that it verifies against the CA. Returns it
/// as PEM.
fn check(der: &[u8], signing: &Signing, accepted_from: ParsingMode, unrecognized: usize) -> Result<String> {
    for mode in [ParsingMode::Strict, ParsingMode::StrictIgnoreUnrecognized, ParsingMode::Lenient] {
        let decoded = PkixEvidence::<Unverified>::from_der_with(der, mode, None, None);
        if mode < accepted_from {
            if decoded.is_ok() {
                return Err(format!("{mode:?} decoding should reject the sample").into());
            }
            continue;
        }
        let evidence = decoded.map_err(|e| format!("{mode:?} decoding should accept the sample: {e}"))?;
        if evidence.unrecognized().len() != unrecognized {
            return Err(format!("{mode:?}: expected {unrecognized} unrecognized items, found {:?}", evidence.unrecognized()).into());
        }
        if mode == accepted_from {
            let trust_anchors = [signing.ca.clone()];
            let trust = TrustedKeysAndCerts { ak_keys: &[], ak_certificates: &[], trust_anchors: &trust_anchors };
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let verified = evidence.verify(&trust, None, None, now).map_err(|failed| format!("does not verify: {:?}", failed.report))?;
            return Ok(verified.to_pem()?);
        }
    }
    Err("no mode accepts the sample".into())
}

fn main() -> Result<()> {
    let out = match std::env::args().nth(1) {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/rfc_samples"),
    };
    let signing = Signing::load(&out)?;

    let samples: [(&str, Vec<u8>, ParsingMode, usize); 3] = [
        // The element; the claims of an unrecognized element are not listed separately.
        ("unregistered_element.pem", unregistered_element(&signing)?, ParsingMode::StrictIgnoreUnrecognized, 1),
        ("unregistered_claims.pem", unregistered_claims(&signing)?, ParsingMode::StrictIgnoreUnrecognized, 2),
        // Only Lenient accepts an attribute that is not listed.
        ("unregistered_signed_attr.pem", unregistered_signed_attr(&signing)?, ParsingMode::Lenient, 1),
    ];
    for (name, der, accepted_from, unrecognized) in samples {
        let pem = check(&der, &signing, accepted_from, unrecognized)?;
        let path = out.join(name);
        println!("Writing {}", path.display());
        std::fs::write(&path, pem)?;
    }
    Ok(())
}
