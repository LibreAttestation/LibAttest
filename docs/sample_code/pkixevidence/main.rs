//! Sample code for building and signing a PkixEvidence.
//!
//! ```sh
//! cargo run --example pkixevidence_sample > evidence.pem
//! attesttool verify --format pkix-evidence --ak-key ak_spki.der -i evidence.pem --display
//! ```

use std::error::Error;

use attest::attester::ClaimValue;
use attest::crypto::ak::AkSigner;
use attest::formats::pkixevidence::PkixEvidenceBuilder;
use attest::{Signer, SigningAlg, SigningKey};

/// Since PkixEvidence is a key attestation format intended for HSMs to give evidence about the
/// cryptographic keys that they hold, we need a key to attest.
/// This is not the AK.
const SUBJECT_KEY_SPKI: &str = "\
    MIIFMjALBglghkgBZQMEAxEDggUhAFTL6iOp/sufribIoPNek417aNKZ3jJ28c+7uotQTbD/nnbpdewJ9WOnjXFP10J77AXr3CcH\
    5t8tAeXTCk6TMq6YcFHMxjjjBsY8fW4kb7olRH1nUE/q6U3ziJUMzUlt4fG2EUCi3vsVHxPxyBZrcJJZmwvdJcNytVwvfS7XhF/2\
    p+rql7JOklLKnTmCilxvhOBXEwQe5UaaawlhRXKQefPYS9OnzZtJeEoVoYEiuGARNAPeJ9PTsaKxMo81zXKgT6Jor7+kzJsjokin\
    I/Sy7hTxF2WAg2VDQpf41OEFCbQpIJg0F7akDm2CiPHUL15BiadkdQq4zdnBlTuwQF5q4tGAU6oysZT7fA7IjyBL9OJA8oD5EzU/\
    f78QzB5lzkmu5mdP1qJ5Zfj15RkFF/kxX6/hkghrY35iT9E+GU1FjxUSAE/UV3jNFiMA7kQj0uMvu3jJLGjqpsGdKqTr4+Ap+XkF\
    w3aZtuvBIfXoCmp6bhGU3EQNrVaZ3ZwgY4HQYqXaXjoKxfTckhTzEteu7KUnkQvur5atV9EBaNneDWHN9ZRRN33hfDZHLiS4KCb8\
    dwqAa2eZye4GanWe5Lv19A+eTChNe60owOTaYpor4SjVteGwxUn5MS+mhqvkgFibgyw//p3tNFmuEWYIvSPBMqVS5VV4uqM2FCOb\
    b7SU1iMVS2kxYS5sn590wj7KO3KMup9n9eg6HtI94CcnHv/AP7fDO3u4gkug1dItXzG13IKrSy5Ksz8dW34IbcP+tEjG5LDUSKTh\
    SwKjs4jYDpqb7FCgASWcb90nWLdwY6cpLI8Ut2a+aILOQ3vnNQMWJk5LCB6RBwIjMciTlos87Hu/GEp8tNsumjZV2XUdGpRwv0Ge\
    XmQm6Z/VfvNPv2tGb2H670LouYs43vwUTBw2RusAXsQzKO5BgzqVG6zEQ2cvIv7JXBjPNaOgdVkpg9x5Dee4MNCpHoDBCKpNlyB6\
    YEKDo3maVR5NCo2eOfEY4pxsru0epip8NgFuqMcYo7zvWM+PYr6s7l3ibv1RjMxcOZGyA0Q7+3z9UmvrmTg1Jt+40hT4XWk9v9oF\
    z7kxU3WIHcKf+7cp7dYsfCrvgZEpJjEEzabWvFxsS3I4Ca+e3vEWcQUagtqXdq+cxivkYopVJZV+q4FUBKIAMwMKYUZlwazfYg2o\
    P3WMXb4M1jIFsi7lFY2+YfZJT0GvwwGkXRFvB7Gakc058iJiSzLaWu34F3SbOaNaEibOjhJNHsUSOauqqNO0wB7WlOPg/HxkukhM\
    KmXZrOk3Mn2GTOQ+jWK/CiLRHNsEkwwlC0qWO0/fvXkcokMWc5EKB9nD49hqSQLQGxz4mtuBCzCwV3fC63rz5IXGsoEHzR/jvexY\
    X6EDMWkH9Y+9zMi7vOlD5p3N+jzAzAddEUGQBPLzqZrM6sPdJWZQsZq5mM+/K4e6DWDyr2+A9RG8d1GX86F2YInHBygG8SVAynjq\
    0I7J4pU/+1ZJb7IoVC5uzsKKAXWfnr/vn3otk3OHboY8+NejtBMjb7MrBSrBbB9Tl8ZiwACQgbx2njMzWcNjsOtoLJ6+qyJQNFZZ\
    58LkLWZ7TBmWFDVWDBEk5YFi9cov1HjJ/7nUBAaLwhA6nwJlGJr6nfo2N7Z/k+w70MwWnbeOobQ2WLG0W5WcTwpZrnVPp87R2D+W\
    t8T+Ljw5ht8u+GBC69KIOI8M6NYgRKu7bv4cswDyVSFB+Ghmtw1uKZzQFHQmqj8Q6DuvzeUg+XR6ry4=\
    ";

fn main() -> Result<(), Box<dyn Error>> {
    // Add claims to the builder
    let mut builder = PkixEvidenceBuilder::new();

    // Add some Platform claims

    // Claims whose values are UTF8String or other string-like type such as OCTET STRING
    // can be given a string directly.
    builder.add_claim_by_name("hwmodel", "Simple Attester")?;
    builder.add_claim_by_name("vendor", "LibAttest sample code")?;
    // Claims that are not strings take the matching kind of `ClaimValue`.
    builder.add_claim_by_name("bootcount", ClaimValue::Int(12))?;

    // Add claims about the subject key.
    // For this simplified demo we will provide evidence about only one subject key;
    // to describe more than one subject key you would need to construct a key [`Element`]s and then
    // add them with [`PkixEvidenceBuilder::add_element`].
    builder.add_claim_by_name("key_spki", SUBJECT_KEY_SPKI)?;
    builder.add_claim_by_name("key_identifier", "17")?;
    builder.add_claim_by_name("key_extractable", ClaimValue::Bool(false))?;

    // Set the Attestation Key (AK). A real Attester would load its own, typically with its certificate
    //    (`AkSigner::from_certificate`).
    // For this demo, we'll create a new uncertified key and register it to the builder as a signer.
    let ak = SigningKey::generate(SigningAlg::MlDsa44)?;
    let ak_spki = ak.subject_public_key_info_der()?;
    builder.add_signer(AkSigner::from_spki(ak_spki.clone()).with_key(&ak))?;

    // `sign()` will automatically add a timestamp claim with the current time, unless a timestamp
    // claim has been added manually, or `builder.auto_add_timestamp` is set to false.

    // Sign and encode.
    let evidence = builder.sign()?;
    print!("{}", evidence.to_pem()?);
    // The AK public key, for verifying the evidence with `attesttool verify --ak-key`.
    std::fs::write("ak_spki.der", ak_spki)?;
    Ok(())
}
