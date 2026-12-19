//! Builds and signs, in code, the Evidence that the CLI makes from
//! `cli/sample_claims/pkixattest/single_key_attestation.json`.
//!
//! ```sh
//! cargo run --example pkixattest_sample > evidence.pem
//! attesttool verify --format pkix-attest --ak-key ak.spki -i evidence.pem --display
//! ```
//!
//! The claims are the same. The timestamp is the time of the run, and the AK is a new one each time, so the
//! signature and the signer's key ID differ. The AK's public key is written to `ak.spki`, for verification.

use std::error::Error;
use std::time::{SystemTime, UNIX_EPOCH};

use attest::attester::ClaimValue;
use attest::crypto::ak::AkSigner;
use attest::formats::pkixattest::PkixEvidenceBuilder;
use attest::{Signer, SigningAlg, SigningKey};

/// The `key_spki` claim: the DER `SubjectPublicKeyInfo` of the key being attested, in Base64. This is not the AK.
const ATTESTED_KEY_SPKI: &str = "\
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
    let text = |value: &str| ClaimValue::String(value.to_string());
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();

    // 1. The claims. Each goes into the element of its type ("platform", "key" or "transaction"), which is created
    //    when its first claim is added. This suits one attested key; for several, build each "key" element and add
    //    it with `add_element`.
    let claims = [
        ("hwmodel", text("Simple Attester")),
        ("key_identifier", text("17")),
        ("key_spki", text(ATTESTED_KEY_SPKI)),
        ("nonce", text("I27QLvhykyWuV8iO5W/vHfiip3xjHcs20jwX8VjE/7Y=")), // Base64
        ("vendor", text("attesttool samples")),
        // Not in the JSON file: the CLI adds the time of signing.
        ("timestamp", ClaimValue::Time(now)),
    ];
    let mut builder = PkixEvidenceBuilder::new();
    for (name, value) in claims {
        builder.add_claim_by_name(name.to_string(), Some(value))?;
    }

    // 2. The Attestation Key (AK). A real Attester would load its own, typically with its certificate
    //    (`AkSigner::from_certificate`). Here it is a new, uncertified key.
    let ak = SigningKey::generate(SigningAlg::MlDsa44)?;
    let ak_spki = ak.subject_public_key_info_der()?;
    builder.add_signer(AkSigner::from_spki(ak_spki.clone()).with_key(&ak))?;

    // 3. Sign and encode.
    let evidence = builder.sign()?;
    print!("{}", evidence.to_pem()?);
    std::fs::write("ak.spki", ak_spki)?;
    Ok(())
}
