# LibAttest Attester

This is a library for building an Attester or Endorser. It contains the basic functionality for taking in
claim measurement values, setting a signing key and then encoding it into a supported format. The general flow looks like this:

```rust
    let mut attester: Attester = Attester::new();
    attester.add_measurement(
        attester::MeasurementType::String("hwmodel".to_string()),
        attester::MeasurementValue::String("AttestTool HSM Simulator 3000".to_string()
        ));

    // attester.set_signing_key(...);

    let bytes = attester.encode(format);
```

The API of the Attester module is designed to be agnostic to the format -- the caller can simply provide a series of generic
Measurements to `attester` and then later ask for it to be encoded into a desired format.
The generic API is built around the assumption that all attestation formats operate as a set of Claims where each Claim is a key-value pair representable by the following struct:

```rust
struct Claim {
    pub t: ClaimType,
    pub v: ClaimValue,
}

pub enum ClaimType {
    String(String),
}

pub enum ClaimValue {
    Bytes(Vec<u8>),
    String(String),
    Bool(bool),
    Int(u64),
    Time(u64), // unix time -- is there a more rust-native way to handle time?
    Null,
}
```

An Attester populated this
way is guaranteed to be able to output in any supported format. This facilitates, for example, easily deciding at
runtime which format to encode into, or constructing the data once and outputting in multiple formats, or populating the Attester with JSON data, or trans-coding one attestation format to another.
In order to do this, the `attester` module needs to make some assumptions about how to encode generic values into a specific format; these behaviours are documented below. The general design principle is to always produce _something_ for a given set of data in the requested output format, even if it is a simplified representation or some data has to be dropped. For some formats, only simple attestation objects can be produced this way and more advanced features of the format can be accessed using format-specific structs.


## Key attestation with PkixAttest

In the generic API, the String ClaimType needs to be mapped to an ASN.1 Object Identifier, which the `attester` module attempts to do in the following order:

1. If the ClaimType can be parsed directly as an Object Identifier, such as "1.2.3.4", then this is encoded directly.
2. If the ClaimType is an EAT type that has a corresponding PkixAttest attribute, then this is mapped to the corresponding Object Indentifier.
3. The claim cannot be mapped to an OID and will be dropped from the encoded object.

More advanced control of the PkixAttest object can be obtained by using the enum and structs named `PkixAttest*`.