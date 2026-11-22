# LibAttest Attester

This is a library for building an Attester or Endorser: it takes in claims and encodes them into a supported format.

The generic API is built around the assumption that all attestation formats operate as a set of Claims where each Claim is a key-value pair: a `ClaimType` (the name of the claim) and a `ClaimValue` (a string, bytes, boolean, integer, time, array or null). They are defined in `attest::formats` and re-exported by the `attester` module.
