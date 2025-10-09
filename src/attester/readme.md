# LibAttest Attester

This is a library for building an attester. It contains the basic functionality for taking in Evidence and Endorsement
claim values, assembling them into a supported data format and signing it with a provided Attestation Key.

The API of the Attester module is designed to be agnostic to the format -- the caller can simply provide a series of
Measurements to the Attester and then later ask for it to be encoded into the desired format. An Attester populated this
way is guaranteed to be able to output in any supported format. This facilitates, for example, easily deciding at
runtime which format to encode into, or constructing the data once and outputting in multiple formats. This generic API
will not, however, allow access to more advanced features of a given format, such as a PkixAttestation containing
multiple Key Entities. For this, format-specific structs exist within the Attester module, which will then throw errors
if the Attester is asked to encode into a format that is not compatible with the format-specific structs used.

A complete simulator, the `hsm_sim`, is provided which simulates an HSM and produces attestation data in the
PkixAttestation format.