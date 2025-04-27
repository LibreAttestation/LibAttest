# Attest Tool Attester

This is a library for building an attester. It contains the basic functionality for taking in Evidence and Endorsement claim values, assembling them into a supported data format and signing it with a provided Attestation Key.

A complete simulator, the `hsm_sim`, is provided which simulates an HSM and produces attestation data in the PkixAttestation format.