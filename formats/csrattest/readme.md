# LibAttest CSR Attestation Format

Supports creating and parsing CSRs (both PKCS#10 and CRMF) CSRs contain attestation data as per [draft-ietf-lamps-csr-attestation].

Can create a simple CSR with a public key and a subjectDN, or can create and return only the attribute / extension for insertion into a more complex CSR.