# Attest Tool Presenter


Supported sub-modules:

* **pkix**: Interfaces for constructing a PkixAttest Request object, sending it to a PkixAttest Attester, and presenting the resulting PkixAttest object. An implementation of [draft-ietf-rats-pkix-key-attestation].
* **csr**: Can be used in conjunction with other sub-commands. Attestation payload is bundled into a CSR according to [draft-ietf-lamps-csr-attestation].
* **device**: Attempts to query the hardware on which the tool is running to collect and report attestation data in the device's native format. Some of these formats may be proprietary, so support will vary by device.



## CSR Attest

This sub-module constructs an attested CSR according to [draft-ietf-lamps-csr-attestation]. The exact payload and OIDs to use are controlled by the other options provided.

```
$ attesttool pres csr -csrKey <priv.key> -csrSubjDN <dn>
```

Options control the subject public key and subject DN of the CSR, as well as the key used to sign the CSR.