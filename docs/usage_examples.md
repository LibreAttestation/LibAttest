# Usage Examples of attesttool

## PKIX Attest

```
# Create an AK certificate with the PKIX Attest EKU, issued by a 10-day test root CA
$ attesttool attest create-ak --create-test-ca --format pkix-attest --force

# Create evidence
$ cat cli/sample_claims/pkixattest/single_key_attestation.json| attesttool attest --format pkix-attest -b > single_key.rats

# Validate the evidence
$ cat single_key.rats| attesttool verify --ca-certs ca.crt
```