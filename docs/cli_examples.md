TODO: format these into proper Rust docs?

Use the hsm-sim to generate some hard-coded sample data. 
```bash
$ attesttool attest --sim hsm-sim -f json
```

Feed in a json blob of attestation claims from file:

```bash
$ attesttool attest --infile ./attester_claims.json --format json
```

Feed in a json blob over stdin:

```bash
$ cat ./attester_claims.json| attesttool attest -f json
```