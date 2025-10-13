TODO: format these into proper Rust docs?

Use the hsm-sim to generate some hard-coded sample data. 
```bash
$ attesttool attest --sim hsm-sim -f plainjson
```

Feed in a json blob of attestation claims from file:

```bash
$ attesttool attest --infile ./attester_claims.plainjson --format plainjson
```

Feed in a json blob over stdin:

```bash
$ cat ./attester_claims.plainjson| attesttool attest -f plainjson
```