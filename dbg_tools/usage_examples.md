# Usage Examples of attesttool

Produce an attestation from the simulator in the dummyattest format.

```
$ attesttool attest dummyattest
```

Produce a dummyattest and verify it

```
$ attesttool attest dummyattest | attesttool verify
```