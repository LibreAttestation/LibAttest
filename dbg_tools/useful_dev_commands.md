# Rust

## Basic build commands


## More advanced

Run the unit tests, with println's working -- useful for grabbing test output to check in dumpasn1 or other tools.

```
cargo test -- --show-output
```


# dumpasn1

To check some base64'd output with dumpasn1:

```
echo "MCcMCkR1bW15IENvcnAMEUR1bW15IERldmljZSAyMDAwAQEAMAMCAQA=" | base64 -d | dumpasn1 -c../dbg_tools/dumpasn1.cfg - --
```