# Rust

## Basic build commands

The repository is a workspace: the library (`libattest`) at the root and the CLI (`attesttool`) in `cli/`. There are
no `default-members`, so the plain commands cover the library only; the CLI needs `-p attesttool` or `--workspace`.

```
cargo build -p attesttool                  # the CLI: target/debug/attesttool
cargo run -p attesttool -- verify --help
cargo test --no-default-features           # the library without allow_lenient_parsing
cargo test --workspace                     # the library and the CLI
```

## More advanced

Run the unit tests, with println's working -- useful for grabbing test output to check in dumpasn1 or other tools.

```
cargo test -- --show-output
cargo test -p attesttool -- --show-output   # the CLI tests
```


# dumpasn1

To check some base64'd output with dumpasn1:

```
echo "MCcMCkR1bW15IENvcnAMEUR1bW15IERldmljZSAyMDAwAQEAMAMCAQA=" | base64 -d | dumpasn1 -cdbg_tools/dumpasn1_pkixevidence.cfg - --
```