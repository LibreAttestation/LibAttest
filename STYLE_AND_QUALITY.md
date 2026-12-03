This file documents the repository's conventions: for the library, and for the CLI.

# Documentation

Library documentation lives in the code, never in a separate `readme.md` per module, so that it can't silently go stale:

- A module's overview is its `//!` doc comment in `mod.rs`.
- Examples are doctests, which `cargo test` compiles and runs. Hide setup lines with `# `, and end the example with a check (such as decoding the output) where that shows it worked. Use `no_run` only when an example needs something a test can't have, and `ignore` never.
- Refer to items with intra-doc links (``[`Type::method`]``), not bare backticked names. `src/lib.rs` denies `rustdoc::broken_intra_doc_links`, so renaming or removing an item breaks `cargo doc` until its docs are fixed.
- Notes about the code that aren't documentation (TODOs, wish lists, plans) are `//` comments or plan files, not `//!`.

A `readme.md` is only for what isn't library API: the top-level `readme.md` (building, layout, testing) and `src/cli/readme.md` (the command-line tool).

# CLI


## Command structure

Commands should be structured according to RATS roles.

## Stdin, stdout, and stderr

The overall intent is to make `attesttool` friendly for piped-chained commands.
Where applicable, large input (such as a list of claims to attest, or evidence to verify) should be taken from stdin with a flag to take it from a file instead.

Usable output such as signed evidence or a pretty-printed version of the given evidence should be written to stdout. stderr should be used for all communication to the user, whether that's an error (ex.: "-x and -b cannot be used together.") or information (ex.: "Wrote ak.csr").