This file documents the repository's conventions: for the library, and for the CLI.

# Terminology

Use the terms defined in the "Terminology" section of `src/lib.rs` (RFC 9334 terms, and the library's definitions of appraise, validate and verify) in code, documentation, error messages and CLI output. For example, a signature is verified, never validated, and a structure is validated, never verified.

# Documentation

Library documentation lives in the code, never in a separate `readme.md` per module, so that it can't silently go stale:

- A module's overview is its `//!` doc comment in `mod.rs`.
- Examples are doctests, which `cargo test` compiles and runs. Hide setup lines with `# `, and end the example with a check (such as decoding the output) where that shows it worked. Use `no_run` only when an example needs something a test can't have, and `ignore` never.
- Refer to items with intra-doc links (``[`Type::method`]``), not bare backticked names. `src/lib.rs` denies `rustdoc::broken_intra_doc_links`, so renaming or removing an item breaks `cargo doc` until its docs are fixed.
- Notes about the code that aren't documentation (TODOs, wish lists, plans) are `//` comments or plan files, not `//!`.

A `readme.md` is only for what isn't library API: the top-level `readme.md` (building, layout, testing) and `cli/readme.md` (the command-line tool).

# Error types

Add an error variant only when a caller would programmatically act differently on it: retry, fix its input, relax a policy, add trust, or give up.
Everything else is one variant with a `String` message that carries the detail (what was wrong and where), which covers errors that are fatal and require human intervention.
Don't add rule identifiers, rule enums or location fields: they become API that callers depend on, and they multiply variants that callers handle identically. Tests that need to tell two failures of the same variant apart match a substring of the message.
When in doubt, use fewer variants; splitting one later is a compatible change for callers that match it with a wildcard, merging two is not.
Error type enums should be marked `#[non_exhaustive]`.

# Cargo features

**Feature-gated code.** Code behind a Cargo feature, and especially behind `allow_lenient_parsing`, lives in its own functions, mods or files (for example a separate `lenient.rs` file, or an inline `mod lenient` within the file, as in `pkix_evidence.rs`). Put `#[cfg(feature = "…")]` on whole modules, functions, impl blocks or fields, rarely on statements inside a function body unless they are calling a gated function or mod. The build without the feature must read as complete, straight-line code that an auditor can review without mentally removing gated lines. If a function needs a different body with the feature, write two `#[cfg]`-selected functions or delegate to a gated helper, rather than interleaving `#[cfg]` blocks. A Strict function must not be implemented by calling gated code: share the common part in an ungated helper that both call.

**Compare `ParsingMode` by order, not by equality.** The modes are ordered from most strict to most lenient, so write the tolerance that a rule needs as a comparison: `mode <= ParsingMode::Strict` for "no more tolerant than Strict", and `mode >= ParsingMode::Lenient` for "at least as tolerant as Lenient". Do not write `mode == ParsingMode::X` (or a `match` that lists the modes) to say where a threshold lies. A mode added later between existing ones then lands on the correct side of each rule without anyone touching it. Keep the variants declared in order of tolerance, and say in the doc of a new variant where it falls. Only an `==` that really means "this mode and no other" is acceptable. Note that `mode >= ParsingMode::Strict` is always true, as `Strict` is the lowest, so use `<=` to ask for Strict.

**Features change the API, not behaviour.** Enabling or disabling a Cargo feature may add or remove public items, but an item that exists in both builds behaves identically in both. A feature never changes what an ungated function accepts, returns or rejects. Code that depends on a gated item therefore fails to compile without the feature, instead of silently behaving differently.

**Every gated public item says so.** Its doc comment ends with "Only available with the `allow_lenient_parsing` feature." (rustdoc on stable has no automatic feature badges). Docs of ungated items don't use intra-doc links to gated items, since `cargo doc --no-default-features` would break on them; write the name in plain backticks.

**`from_x` and `from_x_with` come in pairs.** A decoder `from_x(…)` is always Strict. If the caller can choose, `from_x_with(…, parsing_mode, …)` takes the shared `ParsingMode` as its argument after the input, and exists only with `allow_lenient_parsing`. `from_pem` / `from_pem_with`, `EvidenceFormat::decode` / `decode_with` and `decode_as` / `decode_as_with` follow the same pattern, so every caller gets the same choice in the same shape.

# Tests

Keep the test suite light and fast. Test one exemplar of each class of bug: when several inputs would fail the same way through the same code path, test one of them.
Use fixed fixtures rather than generating keys or PKIs in tests, one algorithm unless the code under test differs by algorithm.
Tests are deterministic and offline.
To find missing coverage, run `cargo mutants`: a mutant that survives shows code no test exercises, and is the signal to either add a test there or investigate whether that is dead, untriggerable code.
Don't add tests speculatively, or to cover inputs that exercise the same code as an existing test.
Each format tests that the format sniffer recognizes it, in that format's own integration tests. The sniffer's own tests cover only what belongs to no format, such as input in no known format, so that they don't grow with every format.

# Byte comparison

Compare byte strings for equality with `crate::crypto::ct_eq_bytes` (which wraps the backend's `ct_eq_bytes`, so that no other module imports it), never `==`, `!=` or a hash map keyed on the bytes: digests, keys, key IDs, names and identifiers alike, secret or not.
A lookup compares against every candidate rather than stopping at the first match, with one exception: certificates are public data, so a search of certificates (`find`, `any`) may stop at the first match. Bare public keys, in the form of a `SubjectPublicKeyInfo` or a pinned key, are not treated as public: compare them with `ct_eq_bytes` against every candidate, as above. The exception is about the search only; two certificates' bytes are still compared with `ct_eq_bytes`.
Test assertions are exempt.

# CLI


## Command structure

Commands should be structured according to RATS roles.

## Stdin, stdout, and stderr

The overall intent is to make `attesttool` friendly for piped-chained commands.
Where applicable, large input (such as a list of claims to attest, or evidence to verify) should be taken from stdin with a flag to take it from a file instead.

Usable output such as signed evidence or a pretty-printed version of the given evidence should be written to stdout. stderr should be used for all communication to the user, whether that's an error (ex.: "-x and -b cannot be used together.") or information (ex.: "Wrote ak.csr").

A command's output must be what its caller asked for, and nothing else, so that it can be piped or captured without parsing around the noise: a command that is run for its output (`attest`, `verify`, `endorse countersign`) prints only that to stdout, as JSON for a report. Anything else a person might want, such as progress, what was detected or loaded, or a rendering of what the JSON report already says, is written to stderr only with `--verbose`. Without `--verbose`, stderr has errors, and warnings about the input that the caller should not miss (such as unrecognized items that were ignored, or Evidence that is displayed unverified). A new diagnostic goes behind `--verbose` unless it is one of those.