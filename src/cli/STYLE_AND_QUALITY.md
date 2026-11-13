This file documents CLI conventions.

# Command structure

Commands should be structured according to RATS roles.

# Stdin, stdout, and stderr

The overall intent is to make `attesttool` friendly for piped-chained commands.
Where applicable, large input (such as a list of claims to attest, or evidence to verify) should be taken from stdin with a flag to take it from a file instead.

Usable output such as signed evidence or a pretty-printed version of the given evidence should be written to stdout. stderr should be used for all communication to the user, whether that's an error (ex.: "-x and -b cannot be used together.") or information (ex.: "Wrote ak.csr").