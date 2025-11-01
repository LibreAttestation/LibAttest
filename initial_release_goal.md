# Goal for initial release

Timeline: IETF 126 in July 2026

The goal for the initial release is to have the following content supported both in the lib and the cli.

## RATS Roles

- [ ] Attester
- [ ] Presenter
- [ ] Verifier
- [ ] Relying Party

## Formats

- [ ] PkixKeyAttestation -- including the request format
- [ ] ConceptualMessageWrapper
- [ ] EAT
- [ ] Some kind of Appraisal Policy -- is there a standardized one, or do I need to invent something?
- [ ] AR4SI

## Packaging

Try to automate as much of this as possible through github publish pipelines.

- [ ] Wrap each of the Roles and Formats in rust features so they can be built or not built.
- [ ] Build-from-source from github (rust)
- [ ] exe zip for Windows (?? automate in github?)
- [ ] Private (or public?) repo for apt / dnf
- [ ] Rust crate
- [ ] java maven
- [ ] Go
- [ ] Python pip
- [ ] .net nuget
- [ ] DockerHub

## Documentation

- [ ] Github readme(s), including build instructions.
- [ ] Complete crate docs, including Rust API docs.
- [ ] API docs for each language wrapper
- [ ] Sample code: both Rust and CLI samples showing different flows:
    - [ ] Single Attester with hsmsim
    - [ ] Single Attester with provided measurements, outputting in multiple formats
    - [ ] Single Attester, using advanced features of each Format (one example per format)
    - [ ] Producing a 3rd party Endorsement
    - [ ] End2End: Attester --Evidence,ReferenceValues,AppraisalPolicy-> Verifier --AR,RPAppraisalPolicy--> RelyingParty
      --bool-->

## Quality

- [ ] Complete set of unit tests, using `cargo mutant` to identify missing test cases.
