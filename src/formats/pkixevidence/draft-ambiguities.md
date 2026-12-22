# Questions for the draft authors

Points in draft-ietf-rats-pkix-key-attestation-09 (the CMS profile on the `cms` branch of
`ietf-rats-wg/key-attestation`, commit `b80ef90`) that are ambiguous, contradictory, or hard to implement as written.
They came up while planning `pkixevidence`. Each entry says what LibAttest does until the draft answers.

Section names refer to the draft. "Lenient" and "Strict" are LibAttest's two parsing modes; see
`implementation_plan.md` §3.

Question numbers are stable, because the plan refers to them. Questions 15 to 17 were added in Phase 1 (the model and
profile checks). Questions 18 and 19 were added in Phase 4 (countersignatures), and question 20 in Phase 6. Questions 5, 7 and 8 are withdrawn: they concerned
multiple `SignerInfo`s and the `ak-spki` claim, which the draft dropped in `35c8941` (2026-12-10).

## Conformance and the profile

### 1. Is Evidence with an extra signed attribute conformant?

Three statements pull in different directions:

- *CMS SignedData Profile:* "Parsers MAY reject any Evidence that does not conform to this profile, but also MAY
  silently ignore any unrecognized attributes". *Signed Attributes:* "Verifiers MAY ignore signed attributes that
  they do not recognize or MAY reject as malformed".
- *Verification Procedures:* "Evidence that does not conform to the profile MUST be rejected."
- *CMS SignedData Profile:* "Producers MUST NOT use any CMS features that are not explicitly allowed by this
  profile", while *Signed Attributes* says only "Generators SHOULD NOT include any other signed attributes".

The first pair treats an extra attribute as something a Verifier may tolerate, which suggests it is within the
profile. The MUST in *Verification Procedures* and the Producer MUST NOT suggest it isn't. Since the profile is stated
only in prose, there is no ASN.1 attribute set to settle it either way.

**Suggestion:** say explicitly whether an unrecognized attribute makes Evidence non-conforming. Then align the
Producer rule (MUST NOT or SHOULD NOT) with it.

**LibAttest:** Lenient ignores and reports unrecognized attributes; Strict rejects them.

### 2. "Drift from CMS" vs. "Producers MUST NOT use any CMS features not explicitly allowed"

*Drift from CMS* lets implementations add security-enhancing CMS features, provided legacy parsers ignore them.
That conflicts with the Producer MUST NOT in *CMS SignedData Profile*. Such additions would also be rejected by
the strict parsers that *Simple to Implement* recommends inside an HSM boundary. That is the very case (HSM-to-HSM
key export) that *Drift from CMS* uses to justify the narrow profile.

**Suggestion:** either say that future attributes are allowed, that legacy parsers ignore them and that strict parsers
may still reject them, or drop the permission.

**LibAttest:** generates only what the profile lists. Lenient parsing tolerates additions; Strict doesn't.

### 3. Unknown unsigned attributes

*CMS SignedData Profile* (within the `SignerInfo`) says `unsignedAttrs` MUST contain only countersignatures. But
*Countersignatures* says Verifiers that don't implement countersignatures MUST ignore `unsignedAttrs` altogether, so
such a Verifier accepts any unsigned attribute. Must a Verifier that *does* implement countersignatures reject other
unsigned attributes, or may it ignore them as it may ignore unrecognized signed attributes?

**LibAttest:** Lenient ignores and reports them; Strict rejects them.

### 4. Do the Attester `SignerInfo` rules apply to countersignatures?

*Countersignatures* lets vendors put proprietary attributes in a countersignature's `SignerInfo`, and lets a
generic parser ignore them. It doesn't say whether any other profile rule applies to a countersignature
`SignerInfo`, such as no `signing-time`, the version/`sid` pairing, or SCv2.

**LibAttest:** applies RFC 5652 §11.4 to countersignatures, and checks `signing-certificate-v2`, when present, by the
rules it applies to the AK's; `countersign()` adds it when the countersigner has a certificate. There is no
version/`sid` or `signing-time` rule. Extra attributes are ignored in every mode and returned to the caller. For
`signedAttrs`, see question 18.

## Signers

### 6. `subjectKeyIdentifier` has two meanings

*Signer Identification and Certificates* allows a SKID `sid` both to name an included certificate (through its
SKI extension) and to name an out-of-band key. It doesn't say which interpretation a Verifier tries first, or what
happens when a SKID matches an included certificate *and* a known out-of-band key.

**LibAttest:** tries included certificates first. A SKID may match several included certificates, such as a
renewed certificate for the same AK. SCv2 selects among them when present; otherwise every one that verifies the
signature and path-validates is a valid candidate, and the first in `certificates` order is used (question 9). Only
when no included certificate matches are the out-of-band sources consulted: the key ID resolver, then the Verifier's
AK certificates, then its pinned AK keys, by the key IDs derived from them. When signing, a key ID for a certified AK
must be the certificate's SKI.

### 9. Unsigned `certificates` are a denial-of-service vector

`SignedData.certificates` isn't covered by any signature, so anyone who handles the Evidence in transit can append
certificates to it without invalidating it. The draft doesn't say how a Verifier should treat this, and both obvious
readings cause problems:

- **One certificate per SKID.** A Verifier that rejects a SKID matching several included certificates also rejects
  legitimate Evidence from an AK that was certified more than once (a renewal, or two CAs). It also lets anyone in
  the path make valid Evidence fail by appending one certificate with a copied SKI.
- **Try every match.** A Verifier that tries each matching certificate until one verifies and path-validates does
  extra work for each appended certificate: a signature verification, plus path building when the key matches.

Appended intermediates have the same effect on path building. That is a known property of CMS, but the draft
introduces the SKID case, so it should address it.

**Suggestion:** add a Security Considerations paragraph: `certificates` is unauthenticated; Verifiers SHOULD bound
the number of certificates they consider per signer and in total; a Verifier MAY reject Evidence that exceeds its
bound. Producers that include several certificates for the same AK SHOULD include `signing-certificate-v2`, which
binds each signer to one certificate and removes the search, or use `issuerAndSerialNumber`.

**LibAttest:** tries every matching certificate, up to 8 per SKID, and treats more as malformed. SCv2, when present,
selects the certificate directly. Whether Evidence passes doesn't depend on certificate order. For an
`issuerAndSerialNumber`, which a certification authority gives to one certificate only, the first match is used.

### 20. Are bare signing keys allowed?

Is there a good reason to support an Attestation Key that has no certificate, so that the `SignerInfo` names it by a
`subjectKeyIdentifier` alone? Parsing and verification would be a lot simpler if a certificate were required.

**LibAttest:** supports uncertified AKs. The Verifier finds the key by the key ID, through a resolver or a pinned key.

## Countersignatures

### 10. A countersignature covers the AK signature, not the Evidence

*Countersignatures* uses the RFC 5652 §11.4 `countersignature` attribute. That attribute is a `SignerInfo` whose
`message-digest` is the digest of the countersigned `SignerInfo`'s `signature` octets. It is an unsigned attribute of
that `SignerInfo`. So an Endorser's countersignature covers the AK signature value, and through it the `eContent` and
the AK's `signedAttrs`.

It does **not** cover:

- any `unsignedAttrs`, including other countersignatures;
- `certificates`, so it doesn't bind the AK certificate chain the Endorser saw.

The draft also says it defines no processing rules for countersignatures, and that implementations using them SHOULD
add a signed attribute to the countersignature's `SignerInfo` that tells the Verifier the countersignature's type.
It doesn't say what that attribute looks like, so a generic Verifier can't tell an endorsement from a clustering
assertion, and can't tell what a valid one is meant to claim. (The 2026-12-08 meeting notes record that the authors
disagree about the intended purpose of countersignatures.)

**Suggestion:** decide what an endorsement is meant to cover. If it is meant to cover the Evidence together with its
certificates, a `countersignature` attribute is the wrong mechanism. An outer `SignedData` layer, whose `eContent` is
the complete inner `ContentInfo` (as in the ESS "triple wrapping" of RFC 2634), would cover them all, at the cost of a
second envelope and its own content type. Stripping that outer layer still couldn't be detected, the same as stripping
a countersignature today. If the attribute stays, define at least one countersignature type attribute.

**LibAttest:** implements the draft as written. The countersignature is verified against the `SignerInfo` it is
attached to and reported (`implementation_plan.md` Phase 4). Countersignatures never affect LibAttest's result, and the
type attribute is returned to the caller uninterpreted, so the caller applies its own policy.

### 16. Does a countersignature's value have to be DER?

*CMS SignedData Profile* says "The complete `ContentInfo` MUST be DER encoded", and `countersignature` attributes
sit inside it as unsigned attributes. *Countersignatures* also says "Verifiers that do not implement countersignatures
MUST ignore `unsignedAttrs`". A Verifier that ignores a value still has to step over it, so it has to find its end,
and a BER encoding (indefinite length, non-minimal lengths) can't be skipped safely by a strict DER parser. The two
sentences disagree about whether Evidence with a BER countersignature is non-conforming, or conforming and ignorable.

**Suggestion:** say whether an ignored `unsignedAttrs` value must still be DER.

**LibAttest:** the value of every attribute, the `countersignature` ones included, must be exactly one well-formed DER
TLV (definite, minimal lengths), or the Evidence is rejected (`InvalidEncoding`) in every mode. The contents are not
decoded: a countersignature that is DER but is not a `SignerInfo` is accepted, and is not an unrecognized item.

### 18. Does a countersignature need `signedAttrs`?

This is a minor gap. RFC 5652 lets a countersignature omit `signedAttrs`; its signature is then over the contents
octets of the countersigned `signature` value. The draft's MUST for `signedAttrs` is about the AK's `SignerInfo` only.
For countersignatures it says that they SHOULD include a signed attribute naming their type, and it does not specify
how they are processed. So the direct-signed form appears to be allowed, although such a countersignature can carry no
type attribute.

**Suggestion:** say whether the profile's countersignatures require `signedAttrs`. Suggested wording for
*Countersignatures*: A countersignature's SignerInfo MUST include signedAttrs, containing exactly one message-digest
attribute and no content-type attribute (RFC 5652, Section 11.4).

**LibAttest:** takes the profile to require `signedAttrs`, and `countersign()` always makes them. Lenient mode accepts
the direct-signed form and verifies it. The other modes report that countersignature as `Malformed`, which is tighter
than the draft text. Neither changes the result for the Evidence.

### 19. Countersignatures of countersignatures

RFC 5652 §11.4 lets a countersignature's `SignerInfo` carry a `countersignature` attribute itself, to any depth. The
draft doesn't say whether the profile allows that, what such a countersignature would mean, or whether a Verifier
should process it.

**Suggestion:** the draft should address nested countersignatures: either forbid them, or say what they cover and how
they are processed.

**LibAttest:** verifies only the countersignatures on the AK's `SignerInfo`. A nested one is returned, unprocessed and
unauthenticated, among its parent's unsigned attributes in the report. `countersign()` never creates one.

## Algorithms and attributes

### 11. Digest algorithm per signature algorithm

The profile doesn't say which `digestAlgorithm` goes with which signature algorithm.

**Suggestion:** reference RFC 9882 (ML-DSA in CMS), RFC 5753 / RFC 5754 (ECDSA, SHA-2) and RFC 4056 (RSA-PSS), or
give a table.

**LibAttest:** ECDSA P-256 → SHA-256, P-384 → SHA-384, P-521 → SHA-512; ML-DSA → SHA-512; RSA-PSS → by modulus size
when producing (below 3072 bits SHA-256, below 4096 SHA-384, otherwise SHA-512). Verification requires the hash of an
ECDSA or RSA-PSS signature to be the `digestAlgorithm` (RFC 5753 section 2.1.1, RFC 4056 section 3).

### 12. `cmsAlgorithmProtect`

OpenSSL adds the RFC 6211 `cmsAlgorithmProtect` attribute by default, and it protects against algorithm
substitution. It isn't among the attributes *Signed Attributes* lists. So stock-library output carries an attribute
the profile doesn't list, and a strict Verifier — the kind *Simple to Implement* recommends inside an HSM — will reject it.

**Suggestion:** list `cmsAlgorithmProtect` in *Signed Attributes* as MAY, so stock output is not rejected for it.

**LibAttest:** treats it as an unrecognized attribute. How stock OpenSSL output fares in each mode will be measured
by the sample corpus, a follow-up to the current implementation plan.

### 13. `signing-time` MUST NOT and stock CMS libraries

`openssl cms -sign` adds `signing-time` by default, so its output is non-conformant unless the caller knows to
suppress it. (LibAttest's Lenient mode ignores `signing-time`, since the Evidence's time is `transaction.timestamp`;
Strict mode rejects it.) That undercuts *Simple to Implement*'s statement that Verifiers outside an
HSM "can use existing CMS implementations": they can verify, but stock tools won't *generate* conformant Evidence.

**Suggestion:** an implementation note naming the attributes common libraries add by default (`signing-time`,
`cmsAlgorithmProtect`, `smimeCapabilities`).

### 15. How is "the digest algorithm of the `SignerInfo`" matched in `digestAlgorithms`?

*CMS SignedData Profile*: "`digestAlgorithms` MUST contain the digest algorithm of the `SignerInfo`". An
`AlgorithmIdentifier` for SHA-2 may be encoded with absent or with NULL parameters (RFC 5754 says producers omit them,
and receivers should accept both). The draft doesn't say whether an entry that differs from `SignerInfo.digestAlgorithm`
only in that is "the digest algorithm". Whether entries beyond that one are an error is also left to "SHOULD NOT".

**Suggestion:** say that the two `AlgorithmIdentifier` values are compared by OID.

**LibAttest:** by OID alone, in every mode; the parameters are not compared. Any other entry is accepted in every
mode and not listed.

### 17. How many values does a signed attribute have?

*Signed Attributes* requires "exactly one `content-type` attribute" and "exactly one `message-digest` attribute", and
SHOULD have "exactly one `signing-certificate-v2` attribute". It says nothing about the number of values in each
attribute's `SET OF AttributeValue`. RFC 5652 sections 11.1 and 11.2 require a single value for `content-type` and
`message-digest`; RFC 5035 doesn't say so for `signing-certificate-v2`, and forbids more than one instance of the
attribute, which the draft makes a SHOULD.

**Mistake in the draft:** making "exactly one `signing-certificate-v2` attribute" a SHOULD permits what RFC 5035
forbids. RFC 5035 section 3 (the new section 5.4.1 of RFC 2634): "A SignerInfo MUST NOT include multiple instances of
the SigningCertificateV2 attribute." The same section also settles the number of values: "A SigningCertificateV2
attribute MUST include only a single instance of AttributeValue."

**Suggestion:** say that `signedAttrs` SHOULD contain a `signing-certificate-v2` attribute and MUST NOT contain more
than one.

**LibAttest:** each of the three must have exactly one value (`InvalidEvidence` otherwise). A second
`signing-certificate-v2` attribute is rejected in every mode, following RFC 5035.

## Editorial

### 14. Typos and stale cross-references

- *Simple to Implement* says Verifiers outside an HSM "can use existing CMS implementations". Given questions 12
  and 13, that holds for verifying, not for generating conformant Evidence.
- *Countersignatures*: "counter signatures" and "counter-signature" alongside "countersignature".
