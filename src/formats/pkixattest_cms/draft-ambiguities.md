# Questions for the draft authors

Points in draft-ietf-rats-pkix-key-attestation (the CMS profile on the `cms` branch of
`ietf-rats-wg/key-attestation`, commit `beb7202`) that are ambiguous, contradictory, or hard to implement as written.
They came up while planning `pkixattest_cms`. Each entry says what LibAttest does until the draft answers.

Section names refer to the draft. "Lenient" and "Strict" are LibAttest's two parsing modes; see
`implementation_plan.md` §3.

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

*CMS SignedData Profile* (within each `SignerInfo`) says `unsignedAttrs` MUST contain only countersignatures. But
*Countersignatures* says Verifiers that don't implement countersignatures MUST ignore `unsignedAttrs` altogether, so
such a Verifier accepts any unsigned attribute. Must a Verifier that *does* implement countersignatures reject other
unsigned attributes, or may it ignore them as it may ignore unrecognized signed attributes?

**LibAttest:** Lenient ignores and reports them; Strict rejects them.

### 4. Do the Attester `SignerInfo` rules apply to countersignatures?

*Countersignatures* lets vendors put proprietary attributes in a countersignature's `SignerInfo`, and lets a
generic parser ignore them. It doesn't say whether any other profile rule applies to a countersignature
`SignerInfo`, such as no `signing-time`, the version/`sid` pairing, or SCv2.

**LibAttest:** applies only RFC 5652 §11.4 to countersignatures. Their extra attributes are ignored in both modes.

## Signers

### 5. Every `SignerInfo` must verify, even with an unsupported algorithm

*Verification Procedures:* "A Verifier MUST check every `SignerInfo` … and MUST reject the Evidence if any
`SignerInfo` fails verification." A Verifier that doesn't implement one of the algorithms in hybrid Evidence
must therefore reject it. For example, a classical-only Verifier given ECDSA + ML-DSA Evidence. *Multiple Signers*
gives algorithm agility as the reason multiple `SignerInfo`s are allowed, and this rule seems to defeat that
purpose: an Attester can't add a PQ signature without locking out Verifiers that don't support it yet.

**Suggestion:** if this is intended, say so, and explain how algorithm migration is meant to work. If not, require
every *supported* `SignerInfo` to verify, and at least one to be supported.

**LibAttest:** implements the text as written. Per-signer reports are exposed, so a caller can apply the looser
rule itself.

### 6. `subjectKeyIdentifier` has two meanings

*Signer Identification and Certificates* allows a SKID `sid` both to name an included certificate (through its
SKI extension) and to name an out-of-band key. It doesn't say which interpretation a Verifier tries first, or what
happens when a SKID matches an included certificate *and* a known out-of-band key.

**LibAttest:** tries included certificates first. A SKID matching more than one included certificate is malformed.

### 7. Matching an uncertified signer to its `ak-spki` claim

*Verification Procedures* requires the Verifier to match each `SignerInfo`'s AK SPKI to an `ak-spki` claim. For an
uncertified signer, nothing links its SKID to a particular claim. The Verifier must either learn the SPKI out of
band, or try every claim's key against the signature.

**Suggestion:** require the SKID of an uncertified AK to be derived from its SPKI, for example by one of the RFC 7093
methods. A Verifier can then select the claim directly.

**LibAttest:** the mandatory `KeyIdResolver` may return several candidate keys, and LibAttest uses the one that
verifies the signature. The stock resolver returns the pinned key whose derived SKID matches, or else every pinned
key. A key from an `ak-spki` claim is never trusted by itself.

### 8. Same Attester for a mix of certified and uncertified signers

*Multiple Signers* and *Verification Procedures* give the same-Attester rule for certified signers (same subject
DN), and for uncertified ones (out of band, SHOULD). They don't cover Evidence that mixes the two.

**LibAttest:** when the key resolver reports an Attester identity for the uncertified signers, it must be
byte-identical to the DER of the certified signers' subject `Name`, or the Evidence fails. When it reports none, the resolver is taken
to vouch implicitly that its keys belong to one Attester; the Evidence passes, and the report says the same Attester
was established implicitly.

## Algorithms and attributes

### 9. Digest algorithm per signature algorithm

The profile doesn't say which `digestAlgorithm` goes with which signature algorithm.

**Suggestion:** reference RFC 9882 (ML-DSA in CMS), RFC 5753 / RFC 5754 (ECDSA, SHA-2) and RFC 4056 (RSA-PSS), or
give a table.

**LibAttest:** ECDSA P-256 → SHA-256, P-384 → SHA-384, P-521 → SHA-512; RSA-PSS → SHA-256; ML-DSA → SHA-512.

### 10. `cmsAlgorithmProtect`

OpenSSL adds the RFC 6211 `cmsAlgorithmProtect` attribute by default, and it protects against algorithm
substitution. It isn't among the attributes *Signed Attributes* lists. So stock-library output carries an attribute
the profile doesn't list, and a strict Verifier — the kind *Simple to Implement* recommends inside an HSM — will reject it.

**Suggestion:** list `cmsAlgorithmProtect` in *Signed Attributes* as MAY, so stock output is not rejected for it.

**LibAttest:** treats it as an unrecognized attribute. The sample corpus records how stock OpenSSL output fares in
each mode.

### 11. `signing-time` MUST NOT and stock CMS libraries

`openssl cms -sign` adds `signing-time` by default, so its output is non-conformant unless the caller knows to
suppress it. (LibAttest's Lenient mode ignores `signing-time`, since the Evidence's time is `transaction.timestamp`;
Strict mode rejects it.) That undercuts *Simple to Implement*'s statement that Verifiers outside an
HSM "can use existing CMS implementations": they can verify, but stock tools won't *generate* conformant Evidence.

**Suggestion:** an implementation note naming the attributes common libraries add by default (`signing-time`,
`cmsAlgorithmProtect`, `smimeCapabilities`).

## Editorial

### 12. Typos and stale cross-references

- *Simple to Implement* says Verifiers outside an HSM "can use existing CMS implementations". Given questions 10
  and 11, that holds for verifying, not for generating conformant Evidence.
- *Countersignatures*: "counter signatures" and "counter-signature" alongside "countersignature".
