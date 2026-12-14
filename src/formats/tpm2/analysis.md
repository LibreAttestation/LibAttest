# TPM 2.0 Attestation Evidence: a Survey

This surveys the structures in the TPM 2.0 specifications that count as attestation evidence, either of the
TPM platform or of a key the TPM holds. It is the basis for the `tpm2` format module.

## Sources

Local copies are in `~/Documents/specs`. References in this document use the short names below, with
`§` for the spec's own clause numbers.

| Short name | Document | File |
|---|---|---|
| **P1** | TPM 2.0 Library Part 1: Architecture, v185 (2026-03-12) | `TPM2-Library-Part1-Architecture-v185.pdf` |
| **P2** | TPM 2.0 Library Part 2: Structures, v185 (2026-03-12) | `TPM2-Library-Part2-Structures-v185.pdf` |
| **P3** | TPM 2.0 Library Part 3: Commands, v185 (2026-03-12) | `TPM2-Library-Part3-Commands-v185.pdf` |
| **EKCP** | TCG EK Credential Profile for TPM Family 2.0, v2.7 | `TCG-EK-Credential-Profile-v2.7.pdf` |
| **DevID** | TPM 2.0 Keys for Device Identity and Attestation, v1.10r9 | `TCG-TPM2-Keys-for-DevID-and-Attestation-v1.10r9.pdf` |
| **PCP** | TCG Platform Certificate Profile, v2.1 | `TCG-Platform-Certificate-Profile-v2.1.pdf` |
| **PFP** | TCG PC Client Platform Firmware Profile, v1.05r23 | `TCG-PC-Client-PFP-v1.05r23.pdf` |
| **CEL** | TCG Canonical Event Log Format, v1.1 | `TCG-Canonical-Event-Log-v1.1.pdf` |

The PFP copy is v1.05, because v1.06r52 returned 403 from the TCG site. The external wrappers (W3C WebAuthn
§8.3, draft-ietf-lamps-csr-attestation, RFC 9683 and RFC 9684) have **not** been checked against their
texts.

## 1. The common envelope: `TPMS_ATTEST`

Every attestation command signs the same structure. The output is a `TPM2B_ATTEST` (the marshalled
`TPMS_ATTEST`) plus a `TPMT_SIGNATURE`. The `size` prefix of `TPM2B_ATTEST` is not signed (P2 §10.11.13).

```
TPMS_ATTEST {                                      // P2 §10.11.12 (Table 154), P1 §28.2 (Table 38)
  magic            TPM_CONSTANTS32 = TPM_GENERATED_VALUE (0xFF544347, "\xFFTCG")   // P2 §6.2
  type             TPMI_ST_ATTEST       // selects the union arm below          // P2 §10.11.10
  qualifiedSigner  TPM2B_NAME           // Qualified Name of the signing key    // P2 §10.4.3, P1 §23.5
  extraData        TPM2B_DATA           // caller's qualifyingData (nonce)      // P1 §28.4
  clockInfo        TPMS_CLOCK_INFO      // clock, resetCount, restartCount, safe // P2 §10.10.1
  firmwareVersion  UINT64               // vendor-specific firmware version
  [type]attested   TPMU_ATTEST                                                  // P2 §10.11.11
}
```

**Wire format.** TPM marshalling (big-endian, `TPM2B` length-prefixed), not DER or CBOR. We need our own
codec.

**Signature schemes.** `TPMT_SIGNATURE` (P2 §11.3.6) carries `TPMU_SIGNATURE` (P2 §11.3.5, Table 218). Its
arms in v185 are:
- RSASSA and RSAPSS;
- ECDSA, ECDAA (anonymous), SM2 and ECSCHNORR;
- EdDSA and HashEdDSA;
- ML-DSA (`TPM_ALG_MLDSA` 0x00A1) and HashML-DSA (`TPM_ALG_HASH_MLDSA` 0x00A2);
- HMAC (symmetric "signing" keys);
- NULL.

The EdDSA, HashEdDSA and ML-DSA arms are `TPM2B` byte strings with no hash-algorithm field. The allowed
scheme IDs are in `TPMI_ALG_SIG_SCHEME` (P2 §9.37).

### What `magic` guarantees

A restricted signing key won't sign a digest that the TPM didn't produce itself, and the TPM never produces
a digest of outside data that starts with `TPM_GENERATED_VALUE` (P1 §28.2 Table 38; P2 §8.3, `restricted`
bit). So `magic` only means something if the signing key is **restricted**. P3 §18.1 says so directly: "A
key that is not restricted can sign any digest and would permit a forged attestation." The verifier must
establish that the AK is restricted. It can do this from the AK certificate (see `tcg-cap-verifiedTPMRestricted`
in §4) or through credential activation (§3). The related `x509sign` bit (P2 §8.3.3.15, added 1.59) stops a key
from being used with `TPM2_Sign`, `TPM2_SignSequenceComplete` and `TPM2_SignDigest`.

### Signing scheme selection

See P3 §18.1 and P1 §28.1. A restricted key's scheme is fixed in its public area and can't be overridden.
An unrestricted key can have its scheme chosen per command.

### NULL-signed attestations

If `signHandle` is `TPM_RH_NULL`, the TPM still builds a `TPMS_ATTEST`, but returns a NULL signature (P3
§18.1, §18.2.1). The verifier must reject `sigAlg == TPM_ALG_NULL`.

### Anonymous signing

With ECDAA, `qualifiedSigner` is an Empty Buffer. For `TPM2_Certify`, the certified key's `qualifiedName` is
empty too (P1 §28.5). ECDAA also uses `qualifyingData` differently from the other schemes (P3 §18.1, P1
§44.3.3).

### Privacy obfuscation

The TPM adds a per-key value to `resetCount`, `restartCount` and `firmwareVersion` (KDFa over `shProof`,
`"OBFUSCATE"` and the signer's QN; see P3 §18.1, P1 §28.3, P1 §33.7). Deltas between attestations from the
same key are still meaningful, but absolute values aren't. The three parts of the spec **disagree on which
hierarchies are exempt**:

| Spec | Clause | Wording |
|---|---|---|
| P3 | §18.1 | obfuscated when the signing key is "not in the Endorsement or Platform hierarchies" |
| P1 | §28.3 | "When a key in the Endorsement hierarchy signs an attestation, no obfuscation is applied" (Platform not mentioned) |
| P2 | §10.11.12 | obfuscated "when the structure is signed by a key in the Storage hierarchy" (says nothing about NULL hierarchy keys, which P3 does obfuscate) |

Read P3 as the rule. The safe verifier policy is to never treat these three fields as absolute values unless
the AK is known to be in the Endorsement hierarchy.

## 2. The `TPMS_ATTEST` types

Tag values are from P2 §6.9 (`TPM_ST`). The `attested` arms are from P2 §10.11.2–§10.11.9.

| `TPM_ST_` tag | Value | Command | `TPMU_ATTEST` arm | Attests to |
|---|---|---|---|---|
| `ATTEST_CERTIFY` | 0x8017 | `TPM2_Certify` (P3 §18.2) | `TPMS_CERTIFY_INFO { name, qualifiedName }` (P2 §10.11.3) | **A key**: an object with this Name is loaded in this TPM, and its public area matches a valid sensitive area |
| `ATTEST_CREATION` | 0x801A | `TPM2_CertifyCreation` (P3 §18.3) | `TPMS_CREATION_INFO { objectName, creationHash }` (P2 §10.11.7) | **A key**: the object was created by this TPM, with these creation data (PCRs, parent, locality) |
| `ATTEST_QUOTE` | 0x8018 | `TPM2_Quote` (P3 §18.4) | `TPMS_QUOTE_INFO { pcrSelect, pcrDigest }` (P2 §10.11.4) | **The platform**: PCR state (measured boot). `pcrDigest` uses the signing scheme's hash |
| `ATTEST_NV` | 0x8014 | `TPM2_NV_Certify` (P3 §31.16) | `TPMS_NV_CERTIFY_INFO { indexName, offset, nvContents }` (P2 §10.11.8) | NV index contents, e.g. monotonic counters or provisioned data |
| `ATTEST_NV_DIGEST` | 0x801C | `TPM2_NV_Certify` (size=0, offset=0) (P3 §31.16) | `TPMS_NV_DIGEST_CERTIFY_INFO { indexName, nvDigest }` (P2 §10.11.9) | Digest of a whole NV index (added in 1.59) |
| `ATTEST_TIME` | 0x8019 | `TPM2_GetTime` (P3 §18.7) | `TPMS_TIME_ATTEST_INFO { time, firmwareVersion }` (P2 §10.11.2, §10.10.6) | TPM clock and time, for freshness |
| `ATTEST_COMMAND_AUDIT` | 0x8015 | `TPM2_GetCommandAuditDigest` (P3 §18.6) | `TPMS_COMMAND_AUDIT_INFO { auditCounter, digestAlg, auditDigest, commandDigest }` (P2 §10.11.5) | Which commands the TPM executed |
| `ATTEST_SESSION_AUDIT` | 0x8016 | `TPM2_GetSessionAuditDigest` (P3 §18.5) | `TPMS_SESSION_AUDIT_INFO { exclusiveSession, sessionDigest }` (P2 §10.11.6) | That a sequence of commands ran in one audit session |

`0x801B` is reserved. It used to be the old `TPM_ST_ATTEST_NV` tag, which changed when that structure
changed (P2 §6.9). A parser should reject it.

### Key attestation: `CERTIFY` and `CREATION`

The verifier also needs the subject key's `TPMT_PUBLIC` (P2 §12.2.4). From it, it recomputes the Name as
`Name = nameAlg (UINT16 alg ID) || H_nameAlg(marshalled TPMT_PUBLIC)` (P1 §13, Table 9) and checks that the
Name matches. The Qualified Name is `QN_B = H_B(QN_parent || Name_B)` (P1 §23.5). A verifier usually can't
recompute the QN without the whole ancestor chain, so it can only compare it.

The verifier then reads the security claims from `objectAttributes` (`TPMA_OBJECT`, P2 §8.3; meaning in P1
§22):

| Bit | Attribute | Meaning | Ref |
|---|---|---|---|
| 1 | `fixedTPM` | the key can't leave this TPM | P1 §22.2.1 |
| 4 | `fixedParent` | the key can't be re-parented | P1 §22.2.1 |
| 5 | `sensitiveDataOrigin` | the TPM generated the key | P1 §22.2.3 |
| 6, 7 | `userWithAuth`, `adminWithPolicy` | authorization model | P1 §22.2.4–§22.2.5 |
| 8, 9 | `firmwareLimited`, `svnLimited` | the key exists only in a firmware-limited or SVN-limited hierarchy | P1 §41 |
| 11 | `encryptedDuplication` | constrains duplication | P1 §22.2.7 |
| 16, 17, 18 | `restricted`, `decrypt`, `sign` | key usage | P1 §22.1.2–§22.1.4 |
| 19 | `x509sign` | see §1 | P2 §8.3.3.15 |

`authPolicy` in `TPMT_PUBLIC` also matters.

A **firmware-limited AK** (P1 §41.9) is cryptographically tied to the current TPM firmware version, and its
Name reflects `firmwareLimited`. It can be certified like any other object.

`CREATION` also needs the `TPMS_CREATION_DATA` (P2 §15.1), which is hashed into `creationHash`, and the
creation ticket `TPMT_TK_CREATION` (P2 §10.6.3). See P1 §24.8 for how they are produced.

### Platform attestation: `QUOTE`

On its own a Quote only shows a digest over the selected PCRs (`TPML_PCR_SELECTION`, P2 §10.8.7; P1 §14.6.2).
To interpret it, the verifier must replay an event log against `pcrDigest` (see §4).

## 3. TPM evidence that isn't a `TPMS_ATTEST`

### `TPM2_CertifyX509` (P3 §18.8, P1 §28.6)

**Added in 1.59 and deprecated in version 184** (see P0). The TPM fills in a caller-supplied partial
TBSCertificate and signs it for a loaded key. The result is a real RFC 5280 certificate signed by the AK.
- **Caller supplies:** issuer, validity, subject, extensions, and optionally the signature algorithm.
- **TPM adds:** version, serial number, SPKI, and the algorithm if the caller left it out.
- **Returned:** `addedToCertificate` and `tbsDigest`.

The extensions must include Key Usage, which the TPM checks against the key's attributes. They may include a
`TPMA_OBJECT` extension (OID `tcg-tpmaObject` 2.23.133.10.1.1.1), which the TPM checks against the key's
`objectAttributes`. Because it's deprecated and optional, support it only for parsing, and at low priority.

### Credential activation (P3 §12.5–§12.6, P1 §21)

`TPM2_MakeCredential` and `TPM2_ActivateCredential` are a protocol, not a piece of evidence. They prove the
AK is in the same TPM as the EK, and are the usual way to bootstrap trust in an AK when there's no AK
certificate.

### Unsigned reads

`TPM2_ReadPublic` (P3 §12.4) and `TPM2_GetCapability` (P3 §30.2) are unsigned, so they're inputs only, not
evidence.

## 4. Companion artefacts (TCG specs outside the Library spec)

A verifier needs these to build a trust chain or appraise the evidence.

### EK certificate (EKCP)

The TPM manufacturer's root of trust (EKCP §2.2, §3.2). The SAN must carry the TPM manufacturer, part number
and firmware version as `directoryName` attributes (EKCP §3.2.9, encoding in §3.1.2; e.g.
`tcg-at-tpmManufacturer` 2.23.133.2.1). The EKU may be `tcg-kp-EKCertificate` (EKCP §3.2.16).

Other EKCP clauses we may need:
- the default EK templates for computing an EK's `TPMT_PUBLIC` (EKCP §5), now including ML-KEM and ML-DSA
  (§5.4.6.5–§5.4.6.6);
- the TPM PQC Version attribute (EKCP §3.1.5);
- firmware-limited EKs (EKCP §2.2.1).

### AK / IAK / IDevID certificates (DevID)

- **AK requirements:** an AK MUST be restricted, signing, non-decrypting and `fixedTPM` (DevID §4.1).
- **Certificate policy OIDs** (DevID §8.2): `tcg-cap-verifiedTPMResidency` (2.23.133.11.1.1),
  `tcg-cap-verifiedTPMFixed` (…11.1.2) and `tcg-cap-verifiedTPMRestricted` (…11.1.3). DevID §8.2 says "a
  relying party evaluating signed data purporting to be TPM internal data MUST check for the presence of
  tcg-cap-verifiedTPMRestricted in the IAK/LAK certificate". This is the certificate-based way to satisfy the
  restricted-key requirement in §1.
- **TCG-CSR-IDEVID** (DevID §13.1): a big-endian, length-prefixed enrollment blob that carries the EK cert,
  the AK public area, the `TPM2_CertifyCreation` ticket, and the `TPM2_Certify` info and signature for both
  the AK and the signing key.

`tcg-kp-AIKCertificate` (2.23.133.8.3) is **not defined in any of the downloaded specs**. WebAuthn requires it
on the AK cert, and it comes from an older TCG credential profile. Check it against WebAuthn §8.3 when that
wrapper is implemented.

### Platform Certificate (PCP)

Describes the platform's components. In v2.1 it can be encoded as an X.509 attribute certificate (PCP §3.1)
**or** as a public-key certificate (PCP §3.2). The Delta Platform Certificate is in PCP §2.2.

### Event logs (needed to appraise a Quote)

- **PFP crypto-agile log:** `TCG_PCR_EVENT2` (PFP §10.2.2), with the legacy first-record format in §10.2.1
  and event types in §10.4.1. PCR usage is in PFP §3.3.4.
- **TCG Canonical Event Log:** an information model (CEL §4) plus a TLV encoding (CEL §5.1) and a CDDL/CBOR
  encoding (CEL §5.2). It covers PC Client, IMA and systemd content types (CEL §4.5–§4.8).

## 5. Wrappers that carry TPM evidence in the wild

These are not yet checked against their source texts.

- **WebAuthn `"tpm"` attestation statement** (§8.3): CBOR containing `ver`, `alg`, `x5c`, `sig`, `certInfo`
  (a `TPMS_ATTEST` of type `CERTIFY`) and `pubArea` (`TPMT_PUBLIC`). `extraData` = H(authData ‖
  clientDataHash). Windows Hello emits this too.
- **Windows Platform Crypto Provider key attestation:** a `TPM2_Certify`-based blob.
- **TCG-CSR-IDEVID** (DevID §13.1): see §4.
- **draft-ietf-lamps-csr-attestation:** has a TPM2 `Certify` example evidence type (`TcgAttestCertify`,
  which bundles the `TPMS_ATTEST`, signature and `TPMT_PUBLIC`). Check the current draft for its exact ASN.1
  and OID.
- **IETF RATS RFC 9683 / RFC 9684 (CHARRA YANG):** quote retrieval for network devices.
- **tpm2-tools output** (`tpm2_certify -o/-s`, `tpm2_quote -m/-s/-o`): raw marshalled `TPMS_ATTEST` plus
  `TPMT_SIGNATURE` files. This is the easiest source of real test vectors, e.g. from swtpm.

## 6. Suggested scope

1. **Core codec:** TPM marshalling primitives, `TPMS_ATTEST` (all 8 arms, since they're cheap to parse;
   reject 0x801B), `TPMT_SIGNATURE` and `TPMT_PUBLIC`, plus Name computation (P1 §13).
2. **Verify `CERTIFY` first.**
   - Check the signature against the AK. Reject the NULL signature.
   - Check `magic`, `type` and `extraData`.
   - Check that the Name matches `pubArea`.
   - Report `objectAttributes` as claims.
   - Require evidence that the AK is restricted (`tcg-cap-verifiedTPMRestricted`, or the AK's own
     `TPMT_PUBLIC` plus credential activation).
3. **Then `CREATION`**, then `QUOTE`. Only report PCR digests for `QUOTE`; event-log replay is a separate
   project.
4. **Defer** audit, time and NV. `CertifyX509` (deprecated) and the wrappers (WebAuthn, TCG-CSR-IDEVID,
   CSR-attestation) come later, layered over the core.

### Open questions

- Which input envelope to accept first: raw tpm2-tools blobs, the WebAuthn `tpm` statement, TCG-CSR-IDEVID, or
  the CSR-attestation `TcgAttestCertify`. That choice decides what `format_sniffer.rs` looks for.
- **How pure ML-DSA signs a `TPMS_ATTEST`.** P1 §46.3 describes ML-DSA keys only in terms of the sign-sequence
  and `SignDigest` (external μ) commands. The attestation clauses (P1 §28, P3 §18.1) don't say whether pure
  ML-DSA signs the marshalled `TPMS_ATTEST` itself, or with what context string. That needs an answer before
  we can verify ML-DSA attestations.

## 7. Verification log (against v185, 2026-11-29)

Changes from the earlier draft, which was written from memory:

- **Confirmed:**
  - all eight `TPM_ST_ATTEST_*` values, the `TPMS_ATTEST` layout and every `TPMU_ATTEST` arm;
  - `TPM_GENERATED_VALUE` = 0xFF544347;
  - `ATTEST_NV_DIGEST` and `TPM2_CertifyX509` were both added in 1.59.
- **Corrected:**
  - `TPM2_CertifyX509` is **deprecated as of v184**.
  - The rules for obfuscation exemption disagree across P1, P2 and P3 (see §1); the earlier draft gave only the
    P3 wording.
  - The Platform Certificate can now be a PKC as well as an AC.
  - The `TPMS_ATTEST.magic` type is `TPM_CONSTANTS32`.
- **Added:**
  - EdDSA, HashEdDSA, ML-DSA and HashML-DSA signature arms;
  - NULL-signed attestations;
  - anonymous-signing rules;
  - the reserved tag 0x801B;
  - the `firmwareLimited`, `svnLimited` and `x509sign` attributes, and firmware-limited AKs;
  - the `tcg-cap-verifiedTPM*` policy OIDs and the DevID AK requirements;
  - TCG-CSR-IDEVID;
  - the `tcg-tpmaObject` OID.
- **Unverified:**
  - `tcg-kp-AIKCertificate` (2.23.133.8.3) is not in any downloaded spec;
  - all of §5 (external wrappers).
