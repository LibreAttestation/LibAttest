# TPM 2.0 Attestation Evidence: a Survey

This surveys the structures in the TPM 2.0 specifications that count as attestation evidence, either of the
TPM platform or of a key the TPM holds. It is the basis for the `tpm2` format module.

## Sources

- **TPM 2.0 Library spec:** TCG *Trusted Platform Module Library*, Part 2 (Structures) and Part 3 (Commands).
- **TCG companion specs:** EK Credential Profile; *TPM 2.0 Keys for Device Identity and Attestation*; Platform
  Certificate Profile; PC Client Platform Firmware Profile; Canonical Event Log.
- **Wrappers:** W3C WebAuthn §8.3; draft-ietf-lamps-csr-attestation; RFC 9683 and RFC 9684.

This survey was written from memory of these specs, not checked against a copy. Before implementing,
confirm against the spec text:
- the revision numbers ("rev 1.59", ML-DSA support);
- the `TPM_ST_` values;
- the CSR-attestation ASN.1.

## 1. The common envelope: `TPMS_ATTEST`

Every attestation command signs the same structure. The output is a `TPM2B_ATTEST` (the marshalled
`TPMS_ATTEST`) plus a `TPMT_SIGNATURE`.

```
TPMS_ATTEST {
  magic            UINT32   = TPM_GENERATED_VALUE (0xFF544347, "\xFFTCG")
  type             TPMI_ST_ATTEST   // selects the union arm below
  qualifiedSigner  TPM2B_NAME       // qualified Name of the signing key (the AK)
  extraData        TPM2B_DATA       // caller's nonce / qualifyingData
  clockInfo        TPMS_CLOCK_INFO  // clock, resetCount, restartCount, safe
  firmwareVersion  UINT64
  attested         TPMU_ATTEST
}
```

- **Wire format:** TPM marshalling (big-endian, `TPM2B` length-prefixed), not DER or CBOR. We need our own
  codec.
- **Signature schemes (`TPMT_SIGNATURE`):** RSASSA, RSAPSS, ECDSA, ECDAA (anonymous), SM2, ECSCHNORR and
  HMAC (symmetric "signing" keys). Recent spec revisions add ML-DSA (check which revision).
- **What `magic` guarantees:** the value only means something if the signing key is **restricted**. A
  restricted key won't sign outside data that starts with `TPM_GENERATED_VALUE`. A non-restricted key will
  sign any digest, so it can produce a fake `TPMS_ATTEST`. The verifier must establish that the key is
  restricted, either from the AK certificate or from credential activation.
- **Privacy masking:** if the signing key isn't in the Endorsement or Platform hierarchy, `resetCount`,
  `restartCount` and `firmwareVersion` are obfuscated. The verifier must not treat those fields as real
  values in that case.

## 2. The `TPMS_ATTEST` types

| `TPM_ST_` tag | Value | Command | `TPMU_ATTEST` arm | Attests to |
|---|---|---|---|---|
| `ATTEST_CERTIFY` | 0x8017 | `TPM2_Certify` | `TPMS_CERTIFY_INFO { name, qualifiedName }` | **A key**: this object (by Name) is loaded in this TPM |
| `ATTEST_CREATION` | 0x801A | `TPM2_CertifyCreation` | `TPMS_CREATION_INFO { objectName, creationHash }` | **A key**: the object was created by this TPM, with these creation data (PCRs, parent, locality) |
| `ATTEST_QUOTE` | 0x8018 | `TPM2_Quote` | `TPMS_QUOTE_INFO { pcrSelect, pcrDigest }` | **The platform**: PCR state (measured boot) |
| `ATTEST_NV` | 0x8014 | `TPM2_NV_Certify` | `TPMS_NV_CERTIFY_INFO { indexName, offset, nvContents }` | NV index contents, e.g. monotonic counters or provisioned data |
| `ATTEST_NV_DIGEST` | 0x801C | `TPM2_NV_Certify` (size=0, offset=0) | `TPMS_NV_DIGEST_CERTIFY_INFO { indexName, nvDigest }` | Digest of a whole NV index (added around rev 1.59) |
| `ATTEST_TIME` | 0x8019 | `TPM2_GetTime` | `TPMS_TIME_ATTEST_INFO { time, firmwareVersion }` | TPM clock and time, for freshness |
| `ATTEST_COMMAND_AUDIT` | 0x8015 | `TPM2_GetCommandAuditDigest` | `TPMS_COMMAND_AUDIT_INFO { auditCounter, digestAlg, auditDigest, commandDigest }` | Which commands the TPM executed |
| `ATTEST_SESSION_AUDIT` | 0x8016 | `TPM2_GetSessionAuditDigest` | `TPMS_SESSION_AUDIT_INFO { exclusiveSession, sessionDigest }` | That a sequence of commands ran in one audit session |

### Key attestation: `CERTIFY` and `CREATION`

The verifier also needs the subject key's `TPMT_PUBLIC`. From it, it recomputes
`Name = nameAlg || H(TPMT_PUBLIC)` and checks that the Name matches. It then reads the `objectAttributes`
that carry the security claims:

- `fixedTPM`: the key can't leave this TPM.
- `fixedParent`: the key can't be re-parented.
- `sensitiveDataOrigin`: the TPM generated the key.
- `restricted`, `sign`, `decrypt`, `userWithAuth`, `adminWithPolicy`, and `authPolicy`.

`CREATION` also needs the `TPMS_CREATION_DATA` (hashed into `creationHash`) and the creation ticket
(`TPMT_TK_CREATION`).

### Platform attestation: `QUOTE`

On its own a Quote only shows a digest over the selected PCRs. To interpret it, the verifier must replay an
event log against `pcrDigest` (see §4).

## 3. TPM evidence that isn't a `TPMS_ATTEST`

- **`TPM2_CertifyX509`** (rev 1.59+, optional and rarely implemented): the TPM fills in and signs a partial
  X.509 TBSCertificate for a loaded key. The output is `addedToCertificate`, `tbsDigest` and a signature,
  which together make a real X.509 certificate signed by the AK. It's key attestation in PKIX form and may
  fit well next to `pkixattest`.
- **`TPM2_MakeCredential` / `TPM2_ActivateCredential`:** a protocol, not a piece of evidence. It proves the
  AK is in the same TPM as the EK, and is the usual way to bootstrap trust in an AK when there's no AK
  certificate.
- **`TPM2_ReadPublic` / `TPM2_GetCapability`:** unsigned, so they're inputs only, not evidence.

## 4. Companion artefacts (TCG specs outside the Library spec)

A verifier needs these to build a trust chain or appraise the evidence.

- **EK certificate** (TCG EK Credential Profile): the TPM manufacturer's root of trust. It has SAN directory
  attributes for `tcg-at-tpmManufacturer`, `tpmModel` and `tpmVersion` (2.23.133.2.x).
- **AK / IAK / IDevID certificates** (TCG *TPM 2.0 Keys for Device Identity and Attestation*): defines EKU
  `tcg-kp-AIKCertificate` (2.23.133.8.3) and the TCG-CSR-IDEVID enrollment structure. That structure carries
  `TPM2_Certify` output.
- **Platform Certificate** (TCG Platform Certificate Profile): an X.509 attribute certificate describing the
  platform's components.
- **Event logs** (needed to appraise a Quote):
  - PC Client Platform Firmware Profile crypto-agile log (`TCG_PCR_EVENT2`).
  - Linux IMA.
  - TCG Canonical Event Log (CEL).

## 5. Wrappers that carry TPM evidence in the wild

- **WebAuthn `"tpm"` attestation statement** (§8.3): CBOR containing `ver`, `alg`, `x5c`, `sig`, `certInfo`
  (a `TPMS_ATTEST` of type `CERTIFY`) and `pubArea` (`TPMT_PUBLIC`). `extraData` = H(authData ‖
  clientDataHash). Windows Hello emits this too.
- **Windows Platform Crypto Provider key attestation:** a `TPM2_Certify`-based blob.
- **draft-ietf-lamps-csr-attestation:** has a TPM2 `Certify` example evidence type (`TcgAttestCertify`,
  which bundles the `TPMS_ATTEST`, signature and `TPMT_PUBLIC`). Check the current draft for its exact ASN.1
  and OID.
- **IETF RATS RFC 9683 / RFC 9684 (CHARRA YANG):** quote retrieval for network devices.
- **tpm2-tools output** (`tpm2_certify -o/-s`, `tpm2_quote -m/-s/-o`): raw marshalled `TPMS_ATTEST` plus
  `TPMT_SIGNATURE` files. This is the easiest source of real test vectors, e.g. from swtpm.

## 6. Suggested scope

1. **Core codec:** TPM marshalling primitives, `TPMS_ATTEST` (all 8 arms, since they're cheap to parse),
   `TPMT_SIGNATURE` and `TPMT_PUBLIC`, plus Name computation.
2. **Verify `CERTIFY` first.** Check the signature against the AK, then `magic`, `type` and `extraData`,
   then that the Name matches `pubArea`. Then report `objectAttributes` as claims.
3. **Then `CREATION`**, then `QUOTE`. Only report PCR digests for `QUOTE`; event-log replay is a separate
   project.
4. **Defer** audit, time and NV. `CertifyX509` and the wrappers (WebAuthn, CSR-attestation) come later,
   layered over the core.

### Open question

Which input envelope to accept first: raw tpm2-tools blobs, the WebAuthn `tpm` statement, or the
CSR-attestation `TcgAttestCertify`. That choice decides what `format_sniffer.rs` looks for.
