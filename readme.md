# LibAttest

The source code is structured according to the roles of the RATS Architecture [RFC9334]:


~~~aasvg
.------------------------------------.
| Attester (Device)                  |
|    .----------------.              |
|    | Attesting      |              |
|    | Environment    |              |           |
|    '--------------+-'              |
|                   |                |
|           Collect |                |
|            Claims |                |
|                   |                |
|                   v                |
|       .-----------------------.    |
|       |      Attesting        |    |
|       |     Environment       |    |
|       '-----------------------'    |
|              ^    |                |
'--------------+----+----------------'
   Attestation |    | Attestation
       Request |    | 
               |    v
        .-----------------.                 .-----------------.
        |    Presenter    +---------------->|    Recipient /  |
        |                 |                 |     Verifier    |
        '-----------------' Usage Protocol  '-----------------'
~~~
{: #fig-arch title="Architecture"}

* **Attester**: This role includes the base code for producing attestations according to the supported formats with evidence or endorsement claims provided by the caller. This is intended to be a framework library to be embedded within a hardware product. It also includes complete attester implementations that can construct their own payloads:
  * **hsm_sim**: A simulator for development purposes where Evidence is signed by a signing key whose private key is published in the source code.
* **Presenter**: This role fulfills sits in between the Attester and the Verifier and may include functionality such as creating Attestation requests to be handed to the Attester, or embedding the returned attestation data object inside a carrier protocol such as a CSR. The exact behaviour of the presenter will vary by sub-module.
* **Verifier**: This role validates the Attestation object according to a given Appraisal Policy. The source code for this module holds verifier logic specific to each supported attestation data format, proprietary payload types, and named and custom appraisal policies.



All roles are included in the standard library and CLI builds. Custom builds can choose which roles and message formats to include in order to optimize for lightweight devices that only fulfill certain RATS roles and want to optimize for codespace and generally reduce code surface.