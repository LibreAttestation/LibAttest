# PlainJSON Format

The Plain JSON exporter is proprietary to this library and is mainly useful for debugging and testing. It produces data in the following format:

```json
{
  "claims": [
    ...
    <claims>
    ...
  ],
  "signature": "<base64 signature>",
  "certs": ["<base64 certificate"]
}
```

The claims require String keys and support values the basic JSON types: String, Int, Bool, Null and Arrays.

The signature is computer over the raw JSON Array content of the claims.

While simple, this format does offer basic cryptographic protection equivalent to a datached signature. It is recommended for testing and debugging purposes, but if it did find its way into a production environment, it would not be catestrophic. That said, for reasons of interoperability with other software as well as future versions of this software, for cryptographic agility, and for stronger binding of the signature to the content, an attestation format based on a standardized cryptographic envelop such as JWT or PKCS#7 / CMS is recommended.

