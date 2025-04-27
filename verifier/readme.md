# Attest Tool Verifier

```
$ attesttool ver -f <format> -a <appriasalPolicy> -acfg <cfgFile> -cacerts <file> -o <outputForm>
```

args:
  
* *-f <format>*: The name of a supported format as which the tool should attempt to parse the provided data. By default, all supported formats will be attempted in alphabetical order, but it is more secure and leads to better debuggability for the caller to specify the expected format.
* *-a <appriasalPolicy>*: A named appraisal policy.
* *-acfg <cfgFile>*: A custom appraisal policy as specified in a config file.
* *-cacerts <file>*: A DER or PEM file containing a list of root certificate authorities that act as the root-of-trust for this verification. Each verification module may include a cecerts file. This command-line option overrides the default cacerts file for that module.
* *-o <outputForm>*: The format in which `attesttool ver` should return the appraisal data. Supported formats are:
    * *json*: Results are returned as a JSON object. This is the default format. All verifier modules MUST implement this.
    * *cbor*: Results are returned as CBOR object. When returned over a command-line, they are base64 encoded.
    * *der*: Results are returned as CBOR object. When returned over a command-line, they are base64 encoded.
    * *pretty*: Attempts to pretty-print the attestation object according to the pretty-printer for its native encoding (JSON, CBOR, DER).
    * *raw*: Echoes the raw attestation object verbatim.
    * *bool*: No data is returned, only a boolean to indicate whether the verification succeeded or not. On the command-line, this produces no output as the command's exit status already contains the bool result.


The CLI will always return a success / fail exit status to indicate whether the verification was successful, regardless of the outputForm selected.

