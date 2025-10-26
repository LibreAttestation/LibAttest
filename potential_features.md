# Potential Features

(Maybe move this list into a github wiki?)


## Custom Builds

Contact us for custom builds. For example, requests like the following could be contracted from the maintainers:

- Swap a dependency for an equivalent one. For example, a build of libattest on top of a proprietary or FIPS-certified crypto module. Or a build that uses crypto::formats::der instead of rasn for the ASN.1 layer, which could be advantageous if you are embedding libattest into a Rust application that already uses crypto::formats::der and you don't want to carry both libraries.
- If the release binary is still too large, even after optimizing all exposed cargo modules and features, the maintainers could produce custom builds of the dependencies that remove all but the necessary features -- I wonder if the cargo system is flexible enough that we just do that by default?

## Formats

## CMW

### Config file for adding custom claim types

IE parsers will consult the config file for OID mappings, etc.


## Attester 

### Attester can use PKCS#11 signing keys
The AI suggested these things:

- Support for multiple PKCS#11 tokens
- Automatic token discovery and configuration
- Integration with hardware security modules (HSMs)
- Key rotation and management
- Support for different key types (RSA, ECDSA, etc.)

### Attester can use TPM signing keys

Ditto PKCS#11

### Attester FIDO2 / Passkey

Implement the client side of the FIDO2 protocol so that a vendor can use libattest to build a software or hardware FIDO2 / Passkey token.

How would you test this? Even if you could convince a browser (Chrome, Firefox) to recognize something libattest-based as a local FIDO2 token, no web server would accept it because they wouldn't trust the root cert. The FIDO Alliance must have test servers.

### Attester/Server

A TCP server that will listen for attestation requests from clients. ... maybe this is better under the Presenter role?

### Canned measurement collectors

Maybe a module Attester/MeasurementCollector that knows how to go find certain types of measurements, like:

* Dump the hardware configuration (CPU, hard drives, RAM, connected USB devices, etc)
* Dump the OS kernel patch level.
* Point it at some file and it'll attest the hash of that file.
* Attest the presence or absence of some file on disk, or installed linux package or Windows registry entry. IE whether some software is installed, ideally including version ... but need to be careful that this isn't a way to export /etc/passwd.
* Attest the set of running processes (or the presence or absence of a specific process). IE whether some software is running. ... this almost blurs into cloud diagnostic health monitoring; it certainly does if you add CPU and RAM usage.

### Attester/KeyManagement module to do key lifecycle management of the AK

Basically, the value-add here would be to completely hide the cryptography from a developer who is tasked with adding Attestation to their Widget, but only knows enough to be dangerous.

- Keygen in place and CSR
- Import a key and push it to a PKCS#11 or TPM device
- Initial enrollment and key update (support CMP and EST?)

Not all attesters would want this, so this should be in a separate `keymanagement` module.


## Presenter

### Presenter Secure Boot

How difficult is it, from OS user space, to get a Dell or HP laptop or server to caugh up a  Secure Boot attestation? Is there a standard API for this? If AWS or Azure support something you can can call from Docker, this would be great te support as well.

### Presenter TPM 2.0 attest_certify

The TPM 2.0 spec contains a bunch of attestation-related stuff.

* Figure out how to talk to the TPM from Rust and call those APIs.
* Figure out how to pack those into a format, presumably CMW, in conjuction with whatever encoding specs Monty publishes through TCG.

### Presenter TPM PkixAttestation

Create a PkixAttestation describing a key held in a local TPM. I'm on the fence about whether this would be a Presenter or Attester module.
The tricky part will be where to get the Attestation Key from since the TPM's own AK won't sign externally-created data.

### Presenter Android / iOS

What's involved in popping attestation data out of an Android or iOS device? Is there anything where libattest can add value here?

### Presenter FIDO2 / Passkey

Act as a presenter to interact with an underlying FIDO2 / Passkey device. This would involve acting as an intermediary between the FIDO2 server (which is presumably the login page of some website), and the local FIDO2 hardware or software device.

How would you test this? I guess, build a simple web server that prompts the browser for FIDO2 and test it with all the FIDO2 / Passkey token vendors: yubikey, google, apple, microsoft, etc.

## Verifier

## Relying Party

Implement the server side of the FIDO2 protocol.

# Applications

Applications we could build that use LibAttest internall.

## NIST CMVP Endorser

Write a microservice that produces signed versions of a CMVP Certificate web page. Potentially as a simple HTTP REST service?
Idea is that this could be deployed by NIST or by a crypto module vendor.

Input:
  * (offline) take a full JSON copy of the data in the CMVP page.
  * (online) take the Module Name or CMVP Certificate Number and query the NIST website, and scrape the returned page.
  * (config) a signing key (file), or HSM connection handle.

Output:
  * A signed version of the CMVP data (format?? Some custom json thing??)

Also, add a parser / verifier for this to the Verifier module.
