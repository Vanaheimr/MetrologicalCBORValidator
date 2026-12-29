# Security Policy

## Reporting a vulnerability

Please report security issues privately, either to
**achim.friedland@graphdefined.com** or through GitHub's
[private vulnerability reporting](https://github.com/Vanaheimr/MetrologicalCBORValidator/security/advisories/new).

Do not open a public issue for a vulnerability. Do not send real measurement
records or private keys. A made-up document that shows the problem is enough.

We aim to acknowledge a report within three working days and to ship a fix or
a mitigation plan within 30 days.

## Supported versions

The latest release and the current `master` receive fixes. A fix is published as
a new release. If you host a copy of the page,
[update it](docs/deployment.md#updating) after each one.

## What counts as a vulnerability here

People use this page to decide whether to believe a signed measurement, and
the documents they paste may come from somebody hostile. The following are
security issues, not merely bugs:

- **A verdict that says too much.** A changed message, a wrong key or an
  untrusted certificate that is shown as verified or trusted, or a green
  verdict although a signature was not checked.
- **Data that leaves the browser.** Documents, payloads, keys and results stay
  on the device. Any request that carries them elsewhere breaks that promise,
  and so does an exported report with raw documents or key material.
- **Code or markup in a document that the page runs or renders.** Everything in
  a document is text.
- **A second opinion that hides a difference.** The page shows agreement although
  the two programs came to different results, or although one of them did not run.
- **Input that gets around the limits.** Each run has limits for size, nesting,
  items and output and ends after ten seconds.

## What the page does not promise

- It does not check revocation. It validates certificates at the current time
  or at the time you choose, and it cannot tell when a message was signed. A
  chain leads only to the certificates you supply.
- MAC verification (`COSE_Mac0`, `COSE_Mac`) and optional decryption
  (`COSE_Encrypt0`, `COSE_Encrypt`) require secret keys and stay local in the
  browser; they prove integrity only to holders of the key, not sender origin
  to a third party. Untagged COSE-like arrays are not verified and get a
  warning.
- A second opinion uncovers errors in one of the two programs. It does not
  protect against a changed page, which could fake both results.
- Whoever serves the page can change it. Build it yourself or use a host you
  trust. The [README](README.md#content-security-policy) names the HTTP header
  that also covers the worker.

## Where to report related issues

- The CBOR codec:
  [MetrologicalCBOR.TS](https://github.com/Vanaheimr/MetrologicalCBOR.TS/blob/master/SECURITY.md)
- COSE and X.509:
  [COSE.TS](https://github.com/Vanaheimr/COSE.TS/blob/master/SECURITY.md)
- The Rust libraries of the second opinion:
  [COSE.RS](https://github.com/Vanaheimr/COSE.RS) and
  [MetrologicalCBOR.RS](https://github.com/Vanaheimr/MetrologicalCBOR.RS)
- The cryptographic primitives: the `@noble` libraries, and in Rust the crates
  that `rust/second-opinion/Cargo.lock` lists

If you are unsure where an issue belongs, report it here.
