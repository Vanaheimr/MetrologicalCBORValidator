# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Version 1.0.0 is the first release. Every build before it already calls itself
1.0.0 as well, in the footer and in exported reports. The entries before the
release are therefore listed by date.

## [Unreleased]

### Added

- A [GitHub Pages workflow](.github/workflows/pages.yml) builds, tests and
  deploys the validator and its second opinion page from `master` or `main`.

### Fixed

- Both German input placeholders now use the compact abbreviation `z.B.`.
- The validator and the Rust second opinion refuse certificates with
  nonzero unused bits or trailing zero bits in keyUsage. The TypeScript
  build now uses the published npm releases `@vanaheimr/cose` 0.21.0 and
  `@vanaheimr/metrological-cbor` 0.16.0 directly, replacing the temporary
  vendored tarball.

## [1.0.0] - not released yet

The entries compare with the state of 2026-12-22.

### Added

- A [guide to hosting the page](docs/deployment.md) with settings for nginx,
  Apache and Caddy. `scripts/check-host.mjs` checks a server.

- `COSE_Mac0` and `COSE_Mac` messages are verified with supplied symmetric or
  private recipient keys (including detached payloads and `external_aad`), and
  `COSE_Encrypt0` and `COSE_Encrypt` messages can optionally be decrypted in the
  browser and their decrypted CBOR inspected recursively. Arrays that look like
  a COSE message without its tag get the warning `WARN_COSE_UNTAGGED`. Built-in
  examples include `COSE_Mac0` and `COSE_Encrypt0` records.
- Full and abbreviated countersignatures (RFC 9338 labels 11 & 12 and RFC 8152
  labels 7 & 9) are verified on `COSE_Sign1`, `COSE_Sign`, individual
  `COSE_Signature` items, nested countersignatures, `COSE_Mac0`, `COSE_Mac`,
  `COSE_Encrypt0` and `COSE_Encrypt`.
- Certificate chains (`x5chain`) carried by countersignatures are validated
  against supplied trust anchors (including chosen validation time and RFC 9360
  protection warnings), in both the validator and the second opinion.
- An expandable certificate inspector in **Signatures** shows every certificate
  of an embedded `x5chain` (subject, issuer, validity period, public key,
  signature algorithm, serial number, SHA-256 fingerprint, basic constraints,
  key usages, SANs, policies and critical extensions), with SHA-256 copy and
  PEM download buttons.
- `index.html` has a Content Security Policy that refuses every connection of
  the page to other hosts and every upload. The README names the header that
  covers the worker as well.
- `SECURITY.md` and this changelog.
- The time at which certificate chains have to be valid can be chosen, so that
  older messages can be checked after their certificate expired. The verdict
  names a chosen time, and reports record it as `document.certificateTime`.
- A charging session is checked from its start to its end reading: signatures,
  meter, transaction, order in time and the exact amount of energy. The end
  reading may stand in a second document. A session that does not add up gets
  the warning `WARN_CHARGING_SESSION`.
- The signed transaction of the specification is one of the examples.
- A demo flips a single bit of a document and shows which check notices it.
  The original can be restored at any time.
- A second opinion on a page of its own, `second-opinion.html`. It checks a
  document with the Rust libraries as WebAssembly too and shows whether both
  programs agree. The validator hands over the document in memory.
- Signatures that cover external data (`external_aad`) can be verified. Enter
  the data in **Signatures**. A failed signature mentions the possibility, and
  data that no signature covers gets the warning
  `WARN_COSE_EXTERNAL_AAD_NOT_COVERED`. Reports record its size as
  `document.externalAadBytes`. The second opinion checks the same.
- A document with a private or secret COSE_Key gets the warning
  `WARN_PRIVATE_KEY`. Before, it was green. A private key in PEM is refused by
  name.
- Hexdumps of the usual tools, byte arrays of source code and `data:` URLs can
  be pasted.

### Changed

- The deployable files are five instead of three. `second-opinion.html` and
  `second-opinion.js` need a policy of their own, see the README. Building them
  needs Rust.
- **A signature that was not checked turns the verdict into a warning**, with
  the diagnostic `WARN_COSE_SIGNATURE_UNCHECKED` and a count in the status line.
  Before, such a document was green.
- A supplied key that belongs to another signer of the same message leaves a
  signature unchecked. Before, it counted as invalid.

### Fixed

- The byte range of a selected row in Structure is readable in dark mode.
- A list such as `0x9, 0xA` is two bytes. Before, it was read as `9A`.
- One COSE_Sign message can hold 256 signatures, as documented. Before, the
  limit was 64, and a message above it was reported as an invalid signature.
  Exceeding the limit is now reported as a limit.

## Before the first release

### 2026-12-22

- A `crit` header that names `x5chain` or `x5t` is met without a trust anchor.
- Every signer of a COSE_Sign message is checked against the certificate chain
  it carries.
- A trusted certificate that is not integrity protected gets the warning
  `WARN_COSE_CERTIFICATE_UNPROTECTED`.
- COSE 0.20.0 and metrological-cbor 0.15.0.

- The content of tag 24 is validated, and readings keep their offsets in the
  original file.

### 2026-12-13 to 2026-12-14

- Binary files can be opened, inspected byte by byte and downloaded.
- Validation reports can be exported and follow a JSON Schema.
- The page speaks English and German.
- The sources are TypeScript, and validation runs in a web worker with limits.

### 2026-11-02 to 2026-11-05

- COSE_Sign1 and COSE_Sign signatures and the countersignatures of RFC 9338
  and RFC 8152 are verified.
- JSON numbers keep all their digits in both directions.
- Readings show their standard uncertainty.

### 2026-10-29

- An invalid tag 44252 item fails the validation.
- License notices of all bundled packages are part of `validator.js`.

### 2026-08-22

- First version.
