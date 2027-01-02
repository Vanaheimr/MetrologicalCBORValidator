# Metrological CBOR Validator

[![CI](https://github.com/Vanaheimr/MetrologicalCBORValidator/actions/workflows/ci.yml/badge.svg?branch=master&event=push)](https://github.com/Vanaheimr/MetrologicalCBORValidator/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush)
[![Nightly](https://github.com/Vanaheimr/MetrologicalCBORValidator/actions/workflows/nightly.yml/badge.svg?branch=master)](https://github.com/Vanaheimr/MetrologicalCBORValidator/actions/workflows/nightly.yml?query=branch%3Amaster)
[![metrological-cbor](https://img.shields.io/npm/v/@vanaheimr/metrological-cbor.svg?label=%40vanaheimr%2Fmetrological-cbor)](https://www.npmjs.com/package/@vanaheimr/metrological-cbor)
[![cose](https://img.shields.io/npm/v/@vanaheimr/cose.svg?label=%40vanaheimr%2Fcose)](https://www.npmjs.com/package/@vanaheimr/cose)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**[Open the Metrological CBOR Validator](https://vanaheimr.github.io/MetrologicalCBORValidator/)**

A static single-page validator for [Metrological CBOR](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/MetrologicalCBOR)
(CBOR tag 44252), in the spirit of the classic JSON validator pages. Everything
runs locally in the browser; nothing is uploaded anywhere.

The [test vector explorer](https://vanaheimr.github.io/MCBORConformanceTests/?tab=vectors)
can open a public CBOR example using [`#cbor=D9ACDC83C4822018320422`](https://vanaheimr.github.io/MetrologicalCBORValidator/#cbor=D9ACDC83C4822018320422).
On first load, the validator accepts up to 32 KiB of plain hexadecimal bytes,
removes the fragment and runs the normal validation. No keys or trust settings
are imported. Use links only for public examples. URLs may appear in browser history.

Two directions, switchable on the page:

- **CBOR → JSON** — paste CBOR as hexadecimal (or Base64, or a
  [hexdump or byte array](#pasting-hexdumps-and-byte-arrays)) and get
  - a validation verdict (valid deterministic encoding / well-formed but
    lenient / invalid, with the error code and specification clause),
  - every tag-44252 reading, decoded and formatted (`(230.00 ±0.12) V, k=2`),
    COSE payloads included, with its standard uncertainty *u* = *U*/*k*
    where a coverage factor is stated (`u = 0.060 V`),
  - the verdict on every COSE_Sign1 and COSE_Sign signature: against the
    certificate a message carries (`x5chain`), against the COSE_Keys or X.509
    certificates pasted into the key field, and — given a certificate —
    whether the message's chain leads to it,
  - the verdict on every countersignature — full (labels 11 and 7) and
    abbreviated (labels 12 and 9) — on `COSE_Sign1`, `COSE_Sign`, individual
    signatures, nested countersignatures, `COSE_Mac0`, `COSE_Mac`,
    `COSE_Encrypt0` and `COSE_Encrypt`, including X.509 chain validation
    against supplied trust anchors (and noting for RFC 8152 where the
    countersignature does not cover the signature or authentication tag),
  - the verdict on `COSE_Mac0` and `COSE_Mac` authentication tags using
    supplied symmetric or private recipient `COSE_Key`s, and optional local
    decryption of `COSE_Encrypt0` and `COSE_Encrypt` (with recursive inspection
    of decrypted CBOR payloads),
  - the structured parse tree, with mCBOR roles (value, unit, prefix,
    uncertainty), unit and SI-prefix names, and COSE_Sign1/COSE_Sign/… buckets
    annotated and their protected headers and payloads decoded inline,
  - the JSON text of metrological-text.md §3.1, with every reading as one
    string (`"230 V"`) and every number with all its digits — or, for what
    that text cannot hold, an extended rendering that says so — and
  - the diagnostic notation of RFC 8949 §8.
- **JSON → CBOR** — paste JSON and get deterministic CBOR as hexadecimal,
  under §3.2 of the same document. Property values that read as metrological
  values (`"1.10 kWh"`, `"(1234.567 ±12.3) kWh, k=2, p=0.95, dist=normal"`)
  are converted to CBOR tag 44252. Integers stay exact and fractional
  numbers use decimal fractions (tag 4). JSON numbers may have up to 1,000
  mantissa digits, including zeros added by a positive exponent. Duplicate
  keys are rejected.

Built on [@vanaheimr/metrological-cbor](https://www.npmjs.com/package/@vanaheimr/metrological-cbor)
and [@vanaheimr/cose](https://www.npmjs.com/package/@vanaheimr/cose).

## Language

Choose **English** or **Deutsch** in the header. On the first visit the
validator uses the first supported language in the browser's preferences
and falls back to English. A manual selection is saved as `mcbor.language`
in local storage. With storage disabled the switch still works for the
current page. Neither language requires a network request.

Switching language updates controls, example labels, diagnostics, signature
checks and accessible names in place. It keeps the input, imported files,
keys, expanded tree nodes and byte selection intact. Validation does not run
again. The CBOR bytes, JSON, metrological notation, paths, error codes and
English version 1 reports remain unchanged. Some technical details supplied
by the codec and COSE libraries use their original English wording.

## Files and byte inspection

Drop one binary CBOR file onto the editor or use **Open .cbor**. The editor
shows its hex and switches to CBOR → JSON. The size limit applies to the
original binary file. Editing the hex turns it into a text input.
**Download .cbor** saves the original bytes in decode mode and the newly
encoded bytes in encode mode.

**Structure** shows zero-based, inclusive byte ranges. Select a row or map
key to highlight its bytes. Select a byte to reveal the most specific
displayed item containing it. Ranges refer to the original encoding,
including headers and breaks. Inside chunked byte strings the highlight
skips the chunk headers. The hex view displays 256 bytes per page and
**Copy** copies the entire document.

Use **Go to byte** in the status line to focus the reported byte, even on
another hex page. The viewer marks errors in red and warnings in amber.
If decoding fails, it still shows the original bytes. **Go to end** targets
the boundary after the last byte when input is missing. **Show item** on
a reading or signature jumps to the start of the affected CBOR item and
reveals its row in Structure. A failed signature check alone cannot identify
which byte changed.

The comparison uses the codec's deterministic re-encoding of the outer
document. Byte strings, including signed payloads, keep their contents.
Underlined bytes differ at that offset. Use **Show first difference** to
jump to the first mismatch or download the deterministic variant separately.

The validator checks readings and signatures inside decoded tag 24 items
and follows nested COSE_Sign1 and COSE_Sign messages in CBOR payloads,
including messages stored as individual byte strings. The page and JSON
report use the same paths, such as `$ » tag 24.energy` and
`$ » payload.readings[0] » payload.energy`. Text keys that are not simple
identifiers use JSON quoting. For example, `$["a.b"]` names a single key
and `$.a.b` names two nested keys. Shortened paths end with `…@` and the
item's byte offset in the original document.

Each signature needs its own matching key or certificate. A malformed
verification key causes an error verdict. A signature that could not be
checked remains unchecked and turns the verdict into a warning
(`WARN_COSE_SIGNATURE_UNCHECKED`), so a green verdict means that nothing was
left open. Unsigned documents ignore the key field.

Several people may sign one message. A supplied key that cannot belong to a
signature leaves it unchecked instead of failing it. That is the case when
its algorithm or curve differs, when it verified the signature of another
signer, or when it is the certificate of a certificate authority. A key
with the key identifier of the signature always counts, and signatures with
the same key identifier count as those of one signer.

The page names what it does not check instead of passing over it:

- `COSE_Encrypt0` and `COSE_Encrypt` messages stay encrypted until you enable
  **Decrypt encrypted messages** (getting `WARN_COSE_NOT_CHECKED` while
  decryption is off; once enabled, supply a symmetric or private recipient
  `COSE_Key` to decrypt and inspect decrypted CBOR payloads locally),
- `COSE_Mac0` and `COSE_Mac` messages require a symmetric or private recipient
  `COSE_Key` and stay unchecked (`WARN_COSE_SIGNATURE_UNCHECKED`) without one;
  verified MACs and AEAD envelopes note that shared keys do not establish
  sender origin to third parties (RFC 9052 §8.2–§8.3),
- abbreviated countersignatures (labels 12 and 9) carry no header parameters
  and require a `COSE_Key` that states its signature algorithm,
- arrays that look like a COSE_Sign1, COSE_Mac0 or COSE_Sign message without
  its CBOR tag get the warning `WARN_COSE_UNTAGGED`.

For a detached COSE_Sign1 or COSE_Sign, select the exact original payload
file in **Signatures**. One file applies to all detached signatures and
countersignatures in the document. Embedded payloads remain unchanged.
Switching modes and choosing JSON examples preserve the imported CBOR
file and external payload. Editing or replacing the CBOR clears the
external payload.

### Pasting hexdumps and byte arrays

Besides plain hexadecimal and Base64, the CBOR input reads

- hexdumps of `xxd`, `hexdump -C`, `od -t x1`, Wireshark and PowerShell's
  `Format-Hex`,
- byte arrays of source code such as `{ 0xD9, 0xAC }`, also with their
  declaration,
- `data:` URLs with Base64.

The status line names the format it recognized. The addresses and the text
column of a hexdump have to match its bytes. Otherwise the page refuses it and
does not guess. It also refuses dumps that leave out repeated rows (`*`) and
those that show words of several bytes, such as `hexdump` without `-C` or
`xxd -e`, because their byte order depends on the computer. Only `xxd -e -g 2`
can go unnoticed: without printable characters its output is the same as an
ordinary dump of other bytes.

### Private keys

A document that contains a COSE_Key with its private or secret part gets the
warning `WARN_PRIVATE_KEY`. Whoever has such a document can sign or decrypt in
the name of the key's owner. A private key in PEM is refused.

### Keyboard

- Switch direction with Left, Right, Home or End on the tabs.
- In the editor, Ctrl+Enter or ⌘+Enter runs immediately. Escape cancels a run.
- In Structure, Up and Down move between visible rows. Left and Right
  collapse, expand or move to the parent or first child. Enter and Space
  activate the current row. Home and End reach the first and last visible rows.
- In CBOR bytes, use the arrows, Home, End, Page Up and Page Down.

## Reading the results

The canonical text and JSON omit a coverage factor equal to one, including
`k=1.00`. Other factors retain their scale. Re-encoding the text can therefore
change the bytes. Use the original binary download for signed records.

**Export report (JSON)** saves a local versioned report with
`schemaVersion`, `generatedAt`, `validator`, `mode`, `verdict`, `diagnostics` and `document`.
The document records byte counts, encoding differences, readings and
individual signature checks. A parsing failure has a null document and
an error verdict. Check the signature statuses separately from the CBOR
verdict. Reports omit raw input files and key fields but may contain
measurement values, paths, key identifiers, certificate names and errors.

The `diagnostics` array is empty for a clean run. Each entry contains
`severity` (`error` or `warning`), `source`, `code`, `message`, an optional
specification `clause` and document `path` (both nullable), plus `byteOffset`
and `location`. Offsets count from zero in the original binary input,
including the headers around nested payloads. A `byte` location records
where the decoder detected the problem. An `item` location identifies the
start of a reading or COSE structure. An `end` location equals the input
length. Both location fields are null when no reliable CBOR position exists,
for example for malformed JSON or a key supplied separately.

The extended JSON rendering keeps unknown tag numbers up to
`9007199254740991` numeric. Larger tags use decimal strings so a JSON
consumer can read all 64 bits. For example, `DB002000000000000100` becomes
`{"cbor:tag":"9007199254740993","cbor:content":0}`.

For a COSE_Sign1 message or a COSE_Sign signature with an embedded
certificate, the page reports three checks separately. A signature can match the certificate carried by the message
even when its issuer is unknown. This gives a warning and does not count
towards the verified total. Supply a certificate you already trust to
validate the chain at the current time or at a time you choose. The message earns a trusted verdict
only when the complete COSE verification against that anchor succeeds.
A valid chain can still accompany a changed message. The validator uses
the supplied anchors only and does not check revocation. A trusted message
gets a warning (`WARN_COSE_CERTIFICATE_UNPROTECTED`) when neither `x5chain`
nor `x5t` is in its protected header. RFC 9360 requires the certificate to
be integrity protected. Without that, the certificate could be replaced by
another one for the same key without breaking the signature. The signature
still counts as verified and trusted.

Every signer of a COSE_Sign message carries its own chain and is judged on
its own. Trust in one signature says nothing about the others. A chain in
the header of the message body names no signer and is ignored. When signers
have different issuers, supply one trusted certificate for each of them.

A countersignature may carry a certificate chain (`x5chain`) too. Without a
trusted certificate it is checked against the embedded certificate and its
trust stays unchecked; supply a trusted certificate to validate the chain at
the chosen or current time, just like a primary signature.

A `crit` header may name `x5chain` or `x5t`. The page meets that demand
without a trusted certificate too, because it reads the chain either way. A
critical `x5t` also has to match the certificate. Otherwise the signature
counts as invalid.

Expand **Inspect certificate** on any certificate-backed signature or
countersignature to view each certificate in its `x5chain` — subject, issuer,
validity period, public key, signature algorithm, serial number, SHA-256
fingerprint, basic constraints, key usages, SANs, policies and critical
extensions — and to copy its SHA-256 fingerprint or download the certificate
(or complete chain) as PEM. Raw certificates are never included in exported
JSON reports.

### Choosing the validation time

Certificates expire, but a measurement may have to be checked years later.
Enter a **Validation time (UTC)** in **Signatures** to validate the chains at
that time instead of the current one. It applies to all chains of the
document and only to them. The rest of the verdict does not depend on it.

The status line and the signature name a chosen time, and an exported report
records the time under `document.certificateTime`, together with whether it
was chosen (`chosen`) or the time of the run (`current`). The field is null
when no chain was validated.

A trusted verdict then means that the chain was valid at that time. It does
not mean that the message was signed at that time. Somebody who obtains the
key of an expired certificate can sign a message today and claim an earlier
date. Choose the time from a source you trust, not from the message alone.

### External data (AAD)

A signer can include data that is not part of the message (`external_aad` in
RFC 9052), for example the number of a contract. Such a signature verifies only
with exactly the same data, and the message does not reveal that any was used.
If a signature fails, the page therefore mentions the possibility.

Enter the data under **External data (AAD)** in **Signatures**: as hexadecimal,
Base64, a hexdump, or as text in double quotes, which is read as UTF-8. The line
below shows how it was read. The data applies to all signatures of the document.
Each one is checked with the data and, where that fails, without it, and says
whether it covers the data. If no signature covers it, the document gets the
warning `WARN_COSE_EXTERNAL_AAD_NOT_COVERED`. An exported report records only
the size of the data, under `document.externalAadBytes`.

### Validating an exported report

The [version 1 JSON Schema](schemas/validation-report-v1.schema.json) uses
Draft 2020-12 and has no external schema dependencies. After `npm ci`, run
the following command from the repository root with the path to your export.

```sh
npm run validate:report -- validation.json
```

The command runs Ajv locally, including date-time validation. Exit code
`0` means the file matches the schema, `1` indicates a schema violation and
`2` indicates a usage, file or JSON parsing error. A report that describes
invalid CBOR can be a valid report. Inspect `verdict.kind`, `diagnostics` and
the individual signature checks to determine the validation outcome.
Schema validation alone cannot establish that the input or signatures are genuine.

The schema accepts earlier version 1 reports without `diagnostics`,
`document.certificateTime` or `document.externalAadBytes`. Current exports always include them. All objects have closed property sets.
The schema and Ajv stay outside the files deployed to the browser.

## Checking a charging session

If a document holds a start or an end reading of a charging transaction, the
page shows the panel **Charging session**. It recognizes maps as in the signed
example of the specification: `context` is `Transaction.Begin` or
`Transaction.End`, next to `time`, `meter`, `energy` and `transaction`. Both
readings may stand in one document, such as the example **Signed
transaction**. Otherwise add the document with the other reading under
**Second document**. It is checked with the same keys and limits.

The page checks that

- the innermost signature around each reading is valid,
- both readings name the same meter and are signed with the same key,
- both name the same transaction, and so does the station that bundles them,
- the end reading is newer than the start reading,
- the meter did not count backwards.

The amount is the exact decimal difference in the unit and prefix of the start
reading. Nothing is converted between Wh and J. The errors of two readings of
one meter are related, and tag 44252 does not state how much. The page
therefore gives the bounds of the standard uncertainty of the amount, |u₁ − u₂|
and u₁ + u₂, and no single value.

The session is confirmed only if nothing was left open in either document. If
it does not add up, an otherwise green verdict turns into a warning
(`WARN_CHARGING_SESSION`). The JSON report contains this warning, but not the
amount or the second document. The result is a technical check. It does not
replace an assessment under calibration law.

## Trying a manipulation

Open **Try a manipulation** below the status line to see what a signature is
good for. Each button flips a single bit in the reading, the payload, a
header, the signature or the countersignature. **Change one bit of this
byte** under **CBOR bytes** does the same for any selected byte. The page
then checks both documents with the same keys and shows what changed: the
reading, the status of every signature and whether a check noticed it.

Without a confirmed signature nobody notices a changed reading. With one,
the signature check fails. A header that is not protected can often be
changed unnoticed, because the signature does not cover it.

Every change starts from the original, which **Restore the original** brings
back. The status line marks a changed document, and the page offers neither
its download nor its report.

## Getting a second opinion

**Get a second opinion** below the status line opens `second-opinion.html`. It
checks the same document with two programs that were written independently: the
TypeScript libraries of the validator and the Rust libraries
[MetrologicalCBOR.RS](https://github.com/Vanaheimr/MetrologicalCBOR.RS) and
[COSE.RS](https://github.com/Vanaheimr/COSE.RS), built as WebAssembly. A table
compares

- whether the document can be read and whether its encoding is deterministic,
- the text of every reading,
- which of the supplied keys confirm each signature and countersignature, and
  whether it covers the external data,
- whether a signature matches the certificate it carries, and whether the chain
  leads to a certificate you supplied.

The validator hands over the original bytes, the keys, the external payload, the
external data and the chosen validation time. They stay in memory and never become part of an
address. You can also open the page directly and paste a document.

A difference is an error, and the page does not settle it in favour of one
program. If both agree, the colour is that of the validator's own verdict,
because both may also agree that a signature is wrong. The page does not compare
what the validator lists as unchecked, nor the charging session.

A second opinion uncovers programming errors. It does not protect against a
manipulated page, which could fake both results, or against a misunderstanding
of the specification that both programs share.

Some differences are known. COSE.RS refuses Ed25519 and Ed448 signatures with
points of small order, which COSE.TS accepts. Signatures made in the ordinary way
have none. The Rust codec reads only maps whose keys are integers or texts.

## Processing limits

Expand **Processing limits** to set the UTF-8 size of the pasted text
(default 512 KiB, range 1–1024 KiB) and nesting depth (default 32, range
1–64). The root has depth zero. For JSON input the generated CBOR must
also fit, including tags introduced by reading detection. Embedded CBOR
shares the depth and item budgets of its parent.

Each run permits 10,000 data items, 1,000 readings, 256 signatures, 256
unchecked COSE messages, 64 KiB of verification keys and 64 KiB of external data. A single COSE_Sign
message may use the whole signature budget. Embedded byte strings decoded as CBOR have
a combined 2 MiB budget. Generated text and markup are each limited to
2,097,152 characters. The codec also applies this budget during JSON
conversion. A limit error stops conversion before the extended JSON fallback.
The structure panel displays up to 4,000 items and
marks any truncation. The other panels still cover the whole document.

Editing the input cancels the previous worker. You can also press **Cancel**
and retry with Ctrl+Enter or ⌘+Enter in the input. The page stops the
worker after ten seconds. These limits apply to this viewer. Exceeding one
does not determine whether the document is valid.

## Building

Use Node.js 24.11.0 or newer with npm. The second opinion also needs
[Rust](https://rustup.rs/) 1.89 or newer with the WebAssembly target:

```
rustup target add wasm32-unknown-unknown
```

The validator and COSE share one copy of `@vanaheimr/metrological-cbor`
so both use the same CBOR error class. After updating either library,
check with `npm ls @vanaheimr/cose @vanaheimr/metrological-cbor`.

```
npm ci
npm run build
```

`npm run build:rust` builds `rust/second-opinion` as WebAssembly. `Cargo.lock`
pins both Rust libraries to a commit. Webpack then writes exactly five static
assets to `dist/`:

```
dist/index.html
dist/styles.css
dist/validator.js
dist/second-opinion.html
dist/second-opinion.js
```

Serve the files together over HTTP or HTTPS. [Hosting the validator](docs/deployment.md)
has tested settings for nginx, Apache and Caddy. The WebAssembly module is part of
`second-opinion.js`, which is why that file is large (about 600 KB compressed).
The validator itself never loads it. The page loads
`validator.js` again as a same-origin Web Worker for decoding, conversion
and signature verification. Opening the HTML directly via `file://` can
block the worker. There is no backend. Because nothing else is deployed, the copyright and
license notices of everything bundled into a script are generated into its head
at build time, from the LICENSE and NOTICE files of exactly the packages webpack
bundled: the Vanaheimr packages (Apache-2.0) and the `@noble` cryptography (MIT),
and in `second-opinion.js` also the Rust crates (MIT, BSD-3-Clause and
Apache-2.0).

### Content Security Policy

`index.html` contains a policy that allows the page's own script, worker and
stylesheet and nothing else. The browser refuses every other connection of
the page, including uploads. A worker does not inherit this policy. It obeys
the HTTP header sent with `validator.js`. Send the same policy with `index.html`,
`styles.css` and `validator.js` to cover the worker and to keep other sites from
framing the page:

```
Content-Security-Policy: default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'
```

`second-opinion.html` differs in one point: it may run WebAssembly. It cannot
connect to anything either. Send this policy with `second-opinion.html` and
`second-opinion.js` only, so that the validator keeps the stricter one:

```
Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'
```

`npm run serve` sends these headers. A stricter policy of your own must still
allow same-origin workers.

`npm run watch` rebuilds on change during development, and `npm run serve`
serves `dist/` at http://localhost:8137/ the way a web server would.

## Testing

```
npx playwright install chromium
npm run verify
```

`verify` runs the following checks and builds the pages.

| Command | Purpose |
| --- | --- |
| `npm run lint` | ESLint for application, tooling and test code |
| `npm run format:check` | Prettier check. Use `npm run format` to apply the formatting |
| `npm run typecheck` | Strict TypeScript checks for the application and the worker with the Vanaheimr types |
| `npm run test:unit` | Standalone Node tests for worker responses, conversion, limits, offsets, reporting, schema validation and the second opinion. It needs the output of `npm run build:rust` |

The application uses TypeScript throughout `src/`. Webpack bundles the
TypeScript sources directly. Node runs the same modules in the unit tests.
Keep syntax erasable and use explicit `.ts` extensions for local imports.
ESLint checks executable code after Node strips types, preserving source
positions. TypeScript checks types and unused imports.

`index.ts` starts the page or worker from the same bundle. `model.ts` defines
the request and response shared between `app.ts` and `worker.ts`. A separate
`tsconfig.worker.json` checks the worker and its dependencies without DOM
types. `validation.ts` coordinates decoding, readings and signature checks.
`signatures.ts` delegates cryptography to COSE. The page renders the result
through `results.ts`, `tree.ts` and `inspector.ts`.

`second-opinion.ts` does the same for the second opinion page. `opinion.ts` asks
the TypeScript libraries and `rust/second-opinion/src/lib.rs` the Rust libraries
the same questions in the same order, and `opinion.ts` compares the answers.

After building, `verify` checks that `dist/` holds exactly the five deployable files,
loads nothing from another host, sets its Content Security Policy and carries its license notices, and then drives the built page in a real
browser with [Playwright](https://playwright.dev): the worked examples of the
codec's README decode to the readings they document, malformed and
non-deterministic CBOR is refused or flagged, a tag 44252 that is not a valid
metrological value fails validation, JSON numbers retain their precision
within the codec limits, a COSE signature or countersignature verifies
with the right key or certificate and fails once the message is altered, and the
COSE-signed example verifies in Node with the key it was made from. Any page
error or console error fails the test it happened in. `BROWSERS=all` runs
Chromium, Firefox and WebKit. Playwright also exercises the file and
keyboard workflows and runs axe checks in the empty editor, certificate
view and JSON encoder. Automated checks cover only part of accessibility.

### Code coverage

After installing Chromium, run `npm run coverage` to measure coverage and
enforce the same minimums as CI. This command combines Istanbul counters
from the Node tests, the Chromium page and each worker that returns a
result. It builds a separate instrumented bundle and leaves `dist/` untouched.
The report includes all executable TypeScript in `src/`, including modules
never imported by a test. Type declarations, dependencies, tests and build
scripts are outside the measurement.

| Metric | Minimum |
| --- | ---: |
| Lines | 95% |
| Statements | 92% |
| Functions | 95% |
| Branches | 85% |
| Lines in each individual file | 80% |

Open `coverage/index.html` to see uncovered code. The same run produces
`coverage/lcov.info` and `coverage/coverage-summary.json`. A missing report
or a result below any minimum fails the command.

### Continuous integration

**CI** runs `npm run verify` on pushes to `master` and `main` and on pull
requests with Node.js 24.11.0 and the latest 24.x and 26.x on Linux, plus
the latest 24.x on Windows and macOS. The Linux job with Node.js 24.11.0
then runs `npm run coverage`. It publishes the
results in the job summary and keeps the `coverage` artifact for 14 days,
even if a minimum is missed. The deployable files are available as a
separate artifact after the checks pass.

**[Deploy GitHub Pages](.github/workflows/pages.yml)** publishes the five files
in `dist/` on pushes to `master` or `main` and on manual runs from either
branch. See [GitHub Pages setup and hosting limits](docs/deployment.md#github-pages).

**Nightly** runs what nobody waits for: all three browser engines with every
dependency resolved afresh without the lock file, the newest published
`@vanaheimr/metrological-cbor` and `@vanaheimr/cose` even where their next
0.x minor lies outside the caret ranges, the newest commits of the Rust
libraries, and `npm audit`.

**Dependabot** opens the pull requests that follow: daily for npm — the two
Vanaheimr packages together in one, since COSE re-exports the codec, and the
build and test tooling in another — and weekly for the Rust crates and the
GitHub Actions.

## Releasing

The version in `package.json` appears in the footer, the license banners and
exported reports. It follows [Semantic Versioning](https://semver.org/). A
change that existing reports or the hosting settings do not survive is a major
one.

1. Set the version with `npm version <version> --no-git-tag-version`.
2. In `CHANGELOG.md`, move the entries under `Unreleased` to the version and
   date it.
3. Commit, push and wait until **CI** and **Nightly** have passed for exactly
   this commit. Start **Nightly** by hand for it.
4. Download the artifact `MetrologicalCBORValidator` of that CI run. Release
   these files rather than a build of your own, because they are the tested
   ones.
5. Tag the commit as `v<version>` and push the tag to every remote.
6. Create the release on GitHub with the archive, its SHA-256 checksum and the
   section of the changelog.
7. Update the hosted page and check it with `scripts/check-host.mjs`.

## License

[Apache License 2.0](LICENSE) and [NOTICE](NOTICE), matching the libraries it
is built on.

Copyright 2027 GraphDefined GmbH
