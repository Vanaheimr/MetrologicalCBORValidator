# Metrological CBOR Validator

[![CI](https://github.com/Vanaheimr/MetrologicalCBORValidator/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/MetrologicalCBORValidator/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/MetrologicalCBORValidator/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/MetrologicalCBORValidator/actions/workflows/nightly.yml)
[![metrological-cbor](https://img.shields.io/npm/v/@vanaheimr/metrological-cbor.svg?label=%40vanaheimr%2Fmetrological-cbor)](https://www.npmjs.com/package/@vanaheimr/metrological-cbor)
[![cose](https://img.shields.io/npm/v/@vanaheimr/cose.svg?label=%40vanaheimr%2Fcose)](https://www.npmjs.com/package/@vanaheimr/cose)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

A static single-page validator for [Metrological CBOR](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/MetrologicalCBOR)
(CBOR tag 44252), in the spirit of the classic JSON validator pages. Everything
runs locally in the browser; nothing is uploaded anywhere.

Two directions, switchable on the page:

- **CBOR → JSON** — paste CBOR as hexadecimal (or Base64) and get
  - a validation verdict (valid deterministic encoding / well-formed but
    lenient / invalid, with the error code and specification clause),
  - every tag-44252 reading, decoded and formatted (`(230.00 ±0.12) V, k=2`),
    COSE payloads included, with its standard uncertainty *u* = *U*/*k*
    where a coverage factor is stated (`u = 0.060 V`),
  - the verdict on every COSE_Sign1 and COSE_Sign signature: against the
    certificate a message carries (`x5chain`), against the COSE_Keys or X.509
    certificates pasted into the key field, and — given a certificate —
    whether the message's chain leads to it,
  - the verdict on every countersignature a COSE_Sign1 carries, on its own:
    a second party vouching for the signature (RFC 9338), checked with that
    party's key, and left unchecked rather than failed when no key with its
    identifier was supplied — and the older countersignature of RFC 8152,
    with the note that it covers the payload but not the signature,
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
  are converted to CBOR tag 44252. Every number keeps the digits it was
  written with: integers of any size stay exact, a number with a fractional
  part becomes a decimal fraction (tag 4) rather than a binary float, and a
  key given twice is refused rather than silently overwritten.

Built on [@vanaheimr/metrological-cbor](https://www.npmjs.com/package/@vanaheimr/metrological-cbor)
and [@vanaheimr/cose](https://www.npmjs.com/package/@vanaheimr/cose).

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

The comparison uses the codec's deterministic re-encoding of the outer
document. Byte strings, including signed payloads, keep their contents.
Underlined bytes differ at that offset. Use **Show first difference** to
jump to the first mismatch or download the deterministic variant separately.

For a detached COSE_Sign1 or COSE_Sign, select the exact original payload
file in **Signatures**. One file applies to all detached signatures and
countersignatures in the document. Embedded payloads remain unchanged.
Editing or replacing the CBOR clears the external payload.

### Keyboard

- Switch direction with Left, Right, Home or End on the tabs.
- In the editor, Ctrl+Enter or ⌘+Enter runs immediately. Escape cancels a run.
- In Structure, Up and Down move between visible rows. Left and Right
  collapse, expand or move to the parent or first child. Enter and Space
  activate the current row. Home and End reach the first and last visible rows.
- In CBOR bytes, use the arrows, Home, End, Page Up and Page Down.

## Reading the results

**Export report (JSON)** saves a local versioned report with
`schemaVersion`, `generatedAt`, `validator`, `mode`, `verdict` and `document`.
The document records byte counts, encoding differences, readings and
individual signature checks. A parsing failure has a null document and
an error verdict. Check the signature statuses separately from the CBOR
verdict. Reports omit raw input files and key fields but may contain
measurement values, paths, key identifiers, certificate names and errors.

The extended JSON rendering keeps unknown tag numbers up to
`9007199254740991` numeric. Larger tags use decimal strings so a JSON
consumer can read all 64 bits. For example, `DB002000000000000100` becomes
`{"cbor:tag":"9007199254740993","cbor:content":0}`.

For COSE_Sign1 with an embedded certificate, the page reports three checks
separately. A signature can match the certificate carried by the message
even when its issuer is unknown. This gives a warning and does not count
towards the verified total. Supply a certificate you already trust to
validate the chain at the current time. The message earns a trusted verdict
only when the complete COSE verification against that anchor succeeds.
A valid chain can still accompany a changed message. The validator uses
the supplied anchors only and does not check revocation.

## Processing limits

Expand **Processing limits** to set the UTF-8 size of the pasted text
(default 512 KiB, range 1–1024 KiB) and nesting depth (default 32, range
1–64). The root has depth zero. For JSON input the generated CBOR must
also fit, including tags introduced by reading detection. Embedded CBOR
shares the depth and item budgets of its parent.

Each run permits 10,000 data items, 1,000 readings, 256 signatures and
64 KiB of verification keys. Embedded byte strings decoded as CBOR have
a combined 2 MiB budget. Generated text and markup are each limited to
2,097,152 characters. The structure panel displays up to 4,000 items and
marks any truncation. The other panels still cover the whole document.

Editing the input cancels the previous worker. You can also press **Cancel**
and retry with Ctrl+Enter or ⌘+Enter in the input. The page stops the
worker after ten seconds. These limits apply to this viewer. Exceeding one
does not determine whether the document is valid.

## Building

Use Node.js 22.15.0 or newer with npm.

```
npm ci
npm run build
```

Webpack writes exactly three static assets to `dist/`:

```
dist/index.html
dist/styles.css
dist/validator.js
```

Serve the three files together over HTTP or HTTPS. The page loads
`validator.js` again as a same-origin Web Worker for decoding, conversion
and signature verification. Allow same-origin workers if your host sets
a Content Security Policy. Opening the HTML directly via `file://` can
block the worker. There is no backend. Because the page is only those three files, the
copyright and license notices of everything bundled into `validator.js` —
the Vanaheimr packages (Apache-2.0) and the `@noble` cryptography (MIT) — are
generated into its head at build time, from the LICENSE and NOTICE files of
exactly the packages webpack bundled.

`npm run watch` rebuilds on change during development, and `npm run serve`
serves `dist/` at http://localhost:8137/ the way a web server would.

## Testing

```
npx playwright install chromium
npm run verify
```

`verify` runs the following checks before building the page.

| Command | Purpose |
| --- | --- |
| `npm run lint` | ESLint for application, tooling and test code |
| `npm run format:check` | Prettier check. Use `npm run format` to apply the formatting |
| `npm run typecheck` | TypeScript strict checking of JSDoc in `src/*.mjs` with the Vanaheimr types |
| `npm run test:unit` | Standalone Node tests for conversion, limits, offsets and reporting |

The DOM and worker entry point remain JavaScript outside the initial
strict type-checking scope. New checked modules can use the same
`.mjs` convention without a separate compilation step.

After building, `verify` checks that `dist/` holds exactly the three deployable files,
loads nothing from another host and carries its license notices, and then drives the built page in a real
browser with [Playwright](https://playwright.dev): the worked examples of the
codec's README decode to the readings they document, malformed and
non-deterministic CBOR is refused or flagged, a tag 44252 that is not a valid
metrological value fails validation, JSON round-trips through CBOR unchanged
with every digit of every number, a COSE signature or countersignature verifies
with the right key or certificate and fails once the message is altered, and the
COSE-signed example verifies in Node with the key it was made from. Any page
error or console error fails the test it happened in. `BROWSERS=all` runs
Chromium, Firefox and WebKit. Playwright also exercises the file and
keyboard workflows and runs axe checks in the empty editor, certificate
view and JSON encoder. Automated checks cover only part of accessibility.

**CI** runs `npm run verify` on every push and pull request — Node 22, 24 and
26 on Linux, Node 22 on Windows and macOS — and keeps the built files of each
green run as a downloadable artifact.

**Nightly** runs what nobody waits for: all three browser engines with every
dependency resolved afresh without the lock file, the newest published
`@vanaheimr/metrological-cbor` and `@vanaheimr/cose` even where their next
0.x minor lies outside the caret ranges, and `npm audit`.

**Dependabot** opens the pull requests that follow: daily for npm — the two
Vanaheimr packages together in one, since COSE re-exports the codec, and the
build and test tooling in another — and weekly for the GitHub Actions.

## License

[Apache License 2.0](LICENSE) and [NOTICE](NOTICE), matching the libraries it
is built on.

Copyright 2026 GraphDefined GmbH
