# Metrological CBOR Validator

This guide applies to the whole repository. Read `README.md` for user-facing
behaviour, processing limits, the report format and the release steps. The app runs entirely
in the browser. Keep documents, payloads, verification keys and results local.

## Set up and run

Use Node.js 24.11.0 or newer, npm and Rust 1.89 or newer from the repository root.

```sh
npm ci
rustup target add wasm32-unknown-unknown
npx playwright install chromium
npm run verify
```

- `npm run build` checks both TypeScript projects and builds both pages.
  It first runs `npm run build:rust`, whose output the unit tests need too.
  `npm run serve` serves the built files at http://localhost:8137/.
  Use HTTP for local testing so the validation worker can load.
- `npm run watch` rebuilds on edits. Run `npm run typecheck` separately
  when using watch mode.
- Edit source files. Keep generated output in `dist/`, `coverage/`,
  `playwright-report/` and `test-results/` out of commits.

## Where to make changes

| Area | Entry points |
| --- | --- |
| Page and worker startup | `src/index.ts` selects the environment. Both run the same bundle. |
| Editor, imports, cancellation and exports | `src/app.ts`, `src/results.ts` |
| Request and response types | `src/model.ts`, `src/worker.ts` |
| Decoding, encoding and verdicts | `src/validation.ts`, `src/conversion.ts`, `src/json.ts` |
| Pasted hexdumps, external data and private keys | `src/hexdump.ts`, `src/aad-field.ts`, `src/private-keys.ts` |
| Limits and embedded documents | `src/limits.ts`, `src/content.ts` |
| Measurements and COSE verification | `src/readings.ts`, `src/signatures.ts`, `src/cose-countersign.ts`, `src/certificates.ts` |
| Byte positions and linked selections | `src/offsets.ts`, `src/tree.ts`, `src/inspector.ts` |
| Charging session | `src/session.ts` (free of DOM) |
| Manipulation demo | `src/tamper.ts` (free of DOM), `src/demo.ts` |
| Second opinion page | `src/second-opinion.ts`, `src/opinion-page.ts`, `src/opinion.ts` (free of DOM), `src/handover.ts`, `rust/second-opinion/` |
| Diagnostics and reports | `src/errors.ts`, `src/report.ts`, `schemas/validation-report-v1.schema.json` |

Use strict, erasable TypeScript in `src/`, explicit `.ts` extensions for
local imports and `import type` for types. Node tests load the same sources
directly. Keep the worker import graph free of DOM dependencies and its
messages compatible with structured cloning. Keep tooling and tests in
their existing module formats. Follow `.prettierrc.json` and `eslint.config.mjs`.

## Behaviour to preserve

- Delegate CBOR and metrological conversions to `@vanaheimr/metrological-cbor`
  and signature and certificate operations to `@vanaheimr/cose`. Preserve
  number tokens when encoding JSON. A round trip through JavaScript numbers
  can lose precision or decimal scale.
- Retain the original bytes for downloads, signature verification and offsets.
  Keep deterministic re-encoding separate. Byte ranges use a zero-based,
  exclusive end internally and an inclusive end in the UI. Embedded data
  may span multiple chunks. Map offsets back to the original input and
  leave the location null when it cannot be established.
- Keep input, nesting, item, output and time limits effective across embedded
  content and fallback conversions. Propagate limit errors. Ignore replies
  from superseded workers and stale file reads.
- Distinguish document validity, signature verification and certificate
  trust. Only supplied trust anchors establish trust. A verdict that holds
  for a chosen validation time has to name it. Use the exact imported
  bytes for detached payloads. Test missing and mismatched inputs.
- A green verdict means that nothing was left open. Report unverified COSE
  structures as unchecked signatures or notices with a warning diagnostic.
- Keep the Content Security Policy in `src/index.html` free of other hosts
  and inline code. `scripts/serve.mjs` sends the same policy as a header.
  `README.md` and `docs/deployment.md` quote it. Change them together.
  Only `src/second-opinion.html` may run WebAssembly, and neither page may
  connect to anything.
- `src/opinion.ts` and `rust/second-opinion/src/lib.rs` ask their libraries the
  same questions in the same order. Change both together. Show every difference
  as an error and never decide for one side. Agreement takes the colour of the
  validator's verdict. Leave all decoding and cryptography to the libraries.
- Update English and German together. Static text uses `data-de` and related
  attributes in `src/index.html`. For dynamic text use `msg` from `src/i18n.ts`
  with `setText` or `h`. Check accessible names, keyboard navigation and
  switching languages with a document open. Preserve user data and English
  report fields. Treat user-controlled content as text.
- Keep report serialization explicit. Exclude raw documents, payloads and
  key material. Current exports include `diagnostics`. The v1 schema also
  accepts older reports without this field, `document.certificateTime` or `document.externalAadBytes`. Check changes against the schema,
  `tests/report-schema.test.mjs` and the browser download tests.
  `npm run validate:report -- path/to/report.json` checks the report format.

## Verification

Record user-visible changes under `Unreleased` in `CHANGELOG.md`.

- `npm run test:unit` runs the Node tests. Add a regression case for changed
  validation, conversion, offset or report behaviour.
- `npm test` runs Playwright against the existing build. Rebuild first.
  Add user-visible scenarios to `tests/validator.spec.mjs`. Its page fixture
  checks runtime errors and collects counters during coverage runs.
- `npm run verify` runs lint, formatting checks, unit tests, the typed build,
  the distribution check and Playwright. The default browser is Chromium.
  To match the nightly browser matrix, install the other engines with
  `npx playwright install firefox webkit` and set `BROWSERS=all` for that run.
- `npm run coverage` is a separate CI check. It combines Node, Chromium
  and worker coverage using a temporary instrumented build. Inspect
  `coverage/index.html` and the thresholds in `scripts/check-coverage.mjs`.
  Run it separately from Playwright because both use the same test output.
- For dependency changes, update `package.json` and `package-lock.json`
  together. Check `npm ci`, `npm audit` and
  `npm ls @vanaheimr/cose @vanaheimr/metrological-cbor`. COSE re-exports
  the codec's error class. Keep the packages on compatible version ranges
  and verify that npm resolves a single codec instance.
- For the Rust libraries, run `cargo update` in `rust/second-opinion` and check
  that `Cargo.lock` holds a single `metrological-cbor`. Run `cargo fmt` after
  editing. `scripts/build-rust.mjs` fails if a crate has an unknown license.
- Preserve the five-file deployment contract enforced by
  `scripts/check-dist.mjs`. The output consists of `index.html`, `styles.css`
  and `validator.js`, plus `second-opinion.html` and `second-opinion.js`, with
  bundled license notices. `validator.js` must not contain the WebAssembly
  module. Keep runtime assets local.
