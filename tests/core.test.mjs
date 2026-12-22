import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CborError, decode, hexToBytes, bytesToHex } from '@vanaheimr/metrological-cbor';
import { CborError as CoseCborError } from '@vanaheimr/cose';
import { prepareJson } from '../src/json.ts';
import { parseBinaryInput, compareEncoding, formatScaled, jsonTag, validateFileSize } from '../src/conversion.ts';
import { rangeLabel, locateBytes, containsByte } from '../src/offsets.ts';
import { inspectDocument, decoderLimits, checkOutput, LimitError } from '../src/limits.ts';
import { validationReport, isVerified } from '../src/report.ts';
import { handleRequest } from '../src/worker.ts';
import { preferredLanguage } from '../src/i18n.ts';
import { explanation } from '../src/diagnostics-de.ts';
import { publicKeys, signedRecord } from './fixtures/signed-record.mjs';
import {
    withUnprotectedChain,
    withTwoSigners,
    secondSigner,
    certificatePem,
    meterKey,
    otherThumbprint,
    withCriticalCertificate,
    signWithCriticalCertificate,
} from './fixtures/unprotected-certificate.mjs';
import { buildExamples } from '../src/examples.ts';
import { CoseSign1, label } from '@vanaheimr/cose';

const request = {
    mode: 'decode',
    text: '',
    keyText: '',
    binary: null,
    payload: null,
    detect: true,
    maxDepth: 32,
    maxKiB: 512,
};

test('language preferences honour saved choices, browser order and the English fallback', () => {
    assert.equal(preferredLanguage('en', ['de-DE']), 'en');
    assert.equal(preferredLanguage('de', ['en']), 'de');
    assert.equal(preferredLanguage('unknown', ['fr-CA', 'DE-CH', 'en']), 'de');
    assert.equal(preferredLanguage(null, ['en-GB', 'de']), 'en');
    assert.equal(preferredLanguage(null, ['fr', 'den']), 'en');
    assert.equal(preferredLanguage(null, []), 'en');
    assert.equal(explanation('ERR_FUTURE', 'Original error'), 'Original error');
});

test('worker results keep byte locations and embedded values across structured cloning', () => {
    const binary = hexToBytes('D818428100');
    const result = structuredClone(handleRequest({ ...request, binary }));
    assert.equal(result.verdict.kind, 'ok');
    const inner = result.embedded.get(result.value.value);
    assert.equal(inner.type, 'array');
    assert.equal(rangeLabel(result.locations.get(inner.items[0])), '4');
    assert.deepEqual(result.bytes, binary);
});

test('worker distinguishes encoding, lenient decoding and parsing failures', () => {
    const encoded = handleRequest({ ...request, mode: 'encode', text: '"5.0 mA"' });
    assert.equal(encoded.hex, 'D9ACDC83C4822018320422');
    assert.equal(encoded.json, null);
    const warning = handleRequest({ ...request, text: '1817' });
    assert.equal(warning.verdict.kind, 'warn');
    assert.equal(warning.strict, false);
    const failure = handleRequest({ ...request, text: '8101FF' });
    assert.match(failure.error, /Invalid CBOR/);
    assert.ok(failure.details.includes('ERR_CBOR_TRAILING_DATA'));
    assert.equal('value' in failure, false);
    const limited = handleRequest({ ...request, text: '818100', maxDepth: 1 });
    assert.match(limited.error, /Processing limit exceeded/);
    assert.equal(limited.diagnostics[0].source, 'limit');
    assert.equal(limited.diagnostics[0].byteOffset, 2);
});

test('worker keeps local offsets out of embedded limit errors and rejects oversized binary inputs', () => {
    const nested = handleRequest({ ...request, text: 'D8184481818100', maxDepth: 2 });
    assert.equal(nested.diagnostics[0].code, 'ERR_CBOR_LIMIT_EXCEEDED');
    assert.equal(nested.diagnostics[0].byteOffset, null);
    for (const field of ['binary', 'payload']) {
        const result = handleRequest({ ...request, maxKiB: 1, [field]: new Uint8Array(1025) });
        assert.match(result.error, /File exceeds 1 KiB/);
        assert.equal(result.bytes, undefined);
    }
});

test('diagnostics distinguish the first byte, EOF and errors outside CBOR', () => {
    for (const [text, source, code, location, byteOffset, clause] of [
        ['FF', 'cbor', 'ERR_CBOR_MALFORMED', 'byte', 0, '5.1'],
        ['18', 'cbor', 'ERR_CBOR_UNEXPECTED_END', 'end', 1, '5.1'],
        ['1817', 'encoding', 'ERR_CBOR_NON_PREFERRED', 'byte', 0, '4.2.1'],
        ['FFF', 'input', 'ERR_INPUT_ENCODING', null, null, null],
        ['{', 'json', 'ERR_JSON_TYPE', null, null, '3.2'],
    ]) {
        const result = handleRequest({ ...request, text, mode: source === 'json' ? 'encode' : 'decode' });
        const [diagnostic] = result.diagnostics;
        assert.deepEqual(diagnostic, {
            code,
            source,
            location,
            byteOffset,
            path: null,
            severity: source === 'encoding' ? 'warning' : 'error',
            clause,
            message: diagnostic.message,
        });
        assert.ok(diagnostic.message.length);
    }
    assert.deepEqual(handleRequest({ ...request, text: '00' }).diagnostics, []);
});

test('reading diagnostics use physical offsets across chunk headers and retain encoding warnings', () => {
    const result = handleRequest({ ...request, text: 'D28440A05F418146D9ACDC820100FF40' });
    assert.deepEqual(
        result.diagnostics.map((d) => [d.code, d.path, d.byteOffset, d.location]),
        [
            ['ERR_UNIT_ID_RESERVED', '$ » payload[0]', 8, 'item'],
            ['ERR_CBOR_INDEFINITE_LENGTH', null, 4, 'byte'],
        ]
    );
});

test('nested messages and countersignatures use distinct locations in the original file', () => {
    const text = signedRecord.replace('D9ACDC84C482221A0012D6870203', 'D9ACDC84C482221A0012D6870003');
    const response = handleRequest({ ...request, text, keyText: Object.values(publicKeys).join('\n') });
    assert.deepEqual(
        response.diagnostics.map((d) => [d.source, d.path, d.byteOffset]),
        [
            ['reading', '$ » payload.readings[0] » payload.energy', 226],
            ['signature', '$', 0],
            ['signature', '$[1][11]', 18],
            ['signature', '$ » payload.readings[0]', 149],
        ]
    );
});

test('a trusted signer whose certificate is not integrity protected is a warning', () => {
    const example = buildExamples().decode.find((entry) => entry.label.en === 'COSE with certificate');
    const message = CoseSign1.parse(hexToBytes(example.value));
    const keyText = certificatePem(message);
    const unprotected = bytesToHex(withUnprotectedChain(message).toBytes());

    // The example protects its x5chain, so trust comes without a warning.
    const protectedResult = handleRequest({ ...request, text: example.value, keyText });
    assert.equal(protectedResult.verdict.kind, 'ok');
    assert.deepEqual(protectedResult.diagnostics, []);

    const result = handleRequest({ ...request, text: unprotected, keyText });
    const [signature] = result.signatures;
    assert.equal(signature.trust, 'trusted');
    assert.equal(isVerified(signature), true);
    assert.deepEqual(
        signature.lines.map((line) => line.kind),
        ['ok', 'ok', 'ok', 'warn']
    );
    assert.match(signature.lines[3].text.en, /neither x5chain nor x5t is in the protected header/);
    assert.match(signature.lines[3].text.de, /Weder x5chain noch x5t steht im geschützten Header/);
    assert.equal(result.verdict.kind, 'warn');
    assert.match(
        result.verdict.message.en,
        /1 trusted via supplied certificate · 1 certificate not integrity protected/
    );
    assert.match(result.verdict.message.de, /1 Zertifikat ohne Integritätsschutz/);
    assert.deepEqual(
        result.diagnostics.map((d) => [d.severity, d.source, d.code, d.path, d.byteOffset]),
        [['warning', 'signature', 'WARN_COSE_CERTIFICATE_UNPROTECTED', '$', 0]]
    );

    // Without a trust anchor nothing is trusted, and only that is reported.
    const untrusted = handleRequest({ ...request, text: unprotected });
    assert.deepEqual(
        untrusted.diagnostics.map((d) => d.code),
        ['WARN_COSE_TRUST_UNCHECKED']
    );
});

test('each COSE_Sign signer is checked against the certificate chain it carries', () => {
    const example = buildExamples().decode.find((entry) => entry.label.en === 'COSE with certificate');
    const single = CoseSign1.parse(hexToBytes(example.value));
    const text = bytesToHex(withTwoSigners(single).toBytes());
    const anchor = certificatePem(single);
    const operatorKey = bytesToHex(secondSigner.publicKey().toBytes());
    const check = (keyText, hex = text) => handleRequest({ ...request, text: hex, keyText });
    const kinds = (result) => result.signatures.map((entry) => entry.lines.map((line) => line.kind));

    // Without keys the embedded certificate is used, but establishes no trust.
    const embedded = check('');
    assert.deepEqual(kinds(embedded), [['ok', 'idle', 'warn'], ['idle']]);
    assert.equal(embedded.signatures[0].trust, 'unchecked');
    assert.equal(embedded.signatures[1].trust, undefined);
    assert.equal(embedded.verdict.kind, 'warn');
    assert.deepEqual(
        embedded.diagnostics.map((d) => [d.code, d.path]),
        [['WARN_COSE_TRUST_UNCHECKED', '$.signatures[0]']]
    );
    assert.ok(embedded.diagnostics[0].byteOffset > 0);

    // The key of one signer is no evidence against the other.
    const other = check(operatorKey);
    assert.deepEqual(kinds(other), [['idle', 'ok', 'idle', 'warn'], ['ok']]);
    assert.match(other.signatures[0].lines[0].text.en, /may be for another signer/);
    assert.equal(isVerified(other.signatures[0]), false);
    assert.equal(isVerified(other.signatures[1]), true);

    const trusted = check(`${anchor}\n${operatorKey}`);
    assert.deepEqual(kinds(trusted), [['ok', 'ok', 'ok'], ['ok']]);
    assert.equal(trusted.signatures[0].trust, 'trusted');
    assert.equal(trusted.signatures[1].trust, undefined);
    assert.match(trusted.signatures[0].lines[2].text.en, /^Signature trusted/);
    assert.equal(trusted.verdict.kind, 'ok');
    assert.match(trusted.verdict.message.en, /2 signatures verified · 1 trusted via supplied certificate/);

    const unprotected = check(
        `${anchor}\n${operatorKey}`,
        bytesToHex(withTwoSigners(single, { protectedChain: false }).toBytes())
    );
    assert.deepEqual(
        unprotected.diagnostics.map((d) => [d.code, d.path]),
        [['WARN_COSE_CERTIFICATE_UNPROTECTED', '$.signatures[0]']]
    );

    // A changed payload fails for both, whatever the chain says.
    const payload = bytesToHex(single.payload);
    const changed = check(`${anchor}\n${operatorKey}`, text.replace(payload, payload.replace('31495341', '32495341')));
    assert.deepEqual(kinds(changed), [['error', 'ok', 'error'], ['error']]);
    assert.equal(changed.signatures[0].trust, 'failed');
    assert.equal(changed.verdict.kind, 'error');
});

test('a crit that names the certificate is met by reading it, with or without a trust anchor', () => {
    const example = buildExamples().decode.find((entry) => entry.label.en === 'COSE with certificate');
    const single = CoseSign1.parse(hexToBytes(example.value));
    const anchor = certificatePem(single);
    const key = bytesToHex(meterKey().toBytes());
    const check = (message, keyText = '') =>
        handleRequest({ ...request, text: bytesToHex(message.toBytes()), keyText });
    const kinds = (result) => result.signatures[0].lines.map((line) => line.kind);

    for (const message of [
        withCriticalCertificate(single, ['x5Chain']),
        withCriticalCertificate(single, ['x5T']),
        withCriticalCertificate(single, ['x5Chain', 'x5T']),
        signWithCriticalCertificate(single, 'signature'),
    ]) {
        const embedded = check(message);
        assert.deepEqual(kinds(embedded), ['ok', 'idle', 'warn']);
        assert.equal(embedded.signatures[0].trust, 'unchecked');
        assert.equal(isVerified(embedded.signatures[0]), false);
        assert.equal(embedded.verdict.kind, 'warn');

        const withKey = check(message, key);
        assert.deepEqual(kinds(withKey), ['ok', 'ok', 'idle', 'warn']);
        assert.equal(withKey.signatures[0].trust, 'unchecked');

        const trusted = check(message, anchor);
        assert.deepEqual(kinds(trusted), ['ok', 'ok', 'ok']);
        assert.equal(trusted.signatures[0].trust, 'trusted');
        assert.equal(trusted.verdict.kind, 'ok');
    }

    // A critical thumbprint has to be compared, not just recognized.
    for (const [thumbprint, reason] of [
        [otherThumbprint(), /does not name the certificate/],
        [label(1), /x5t|COSE_CertHash|thumbprint/i],
    ]) {
        const wrong = withCriticalCertificate(single, ['x5T'], thumbprint);
        for (const keyText of ['', key, anchor]) {
            const result = check(wrong, keyText);
            assert.equal(result.verdict.kind, 'error');
            assert.notEqual(result.signatures[0].trust, 'trusted');
            assert.match(result.signatures[0].lines[0].text.en, reason);
        }
    }

    // Nobody processes a chain in the body of a COSE_Sign, so a crit there is unmet.
    for (const keyText of ['', key, anchor]) {
        const result = check(signWithCriticalCertificate(single, 'body'), keyText);
        assert.equal(result.verdict.kind, 'error');
        assert.notEqual(result.signatures[0].trust, 'trusted');
        assert.match(result.signatures[0].lines[0].text.en, /demands that 'x5chain' be understood/);
    }
});

function inspect(hex) {
    const bytes = hexToBytes(hex);
    const value = decode(bytes, { strict: false });
    const { embedded } = inspectDocument(value, 32, {});
    const ranges = locateBytes(bytes, value, embedded);
    return { bytes, value, embedded, ranges };
}

test('binary input accepts hex, diagnostic, Base64 and URL-safe Base64', () => {
    for (const text of ['0xff:0xfb', "h'FF FB'", '//s=', '__s'])
        assert.equal(bytesToHex(parseBinaryInput(text).bytes), 'FFFB');
    assert.throws(() => parseBinaryInput('123'), /odd/);
    assert.throws(() => parseBinaryInput('!'), /neither/);
});
test('exact scaling retains sign, trailing zeros and extreme exponents', () => {
    assert.equal(formatScaled(-25n, -3), '-0.025');
    assert.equal(formatScaled(12300n, -2), '123.00');
    assert.equal(formatScaled(123n, 2), '12300');
    assert.equal(formatScaled(1n, 10000), '1e+10000');
    assert.equal(jsonTag(9007199254740991n), 9007199254740991);
    assert.equal(jsonTag(9007199254740992n), '9007199254740992');
});
test('deterministic comparison preserves the original and identifies the first difference', () => {
    const { bytes, value } = inspect('A2616201616102');
    const result = compareEncoding(bytes, value);
    assert.equal(result.firstDifference, 2);
    assert.equal(bytesToHex(bytes), 'A2616201616102');
    assert.equal(bytesToHex(result.deterministic), 'A2616102616201');
    assert.equal(compareEncoding(result.deterministic, value).firstDifference, null);
});
test('ranges refer to original bytes including headers, breaks, wide numbers and folded bignums', () => {
    const { value, ranges } = inspect('9F1801F93C00C24201027F61616162FFFF');
    assert.deepEqual(
        value.items.map((child) => rangeLabel(ranges.get(child))),
        ['1–2', '3–5', '6–9', '10–15']
    );
    assert.equal(rangeLabel(ranges.get(value)), '0–16');
});
test('embedded ranges skip the chunk headers of indefinite byte strings', () => {
    const { value, embedded, ranges } = inspect('D8185F4282014102FF');
    const array = embedded.get(value.value);
    const range = ranges.get(array);
    assert.equal(rangeLabel(range), '4–7 (3 data bytes)');
    assert.equal(containsByte(range, 6), false);
    assert.equal(containsByte(range, 7), true);
    assert.equal(rangeLabel(ranges.get(array.items[1])), '7');
});
test('map keys and UTF-8 length use byte positions', () => {
    const { value, ranges } = inspect('A162C3A91801');
    const [key, entry] = value.entries[0];
    assert.equal(rangeLabel(ranges.get(key)), '1–3');
    assert.equal(rangeLabel(ranges.get(entry)), '4–5');
});
test('a leading U+FEFF distinguishes map keys in JSON, byte ranges and the deterministic comparison', () => {
    const result = handleRequest({ ...request, text: 'A261610164EFBBBF6102' });
    assert.equal(result.verdict.kind, 'ok');
    assert.deepEqual(JSON.parse(result.json.plain), { a: 1, '\uFEFFa': 2 });
    const [key] = result.value.entries[1];
    assert.equal(rangeLabel(result.locations.get(key)), '4–8');
    assert.equal(result.comparison.identical, true);
});

test('COSE and the validator share the CBOR error class', () => {
    assert.equal(CoseCborError, CborError);
});

test('extended JSON also limits the combined length of formatted readings', () => {
    // A byte string selects extended JSON, followed by 210 readings of 1e-10000 A.
    const tree = decode(hexToBytes('98D340' + 'D9ACDC82C48239270F0104'.repeat(210)));
    assert.throws(() => prepareJson(tree), { code: 'ERR_JSON_LIMIT_EXCEEDED' });
});

test('JSON expansion stops at the viewer budget without retrying as extended JSON', () => {
    // Each decimal fraction denotes 1 followed by 65,535 zeros.
    const result = handleRequest({ ...request, text: '9820' + 'C48219FFFF01'.repeat(32) });
    assert.match(result.error, /Processing limit exceeded/);
    assert.equal(result.diagnostics[0].source, 'limit');
    assert.equal(result.diagnostics[0].code, 'ERR_JSON_LIMIT_EXCEEDED');
    assert.match(result.errorDe, /JSON-Ausgabe/);
});

test('limits enforce file size, output size and cumulative nesting', () => {
    validateFileSize(1024, 1);
    assert.throws(() => validateFileSize(1025, 1), /exceeds/);
    assert.throws(() => validateFileSize(1, NaN));
    assert.throws(() => checkOutput('x'.repeat(2 ** 21 + 1)), LimitError);
    assert.throws(() => decode(hexToBytes('818100'), { limits: decoderLimits(1) }), /Nesting/);
    assert.throws(() => inspectDocument(decode(hexToBytes('D818428100')), 2, {}), LimitError);
});
test('signature trust and error reports are explicit and JSON serializable', () => {
    const signature = { title: 'signature', path: '$', lines: [{ kind: 'ok', text: 'matches' }] };
    assert.equal(isVerified({ ...signature, trust: 'unchecked' }), false);
    assert.equal(isVerified({ ...signature, trust: 'trusted' }), true);
    const report = validationReport(
        { mode: 'decode', version: '1', codec: '1', cose: '1', detachedBytes: null },
        handleRequest({ ...request, text: '8101FF' })
    );
    assert.equal(JSON.parse(JSON.stringify(report)).document, null);
    assert.equal(report.verdict.kind, 'error');
    assert.equal(report.diagnostics[0].byteOffset, 2);
    assert.equal(report.diagnostics[0].code, 'ERR_CBOR_TRAILING_DATA');
    assert.equal('bytes' in report, false);
});
