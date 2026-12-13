import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decode, hexToBytes, bytesToHex } from '@vanaheimr/metrological-cbor';
import { parseBinaryInput, compareEncoding, formatScaled, jsonTag, validateFileSize } from '../src/conversion.mjs';
import { rangeLabel, locateBytes, containsByte } from '../src/offsets.mjs';
import { inspectDocument, decoderLimits, checkOutput, LimitError } from '../src/limits.mjs';
import { validationReport, isVerified } from '../src/report.mjs';

function inspect(hex) {
    const bytes = hexToBytes(hex);
    const value = decode(bytes, { strict: false });
    const embedded = inspectDocument(value, 32, {});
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
        { error: 'Invalid CBOR', details: ['ERR_CBOR_TRAILING_DATA'] }
    );
    assert.equal(JSON.parse(JSON.stringify(report)).document, null);
    assert.equal(report.verdict.kind, 'error');
});
