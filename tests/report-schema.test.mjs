import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { validationReport } from '../src/report.ts';
import { handleRequest } from '../src/worker.ts';
import { publicKeys, signedRecord } from './fixtures/signed-record.mjs';
import { validateReport } from '../scripts/report-schema.mjs';
import { assertCurrentReport } from './report-schema.mjs';

const require = createRequire(import.meta.url);
const versions = {
    version: require('../package.json').version,
    codec: require('@vanaheimr/metrological-cbor/package.json').version,
    cose: require('@vanaheimr/cose/package.json').version,
};

// Exercise the real worker and report allowlist, including JSON's treatment of undefined.
function exported(text, options = {}) {
    const request = {
        mode: 'decode',
        text,
        keyText: '',
        binary: null,
        payload: null,
        detect: true,
        maxDepth: 32,
        maxKiB: 512,
        ...options,
    };
    const report = validationReport(
        { ...versions, mode: request.mode, detachedBytes: request.payload?.length ?? null },
        handleRequest(request)
    );
    const json = JSON.parse(JSON.stringify(report));
    assertCurrentReport(json);
    return json;
}

function rejects(original, changes) {
    for (const [description, change] of Object.entries(changes)) {
        const copy = structuredClone(original);
        change(copy);
        assert.equal(validateReport(copy), false, description);
    }
}

test('v1 covers encoded and decoded documents, warnings, invalid readings and fatal errors', () => {
    assert.equal(exported('"5.0 mA"', { mode: 'encode' }).document.readings[0].ok, true);
    assert.deepEqual(exported('00').diagnostics, []);
    assert.equal(exported('1817').document.firstDifference, 0);
    assert.equal(exported('D9ACDC820100').document.readings[0].ok, false);
    for (const [text, options] of [['18'], ['FF'], ['FFF'], ['{', { mode: 'encode' }], ['818100', { maxDepth: 1 }]]) {
        const report = exported(text, options);
        assert.equal(report.document, null);
        assert.equal(report.verdict.kind, 'error');
    }
});

test('tag 24 readings contribute once to the verdict with offsets in the original document', () => {
    for (const [hex, path, offset] of [
        ['D81846D9ACDC820100', '$ » tag 24', 3],
        ['D81849D81846D9ACDC820100', '$ » tag 24 » tag 24', 6],
        ['D8185F43D9ACDC43820100FF', '$ » tag 24', 4],
        ['D28440A049D81846D9ACDC82010040', '$ » payload » tag 24', 8],
    ]) {
        const report = exported(hex);
        assert.equal(report.verdict.kind, 'error');
        assert.deepEqual(
            report.document.readings.map((r) => [r.path, r.ok]),
            [[path, false]]
        );
        assert.deepEqual(
            report.diagnostics.filter((d) => d.source === 'reading').map((d) => [d.code, d.path, d.byteOffset]),
            [['ERR_UNIT_ID_RESERVED', path, offset]]
        );
    }
    assert.equal(exported('D81846D9ACDC820104').document.readings[0].ok, true);
    assert.equal(exported('D81847D9ACDC83010400').diagnostics[0].code, 'ERR_PREFIX_REDUNDANT');
    assert.equal(exported('D28440A04AD81847D9ACDC8301040040').document.readings[0].ok, true);
});

test('tag 24 preserves nested signature checks and reading paths', () => {
    const report = exported('D8185902C9' + signedRecord, { keyText: Object.values(publicKeys).join('\n') });
    assert.equal(report.document.signatures.length, 4);
    assert.ok(report.document.signatures.every((s) => s.status === 'verified' && s.path.startsWith('$ » tag 24')));
    assert.equal(report.document.readings.length, 2);
    assert.equal(report.document.readings[0].path, '$ » tag 24 » payload.readings[0] » payload.energy');
});

test('report paths distinguish nested keys from literal punctuation and escape text keys', () => {
    const report = exported('A26161A16162D9ACDC82010063612E62D9ACDC820100');
    assert.deepEqual(
        report.diagnostics.map((d) => [d.path, d.byteOffset]),
        [
            ['$.a.b', 6],
            ['$["a.b"]', 16],
        ]
    );
    assert.deepEqual(
        report.document.readings.map((r) => r.path),
        ['$.a.b', '$["a.b"]']
    );
    const keys = ['', 'a[0]', 'a"b', '\\', '\n', ' » payload', '0'];
    const encoded = exported(JSON.stringify(Object.fromEntries(keys.map((key) => [key, '5.0 mA']))), {
        mode: 'encode',
    });
    assert.deepEqual(
        encoded.document.readings.map((r) => r.path).sort(),
        keys.map((key) => '$[' + JSON.stringify(key) + ']').sort()
    );
});

test('long paths with a common prefix retain distinct offsets', () => {
    const text = JSON.stringify({ ['a'.repeat(520)]: ['5.0 mA', '1.0 mA'] });
    const paths = exported(text, { mode: 'encode' }).document.readings.map((r) => r.path);
    assert.equal(new Set(paths).size, 2);
    for (const path of paths) {
        assert.ok(path.length <= 512);
        assert.match(path, /…@\d+$/);
    }
});

test('a malformed verification key fails the check only for signed documents', () => {
    const keyText = 'FFF';
    const signed = exported(signedRecord, { keyText });
    assert.equal(signed.verdict.kind, 'error');
    assert.ok(signed.document.keyError);
    assert.ok(signed.document.signatures.every((s) => s.status === 'unchecked'));
    assert.deepEqual(
        signed.diagnostics.map((d) => [d.source, d.code, d.severity]),
        [['key', 'ERR_VERIFICATION_KEY', 'error']]
    );
    const unsigned = exported('01', { keyText });
    assert.equal(unsigned.verdict.kind, 'ok');
    assert.equal(unsigned.document.keyError, null);
    assert.deepEqual(unsigned.diagnostics, []);
    const oversized = 'ä'.repeat(32769);
    assert.equal(exported(signedRecord, { keyText: oversized }).diagnostics[0].code, 'ERR_VERIFICATION_KEY_LIMIT');
    assert.deepEqual(exported('01', { keyText: oversized }).diagnostics, []);
});

test('older v1 reports may omit diagnostics but current exports must supply the array', () => {
    for (const text of ['00', 'FF']) {
        const legacy = exported(text);
        delete legacy.diagnostics;
        assert.ok(validateReport(legacy));
        assert.throws(() => assertCurrentReport(legacy), /include diagnostics/);
    }
});

test('report CLI distinguishes a CBOR error from a schema or JSON error', () => {
    const script = fileURLToPath(new URL('../scripts/validate-report.mjs', import.meta.url));
    const file = join(tmpdir(), `validation-${randomUUID()}.json`);
    const run = () => spawnSync(process.execPath, [script, file], { encoding: 'utf8' });
    const report = exported('FF');
    writeFileSync(file, JSON.stringify(report), { flag: 'wx' });
    try {
        const valid = run();
        assert.equal(valid.status, 0, valid.stderr);
        writeFileSync(file, JSON.stringify({ ...report, schemaVersion: 2 }));
        const invalid = run();
        assert.equal(invalid.status, 1, invalid.stderr);
        assert.match(invalid.stderr, /schemaVersion/);
        writeFileSync(file, '{');
        assert.equal(run().status, 2);
    } finally {
        unlinkSync(file);
    }
});

test('v1 rejects missing fields, invalid timestamps, leaked data and inconsistent byte counts', () => {
    rejects(exported('D9ACDC83C4822018320422'), {
        'wrong version': (r) => (r.schemaVersion = 2),
        'not a calendar date': (r) => (r.generatedAt = '2026-02-31T12:00:00Z'),
        'missing library version': (r) => delete r.validator.cose,
        'unknown mode': (r) => (r.mode = 'inspect'),
        'missing verdict': (r) => delete r.verdict,
        'success without a document': (r) => (r.document = null),
        'raw input': (r) => (r.input = '00'),
        'internal byte map': (r) => (r.document.locations = {}),
        'non-integer byte count': (r) => (r.document.bytes = 0.5),
        'negative byte count': (r) => (r.document.deterministicBytes = -1),
        'identical encodings with a difference': (r) => (r.document.firstDifference = 0),
        'different encodings without a position': (r) => (r.document.deterministic = false),
        'payload without detached signature': (r) => (r.document.detachedPayloadBytes = 0),
        'invalid reading path': (r) => (r.document.readings[0].path = 'energy'),
        'missing nullable note': (r) => delete r.document.readings[0].note,
        'non-boolean status': (r) => (r.document.readings[0].ok = 'yes'),
    });
});

test('v1 checks structured diagnostic fields and keeps offsets paired with their location', () => {
    rejects(exported('FF'), {
        'null diagnostics': (r) => (r.diagnostics = null),
        'no diagnostic for fatal error': (r) => (r.diagnostics = []),
        'warning alone for fatal error': (r) => (r.diagnostics[0].severity = 'warning'),
        'unknown source': (r) => (r.diagnostics[0].source = 'external'),
        'no code': (r) => delete r.diagnostics[0].code,
        'invalid offset': (r) => (r.diagnostics[0].byteOffset = -1),
        'position missing': (r) => (r.diagnostics[0].byteOffset = null),
        'location missing': (r) => (r.diagnostics[0].location = null),
        'wrong location': (r) => (r.diagnostics[0].location = 'line'),
        'unexpected data': (r) => (r.diagnostics[0].bytes = [255]),
    });
});

test('v1 checks signers and countersigners, trust, detached payloads and check outcomes', () => {
    const pending = exported(signedRecord);
    assert.equal(pending.document.signatures[0].status, 'unchecked');
    assert.ok(exported(signedRecord, { keyText: 'A101FF' }).document.keyError);
    const verified = exported(signedRecord, { keyText: Object.values(publicKeys).join('\n') });
    assert.equal(verified.document.signatures.length, 4);
    assert.ok(verified.document.signatures.every((s) => s.status === 'verified'));
    rejects(verified, {
        'unknown status': (r) => (r.document.signatures[1].status = 'valid'),
        'failed check on verified signature': (r) => (r.document.signatures[1].checks[0].kind = 'error'),
        'unknown check kind': (r) => (r.document.signatures[1].checks[0].kind = 'invalid'),
        'no checks': (r) => (r.document.signatures[1].checks = []),
        'unestablished trust on verified signature': (r) => (r.document.signatures[2].trust = 'unchecked'),
        'untrusted status without a certificate': (r) => (r.document.signatures[2].status = 'untrusted'),
        'missing detached flag': (r) => delete r.document.signatures[3].detached,
        'private material': (r) => (r.document.signatures[3].key = 'secret'),
    });
    const detached = structuredClone(pending);
    detached.document.signatures[0].detached = true;
    detached.document.detachedPayloadBytes = 0;
    assertCurrentReport(detached);
});
