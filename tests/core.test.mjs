import { mock, test } from 'node:test';
import assert from 'node:assert/strict';
import { CborError, cbor, decode, encode, hexToBytes, bytesToHex, jsonToMcbor } from '@vanaheimr/metrological-cbor';
import { CborError as CoseCborError } from '@vanaheimr/cose';
import { prepareJson } from '../src/json.ts';
import {
    parseBinaryInput,
    compareEncoding,
    formatScaled,
    jsonTag,
    parseUtcTime,
    validateFileSize,
} from '../src/conversion.ts';
import { rangeLabel, locateBytes, containsByte } from '../src/offsets.ts';
import { inspectDocument, decoderLimits, checkOutput, LimitError } from '../src/limits.ts';
import { validationReport, isVerified, signatureStatus } from '../src/report.ts';
import { flipBit, outcome, snapshot } from '../src/tamper.ts';
import { parseInstant } from '../src/session.ts';
import { handleRequest } from '../src/worker.ts';
import { preferredLanguage } from '../src/i18n.ts';
import { explanation } from '../src/diagnostics-de.ts';
import { assertCurrentReport } from './report-schema.mjs';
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
    withCountersignature,
    withHeader,
    signWithHeader,
} from './fixtures/unprotected-certificate.mjs';
import { buildExamples } from '../src/examples.ts';
import {
    CoseSign,
    CoseSign1,
    CoseSignature,
    CoseMac0,
    CoseKey,
    CoseAlgorithms,
    CoseHeaders,
    label,
} from '@vanaheimr/cose';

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
            ['WARN_COSE_SIGNATURE_UNCHECKED', '$', 0, 'item'],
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
        [
            ['WARN_COSE_TRUST_UNCHECKED', '$.signatures[0]'],
            ['WARN_COSE_SIGNATURE_UNCHECKED', '$.signatures[1]'],
        ]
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
    // The hint is that data outside the message may be missing.
    assert.deepEqual(kinds(changed), [
        ['error', 'idle', 'ok', 'error'],
        ['error', 'idle'],
    ]);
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

const certificateExample = () =>
    CoseSign1.parse(
        hexToBytes(buildExamples().decode.find((entry) => entry.label.en === 'COSE with certificate').value)
    );
const codes = (result) => result.diagnostics.map((d) => [d.severity, d.code, d.path]);
const lineKinds = (result) => result.signatures.map((entry) => entry.lines.map((line) => line.kind));
const operatorKey = bytesToHex(secondSigner.publicKey().toBytes());

test('a signature that was not checked keeps the verdict from being green', () => {
    const signed = CoseSign1.sign(new Uint8Array([0xa0]), secondSigner);
    const text = bytesToHex(signed.toBytes());

    const without = handleRequest({ ...request, text });
    assert.equal(without.verdict.kind, 'warn');
    assert.match(without.verdict.message.en, / · 1 signature not checked$/);
    assert.match(without.verdict.message.de, / · 1 Signatur nicht geprüft$/);
    assert.deepEqual(codes(without), [['warning', 'WARN_COSE_SIGNATURE_UNCHECKED', '$']]);

    const checked = handleRequest({ ...request, text, keyText: operatorKey });
    assert.equal(checked.verdict.kind, 'ok');
    assert.deepEqual(checked.diagnostics, []);

    const both = bytesToHex(withTwoSigners(certificateExample()).toBytes());
    const one = handleRequest({ ...request, text: both, keyText: certificatePem(certificateExample()) });
    assert.equal(one.verdict.kind, 'warn');
    assert.match(one.verdict.message.en, /1 signature verified .* 1 signature not checked/);
});

test('countersignatures that cannot be verified are listed as unchecked', () => {
    const forged = cbor.array([cbor.bytes(new Uint8Array()), cbor.map([]), cbor.bytes(new Uint8Array(64))]);
    const signed = CoseSign1.sign(new Uint8Array([0xa0]), secondSigner);
    const several = CoseSign.sign(new Uint8Array([0xa0]), secondSigner);
    const nested = cbor.array([
        cbor.bytes(new Uint8Array()),
        cbor.map([[label(11), forged]]),
        cbor.bytes(new Uint8Array(64)),
    ]);
    for (const [message, paths] of [
        [withHeader(signed, 12, cbor.bytes(new Uint8Array(64))), ['$[1][12]']],
        [withHeader(signed, 9, cbor.bytes(new Uint8Array(64))), ['$[1][9]']],
        [signWithHeader(several, 'signer', 11, forged), ['$.signatures[0][1][11]']],
        [signWithHeader(several, 'body', 7, forged), ['$[1][7]']],
        [signWithHeader(several, 'body', 11, cbor.array([forged, forged])), ['$[1][11][0]', '$[1][11][1]']],
        [withHeader(signed, 11, nested), ['$[1][11]', '$[1][11][1][11]']],
    ]) {
        const result = handleRequest({ ...request, text: bytesToHex(message.toBytes()), keyText: operatorKey });
        const [first, ...others] = result.signatures;
        assert.equal(isVerified(first), true);
        assert.deepEqual(
            others.map((entry) => entry.path),
            paths
        );
        assert.equal(others.some(isVerified), false);
        assert.notEqual(result.verdict.kind, 'ok');
        for (const entry of others) assert.ok(entry.diagnostic.byteOffset > 0);
    }
});

test('the key of one signer does not refute a countersignature', () => {
    const example = certificateExample();
    const meter = bytesToHex(meterKey().toBytes());
    const plain = bytesToHex(withCountersignature(example, { chain: false }).toBytes());
    const check = (text, ...keys) => handleRequest({ ...request, text, keyText: keys.join('\n') });

    // Neither has a key identifier in common, and the algorithms differ.
    const one = check(plain, operatorKey);
    assert.deepEqual(lineKinds(one), [['ok'], ['idle']]);
    assert.match(one.signatures[1].lines[0].text.en, /may be for another signer/);
    assert.equal(one.verdict.kind, 'warn');
    assert.deepEqual(lineKinds(check(plain, operatorKey, meter)), [['ok'], ['ok']]);

    // With the right key a changed countersignature is still an error.
    const changed = withCountersignature(example, { chain: false });
    const [counter] = changed.countersignatures;
    const broken = Uint8Array.from(counter.signature);
    broken[10] ^= 1;
    const text = bytesToHex(
        withHeader(
            changed,
            11,
            new CoseSignature(counter.protectedHeaderBytes, CoseHeaders.create(), broken).toCbor()
        ).toBytes()
    );
    assert.deepEqual(lineKinds(check(text, operatorKey, meter)), [['ok'], ['error', 'idle']]);
    assert.equal(check(text, operatorKey, meter).verdict.kind, 'error');

    // Two signers of the same algorithm: a key that proved one is not held against the other.
    const twin = CoseKey.fromPrivateScalar(meterKey().curve, new Uint8Array(32).fill(9), {
        algorithm: CoseAlgorithms.ESP256,
    });
    const twins = CoseSign.sign(new Uint8Array([0xa0]), twin).addSignature(
        CoseKey.fromPrivateScalar(meterKey().curve, new Uint8Array(32).fill(8), { algorithm: CoseAlgorithms.ESP256 })
    );
    const result = check(bytesToHex(twins.toBytes()), bytesToHex(twin.publicKey().toBytes()));
    assert.deepEqual(lineKinds(result), [['ok'], ['idle']]);

    // One signer who signed twice under one key identifier has to answer for both.
    const named = new Uint8Array([49]);
    const pair = CoseSign.sign(new Uint8Array([0xa0]), twin, { keyIdentifier: named }).addSignature(twin, {
        keyIdentifier: named,
    });
    const [intact, spoiled] = pair.signatures;
    const wrong = Uint8Array.from(spoiled.signature);
    wrong[10] ^= 1;
    const half = new CoseSign(pair.protectedHeaderBytes, pair.unprotectedHeader, pair.payload, [
        intact,
        new CoseSignature(spoiled.protectedHeaderBytes, spoiled.unprotectedHeader, wrong),
    ]);
    const answered = check(bytesToHex(half.toBytes()), bytesToHex(twin.publicKey().toBytes()));
    assert.deepEqual(lineKinds(answered), [['ok'], ['error', 'idle']]);

    // One that proves neither may be the right key for a changed message.
    const stranger = CoseKey.fromPrivateScalar(meterKey().curve, new Uint8Array(32).fill(5), {
        algorithm: CoseAlgorithms.ESP256,
    });
    const refuted = check(bytesToHex(twins.toBytes()), bytesToHex(stranger.publicKey().toBytes()));
    assert.deepEqual(lineKinds(refuted), [
        ['error', 'idle'],
        ['error', 'idle'],
    ]);
});

test('a countersignature is checked against the certificate it carries, without trusting it', () => {
    const example = certificateExample();
    const text = bytesToHex(withCountersignature(example).toBytes());
    const embedded = handleRequest({ ...request, text, keyText: operatorKey });
    assert.deepEqual(lineKinds(embedded), [['ok'], ['idle', 'ok', 'idle', 'warn']]);
    assert.equal(embedded.signatures[1].trust, 'unchecked');
    assert.match(embedded.signatures[1].lines[2].text.en, /does not validate chains of countersignatures/);
    assert.equal(embedded.verdict.kind, 'warn');

    // The countersigner's own certificate is a key like any other.
    const supplied = handleRequest({ ...request, text, keyText: `${operatorKey}\n${certificatePem(example)}` });
    assert.deepEqual(lineKinds(supplied), [['ok'], ['ok']]);
    assert.equal(supplied.signatures[1].trust, undefined);
    assert.equal(supplied.verdict.kind, 'ok');

    const broken = withCountersignature(example);
    const changed = new CoseSign1(
        broken.protectedHeaderBytes,
        broken.unprotectedHeader,
        new Uint8Array([0xa0]),
        broken.signature
    );
    const failed = handleRequest({ ...request, text: bytesToHex(changed.toBytes()) });
    assert.equal(failed.signatures[1].lines[0].kind, 'error');
    assert.equal(failed.verdict.kind, 'error');
});

test('COSE messages without a check are named instead of passed over', () => {
    const secret = CoseKey.fromSymmetricKey(new Uint8Array(32).fill(1), { algorithm: CoseAlgorithms.HMAC256_256 });
    const mac = CoseMac0.create(new Uint8Array([0xa0]), secret).toCbor();
    const encrypted = cbor.tag(
        16n,
        cbor.array([cbor.bytes(hexToBytes('A10101')), cbor.map([]), cbor.bytes(new Uint8Array(20))])
    );
    const signed = CoseSign1.sign(new Uint8Array([0xa0]), secondSigner).toCbor().value;
    const several = CoseSign.sign(new Uint8Array([0xa0]), secondSigner).toCbor().value;
    const check = (value) => handleRequest({ ...request, text: bytesToHex(encode(value)) });

    for (const [value, code, summary] of [
        [mac, 'WARN_COSE_NOT_CHECKED', /COSE_Mac0 not checked$/],
        [encrypted, 'WARN_COSE_NOT_CHECKED', /COSE_Encrypt0 not checked$/],
        [signed, 'WARN_COSE_UNTAGGED', /untagged COSE message not checked$/],
        [several, 'WARN_COSE_UNTAGGED', /untagged COSE message not checked$/],
    ]) {
        const result = check(value);
        assert.equal(result.verdict.kind, 'warn');
        assert.match(result.verdict.message.en, summary);
        assert.deepEqual(codes(result), [['warning', code, '$']]);
        assert.deepEqual(result.signatures, []);
    }

    // Names are listed once. An array that only resembles a message names no algorithm.
    assert.match(check(cbor.array([mac, mac, encrypted])).verdict.message.en, /COSE_Mac0, COSE_Encrypt0 not checked$/);
    const bytes = cbor.bytes(new Uint8Array([1]));
    assert.deepEqual(check(cbor.array([bytes, cbor.map([]), bytes, bytes])).diagnostics, []);
    assert.equal(check(cbor.array(Array(257).fill(encrypted))).diagnostics[0].code, 'ERR_PROCESSING_LIMIT');
});

test('one message may use the whole signature budget and exceeding it is a limit, not a bad signature', () => {
    const single = CoseSign.sign(new Uint8Array([0xa0]), secondSigner);
    const repeated = (count) =>
        bytesToHex(
            new CoseSign(
                single.protectedHeaderBytes,
                single.unprotectedHeader,
                single.payload,
                Array(count).fill(single.signatures[0])
            ).toBytes()
        );
    const full = handleRequest({ ...request, text: repeated(256) });
    assert.equal(full.signatures.length, 256);
    assert.deepEqual([...new Set(full.signatures.map((entry) => entry.lines[0].kind))], ['idle']);
    const checked = handleRequest({ ...request, text: repeated(65), keyText: operatorKey });
    assert.equal(checked.verdict.kind, 'ok');
    assert.match(checked.verdict.message.en, /65 signatures verified/);

    const over = handleRequest({ ...request, text: repeated(257) });
    assert.match(over.error, /Processing limit exceeded. More than 256 signatures/);
    assert.deepEqual(
        over.diagnostics.map((d) => [d.source, d.code]),
        [['limit', 'ERR_PROCESSING_LIMIT']]
    );
});

test('the manipulation demo changes one content bit and names the check that noticed it', () => {
    const run = (bytes, keyText) => handleRequest({ ...request, text: bytesToHex(bytes), keyText });
    const tamper = (text, keyText, kind) => {
        const original = run(hexToBytes(text), keyText);
        const target = original.targets.find((each) => each.kind === kind);
        const after = run(flipBit(original.bytes, target.offset), keyText);
        return { original, target, after, ...outcome(snapshot(original), snapshot(after)) };
    };
    const kinds = (text) => run(hexToBytes(text), '').targets.map((target) => target.kind);
    const examples = Object.fromEntries(buildExamples().decode.map((each) => [each.label.en ?? each.label, each]));

    // The smallest step of a reading. Only a signature can tell.
    const plain = tamper(examples['5.0 mA'].value, '', 'reading');
    assert.deepEqual([plain.original.readings[0].text, plain.after.readings[0].text], ['5.0 mA', '5.1 mA']);
    assert.equal(plain.noticed, false);
    assert.match(plain.text.en, /no signature was confirmed before the change/);

    const signed = examples['COSE with countersignature'];
    const all = ['reading', 'payload', 'protected', 'unprotected', 'signature', 'countersignature'];
    assert.deepEqual(kinds(signed.value), all);
    const statuses = (kind) => {
        const { after, noticed } = tamper(signed.value, signed.key, kind);
        assert.equal(noticed, true);
        return after.signatures.map(signatureStatus);
    };
    for (const kind of ['reading', 'payload', 'protected', 'signature'])
        assert.deepEqual(statuses(kind), ['failed', 'failed'], kind);
    assert.deepEqual(statuses('countersignature'), ['verified', 'failed']);
    // The key identifier is not signed. Changing it only hides which key belongs to the message.
    assert.deepEqual(statuses('unprotected'), ['unchecked', 'verified']);
    assert.match(tamper(signed.value, signed.key, 'unprotected').text.en, /can no longer be checked/);
    assert.equal(tamper(signed.value, '', 'reading').noticed, false);

    // A parameter that nobody signed and nobody reads.
    const nameless = CoseKey.fromPrivateScalar(meterKey().curve, new Uint8Array(32).fill(9), {
        algorithm: CoseAlgorithms.ESP256,
    });
    const free = withHeader(CoseSign1.sign(new Uint8Array([0xa0]), nameless), 99, cbor.text('note'));
    const unnoticed = tamper(bytesToHex(free.toBytes()), bytesToHex(nameless.publicKey().toBytes()), 'unprotected');
    assert.equal(unnoticed.noticed, false);
    assert.match(unnoticed.text.en, /do not cover this part/);

    // COSE_Sign offers the first signature. Nested and detached messages work as well.
    const several = bytesToHex(withTwoSigners(certificateExample()).toBytes());
    assert.ok(kinds(several).includes('signature'));
    assert.equal(tamper(several, '', 'signature').noticed, true);
    assert.deepEqual(kinds(signedRecord).slice(0, 2), ['reading', 'payload']);
    const detached = run(hexToBytes('D28443A10132A0F64100'), '').targets;
    assert.deepEqual(
        detached.map(({ kind, offset }) => [kind, offset]),
        [
            ['protected', 5],
            ['signature', 9],
        ]
    );

    // The break after a string in chunks is no content.
    const [chunked] = run(hexToBytes('D28440A05F41A041A0FF4100'), '').targets.filter((t) => t.kind === 'payload');
    assert.equal(chunked?.offset, 8);

    // Other ways to notice a change.
    const state = (kind, readable = true) => ({ kind, readable, readings: [], signatures: [] });
    assert.match(outcome(state('ok'), state('error', false)).text.en, /can no longer be read/);
    assert.match(outcome(state('ok'), state('warn')).text.en, /no longer follows the rules/);
    assert.deepEqual(handleRequest({ ...request, mode: 'encode', text: '"5.0 mA"' }).targets, []);
});

test('a charging session needs matching, signed readings and is never guessed', () => {
    const meter = CoseKey.fromPrivateScalar(meterKey().curve, new Uint8Array(32).fill(9), {
        algorithm: CoseAlgorithms.ESP256,
        keyIdentifier: new TextEncoder().encode('meter-1'),
    });
    const publicKey = (key) => bytesToHex(key.publicKey().toBytes());
    const record = (changes = {}) => {
        const { time = '2026-08-15T08:14:00Z', ...rest } = changes;
        const json = {
            meter: '1ISA0000000042',
            transaction: 'a4f1c9e2',
            context: 'Transaction.Begin',
            energy: '(1234.567 ±12.3) kWh, k=2',
            ...rest,
            time,
        };
        for (const name in json) if (json[name] === null) delete json[name];
        return jsonToMcbor(json, { readings: 'auto' });
    };
    const end = (changes = {}) =>
        record({
            context: 'Transaction.End',
            time: '2026-08-15T09:02:00Z',
            energy: '(1259.869 ±12.6) kWh, k=2',
            ...changes,
        });
    const sign = (bytes, key = meter) => bytesToHex(CoseSign1.sign(bytes, key).toBytes());
    const check = (text, second = '', keyText = publicKey(meter), more = {}) =>
        handleRequest({ ...request, text, second, keyText, ...more });
    const session = (...args) => check(...args).session;
    const texts = (result) => result.checks.map(({ kind, text }) => `${kind}: ${text.en}`).join('\n');

    // The signed example of the specification, with its published difference.
    const example = buildExamples().decode.find((each) => each.label.en === 'Signed transaction');
    assert.equal(example.value, signedRecord);
    const complete = check(example.value, '', example.key);
    assert.equal(complete.verdict.kind, 'ok');
    assert.equal(complete.session.kind, 'ok');
    assert.equal(complete.session.amount, '25.302 kWh');
    assert.equal(complete.session.station, 'DE*GEF*E12345678*1');
    assert.equal(complete.session.incomplete, false);
    assert.match(texts(complete.session), /48 min after the start/);
    assert.match(texts(complete.session), /signed with the same key/);
    assert.match(texts(complete.session), /between 0\.15 kWh and 12\.45 kWh/);
    structuredClone(complete.session);
    assert.equal(session(example.value, '', '').kind, 'warn');

    // Two documents, in either order.
    const [first, last] = [sign(record()), sign(end())];
    for (const pair of [
        [first, last],
        [last, first],
    ]) {
        const result = session(...pair);
        assert.equal(result.kind, 'ok', texts(result));
        assert.equal(result.amount, '25.302 kWh');
        assert.equal(result.incomplete, true);
        assert.equal(result.begin.second, pair[0] === last);
    }
    assert.equal(session(first).kind, 'idle');
    assert.match(session(first).summary.en, /Only the start reading/);
    assert.match(session(last).summary.en, /Only the end reading/);
    assert.equal(session('a0'), null);
    assert.equal(check('{"context":"Transaction.Begin"}', '', '', { mode: 'encode' }).session, null);

    // Prefixes and scales stay exact, beyond the range of a JavaScript number.
    const amount = (a, b) => session(sign(record({ energy: a })), sign(end({ energy: b }))).amount;
    assert.equal(amount('1.5 kWh', '2500 Wh'), '1.000 kWh');
    assert.equal(amount('9007199254740993.1 Wh', '9007199254740994.3 Wh'), '1.2 Wh');
    assert.equal(amount('5 Wh', '5 Wh'), '0 Wh');
    assert.equal(amount('5 Wh', '1 kWh'), '995 Wh');
    assert.equal(amount('2 MWh', '2000.5 kWh'), '0.0005 MWh');

    const cases = [
        ['error', /does not count backwards/, end({ energy: '1234.566 kWh' })],
        ['error', /older than the start/, end({ time: '2026-08-15T08:13:59Z' })],
        ['error', /older than the start/, end({ time: '2026-08-15T09:02:00+02:00' })],
        ['error', /different meters/, end({ meter: 'other' })],
        ['error', /Different transactions/, end({ transaction: 'other' })],
        ['error', /not given in Wh or J/, end({ energy: '5 A' })],
        ['warn', /same time/, end({ time: '2026-08-15T08:14:00Z' })],
        ['warn', /no complete time/, end({ time: '2026-08-15T09:02:00' })],
        ['warn', /no complete time/, end({ time: '2026-02-30T09:02:00Z' })],
        ['warn', /does not name its meter/, end({ meter: null })],
        ['warn', /does not name its transaction/, end({ transaction: null })],
        ['warn', /no energy as a metrological value/, end({ energy: 'much' })],
        ['warn', /different units/, end({ energy: '5 MJ' })],
        ['ok', /only one reading states its uncertainty/, end({ energy: '1259.869 kWh' })],
    ];
    for (const [kind, reason, bytes] of cases) {
        const result = session(first, sign(bytes));
        assert.equal(result.kind, kind, texts(result));
        assert.match(texts(result), reason);
    }

    // A meter number proves nothing. Another signer or none is no confirmation.
    const keys = `${publicKey(meter)}\n${operatorKey}`;
    const forged = session(first, sign(end(), secondSigner), keys);
    assert.equal(forged.kind, 'warn');
    assert.match(texts(forged), /signed with different keys/);
    const unsigned = check(bytesToHex(record()), bytesToHex(end()));
    assert.equal(unsigned.session.kind, 'warn');
    assert.match(texts(unsigned.session), /not signed/);
    assert.equal(unsigned.verdict.kind, 'ok');
    const changed = flipBit(hexToBytes(last), last.length / 2 - 1);
    assert.equal(session(first, bytesToHex(changed)).kind, 'error');

    // The second document has to be sound as well.
    assert.match(texts(session(first, 'a0')), /holds no start or end reading/);
    assert.match(texts(session(first, 'ff')), /cannot be read/);
    assert.match(texts(session(first, first)), /there are 2 and 0/);
    assert.equal(session(first, first).amount, null);
    assert.match(check(first, 'a'.repeat(2050), '', { maxKiB: 1 }).error, /Second document exceeds 1 KiB/);

    // A sound document cannot stay green if its session is not.
    const wrong = check(first, sign(cases[0][2]));
    assert.equal(wrong.verdict.kind, 'warn');
    assert.match(wrong.verdict.message.en, /does not add up/);
    const finding = wrong.diagnostics.find((each) => each.code === 'WARN_CHARGING_SESSION');
    assert.equal(finding.severity, 'warning');

    // The station must not bundle readings of another transaction.
    const bundle = (transaction) =>
        bytesToHex(
            CoseSign1.sign(
                encode(
                    cbor.map([
                        [
                            cbor.text('readings'),
                            cbor.array([cbor.bytes(hexToBytes(first)), cbor.bytes(hexToBytes(last))]),
                        ],
                        [cbor.text('transaction'), cbor.text(transaction)],
                    ])
                ),
                secondSigner
            ).toBytes()
        );
    assert.equal(session(bundle('a4f1c9e2'), '', keys).kind, 'ok');
    assert.equal(session(bundle('other'), '', keys).kind, 'error');
    // The meter is confirmed, but the signature of the station is not.
    const open = session(bundle('a4f1c9e2'));
    assert.equal(open.kind, 'warn');
    assert.match(texts(open), /further findings/);

    assert.equal(parseInstant('2026-08-15T10:14:00+02:00'), Date.UTC(2026, 7, 15, 8, 14));
    assert.equal(parseInstant('2026-08-15T06:14:00.5-02:00'), Date.UTC(2026, 7, 15, 8, 14, 0, 500));
    for (const text of [null, '', 'now', '2026-08-15', '2026-08-15T10:14:00+24:00'])
        assert.ok(Number.isNaN(parseInstant(text)));
});

test('the validation time is read as UTC and never guessed', () => {
    for (const [text, time] of [
        ['2030-06-01T12:30', '2030-06-01T12:30:00.000Z'],
        [' 2030-06-01 12:30:15 ', '2030-06-01T12:30:15.000Z'],
        ['2028-02-29T00:00:00.5', '2028-02-29T00:00:00.500Z'],
        ['1970-01-01T00:00', '1970-01-01T00:00:00.000Z'],
        ['9999-12-31T23:59', '9999-12-31T23:59:00.000Z'],
    ])
        assert.equal(new Date(parseUtcTime(text)).toISOString(), time);
    for (const text of [
        '',
        '01',
        '2030-06-01',
        '01.06.2030 12:30',
        '1969-12-31T23:59',
        '2027-02-29T00:00',
        '2030-02-31T00:00',
        '2030-13-01T00:00',
        '2030-06-01T24:00',
        '2030-06-01T12:60',
        '2030-06-01T12:30Z',
        '2030-06-01T12:30+02:00',
    ])
        assert.ok(Number.isNaN(parseUtcTime(text)), text);
});

test('certificate chains are validated at the chosen time, which the verdict and the report name', () => {
    const example = certificateExample();
    const at = (time, options = {}) =>
        handleRequest({
            ...request,
            text: bytesToHex(example.toBytes()),
            keyText: certificatePem(example),
            validationTime: time && Date.parse(time),
            ...options,
        });
    const exported = (result) => {
        const report = validationReport(
            { mode: 'decode', version: '1', codec: '1', cose: '1', detachedBytes: null },
            result
        );
        assertCurrentReport(JSON.parse(JSON.stringify(report)));
        return report.document.certificateTime;
    };

    // The certificate is valid from 2026-01-01 to 2035-12-31.
    const inside = at('2030-06-01T12:00:00Z');
    assert.equal(inside.verdict.kind, 'ok');
    assert.equal(inside.signatures[0].trust, 'trusted');
    assert.match(inside.verdict.message.en, / · certificates checked as of 2030-06-01 12:00:00 UTC$/);
    assert.match(inside.verdict.message.de, / · Zertifikate geprüft zum 2030-06-01 12:00:00 UTC$/);
    assert.match(inside.signatures[0].lines[2].text.en, /does not prove when it was signed/);
    assert.deepEqual(exported(inside), { at: '2030-06-01T12:00:00.000Z', source: 'chosen' });
    for (const [time, reason] of [
        ['2025-12-31T23:59:59Z', /is not valid before/],
        ['2036-01-01T00:00:00Z', /expired at/],
        ['1970-01-01T00:00:00Z', /is not valid before/],
    ]) {
        const result = at(time);
        assert.equal(result.verdict.kind, 'error');
        assert.equal(result.signatures[0].trust, 'failed');
        assert.equal(result.diagnostics[0].code, 'ERR_COSE_TRUST');
        assert.match(result.signatures[0].lines[1].text.en, reason);
        assert.equal(exported(result).source, 'chosen');
    }

    // The time says nothing where no chain is validated, nor about the signature itself.
    const without = at('2030-06-01T12:00:00Z', { keyText: '' });
    assert.equal(exported(without), null);
    assert.doesNotMatch(without.verdict.message.en, /as of/);
    assert.match(at(null, { validationTime: NaN }).error, /Invalid validation time/);

    // An expired certificate suggests choosing a time. That is the only change for the current time.
    mock.timers.enable({ apis: ['Date'], now: Date.parse('2036-06-01T00:00:00Z') });
    try {
        const expired = at(null);
        assert.equal(expired.verdict.kind, 'error');
        assert.match(expired.signatures[0].lines[2].text.en, /has expired. For an older message, choose the time/);
        assert.deepEqual(exported(expired), { at: '2036-06-01T00:00:00.000Z', source: 'current' });
        assert.equal(at('2030-06-01T12:00:00Z').verdict.kind, 'ok');
    } finally {
        mock.timers.reset();
    }
    const now = at(null);
    assert.equal(now.verdict.kind, 'ok');
    assert.doesNotMatch(now.verdict.message.en, /as of/);
    assert.equal(now.signatures[0].lines.length, 3);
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
