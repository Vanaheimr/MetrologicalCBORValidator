// The second opinion: the TypeScript and the Rust libraries, asked the same questions.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { bytesToHex, encode, cbor, hexToBytes } from '@vanaheimr/metrological-cbor';
import {
    CoseAlgorithms,
    CoseCurves,
    CoseEncrypt,
    CoseEncrypt0,
    CoseHeaders,
    CoseKey,
    CoseMac,
    CoseMac0,
    CoseRecipient,
    CoseSign,
    CoseSign1,
    CoseSignature,
    label,
    signWith,
} from '@vanaheimr/cose';
import { toBeCountersigned } from '../src/cose-countersign.ts';
import { buildExamples } from '../src/examples.ts';
import { askRust, askTypeScript, compare, opinion } from '../src/opinion.ts';
import { readVerificationKey } from '../src/signatures.ts';
import { smallOrderSignature } from './fixtures/small-order-signature.mjs';
import {
    certificatePem,
    meterKey,
    otherThumbprint,
    secondSigner,
    signWithHeader,
    withCountersignature,
    withCriticalCertificate,
    withHeader,
    withTwoSigners,
    withUnprotectedChain,
} from './fixtures/unprotected-certificate.mjs';

const file = new URL('../rust/second-opinion/target/second-opinion/second-opinion.wasm', import.meta.url);
assert.ok(existsSync(file), 'The WebAssembly module is missing. Run "npm run build:rust" first.');
const rust = new WebAssembly.Module(readFileSync(file));

const examples = buildExamples().decode;
const certified = CoseSign1.parse(hexToBytes(examples.find(({ label }) => label.en === 'COSE with certificate').value));
const inValidity = Date.UTC(2030, 0, 1);

const ask = (document, settings = {}) =>
    opinion(rust, {
        text: typeof document === 'string' ? document : '',
        binary: typeof document === 'string' ? null : document,
        keyText: '',
        payload: null,
        validationTime: inValidity,
        maxDepth: 64,
        maxKiB: 1024,
        ...settings,
    });
const last = ({ rows }) => rows.at(-1);
const hexKey = (key) => bytesToHex(key.toBytes());

/** Both agree, and the last row says so in these words. */
function agreed(result, kind, text) {
    assert.deepEqual(
        result.rows.filter((row) => !row.agree),
        []
    );
    assert.equal(result.kind, kind, result.message.en);
    assert.equal(last(result).typescript.en, text);
    assert.equal(last(result).rust.en, text);
}

test('both libraries agree on every example', () => {
    for (const { label, value, key } of examples) {
        const result = ask(value, { keyText: key ?? '' });
        const name = label.en ?? label;
        assert.ok(result.rows.length >= 3, name);
        assert.ok(
            result.rows.every((row) => row.agree),
            name
        );
        // A certificate without a trust anchor and an encrypted message with
        // decryption off are warnings of the validator, not green lights.
        const expected = name === 'COSE with certificate' || name === 'COSE encrypted' ? 'warn' : 'ok';
        assert.equal(result.kind, expected, name);

        if (name === 'COSE encrypted') {
            const decrypted = ask(value, { keyText: key ?? '', decrypt: true });
            assert.ok(
                decrypted.rows.every((row) => row.agree),
                `${name} (decrypted)`
            );
            assert.equal(decrypted.kind, 'ok', `${name} (decrypted)`);
        }
    }
});

test('no changed document has a signature that only one of them confirms', () => {
    const { value, key } = examples.at(-1);
    const original = hexToBytes(value);
    const keys = readVerificationKey(key).keys;
    let compared = 0;
    for (let bit = 0; bit < original.length * 8; bit += 37) {
        const document = original.slice();
        document[bit >> 3] ^= 1 << (bit & 7);
        const question = { document, payload: null, keys, at: new Date(inValidity), maxDepth: 64 };
        const typescript = askTypeScript(question);
        const answer = askRust(rust, question);
        assert.ok(!/stopped/.test(answer.error ?? ''), answer.error);
        if ('error' in typescript || 'error' in answer) continue;
        const confirmed = ({ signatures }) => signatures.map((each) => each.keys);
        assert.deepEqual(confirmed(answer), confirmed(typescript), `bit ${bit}`);
        compared++;
    }
    assert.ok(compared > 100, `${compared} compared`);
});

test('a known disagreement is an error, whatever the validator says', () => {
    const result = ask(smallOrderSignature.message, { keyText: smallOrderSignature.key });
    assert.match(result.validator.en, /1 signature verified/);
    assert.equal(result.kind, 'error');
    assert.match(result.message.de, /bei 1 von 3 Ergebnissen uneinig/);
    assert.deepEqual(
        [last(result).agree, last(result).typescript.en, last(result).rust.en],
        [false, 'confirmed by key 1', 'not confirmed by any key']
    );
});

test('certificates, chains and critical headers are judged alike', () => {
    const anchor = { keyText: certificatePem(certified) };
    const trusted = 'confirmed by key 1, matches its own certificate, certificate trusted';
    agreed(ask(certified.toBytes(), anchor), 'ok', trusted);
    agreed(
        ask(certified.toBytes(), { ...anchor, validationTime: Date.UTC(2040, 0, 1) }),
        'error',
        'confirmed by key 1, matches its own certificate, certificate not trusted'
    );
    agreed(ask(withUnprotectedChain(certified).toBytes(), anchor), 'warn', trusted);
    agreed(ask(withCriticalCertificate(certified, ['x5Chain', 'x5T']).toBytes(), anchor), 'ok', trusted);
    agreed(
        ask(withCriticalCertificate(certified, ['x5T'], otherThumbprint()).toBytes(), anchor),
        'error',
        'not confirmed by any key, does not match its own certificate, certificate not trusted'
    );
    agreed(
        ask(withHeader(CoseSign1.sign(certified.payload, secondSigner), 33, cbor.bytes(new Uint8Array(3))).toBytes()),
        'error',
        'certificate cannot be read'
    );
});

test('several signers and countersignatures are judged alike', () => {
    const operator = hexKey(secondSigner.publicKey());
    const both = { keyText: `${certificatePem(certified)}\n${operator}` };
    const result = ask(withTwoSigners(certified).toBytes(), both);
    agreed(result, 'ok', 'confirmed by key 2');
    assert.equal(result.rows.at(-2).rust.en, 'confirmed by key 1, matches its own certificate, certificate trusted');
    assert.equal(result.keys.length, 2);
    // Countersignature certificate chains are validated by both programs.
    // withCountersignature carries x5chain in its unprotected header, so the validator warns (RFC 9360).
    agreed(
        ask(withCountersignature(certified).toBytes(), { keyText: operator }),
        'warn',
        'matches its own certificate'
    );
    agreed(
        ask(withCountersignature(certified).toBytes(), both),
        'warn',
        'confirmed by key 1, matches its own certificate, certificate trusted'
    );
    agreed(
        ask(withCountersignature(certified).toBytes(), { ...both, validationTime: Date.UTC(2040, 0, 1) }),
        'error',
        'confirmed by key 1, matches its own certificate, certificate not trusted'
    );
    agreed(ask(withCountersignature(certified, { chain: false }).toBytes()), 'warn', 'not checked, no key');
    agreed(
        ask(withHeader(certified, 11, cbor.int(1)).toBytes(), { keyText: hexKey(meterKey()) }),
        'error',
        'cannot be read'
    );
    agreed(
        ask(signWithHeader(withTwoSigners(certified), 'body', 99, cbor.int(1)).toBytes(), both),
        'ok',
        'confirmed by key 2'
    );
    agreed(ask(encode(cbor.tag(98n, cbor.array([])))), 'error', 'cannot be read');
});

test('a detached payload is needed by both, and a private key serves with its public half', () => {
    const key = CoseKey.fromOkpPrivateKey(CoseCurves.Ed25519, new Uint8Array(32), {
        algorithm: CoseAlgorithms.Ed25519,
    });
    const payload = hexToBytes('1801');
    for (const type of [CoseSign1, CoseSign]) {
        const document = type.sign(payload, key, { detachPayload: true, canonicalizePayload: false }).toBytes();
        const settings = { keyText: hexKey(key) };
        agreed(ask(document, settings), 'warn', 'not checked, the payload is detached');
        agreed(ask(document, { ...settings, payload }), 'ok', 'confirmed by key 1');
        agreed(ask(document, { ...settings, payload: new Uint8Array() }), 'error', 'not confirmed by any key');
    }
});

test('external data counts for both, with and without it', () => {
    const externalAad = new Uint8Array([1, 2, 3]);
    const payload = hexToBytes('D9ACDC83C4822018320422');
    const keyText = hexKey(secondSigner.publicKey());
    const signed = (options) => CoseSign1.sign(payload, secondSigner, options).toBytes();
    agreed(
        ask(signed({ externalAad }), { keyText, externalAad }),
        'ok',
        'confirmed by key 1, covers the external data'
    );
    agreed(ask(signed({ externalAad }), { keyText }), 'error', 'not confirmed by any key');
    agreed(ask(signed({}), { keyText, externalAad }), 'warn', 'confirmed by key 1, does not cover the external data');
    agreed(ask(signed({ externalAad }), { keyText, externalAad: payload }), 'error', 'not confirmed by any key');
    // An empty string is what a signer without external data uses.
    agreed(
        ask(signed({}), { keyText, externalAad: new Uint8Array() }),
        'ok',
        'confirmed by key 1, covers the external data'
    );

    const anchor = certificatePem(certified);
    agreed(
        ask(certified.toBytes(), { keyText: anchor, externalAad }),
        'warn',
        'confirmed by key 1, matches its own certificate, certificate trusted, does not cover the external data'
    );
    const both = CoseSign.sign(payload, secondSigner, { externalAad }).toBytes();
    agreed(ask(both, { keyText, externalAad }), 'ok', 'confirmed by key 1, covers the external data');
});

test('readings and signatures in embedded documents are found in the same order', () => {
    const reading = hexToBytes('D9ACDC83C4822018320422');
    const record = hexToBytes(examples.find(({ label }) => label.en === 'COSE-signed record').value);
    const signed = (payload) => CoseSign1.sign(payload, secondSigner, { canonicalizePayload: false }).toBytes();
    const list = encode(cbor.map([[cbor.text('records'), cbor.array([cbor.bytes(record), cbor.bytes(reading)])]]));
    const document = encode(
        cbor.array([
            cbor.tag(24n, cbor.bytes(reading)),
            cbor.tag(24n, cbor.bytes(signed(list))),
            // Outside a payload a byte string stays opaque.
            cbor.bytes(record),
        ])
    );
    const result = ask(document, { keyText: hexKey(secondSigner.publicKey()) });
    assert.deepEqual(
        result.rows.filter((row) => !row.agree),
        []
    );
    assert.match(result.message.en, /\(5 readings, 2 signatures\)/);
    assert.equal(result.rows[2].title.en, 'Reading $[0] » tag 24');
});

test('refused documents, limits and broken input are told apart', () => {
    const refused = ask('D9ACDC83C4822018320422FF');
    assert.equal(refused.kind, 'error');
    assert.match(refused.message.en, /Both programs refuse/);
    assert.equal(refused.rows.length, 1);

    for (const [document, settings] of [
        ['xyz!', {}],
        ['81'.repeat(10) + '00', { maxDepth: 5 }],
        ['00'.repeat(600 * 1024), {}],
    ]) {
        const result = ask(document, settings);
        assert.equal(result.kind, 'error');
        assert.deepEqual(result.rows, []);
        assert.match(result.message.en, /No second opinion/);
    }
    // An invalid reading is one for both.
    agreed(ask('D9ACDC820100'), 'error', 'no valid metrological value');
    // A malformed key stops the validator, not the comparison.
    const badKey = ask(certified.toBytes(), { keyText: 'zz' });
    assert.equal(badKey.kind, 'error');
    assert.ok(badKey.rows.every((row) => row.agree));
});

test('the Rust program keeps the limits on its own', () => {
    const question = { payload: null, keys: [], at: new Date(inValidity) };
    const deep = askRust(rust, { ...question, document: hexToBytes('81'.repeat(10) + '00'), maxDepth: 5 });
    assert.equal(deep.limit, true);
    const wrap = (inner) => encode(cbor.tag(24n, cbor.bytes(inner)));
    let nested = hexToBytes('00');
    for (let i = 0; i < 5; i++) nested = wrap(nested);
    assert.equal(askRust(rust, { ...question, document: nested, maxDepth: 5 }).limit, true);
    assert.equal(askRust(rust, { ...question, document: nested, maxDepth: 20 }).deterministic, true);
    const many = encode(cbor.tag(24n, cbor.bytes(encode(cbor.array(Array(9_000).fill(cbor.int(1)))))));
    const twice = encode(cbor.array([many, many].map((bytes) => cbor.tag(24n, cbor.bytes(bytes)))));
    assert.equal(askRust(rust, { ...question, document: twice, maxDepth: 20 }).limit, true);
    let embedded = encode(cbor.bytes(new Uint8Array(600 * 1024)));
    for (let i = 0; i < 4; i++) embedded = wrap(embedded);
    const oversizedEmbedded = askRust(rust, { ...question, document: embedded, maxDepth: 20 });
    assert.equal(oversizedEmbedded.limit, true);
    assert.match(oversizedEmbedded.error, /2 MiB/);
    const reading = cbor.tag(44252n, cbor.array([cbor.int(1), cbor.int(1)]));
    const tooManyReadings = askRust(rust, {
        ...question,
        document: encode(cbor.array(Array(1_001).fill(reading))),
        maxDepth: 20,
    });
    assert.equal(tooManyReadings.limit, true);
    assert.match(tooManyReadings.error, /1,000/);
    const signed = cbor.tag(18n, cbor.array([]));
    const tooManySignatures = askRust(rust, {
        ...question,
        document: encode(cbor.array(Array(257).fill(signed))),
        maxDepth: 20,
    });
    assert.equal(tooManySignatures.limit, true);
    assert.match(tooManySignatures.error, /256/);
});

test('countersignatures on COSE_Sign, nested, abbreviated, MAC and optional decryption agree in TS and Rust', () => {
    const signTarget = (target, key, { rfc8152 = false, abbreviated = false } = {}) => {
        const prot = abbreviated ? null : CoseHeaders.create(key.algorithm).toProtectedBytes();
        const tbs = toBeCountersigned(target, prot, null, target.payload, rfc8152);
        const sig = signWith(key.algorithm, key.curve, tbs, key.signingKey(key.algorithm));
        return abbreviated ? cbor.bytes(sig) : new CoseSignature(prot, CoseHeaders.empty, sig).toCbor();
    };
    const counterKey = CoseKey.fromPrivateScalar(CoseCurves.P256, new Uint8Array(32).fill(7), {
        algorithm: CoseAlgorithms.ESP256,
    });
    const counterPub = hexKey(counterKey.publicKey());
    const operator = hexKey(secondSigner.publicKey());
    const readingBytes = hexToBytes('D9ACDC83C4822018320422');

    // Abbreviated countersignature (label 12) + nested countersignature on COSE_Sign1.
    const signed = CoseSign1.sign(readingBytes, secondSigner);
    const sign1Target = {
        protectedHeaderBytes: signed.protectedHeaderBytes,
        unprotectedHeader: signed.unprotectedHeader,
        payload: signed.payload,
        isDetached: false,
        otherFields: [signed.signature],
        what: 'COSE_Sign1',
    };
    const withAbbr = withHeader(signed, 12, signTarget(sign1Target, counterKey, { abbreviated: true }));
    agreed(ask(withAbbr.toBytes(), { keyText: `${operator}\n${counterPub}` }), 'ok', 'confirmed by key 2');

    const firstCs = CoseSignature.parse(signTarget(sign1Target, counterKey));
    const nestedTarget = {
        protectedHeaderBytes: firstCs.protectedHeaderBytes,
        unprotectedHeader: firstCs.unprotectedHeader,
        payload: firstCs.signature,
        isDetached: false,
        otherFields: [],
        what: 'countersignature',
    };
    const wrapped = new CoseSignature(
        firstCs.protectedHeaderBytes,
        firstCs.unprotectedHeader.set(label(11), signTarget(nestedTarget, counterKey)),
        firstCs.signature
    );
    agreed(
        ask(withHeader(signed, 11, wrapped.toCbor()).toBytes(), { keyText: `${operator}\n${counterPub}` }),
        'ok',
        'confirmed by key 2'
    );

    // Countersignature on COSE_Sign body and individual COSE_Signature.
    const multi = CoseSign.sign(readingBytes, secondSigner);
    const bodyTarget = {
        protectedHeaderBytes: multi.protectedHeaderBytes,
        unprotectedHeader: multi.unprotectedHeader,
        payload: multi.payload,
        isDetached: false,
        otherFields: [],
        what: 'COSE_Sign',
    };
    agreed(
        ask(signWithHeader(multi, 'body', 11, signTarget(bodyTarget, counterKey)).toBytes(), {
            keyText: `${operator}\n${counterPub}`,
        }),
        'ok',
        'confirmed by key 2'
    );

    // COSE_Mac0 and COSE_Mac.
    const hmacKey = CoseKey.fromSymmetricKey(new Uint8Array(32).fill(1), { algorithm: CoseAlgorithms.HMAC256_256 });
    const mac0 = CoseMac0.create(readingBytes, hmacKey);
    agreed(ask(mac0.toBytes(), { keyText: hexKey(hmacKey) }), 'ok', 'confirmed by key 1');

    const kek = CoseKey.fromSymmetricKey(new Uint8Array(16).fill(3), { algorithm: CoseAlgorithms.A128KW });
    const mac = CoseMac.create(readingBytes, hmacKey, [CoseRecipient.keyWrap(hmacKey.k, kek)]);
    agreed(ask(mac.toBytes(), { keyText: hexKey(kek) }), 'ok', 'confirmed by key 1');

    // COSE_Encrypt0 (disabled -> not decrypted, enabled -> decrypted + inner reading & signature agreed).
    const encKey = CoseKey.fromSymmetricKey(new Uint8Array(16).fill(5), { algorithm: CoseAlgorithms.A128GCM });
    const enc0 = CoseEncrypt0.encrypt(signed.toBytes(), encKey, { iv: new Uint8Array(12).fill(6) });
    agreed(ask(enc0.toBytes(), { keyText: hexKey(encKey), decrypt: false }), 'warn', 'not decrypted');
    const decrypted = ask(enc0.toBytes(), { keyText: `${hexKey(encKey)}\n${operator}`, decrypt: true });
    assert.deepEqual(
        decrypted.rows.filter((row) => !row.agree),
        []
    );
    assert.equal(decrypted.kind, 'ok');
    assert.equal(last(decrypted).typescript.en, 'confirmed by key 2');

    // COSE_Encrypt with ECDH-ES recipient.
    const recipientPriv = CoseKey.fromPrivateScalar(CoseCurves.P256, new Uint8Array(32).fill(11));
    const eph = CoseKey.fromPrivateScalar(CoseCurves.P256, new Uint8Array(32).fill(12));
    const { recipient, contentKey } = CoseRecipient.ecdhDirect(recipientPriv.publicKey(), eph, CoseAlgorithms.A128GCM);
    const enc = CoseEncrypt.encrypt(readingBytes, contentKey, [recipient], { iv: new Uint8Array(12).fill(7) });
    const encResult = ask(enc.toBytes(), { keyText: hexKey(recipientPriv), decrypt: true });
    assert.deepEqual(
        encResult.rows.filter((row) => !row.agree),
        []
    );
    assert.equal(encResult.kind, 'ok');
});

test('a program that stops counts as a disagreement, never as consent', () => {
    // A valid module without the expected functions.
    const broken = new WebAssembly.Module(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]));
    const result = opinion(broken, {
        text: 'D9ACDC83C4822018320422',
        binary: null,
        keyText: '',
        payload: null,
        validationTime: null,
        maxDepth: 64,
        maxKiB: 1024,
    });
    assert.equal(result.kind, 'error');
    assert.match(result.rows[0].rust.en, /The Rust program stopped/);
    assert.match(result.message.en, /disagree on 1 of 1/);
});

test('every kind of difference is a row of its own', () => {
    const base = { deterministic: true, keyErrors: [null], readings: ['5 A'], signatures: [] };
    const signature = {
        kind: 'COSE_Sign1',
        kid: 'ab',
        state: 'checked',
        keys: [true],
        certificate: 'none',
        trust: 'none',
    };
    const different = (a, b) =>
        compare({ ...base, ...a }, { ...base, ...b })
            .filter((row) => !row.agree)
            .map((row) => [row.title.en, row.typescript.en, row.rust.en]);
    assert.deepEqual(different({}, {}), []);
    assert.deepEqual(different({}, { deterministic: false }), [['Deterministic encoding', 'yes', 'no']]);
    assert.deepEqual(different({}, { keyErrors: ['bad'] }), [['Key 1 can be read', 'yes', 'no: bad']]);
    assert.deepEqual(different({}, { readings: ['5 A', null] }), [
        ['Reading 2', 'not found', 'no valid metrological value'],
    ]);
    assert.deepEqual(different({}, { signatures: [signature] }), [
        ['1. COSE_Sign1 · kid ab', 'not found', 'confirmed by key 1'],
    ]);
    for (const change of [
        { keys: [false] },
        { keys: [] },
        { kid: null },
        { kind: 'COSE_Sign' },
        { certificate: 'refuted' },
        { trust: 'untrusted' },
        { aad: false },
        { state: 'unreadable' },
    ])
        assert.equal(different({ signatures: [signature] }, { signatures: [{ ...signature, ...change }] }).length, 1);
});
