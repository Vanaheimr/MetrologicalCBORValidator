// What can be pasted: hexdumps, byte arrays and external data for signatures. Private keys are pointed out.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex, cbor, encode, hexToBytes, jsonToMcbor } from '@vanaheimr/metrological-cbor';
import { CoseAlgorithms, CoseCurves, CoseKey, CoseSign, CoseSign1 } from '@vanaheimr/cose';
import { parseBinaryInput, parseExternalAad } from '../src/conversion.ts';
import { AAD_NOT_COVERED, isVerified, validationReport } from '../src/report.ts';
import { handleRequest } from '../src/worker.ts';
import { assertCurrentReport } from './report-schema.mjs';
import { signedRecord, publicKeys } from './fixtures/signed-record.mjs';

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
const decode = (text, options = {}) => handleRequest({ ...request, text, ...options });
const read = (text) => {
    const { bytes, encoding } = parseBinaryInput(text);
    return [bytesToHex(bytes).toUpperCase(), encoding];
};
const reading = 'D9ACDC83C4822018320422';
// The same reading in an array with a text, so that it takes two rows.
const longer = '82D9ACDC83C482201832042267414220433A7C44';

test('hexdumps of the usual tools are read', () => {
    for (const [name, dump, expected = longer] of [
        ['xxd', '00000000: d9ac dc83 c482 2018 3204 22              ...... .2."', reading],
        [
            'xxd, two rows',
            '00000000: 82d9 acdc 83c4 8220 1832 0422 6741 4220  ....... .2."gAB \n00000010: 433a 7c44                                C:|D\n',
        ],
        [
            'xxd -c 8',
            '00000000: 7c7c 785c 7d6e 3b75  ||x\\}n;u\n00000008: 31                   1',
            '7C7C785C7D6E3B7531',
        ],
        [
            'hexdump -C',
            '00000000  82 d9 ac dc 83 c4 82 20  18 32 04 22 67 41 42 20  |....... .2."gAB |\r\n00000010  43 3a 7c 44                                       |C:|D|\r\n00000014\r\n',
        ],
        ['hexdump -C, one row', '00000000  d9 ac dc 83 c4 82 20 18  32 04 22              |...... .2."|', reading],
        [
            'od -A x -t x1z',
            '000000 82 d9 ac dc 83 c4 82 20 18 32 04 22 67 41 42 20  >....... .2."gAB <\n000010 43 3a 7c 44                                      >C:|D<\n000014\n',
        ],
        ['od -t x1, octal', '0000000 82 d9 ac dc 83 c4 82 20 18 32 04 22 67 41 42 20\n0000020 43 3a 7c 44\n0000024'],
        ['od -A d, decimal', '0000000 82 d9 ac dc 83 c4 82 20 18 32 04 22 67 41 42 20\n0000016 43 3a 7c 44\n0000020'],
        ['Wireshark', '0000   d9 ac dc 83 c4 82 20 18 32 04 22                  ...... .2."', reading],
        [
            'Format-Hex',
            '   Label: Byte[] (System.Byte[]) <7CBD1B20>\n\n          Offset Bytes                                           Ascii\n                 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F\n          ------ ----------------------------------------------- -----\n0000000000000000 82 D9 AC DC 83 C4 82 20 18 32 04 22 67 41 42 20 \u201aÙ¬Ü\ufffdÄ\ufffd \ufffd2\ufffd"gAB \n0000000000000010 43 3A 7C 44                                     C:|D\n',
        ],
        [
            // The console swallows control characters.
            'Format-Hex of Windows PowerShell',
            '           Pfad: C:\\x.bin\n\n           00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F\n\n00000000   82 D9 AC DC 83 C4 82 20 18 32 04 22 67 41 42 20  Ù¬ÜÄ .2."gAB \n00000010   43 3A 7C 44                                      C:|D            ',
        ],
        ['a part of a file', '00000100: 82d9 acdc\n00000104: 83c4 8220', '82D9ACDC83C48220'],
        // Alone, a byte has no order, and two spaces are no indentation.
        ['xxd -e, one byte', '00000000:       54                             T', '54'],
        ['two spaces', '0000:  6162 63  abc', '616263'],
        ['blocks of eight', '0000: 61 62 63 64 65 66 67 68  69 6a  abcdefghij', '6162636465666768696A'],
        ['spaces in the text', '00000000: 2061 2020 6220                            a  b ', '206120206220'],
        // The text column may look like bytes.
        ['text like bytes', '00000000: 6162                                     ab', '6162'],
        ['text like bytes, last row', '0000: 3132 3334  1234\n0004: 3536       56', '313233343536'],
    ])
        assert.deepEqual(read(dump), [expected, 'hexdump'], name);
});

test('a hexdump that cannot be read for sure is refused with the reason', () => {
    for (const [dump, reason] of [
        ['00000000: d9ac dc83\n00000005: c482', /do not match the bytes/],
        ['00000000: d9ac dc83 c482 2018 3204 22              AAAAAAAAAAA', /do not match the bytes/],
        ['00000000: 6162 6364  abXd\n00000004: 65', /do not match the bytes/],
        ['0000000 acd9 83dc 82c4 1820 0432 0022\n000000b\n', /words of several bytes/],
        ['0000000 83dcacd9 182082c4 00220432\n0000013\n', /words of several bytes/],
        ['00000000: 83dcacd9 182082c4   220432  ...... .2."', /words of several bytes/],
        ['00000000: 11011001 10101100  ..', /words of several bytes/],
        // xxd -e with fewer bytes than a word, and in words of two bytes.
        ['00000000:   3720be                             . 7', /words of several bytes/],
        ['00000000:     0201                             ..', /words of several bytes/],
        ['00000000: 0201   03                                ...', /do not match the bytes/],
        ['00000000: 4101                                     .A', /do not match the bytes/],
        // The text column looks like bytes too.
        ['00000000: 3464 3633 3866 6336                      d436f86c', /do not match the bytes/],
        // xxd -e -c 3 separates reversed bytes unevenly.
        ['00000000: 4d  20 20 M\n00000003:     8f  .', /do not match the bytes/],
        ['00000000  00 00 00 00  |....|\n*\n00000010', /leaves out repeated rows/],
    ])
        assert.throws(
            () => parseBinaryInput(dump),
            (error) => reason.test(error.message) && error.de.length > 20,
            dump
        );
    const result = decode('00000000: d9ac dc83\n00000005: c482');
    assert.equal(result.diagnostics[0].code, 'ERR_INPUT_ENCODING');
});

test('plain hexadecimal in groups and lines is not taken for a hexdump', () => {
    for (const text of [
        'D9ACDC83 C4822018 320422',
        '0000 0001',
        '00000000 D9ACDC83',
        'D9AC DC83\nC482 2018\n3204 22',
        '0000 D9AC\nDC83 C482',
        '2ba4 f6fb 5500 f000\n7e59 04ec 5400 40cf',
        'D9:AC:DC:83',
        '00 01 02 03\n0000 0004',
        // 036 would be the octal number of the bytes in front.
        `0000 ${'008e '.repeat(15)}\n0036 cd`,
        'D9AC: DC83',
    ])
        assert.deepEqual(read(text), [text.replace(/[\s:]/g, '').toUpperCase(), 'hex'], text);
    // Base64 whose last line has only hexadecimal digits.
    assert.deepEqual(read('gdms3IPEgiAYMgQi\nabcd')[1], 'Base64');
});

test('byte arrays of source code and data URLs are read', () => {
    const list = '0xD9, 0xAC, 0xDC, 0x83, 0xc4, 0x82, 0x20, 0x18, 0x32, 0x4, 0x22';
    for (const [text, encoding] of [
        [`{${list}}`, 'byte array'],
        [`unsigned char x_cbor[] = {\n  ${list}\n};\nunsigned int x_cbor_len = 11;`, 'byte array'],
        [`const uint8_t x[11] = { ${list}, };`, 'byte array'],
        [`let x: &[u8] = &[${list}];`, 'byte array'],
        [list, 'hex'],
        ['data:application/cbor;base64,2azcg8SCIBgyBCI=', 'data URL'],
    ])
        assert.deepEqual(read(text), [reading, encoding], text);
    assert.throws(() => parseBinaryInput(`{${list}}, {${list}}`), /contains 2 byte arrays/);
    for (const text of ['data:application/cbor;base64,***', 'data:text/plain,abc', '{217, 172}', '[1, 2]'])
        assert.throws(() => parseBinaryInput(text), /neither hexadecimal nor Base64/, text);
    const { verdict } = decode(`{${list}}`);
    assert.match(verdict.message.en, /11 bytes \(byte array\)/);
    assert.match(verdict.message.de, /11 Byte \(Byte-Array\)/);
});

test('external data is read as text in quotes or as bytes, and never guessed', () => {
    const readAad = (text) => {
        const input = parseExternalAad(text);
        return input && [bytesToHex(input.bytes), input.encoding];
    };
    assert.equal(readAad(' \n'), null);
    assert.deepEqual(readAad('"Zähler"'), ['5AC3A4686C6572', 'text']);
    assert.deepEqual(readAad('""'), ['', 'text']);
    assert.deepEqual(readAad('01 02'), ['0102', 'hex']);
    assert.deepEqual(readAad('00000000: 0102  ..'), ['0102', 'hexdump']);
    // A word may be Base64. The page says so below the field.
    assert.equal(readAad('meter-1')[1], 'Base64');
    assert.throws(() => readAad('meter.1'), /Put text in double quotes/);
    assert.throws(() => readAad('123'), /odd number of digits/);
    assert.throws(() => readAad(`"${'a'.repeat(65537)}"`), /exceeds 64 KiB/);
    assert.throws(() => readAad('00'.repeat(300_000)), /exceeds 64 KiB/);
});

const key = CoseKey.fromOkpPrivateKey(CoseCurves.Ed25519, new Uint8Array(32).fill(7), {
    algorithm: CoseAlgorithms.Ed25519,
});
const publicKey = bytesToHex(key.publicKey().toBytes());
const externalAad = new Uint8Array([1, 2, 3]);
const codes = (result) => result.diagnostics.map((each) => each.code);
const lines = (entry) => entry.lines.map(({ kind, text }) => [kind, text.en]);

test('a signature with external data verifies only with it, and the page says so', () => {
    const message = bytesToHex(CoseSign1.sign(hexToBytes(reading), key, { externalAad }).toBytes());

    // The message does not reveal it, so a failed check mentions the possibility.
    const without = decode(message, { keyText: publicKey });
    assert.equal(without.verdict.kind, 'error');
    assert.match(without.signatures[0].lines.at(-1).text.en, /may have included data that is not part of the message/);

    const result = decode(message, { keyText: publicKey, externalAad });
    assert.equal(result.verdict.kind, 'ok');
    assert.match(result.verdict.message.en, /1 signature verified · 1 with the external data$/);
    assert.match(result.verdict.message.de, /1 mit den Zusatzdaten$/);
    assert.deepEqual(lines(result.signatures[0]).at(-1), [
        'ok',
        'The signature covers the external data you supplied.',
    ]);

    const wrong = decode(message, { keyText: publicKey, externalAad: new Uint8Array([9]) });
    assert.equal(wrong.verdict.kind, 'error');
    assert.deepEqual(lines(wrong.signatures[0]).at(-1), [
        'idle',
        'Checked with and without the external data you supplied.',
    ]);

    // The report states the size, never the data.
    for (const [response, size, expected] of [
        [result, 3, 3],
        [without, null, null],
        [decode(reading, { externalAad }), 3, null],
    ]) {
        const context = { mode: 'decode', version: '1', codec: '1', cose: '1', detachedBytes: null };
        const report = JSON.parse(JSON.stringify(validationReport({ ...context, externalAadBytes: size }, response)));
        assertCurrentReport(report);
        assert.equal(report.document.externalAadBytes, expected);
    }
});

test('external data nobody signed is a warning, but only if no signature covers it', () => {
    const inner = CoseSign1.sign(hexToBytes(reading), key).toBytes();
    const plain = decode(bytesToHex(inner), { keyText: publicKey, externalAad });
    assert.equal(plain.verdict.kind, 'warn');
    assert.deepEqual(codes(plain), [AAD_NOT_COVERED]);
    assert.ok(isVerified(plain.signatures[0]));
    assert.match(plain.verdict.message.en, /external data not covered by any signature/);

    // A record signed by a meter does not know what the station adds.
    const outer = CoseSign1.sign(inner, key, { externalAad, canonicalizePayload: false }).toBytes();
    const nested = decode(bytesToHex(outer), { keyText: publicKey, externalAad });
    assert.equal(nested.verdict.kind, 'ok');
    assert.match(nested.verdict.message.en, /2 signatures verified · 1 with the external data/);
    assert.deepEqual(
        nested.signatures.map((entry) => entry.coversAad),
        [true, false]
    );
    assert.equal(nested.signatures[1].lines.at(-1).kind, 'idle');

    // Each signer of one message decides alone.
    const pair = CoseSign.sign(hexToBytes(reading), key, { externalAad }).addSignature(key);
    const signers = decode(bytesToHex(pair.toBytes()), { keyText: publicKey, externalAad });
    assert.deepEqual(
        signers.signatures.map((entry) => entry.coversAad),
        [true, false]
    );
    assert.equal(signers.verdict.kind, 'ok');

    // A countersignature has external data of its own.
    const example = decode(signedRecord, { keyText: Object.values(publicKeys).join('\n'), externalAad });
    assert.equal(example.verdict.kind, 'warn');
    assert.equal(example.signatures.length, 4);
    assert.ok(example.signatures.every((entry) => entry.coversAad === false && isVerified(entry)));
});

test('external data may belong to the second document of a session', () => {
    const record = (context, energy, options) =>
        CoseSign1.sign(
            jsonToMcbor(
                {
                    time: `2026-08-15T0${energy}:00:00Z`,
                    meter: 'M1',
                    transaction: 'T1',
                    context,
                    energy: `${energy} kWh`,
                },
                { readings: 'auto' }
            ),
            key,
            options
        ).toBytes();
    const text = bytesToHex(record('Transaction.Begin', 1, {}));
    const second = bytesToHex(record('Transaction.End', 3, { externalAad }));
    const failed = decode(text, { second, keyText: publicKey });
    assert.equal(failed.verdict.kind, 'warn');
    const { session, verdict } = decode(text, { second, keyText: publicKey, externalAad });
    assert.equal(verdict.kind, 'ok', verdict.message.en);
    assert.equal(session.kind, 'ok', session.summary.en);
});

test('a private key in a document is pointed out, a public one is not', () => {
    const secret = key.toBytes();
    const item = (entries) =>
        cbor.map(entries.map(([id, value]) => [cbor.int(id), typeof value === 'number' ? cbor.int(value) : value]));
    const some = cbor.bytes(new Uint8Array(32));
    for (const [name, document] of [
        ['OKP', secret],
        ['EC2', CoseKey.fromPrivateScalar(CoseCurves.P256, new Uint8Array(32).fill(1)).toBytes()],
        [
            'RSA',
            encode(
                item([
                    [1, 3],
                    [-1, some],
                    [-2, some],
                    [-3, some],
                ])
            ),
        ],
        [
            'symmetric',
            encode(
                item([
                    [1, 4],
                    [-1, some],
                ])
            ),
        ],
        [
            'AKP',
            encode(
                item([
                    [1, 7],
                    [3, -48],
                    [-2, some],
                ])
            ),
        ],
        // What the library cannot read is no less secret.
        [
            'unknown curve',
            encode(
                item([
                    [1, 2],
                    [-1, 99],
                    [-4, some],
                ])
            ),
        ],
        ['in tag 24', encode(cbor.tag(24n, cbor.bytes(secret)))],
    ]) {
        const result = decode(bytesToHex(document));
        assert.equal(result.verdict.kind, 'warn', name);
        assert.deepEqual(codes(result), ['WARN_PRIVATE_KEY'], name);
        assert.match(result.verdict.message.en, /contains a private key$/, name);
        assert.match(result.verdict.message.de, /enthält einen privaten Schlüssel$/, name);
        assert.equal(result.diagnostics[0].source, 'key');
    }

    const two = decode(`82${bytesToHex(secret)}${bytesToHex(secret)}`);
    assert.equal(two.notices.length, 1);
    assert.match(two.verdict.message.en, /contains 2 private keys/);
    assert.equal(two.diagnostics[0].byteOffset, 1);
    const report = validationReport({ mode: 'decode', version: '1', codec: '1', cose: '1', detachedBytes: null }, two);
    assertCurrentReport(JSON.parse(JSON.stringify(report)));

    for (const document of [
        key.publicKey().toBytes(),
        encode(
            item([
                [1, 3],
                [-1, some],
                [-2, some],
            ])
        ),
        encode(
            item([
                [1, -7],
                [-1, some],
            ])
        ),
        encode(cbor.map([[cbor.int(1), cbor.text('OKP')]])),
    ])
        assert.equal(decode(bytesToHex(document)).verdict.kind, 'ok');
});

test('a private key in PEM is refused by name, in the input and as a verification key', () => {
    for (const kind of ['', 'EC ', 'ENCRYPTED ', 'OPENSSH ']) {
        const pem = `-----BEGIN ${kind}PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIAAA\n-----END ${kind}PRIVATE KEY-----`;
        assert.match(decode(pem).error, /This is a private key/);
        const message = bytesToHex(CoseSign1.sign(hexToBytes(reading), key).toBytes());
        const result = decode(message, { keyText: pem });
        assert.match(result.verification.error.de, /privater Schlüssel/);
        assert.equal(result.verdict.kind, 'error');
    }
});
