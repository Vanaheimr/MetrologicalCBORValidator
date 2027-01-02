// End-to-end tests of the built page, in a real browser, against dist/ as it
// would be deployed.
//
// The expected bytes are not taken from this project's own code: they are the
// worked examples of the @vanaheimr/metrological-cbor README, so a test fails
// when the page disagrees with the library's documented encoding rather than
// when it merely disagrees with itself.

import { execFile } from 'node:child_process';
import { createServer } from 'node:http';
import { promisify } from 'node:util';
import { test as base, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { createRequire } from 'node:module';
import { generateKeyPairSync, randomUUID, X509Certificate } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { rootCertificates } from 'node:tls';
import { bytesToHex, hexToBytes, jsonTextToMcbor } from '@vanaheimr/metrological-cbor';
import {
    CoseSign,
    CoseSign1,
    CoseMac0,
    CoseEncrypt0,
    CoseCertificateChain,
    CoseHeaders,
    CoseKey,
    CoseCurves,
    CoseAlgorithms,
    HeaderLabel,
    label,
} from '@vanaheimr/cose';
import { signedRecord, publicKeys } from './fixtures/signed-record.mjs';
import { smallOrderSignature } from './fixtures/small-order-signature.mjs';
import { assertCurrentReport } from './report-schema.mjs';
import {
    withUnprotectedChain,
    withTwoSigners,
    secondSigner,
    certificatePem,
} from './fixtures/unprotected-certificate.mjs';

const require = createRequire(import.meta.url);

const README = {
    fiveMilliampere: 'D9ACDC83C4822018320422', // 5.0 mA
    certificate: 'D9ACDC84C482211959D80500A201C482210C0202', // (230.00 ±0.12) V, k=2
    kilowattHour: 'D9ACDC83C48221186E0203', // 1.10 kWh
};

const status = (page) => page.locator('#status');
const input = (page) => page.locator('#input');
const results = (page) => page.locator('#results');

/** The JSON panel's text, parsed. */
const shownJson = async (page) => JSON.parse(await page.locator('#jsonOut').textContent());

/** The hexadecimal the encoder produced, without the grouping spaces. */
const shownHex = async (page) => (await page.locator('#hexOut').textContent()).replace(/\s+/g, '');

const readingTexts = (page) => page.locator('.reading-chip code');

const verifyKey = (page) => page.locator('#verifyKey');
const signatures = (page) => page.locator('#sigList .sig');

/** Flips the last hexadecimal digit of a message, which lies in its signature. */
const flipLastDigit = (hex) => hex.slice(0, -1) + (hex.endsWith('0') ? '1' : '0');

// Every test fails on an uncaught exception or a console error, whatever it
// was looking at: a page that renders correctly while throwing in the
// background is not working.
base('loads a public vector once without importing settings or keeping the fragment', async ({ page }) => {
    const hex = 'D9ACDC83C4822018320422';
    await page.goto('/#cbor=' + hex);
    await expect(page.locator('#input')).toHaveValue(hex);
    await expect(results(page)).toBeVisible();
    await expect(page).toHaveURL(/\/$/);
    await page.reload();
    await expect(page.locator('#input')).toHaveValue('');
});

base('rejects malformed or oversized vector links', async ({ page }) => {
    for (const value of ['BAD', '00&key=AA', '00'.repeat(32769)]) {
        await page.goto('/?test=' + value.length + '#cbor=' + value);
        await expect(status(page)).toContainText('Waiting for input');
        await expect(page.locator('#input')).toHaveValue('');
        await expect(page.locator('#verifyKey')).toHaveValue('');
    }
});

const test = base.extend({
    page: async ({ page }, use) => {
        const problems = [];
        const watch = (each) => {
            each.on('pageerror', (error) => problems.push(`pageerror: ${error.message}`));
            each.on('console', (message) => {
                if (message.type() === 'error') problems.push(`console.error: ${message.text()}`);
            });
        };
        watch(page);
        page.context().on('page', watch);
        await page.goto('/');
        await use(page);
        const coverageDir = process.env.VALIDATOR_COVERAGE_DIR;
        if (coverageDir)
            for (const each of page.context().pages()) {
                const counters = await each.evaluate(() => globalThis.collectCoverage());
                writeFileSync(join(coverageDir, 'raw', `browser-${randomUUID()}.json`), counters);
            }
        expect(problems, 'no page errors or console errors').toEqual([]);
    },
});

test.describe('page', () => {
    test('loads and waits for input', async ({ page }) => {
        await expect(page).toHaveTitle('Metrological CBOR Validator');
        await expect(status(page)).toContainText('Waiting for input');
        await expect(results(page)).toBeHidden();
    });

    test('names the validator and library versions it was built with', async ({ page }) => {
        const app = require('../package.json').version;
        const mcbor = require('@vanaheimr/metrological-cbor/package.json').version;
        const cose = require('@vanaheimr/cose/package.json').version;
        await expect(page.locator('#appVersion')).toHaveText(`v${app}`);
        await expect(page.locator('#mcborVersion')).toHaveText(`v${mcbor}`);
        await expect(page.locator('#coseVersion')).toHaveText(`v${cose}`);
    });

    test('fits a phone screen without horizontal scrolling', async ({ page }) => {
        await page.setViewportSize({ width: 375, height: 812 });
        await page.getByRole('button', { name: 'COSE-signed record' }).click();
        await expect(status(page)).toHaveClass(/\bok\b/);
        const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
        expect(overflow).toBeLessThanOrEqual(0);
    });
});

test.describe('language selection', () => {
    test.use({ locale: 'de-AT' });

    test('detects German, remembers an explicit choice and localizes accessible names', async ({ page }) => {
        await expect(page).toHaveTitle('Validator für metrologisches CBOR');
        await expect(page.locator('html')).toHaveAttribute('lang', 'de');
        const language = page.getByRole('combobox', { name: 'Sprache' });
        await expect(language).toHaveValue('de');
        await expect(status(page)).toContainText('Warten auf Eingabe');
        await expect(input(page)).toHaveAttribute('placeholder', /^CBOR hexadezimal einfügen, z\.B\./);
        await page.locator('#modeEncode').click();
        await expect(input(page)).toHaveAttribute('placeholder', /^JSON einfügen, z\.B\./);
        await page.locator('#modeDecode').click();
        await page.getByRole('button', { name: 'COSE mit Zertifikat' }).click();
        await expect(status(page)).toContainText('Vertrauen nicht bestätigt');
        await expect(page.locator('#sigList')).toContainText('Zertifikatskette nicht geprüft');
        await expect(page.getByRole('button', { name: 'Alle CBOR-Bytes hexadezimal kopieren' })).toBeVisible();
        await language.selectOption('en');
        await expect(status(page)).toContainText('trust not established');
        await page.reload();
        await expect(page.locator('html')).toHaveAttribute('lang', 'en');
        await expect(page.getByRole('combobox', { name: 'Language' })).toHaveValue('en');
        await expect(input(page)).toHaveValue('');
        await expect(status(page)).toContainText('Waiting for input');
    });

    test('keeps the original document, key, selection and English report across language changes', async ({ page }) => {
        await page.setViewportSize({ width: 375, height: 812 });
        await page.getByRole('button', { name: 'COSE mit Gegensignatur' }).click();
        await expect(status(page)).toContainText('2 Signaturen bestätigt');
        await expect(signatures(page).nth(1)).toContainText('Gegensignatur');
        await expect(page.locator('#tree')).toContainText('Nutzdaten');
        expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
        const key = await verifyKey(page).inputValue();
        const original = await input(page).inputValue();
        const report = await download(page, 'exportReport');
        expect(JSON.parse(report.data).verdict.message).toContain('2 signatures verified');
        await page.locator('[data-byte="2"]').click();
        await expect(page.locator('#selection')).toContainText('Byte 2 · ausgewählter Bereich');
        await page.locator('#language').selectOption('en');
        await expect(status(page)).toContainText('2 signatures verified');
        await expect(page.locator('#selection')).toContainText('Byte 2 · selected range');
        await expect(page.locator('[data-byte="2"]')).toHaveClass(/selected/);
        await expect(input(page)).toHaveValue(original);
        await expect(verifyKey(page)).toHaveValue(key);
        expect((await download(page, 'exportReport')).data.equals(report.data)).toBe(true);
    });

    test('translates diagnostics and byte navigation without changing codes or offsets', async ({ page }) => {
        await input(page).fill('18');
        await expect(status(page)).toContainText('Ungültiges CBOR');
        await page.getByRole('button', { name: 'Zum Ende (Byte 1)' }).click();
        await expect(page.locator('#byteEnd')).toHaveText('Eingabeende bei Byte 1 · ERR_CBOR_UNEXPECTED_END');
        await page.locator('#language').selectOption('en');
        await expect(status(page)).toContainText('Invalid CBOR');
        await expect(page.locator('#byteEnd')).toHaveText('End of input at byte 1 · ERR_CBOR_UNEXPECTED_END');
        await page.locator('#language').selectOption('de');
        await input(page).fill('1817');
        await expect(status(page)).toContainText('keine deterministische Kodierung');
        await expect(page.locator('#compareStatus')).toContainText('Erster Unterschied bei Byte 0');
        await expect(page.locator('[data-byte="0"]')).toHaveAccessibleName(/Warnung, ERR_CBOR_NON_PREFERRED/);
        const audit = await new AxeBuilder({ page })
            .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
            .analyze();
        expect(audit.violations.map((violation) => violation.id)).toEqual([]);
        await input(page).fill('D9ACDC820100');
        await expect(status(page)).toContainText('Die Einheitenkennung 0 ist reserviert');
        await expect(page.locator('#readingChips')).toContainText('reserviert');
        await input(page).fill('FFF');
        await expect(status(page)).toContainText('ungerade Anzahl');
    });

    test('updates binary file details and collapsed tree nodes without losing an import', async ({ page }) => {
        const buffer = Buffer.from('9833' + '8100'.repeat(51), 'hex');
        await page.locator('#binaryFile').setInputFiles({ name: 'Copy.cbor', mimeType: 'application/cbor', buffer });
        await expect(page.locator('#dropHint')).toHaveText('Copy.cbor · 104 Byte · binäres CBOR');
        const root = page.locator('#tree > details');
        await expect(root.locator('> summary')).toContainText('51 Elemente');
        await page.locator('#language').selectOption('en');
        await expect(page.locator('#dropHint')).toHaveText('Copy.cbor · 104 bytes · binary CBOR');
        await root.locator('> summary').click();
        await expect(root.locator('.children summary').first()).toContainText('1 item');
        await page.locator('#language').selectOption('de');
        await expect(root.locator('.children summary').first()).toContainText('1 Element');
        expect((await download(page, 'downloadCbor')).data.equals(buffer)).toBe(true);
    });

    test('keeps JSON, user text and metrological notation intact when storage is disabled', async ({ page }) => {
        await page.addInitScript(() => {
            Object.defineProperty(window, 'localStorage', {
                get() {
                    throw new Error('Storage disabled');
                },
            });
        });
        await page.reload();
        await page.locator('#modeEncode').click();
        await expect(input(page)).toHaveAccessibleName('JSON-Eingabe');
        await input(page).fill('{');
        await expect(status(page)).toContainText('Ungültiges JSON');
        const json = '{"value":"5.0 mA","user":"Copy"}';
        await input(page).fill(json);
        await expect(status(page)).toContainText('1 Messwert in Tag 44252 umgewandelt');
        await expect(readingTexts(page)).toHaveText(['5.0 mA']);
        const hex = await shownHex(page);
        await page.locator('#language').selectOption('en');
        await expect(status(page)).toContainText('1 reading converted');
        await expect(input(page)).toHaveValue(json);
        await expect(page.locator('#tree')).toContainText('"Copy"');
        expect(await shownHex(page)).toBe(hex);
    });
});

test.describe('CBOR → JSON', () => {
    test('decodes 5.0 mA from the README', async ({ page }) => {
        await input(page).fill('D9ACDC 83 C482201832 04 22');
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(status(page)).toContainText('Valid CBOR — deterministic encoding · 11 bytes (hex) · 1 reading');
        await expect(readingTexts(page)).toHaveText(['5.0 mA']);
        await expect(page.locator('#diagOut')).toHaveText('44252([4([-1, 50]), 4, -3])');
        expect(await shownJson(page)).toBe('5.0 mA');
    });

    test('decodes a calibration certificate with its uncertainty', async ({ page }) => {
        await input(page).fill(README.certificate);
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(readingTexts(page)).toHaveText(['(230.00 ±0.12) V, k=2']);
        const tree = page.locator('#tree');
        await expect(tree).toContainText('V — volt');
        await expect(tree).toContainText('coverage factor');
    });

    test('states the standard uncertainty U/k, exactly where it is exact', async ({ page }) => {
        // The library's own example: U = 0.12 V with k = 2 is u = 0.060 V.
        await input(page).fill(README.certificate);
        await expect(page.locator('.reading-note')).toHaveText(['u = 0.060 V (U/k, k=2)']);

        // 1.0 V / 3 has no exact decimal form, and says so.
        await page.locator('#modeEncode').click();
        await input(page).fill('{ "u": "(10.0 ±1.0) V, k=3", "plain": "1.10 kWh" }');
        await expect(page.locator('.reading-note')).toHaveText(['u ≈ 0.333 V (U/k, k=3)']);
        await expect(page.locator('.reading-chip')).toHaveCount(2);
    });

    test('omits k=1.00 in text while preserving the original CBOR bytes', async ({ page }) => {
        const hex = 'D9ACDC84C482211959D80500A201C482210C02C482211864';
        await input(page).fill(hex);
        await expect(readingTexts(page)).toHaveText(['(230.00 ±0.12) V']);
        expect(await shownJson(page)).toBe('(230.00 ±0.12) V');
        await expect(page.locator('#compareStatus')).toContainText('Identical');
        expect(bytesToHex((await download(page, 'downloadCbor')).data)).toBe(hex);
    });

    test('writes the JSON text of the specification, with every digit', async ({ page }) => {
        // {"n": 18446744073709551615}: beyond 2^53, where a JavaScript number
        // would already have rounded it.
        await input(page).fill('A1616E1BFFFFFFFFFFFFFFFF');
        await expect(page.locator('#jsonMeta')).toHaveText('metrological-text.md §3.1');
        await expect(page.locator('#jsonOut')).toHaveText('{\n  "n": 18446744073709551615\n}');

        // A decimal fraction is a number in that text, not a tagged array.
        await input(page).fill('A16178C482200A'); // {"x": 4([-1, 10])}
        await expect(page.locator('#jsonOut')).toHaveText('{\n  "x": 1.0\n}');
    });

    test('says so when a document has no JSON text, and shows it all the same', async ({ page }) => {
        await input(page).fill('A10102'); // {1: 2} — an integer key
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(page.locator('#jsonMeta')).toHaveText('extended rendering');
        await expect(page.locator('#jsonNote')).toBeVisible();
        await expect(page.locator('#jsonNote')).not.toContainText('mapKeys');
        expect(await shownJson(page)).toEqual({ 1: 2 });

        await input(page).fill(README.certificate);
        await expect(page.locator('#jsonNote')).toBeHidden();
    });

    test('preserves unknown tags up to uint64 and keeps safe tag numbers numeric', async ({ page }) => {
        await input(page).fill('83 DB001FFFFFFFFFFFFF00 DB002000000000000100 DBFFFFFFFFFFFFFFFF00');
        await expect(page.locator('#jsonMeta')).toHaveText('extended rendering');
        expect(await shownJson(page)).toEqual([
            { 'cbor:tag': Number.MAX_SAFE_INTEGER, 'cbor:content': 0 },
            { 'cbor:tag': '9007199254740993', 'cbor:content': 0 },
            { 'cbor:tag': '18446744073709551615', 'cbor:content': 0 },
        ]);
        await expect(page.locator('#tree')).toContainText('tag 9007199254740993');
        await expect(page.locator('#diagOut')).toContainText('18446744073709551615(0)');
    });

    test('accepts the usual spellings of hexadecimal, and Base64', async ({ page }) => {
        const spellings = [
            README.fiveMilliampere.toLowerCase(),
            `h'${README.fiveMilliampere}'`,
            '0xD9 0xAC 0xDC 0x83 0xC4 0x82 0x20 0x18 0x32 0x04 0x22',
            'D9:AC:DC:83:C4:82:20:18:32:04:22',
            Buffer.from(hexToBytes(README.fiveMilliampere)).toString('base64'),
        ];
        for (const spelling of spellings) {
            await input(page).fill(spelling);
            await expect(readingTexts(page), spelling).toHaveText(['5.0 mA']);
            await expect(status(page), spelling).toHaveClass(/\bok\b/);
        }
    });

    test('warns about, but still shows, CBOR that is not deterministically encoded', async ({ page }) => {
        await input(page).fill('A2616201616101'); // {"b": 1, "a": 1} — keys out of order
        await expect(status(page)).toHaveClass(/\bwarn\b/);
        await expect(status(page)).toContainText('ERR_CBOR_UNSORTED_KEYS');
        await expect(results(page)).toBeVisible();
        expect(await shownJson(page)).toEqual({ a: 1, b: 1 });
    });

    test('rejects malformed input', async ({ page }) => {
        const cases = [
            ['0000', 'ERR_CBOR_TRAILING_DATA'],
            ['D9ACDC83C482', 'ERR_CBOR_UNEXPECTED_END'],
            ['D9ACD', 'odd number of digits'],
            ['hello world!', 'neither hexadecimal nor Base64'],
        ];
        for (const [text, message] of cases) {
            await input(page).fill(text);
            await expect(status(page), text).toContainText(message);
            await expect(status(page), text).toHaveClass(/\berror\b/);
            await expect(page.locator('#treePanel'), text).toBeHidden();
            await expect(page.locator('#jsonPanel'), text).toBeHidden();
            await expect(page.locator('#hexPanel'), text).toBeVisible({ visible: message.startsWith('ERR_CBOR') });
        }
    });

    test('fails well-formed CBOR whose tag 44252 is not a metrological value', async ({ page }) => {
        const cases = [
            ['D9ACDC82F93E0005', 'ERR_VALUE_FLOAT'], // 44252([1.5, 5]) — a float reading
            ['D9ACDC820100', 'ERR_UNIT_ID_RESERVED'], // 44252([1, 0])   — unit 0 is reserved
        ];
        for (const [hex, code] of cases) {
            await input(page).fill(hex);
            await expect(status(page), hex).toHaveClass(/\berror\b/);
            await expect(status(page), hex).toContainText('not a valid metrological value');
            await expect(status(page), hex).toContainText(code);
            await expect(page.locator('.reading-chip.reading-bad'), hex).toHaveCount(1);
            await expect(page.locator('#tree .badge-error'), hex).toHaveCount(1);
        }
    });

    test('reads the readings inside a COSE_Sign1 payload, and the signature is genuine', async ({ page }) => {
        await page.getByRole('button', { name: 'COSE-signed record' }).click();
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(page.locator('#tree')).toContainText('ESP256 · kid "meter-0042"');
        await expect(page.locator('#tree')).not.toContainText('deprecated');
        await expect(page.locator('.reading-path')).toHaveText([
            '$ » payload.energy',
            '$ » payload.current',
            '$ » payload.voltage',
            '$ » payload.temperature',
        ]);

        // The example on the page is signed in the browser. Verify it here,
        // in Node, with the published test key it was made from.
        const message = CoseSign1.parse(hexToBytes(await input(page).inputValue()));
        const key = CoseKey.fromPrivateScalar(
            CoseCurves.P256,
            hexToBytes('6C1382765AEC5358F117733D281C1C7BDC39884D04A45A1E6C67C858BC206C19'),
            { algorithm: CoseAlgorithms.ESP256 }
        );
        expect(message.verify(key.publicKey()).verified).toBe(true);

        // The example's key field holds exactly that public key, so the page
        // reaches the same verdict.
        expect(CoseKey.parse(hexToBytes(await verifyKey(page).inputValue())).isPrivate).toBe(false);
        await expect(signatures(page)).toHaveCount(1);
        await expect(signatures(page)).toHaveClass(/\bsig-verified\b/);
        await expect(signatures(page)).toContainText('Verified with the COSE_Key "meter-0042"');
        await expect(status(page)).toContainText('1 signature verified');
    });

    test('shows all signatures and readings in the 713-byte COSE.TS transaction and its report', async ({ page }) => {
        const { station, operator, meter } = publicKeys;
        const meterPaths = ['$ » payload.readings[0]', '$ » payload.readings[1]'];
        const paths = ['$', '$[1][11]', ...meterPaths];
        const readings = [
            '(1234.567 ±12.3) kWh, k=2, p=0.95, dist=normal',
            '(1259.869 ±12.6) kWh, k=2, p=0.95, dist=normal',
        ].map((text, i) => ({ text, path: meterPaths[i] + ' » payload.energy', ok: true }));

        await input(page).fill(signedRecord);
        await verifyKey(page).fill([station, operator].join('\n'));
        await expect(signatures(page)).toHaveClass([/sig-verified/, /sig-verified/, /sig-pending/, /sig-pending/]);
        await expect(signatures(page).locator('.sig-path')).toHaveText(paths);
        await expect(signatures(page).locator('.sig-title')).toContainText([
            'COSE_Sign1 · ES256 · kid 4F4E4267CBA43440',
            'Countersignature · ES384 · kid 6B1F337BA0EC88BB',
            'COSE_Sign1 · ESB256 · kid C6738177A6E6D04B',
            'COSE_Sign1 · ESB256 · kid C6738177A6E6D04B',
        ]);
        await expect(readingTexts(page)).toHaveText(readings.map((r) => r.text));
        await expect(page.locator('.reading-path')).toHaveText(readings.map((r) => r.path));

        await verifyKey(page).fill([station, operator, meter].join('\n'));
        await expect(status(page)).toContainText('4 signatures verified');
        await expect(signatures(page)).toHaveClass(paths.map(() => /sig-verified/));
        const report = JSON.parse((await download(page, 'exportReport')).data);
        expect(report.document).toMatchObject({
            bytes: 713,
            signatures: paths.map((path) => ({ path, status: 'verified' })),
            readings,
        });
    });

    test('fails a COSE_Sign1 whose signature does not match the key', async ({ page }) => {
        await page.getByRole('button', { name: 'COSE-signed record' }).click();
        await input(page).fill(flipLastDigit(await input(page).inputValue()));
        await expect(status(page)).toHaveClass(/\berror\b/);
        await expect(status(page)).toContainText('a signature does not verify');
        await expect(signatures(page)).toHaveClass(/\bsig-failed\b/);
        await signatures(page).locator('.byte-jump').click();
        await expect(page.locator('#hexOut [data-byte="0"]')).toBeFocused();
        await expect(page.locator('#tree .selected')).toContainText('COSE_Sign1');

        // Without a key nothing is claimed either way, and the page says so.
        await verifyKey(page).fill('');
        await expect(status(page)).toHaveClass(/\bwarn\b/);
        await expect(status(page)).toContainText('1 signature not checked');
        await expect(signatures(page)).toHaveClass(/\bsig-pending\b/);
        await expect(signatures(page)).toContainText('Not checked: no key');
    });

    test("checks a countersignature on its own, with the countersigner's key", async ({ page }) => {
        await page.getByRole('button', { name: 'COSE with countersignature' }).click();
        await expect(signatures(page)).toHaveCount(2);
        await expect(signatures(page).nth(1)).toContainText('Countersignature · ESP256 · kid "operator-backend"');
        await expect(signatures(page).nth(1)).toContainText('$[1][11]');
        await expect(signatures(page)).toHaveClass([/\bsig-verified\b/, /\bsig-verified\b/]);
        await expect(page.locator('#keyStatus')).toContainText(
            'COSE_Key "meter-0042" on P-256, and the COSE_Key "operator-backend" on P-256'
        );
        await expect(status(page)).toContainText('2 signatures verified');

        // Checked in Node as well, with the key the page was given for it,
        // so that the page cannot be agreeing only with itself.
        const [meterKey, backendKey] = (await verifyKey(page).inputValue())
            .split('\n')
            .map((line) => CoseKey.parse(hexToBytes(line)));
        const message = CoseSign1.parse(hexToBytes(await input(page).inputValue()));
        expect(message.countersignatures).toHaveLength(1);
        expect(message.verifyCountersignature(message.countersignatures[0], backendKey).verified).toBe(true);
        expect(message.verifyCountersignature(message.countersignatures[0], meterKey).verified).toBe(false);

        // Without the countersigner's key, the countersignature is left
        // unchecked — not failed — and the meter's signature still verifies.
        await verifyKey(page).fill(bytesToHex(meterKey.toBytes()));
        await expect(signatures(page)).toHaveClass([/\bsig-verified\b/, /\bsig-pending\b/]);
        await expect(signatures(page).nth(1)).toContainText(
            'none of the keys you supplied has its key identifier, "operator-backend"'
        );
        await expect(status(page)).toHaveClass(/\bwarn\b/);
        await expect(status(page)).toContainText('1 signature verified · 1 signature not checked');

        // A key that claims the countersigner's identifier and is not its key.
        const impostor = CoseKey.fromPrivateScalar(
            CoseCurves.P256,
            hexToBytes('6C1382765AEC5358F117733D281C1C7BDC39884D04A45A1E6C67C858BC206C19'),
            { algorithm: CoseAlgorithms.ESP256, keyIdentifier: new TextEncoder().encode('operator-backend') }
        );
        await verifyKey(page).fill(
            `${bytesToHex(meterKey.toBytes())}\n\n${bytesToHex(impostor.publicKey().toBytes())}`
        );
        await expect(signatures(page)).toHaveClass([/\bsig-verified\b/, /\bsig-failed\b/]);
        await expect(status(page)).toContainText('a signature does not verify');

        // A countersignature vouches for the meter's signature, so altering
        // that signature breaks both.
        await verifyKey(page).fill(`${bytesToHex(meterKey.toBytes())}\n${bytesToHex(backendKey.toBytes())}`);
        await input(page).fill(flipLastDigit(await input(page).inputValue()));
        await expect(signatures(page)).toHaveClass([/\bsig-failed\b/, /\bsig-failed\b/]);
    });

    test('checks the countersignature of RFC 8152 too, and says what it does not cover', async ({ page }) => {
        // countersign/signed1-01 of https://github.com/cose-wg/Examples: a
        // COSE_Sign1 signed with EdDSA on Ed25519 and countersigned at label
        // 7 with the same key, whose public half the working group publishes.
        const signed =
            'D28445A201270300A2078343A10127A10442313158406DAED158AFE4032E8DD477D3D2B7F667E7957AA8302BB5E568B4DCBCCE3CF0ED5A90F831351C85D6155A42A17CA1F25F501CC13F67108AE53BDA92DB88272E000442313154546869732069732074686520636F6E74656E742E58407142FD2FF96D56DB85BEE905A76BA1D0B7321A95C8C4D3607C5781932B7AFB8711497DFA751BF40B58B3BCC32300B1487F3DB34085EEF013BF08F4A44D6FEF0D';
        const key = CoseKey.fromOkpPublicKey(
            CoseCurves.Ed25519,
            hexToBytes('D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A')
        );

        await input(page).fill(signed);
        await verifyKey(page).fill(bytesToHex(key.toBytes()));
        await expect(signatures(page)).toHaveCount(2);
        await expect(signatures(page).nth(1)).toContainText('Countersignature (RFC 8152) · EdDSA · kid "11"');
        await expect(signatures(page).nth(1)).toContainText('$[1][7]');
        await expect(signatures(page).nth(1)).toContainText('covers the payload but not the signature');
        await expect(signatures(page)).toHaveClass([/\bsig-verified\b/, /\bsig-verified\b/]);
        await expect(page.locator('#sigMeta')).toHaveText('2 signatures · 2 verified');

        // The example writes label 7 before label 4, which the page flags —
        // RFC 8152 asked for no deterministic encoding.
        await expect(status(page)).toHaveClass(/\bwarn\b/);
        await expect(status(page)).toContainText('ERR_CBOR_UNSORTED_KEYS');

        // Which is exactly its weakness: with the body signature altered, the
        // countersignature of RFC 8152 still verifies.
        await input(page).fill(flipLastDigit(signed));
        await expect(signatures(page)).toHaveClass([/\bsig-failed\b/, /\bsig-verified\b/]);
    });

    // Exercise both key formats in the production bundle. The fixed seeds
    // are for these test messages only.
    for (const [name, makeKey] of [
        [
            'Ed25519',
            () =>
                CoseKey.fromOkpPrivateKey(CoseCurves.Ed25519, new Uint8Array(32), {
                    algorithm: CoseAlgorithms.Ed25519,
                }),
        ],
        ['ML-DSA-44-Ed25519', () => CoseKey.fromAkpSeed(CoseAlgorithms.MLDSA44_Ed25519, new Uint8Array(64))],
    ]) {
        test(`verifies ${name} signatures and rejects a changed signature`, async ({ page }) => {
            const key = makeKey();
            const signed = bytesToHex(CoseSign1.sign(hexToBytes(README.certificate), key).toBytes());

            await input(page).fill(signed);
            await verifyKey(page).fill(bytesToHex(key.publicKey().toBytes()));
            await expect(signatures(page)).toContainText(`COSE_Sign1 · ${name}`);
            await expect(signatures(page)).toHaveClass(/\bsig-verified\b/);
            await expect(status(page)).toContainText('1 signature verified');

            await input(page).fill(flipLastDigit(signed));
            await expect(signatures(page)).toHaveClass(/\bsig-failed\b/);
            await expect(status(page)).toContainText('a signature does not verify');
        });
    }

    test('checks an RSA signature against an RSA COSE_Key', async ({ page }) => {
        // A fresh key from Node's own RSA, so the page is held to a key that
        // neither it nor the library made.
        const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
        const jwk = privateKey.export({ format: 'jwk' });
        const part = (name) => new Uint8Array(Buffer.from(jwk[name], 'base64url'));
        const key = CoseKey.fromRsaPrivateKey(
            {
                n: part('n'),
                e: part('e'),
                d: part('d'),
                p: part('p'),
                q: part('q'),
                dP: part('dp'),
                dQ: part('dq'),
                qInv: part('qi'),
            },
            { algorithm: CoseAlgorithms.PS256 }
        );
        const signed = bytesToHex(CoseSign1.sign(hexToBytes(README.certificate), key).toBytes());

        await input(page).fill(signed);
        await verifyKey(page).fill(bytesToHex(key.publicKey().toBytes()));
        await expect(page.locator('#tree')).toContainText('PS256');
        await expect(signatures(page)).toHaveClass(/\bsig-verified\b/);
        await expect(status(page)).toContainText('1 signature verified');

        await input(page).fill(flipLastDigit(signed));
        await expect(status(page)).toContainText('a signature does not verify');
        await expect(signatures(page)).toHaveClass(/\bsig-failed\b/);
    });

    test('checks a COSE_Sign1 against the certificate it carries, and against a trusted one', async ({ page }) => {
        await page.getByRole('button', { name: 'COSE with certificate' }).click();
        await expect(verifyKey(page)).toHaveValue('');
        await expect(status(page)).toHaveClass(/\bwarn\b/);
        await expect(status(page)).toContainText('trust not established');
        await expect(status(page)).not.toContainText('signature verified');
        await expect(page.locator('#sigMeta')).not.toContainText('verified');
        await expect(signatures(page)).toHaveClass(/\bsig-untrusted\b/);
        await expect(page.locator('#tree')).toContainText('ESP256');
        await expect(page.locator('#tree')).not.toContainText('deprecated');
        await expect(signatures(page)).toContainText('Signature valid for the embedded certificate');
        await expect(signatures(page)).toContainText('Certificate chain not checked');
        await expect(signatures(page)).toContainText('Trust not established');
        const untrusted = JSON.parse((await download(page, 'exportReport')).data);
        expect(untrusted.document.signatures[0]).toMatchObject({ status: 'untrusted', trust: 'unchecked' });

        // The certificate, read from the message in Node and handed back as
        // PEM, is the trust anchor the chain is then walked to.
        const message = CoseSign1.parse(hexToBytes(await input(page).inputValue()));
        const certificate = message.certificateChain.endEntity.encoded;
        const pem =
            '-----BEGIN CERTIFICATE-----\n' +
            Buffer.from(certificate)
                .toString('base64')
                .match(/.{1,64}/g)
                .join('\n') +
            '\n-----END CERTIFICATE-----\n';
        await verifyKey(page).fill(pem);
        await expect(page.locator('#keyStatus')).toContainText(
            'Using the certificate O=Example Meter Vendor,CN=meter-0042'
        );
        await expect(signatures(page)).toContainText('Certificate chain valid against the supplied certificate');
        await expect(signatures(page)).toContainText('Message trusted via the supplied certificate');
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(status(page)).toContainText('1 signature verified · 1 trusted via supplied certificate');
        await expect(signatures(page)).toHaveClass(/\bsig-verified\b/);
        const trusted = JSON.parse((await download(page, 'exportReport')).data);
        expect(trusted.document.signatures[0]).toMatchObject({ status: 'verified', trust: 'trusted' });

        // Even a valid chain cannot vouch for a changed message.
        await input(page).fill(flipLastDigit(await input(page).inputValue()));
        await expect(status(page)).toHaveClass(/\berror\b/);
        await expect(signatures(page)).toContainText('Signature invalid for the embedded certificate');
        await expect(signatures(page)).toContainText('Certificate chain valid');
        await expect(signatures(page)).toContainText('Message not trusted');
        await expect(page.locator('#sigMeta')).not.toContainText('verified');
        await verifyKey(page).fill('');
        await expect(signatures(page)).toContainText('Certificate chain not checked');
        await expect(status(page)).toHaveClass(/\berror\b/);
    });

    test('validates a certificate chain at a chosen time', async ({ page, browserName }) => {
        await page.getByRole('button', { name: 'COSE with certificate' }).click();
        const example = CoseSign1.parse(hexToBytes(await input(page).inputValue()));
        await verifyKey(page).fill(certificatePem(example));
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(status(page)).not.toContainText('as of');
        const time = page.getByLabel('Validation time (UTC)');
        const now = page.getByRole('button', { name: 'Use the current time' });
        await expect(now).toBeHidden();

        // The certificate expires at the end of 2035. The field keeps the focus meanwhile.
        await time.fill('2036-06-01T00:00');
        await expect(status(page)).toHaveClass(/\berror\b/);
        await expect(status(page)).toContainText('certificate trust failed');
        await expect(signatures(page)).toContainText('was checked at 2036-06-01T00:00:00Z');
        await expect(time).toBeFocused();

        await time.fill('2030-06-01T12:30');
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(status(page)).toContainText('certificates checked as of 2030-06-01 12:30:00 UTC');
        await expect(signatures(page)).toContainText('The message does not prove when it was signed.');
        const report = JSON.parse((await download(page, 'exportReport')).data);
        expect(report.document.certificateTime).toEqual({ at: '2030-06-01T12:30:00.000Z', source: 'chosen' });
        await page.locator('#language').selectOption('de');
        await expect(status(page)).toContainText('Zertifikate geprüft zum 2030-06-01 12:30:00 UTC');
        await page.locator('#language').selectOption('en');

        // Out of range or incomplete: the page neither guesses a time nor hides the field.
        await time.fill('1969-12-31T23:59');
        await expect(status(page)).toHaveClass(/\berror\b/);
        await expect(status(page)).toContainText('Enter a complete validation time');
        await expect(time).toBeVisible();
        await expect(signatures(page)).toHaveCount(0);

        await now.click();
        await expect(time).toHaveValue('');
        await expect(time).toBeFocused();
        await expect(now).toBeHidden();
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(status(page)).not.toContainText('as of');

        // Only Chromium lets a test type into one part of the date. It sends no event for that.
        if (browserName === 'chromium') {
            await time.focus();
            await page.keyboard.type('01');
            await verifyKey(page).focus();
            await expect(status(page)).toContainText('Enter a complete validation time');
            await expect(time).toBeVisible();
            await now.click();
            await expect(status(page)).toHaveClass(/\bok\b/);
        }

        // An example starts afresh.
        await time.fill('2036-06-01T00:00');
        await expect(status(page)).toHaveClass(/\berror\b/);
        await page.getByRole('button', { name: 'COSE with certificate' }).click();
        await expect(time).toHaveValue('');
        await expect(status(page)).toContainText('trust not established');
    });

    test('warns when a trusted certificate is not integrity protected', async ({ page }) => {
        await page.getByRole('button', { name: 'COSE with certificate' }).click();
        const example = CoseSign1.parse(hexToBytes(await input(page).inputValue()));
        await input(page).fill(bytesToHex(withUnprotectedChain(example).toBytes()));
        await expect(signatures(page)).toContainText('Trust not established');
        await expect(signatures(page)).not.toContainText('not integrity protected');

        await verifyKey(page).fill(certificatePem(example));
        await expect(signatures(page)).toContainText('Message trusted via the supplied certificate');
        await expect(signatures(page)).toContainText(
            'The certificate is not integrity protected: neither x5chain nor x5t is in the protected header.'
        );
        await expect(signatures(page)).toHaveClass(/\bsig-verified\b/);
        await expect(status(page)).toHaveClass(/\bwarn\b/);
        await expect(status(page)).toContainText(
            '1 trusted via supplied certificate · 1 certificate not integrity protected'
        );
        const report = JSON.parse((await download(page, 'exportReport')).data);
        expect(report.document.signatures[0]).toMatchObject({ status: 'verified', trust: 'trusted' });
        expect(report.document.signatures[0].checks.at(-1)).toMatchObject({ kind: 'warn' });
        expect(report.diagnostics).toContainEqual(
            expect.objectContaining({ severity: 'warning', code: 'WARN_COSE_CERTIFICATE_UNPROTECTED', path: '$' })
        );

        await page.locator('#language').selectOption('de');
        await expect(signatures(page)).toContainText('Das Zertifikat ist nicht integritätsgeschützt.');
        await expect(status(page)).toContainText('1 Zertifikat ohne Integritätsschutz');
    });

    test('checks each COSE_Sign signer against the certificate it carries', async ({ page }) => {
        await page.getByRole('button', { name: 'COSE with certificate' }).click();
        const example = CoseSign1.parse(hexToBytes(await input(page).inputValue()));
        await input(page).fill(bytesToHex(withTwoSigners(example).toBytes()));
        const meter = page.locator('#sigList .sig').nth(0);
        const operator = page.locator('#sigList .sig').nth(1);
        await expect(meter).toHaveClass(/\bsig-untrusted\b/);
        await expect(meter).toContainText('Signature valid for the embedded certificate');
        await expect(operator).toHaveClass(/\bsig-pending\b/);

        const operatorKey = bytesToHex(secondSigner.publicKey().toBytes());
        await verifyKey(page).fill(`${certificatePem(example)}\n${operatorKey}`);
        await expect(meter).toHaveClass(/\bsig-verified\b/);
        await expect(meter).toContainText('Signature trusted via the supplied certificate');
        await expect(operator).toHaveClass(/\bsig-verified\b/);
        await expect(operator).not.toContainText('trusted');
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(status(page)).toContainText('2 signatures verified · 1 trusted via supplied certificate');
        const report = JSON.parse((await download(page, 'exportReport')).data);
        expect(report.document.signatures).toMatchObject([
            { status: 'verified', trust: 'trusted' },
            { status: 'verified', trust: null },
        ]);

        await page.locator('#language').selectOption('de');
        await expect(meter).toContainText('Die Signatur ist über das angegebene Zertifikat vertrauenswürdig.');
    });

    test('inspects embedded X.509 certificates, downloads PEM and stays accessible', async ({ page }) => {
        await page.getByRole('button', { name: 'COSE with certificate' }).click();
        const inspector = signatures(page).locator('details.cert-inspector');
        await expect(inspector.locator('> summary')).toHaveText('Inspect certificate (1)');
        await inspector.locator('> summary').click();
        await expect(inspector).toContainText('CN=meter-0042');
        await expect(inspector).toContainText('2A (X.509 v3)');
        await expect(inspector).toContainText('P-256');
        await expect(inspector).toContainText('digitalSignature');
        await expect(inspector).toContainText('CA: no');
        await expect(inspector.locator('.cert-valid')).toHaveText('Valid');

        // Downloading the PEM yields the exact certificate that can serve as trust anchor.
        const [pemDownload] = await Promise.all([
            page.waitForEvent('download'),
            inspector.getByRole('button', { name: 'Download PEM' }).click(),
        ]);
        const pem = await (await pemDownload.createReadStream()).setEncoding('utf8').reduce((a, b) => a + b);
        expect(pem).toMatch(/^-----BEGIN CERTIFICATE-----/);
        await verifyKey(page).fill(pem);
        await expect(status(page)).toHaveClass(/\bok\b/);

        // Switching to a time after expiry flips the validity badge.
        await page.locator('#validationTime').fill('2040-01-01T00:00');
        await expect(signatures(page).locator('details.cert-inspector > summary')).toBeVisible();
        await signatures(page).locator('details.cert-inspector > summary').click();
        await expect(signatures(page).locator('.cert-invalid')).toHaveText('Outside validity period');

        // German localization keeps the inspector open and translates labels.
        await page.locator('#language').selectOption('de');
        await expect(signatures(page).locator('details.cert-inspector > summary')).toHaveText(
            'Zertifikat untersuchen (1)'
        );
        await expect(signatures(page).locator('details.cert-inspector')).toContainText('SHA-256-Fingerabdruck');
        await expect(signatures(page).locator('.cert-invalid')).toHaveText('Außerhalb der Gültigkeit');
        await page.locator('#language').selectOption('en');

        // Multi-certificate chain offers chain PEM download and fits a phone without overflow.
        const example = CoseSign1.parse(hexToBytes(await input(page).inputValue()));
        const cert = example.certificateChain.endEntity;
        const twoCerts = new CoseCertificateChain([cert, cert]);
        const multi = new CoseSign1(
            CoseHeaders.create(CoseAlgorithms.ESP256).toProtectedBytes(),
            CoseHeaders.empty.set(label(HeaderLabel.x5Chain), twoCerts.toCbor()),
            example.payload,
            example.signature
        );
        await page.setViewportSize({ width: 375, height: 812 });
        await input(page).fill(bytesToHex(multi.toBytes()));
        await page.locator('#validationTime').fill('');
        const chainInspector = signatures(page).locator('details.cert-inspector');
        await expect(chainInspector.locator('> summary')).toHaveText('Inspect certificate chain (2)');
        await chainInspector.locator('> summary').click();
        await expect(chainInspector.getByRole('button', { name: 'Download chain (PEM)' })).toBeVisible();
        await expect(chainInspector.locator('.cert-card')).toHaveCount(2);
        expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);

        for (const colorScheme of ['light', 'dark']) {
            await page.emulateMedia({ colorScheme });
            const { violations } = await new AxeBuilder({ page })
                .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
                .analyze();
            expect(violations.map((violation) => violation.id)).toEqual([]);
        }
    });

    test('reports an unrelated trust anchor separately from a valid signature', async ({ page }) => {
        await page.getByRole('button', { name: 'COSE with certificate' }).click();
        // Node's root order varies. On 24.11.0 the first root uses an unsupported SHA-1 signature.
        const unrelated = rootCertificates.find((pem) => new X509Certificate(pem).publicKey.asymmetricKeyType === 'ec');
        expect(unrelated).toBeDefined();
        await verifyKey(page).fill(unrelated);
        await expect(page.locator('#keyStatus')).toContainText('Using the certificate');
        await expect(signatures(page)).toContainText('Signature valid for the embedded certificate');
        await expect(signatures(page)).toContainText('Certificate chain validation failed');
        await expect(signatures(page)).toContainText('Message not trusted');
        await expect(status(page)).toContainText('certificate trust failed');
        const failed = JSON.parse((await download(page, 'exportReport')).data);
        expect(failed.document.signatures[0]).toMatchObject({ status: 'failed', trust: 'failed' });
        await expect(status(page)).not.toContainText('signature does not verify');
        await expect(page.locator('#sigMeta')).not.toContainText('verified');
    });

    test('verifies COSE_Mac0 and optionally decrypts COSE_Encrypt0 with second opinion handover', async ({ page }) => {
        const hmacKey = CoseKey.fromSymmetricKey(new Uint8Array(32).fill(1), { algorithm: CoseAlgorithms.HMAC256_256 });
        const mac0 = CoseMac0.create(hexToBytes(README.fiveMilliampere), hmacKey);
        await input(page).fill(bytesToHex(mac0.toBytes()));
        await expect(status(page)).toHaveClass(/\bwarn\b/);
        await expect(status(page)).toContainText('1 MAC not checked');
        await verifyKey(page).fill(bytesToHex(hmacKey.toBytes()));
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(status(page)).toContainText('1 MAC verified');
        await expect(readingTexts(page)).toHaveText(['5.0 mA']);
        await expect(signatures(page)).toContainText('RFC 9052, §8.2');

        // COSE_Encrypt0 stays encrypted until decryption is explicitly enabled.
        const encKey = CoseKey.fromSymmetricKey(new Uint8Array(16).fill(5), { algorithm: CoseAlgorithms.A128GCM });
        const enc0 = CoseEncrypt0.encrypt(hexToBytes(README.fiveMilliampere), encKey, {
            iv: new Uint8Array(12).fill(6),
        });
        await input(page).fill(bytesToHex(enc0.toBytes()));
        await verifyKey(page).fill(bytesToHex(encKey.toBytes()));
        await expect(status(page)).toHaveClass(/\bwarn\b/);
        await expect(page.locator('#decryptOption')).toBeVisible();
        await expect(page.locator('#readingsPanel')).toBeHidden();
        const lockedReport = JSON.parse((await download(page, 'exportReport')).data);
        assertCurrentReport(lockedReport);
        expect(lockedReport.diagnostics).toMatchObject([{ severity: 'warning', code: 'WARN_COSE_NOT_CHECKED' }]);

        await page.locator('#decryptEncrypted').check();
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(status(page)).toContainText('1 decrypted');
        await expect(readingTexts(page)).toHaveText(['5.0 mA']);
        await expect(page.locator('#tree')).toContainText('decrypted content:');

        await page.locator('#language').selectOption('de');
        await expect(status(page)).toContainText('1 entschlüsselt');
        await expect(page.locator('#tree')).toContainText('Entschlüsselter Inhalt');
        await page.locator('#language').selectOption('en');

        const [opinion] = await Promise.all([page.waitForEvent('popup'), page.locator('#secondOpinion').click()]);
        await expect(opinion.locator('#decryptEncrypted')).toBeChecked();
        await expect(status(opinion)).toHaveClass(/\bok\b/);
        await expect(status(opinion)).toContainText('Both programs agree');

        await input(page).fill('01');
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(page.locator('#notices')).toBeHidden();
    });

    test('provides clickable COSE_Mac0 and COSE_Encrypt0 examples in English and German', async ({ page }) => {
        await page.getByRole('button', { name: 'COSE MAC' }).click();
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(status(page)).toContainText('1 MAC verified');
        await expect(readingTexts(page)).toHaveCount(4);

        await page.getByRole('button', { name: 'COSE encrypted' }).click();
        await expect(status(page)).toHaveClass(/\bwarn\b/);
        await expect(page.locator('#decryptOption')).toBeVisible();
        await expect(page.locator('#decryptEncrypted')).not.toBeChecked();
        await expect(page.locator('#readingsPanel')).toBeHidden();

        await page.locator('#decryptEncrypted').check();
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(status(page)).toContainText('1 decrypted');
        await expect(readingTexts(page)).toHaveCount(4);

        await page.locator('#language').selectOption('de');
        await expect(page.getByRole('button', { name: 'COSE-MAC' })).toBeVisible();
        await expect(page.getByRole('button', { name: 'COSE verschlüsselt' })).toBeVisible();
        await page.getByRole('button', { name: 'COSE-MAC' }).click();
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(page.locator('#decryptEncrypted')).not.toBeChecked();
    });

    test('says which text in the key field is not a key', async ({ page }) => {
        await page.getByRole('button', { name: 'COSE-signed record' }).click();
        await verifyKey(page).fill('A101FF');
        await expect(page.locator('#keyStatus')).toContainText('Neither a COSE_Key nor an X.509 certificate');
        await expect(signatures(page)).toHaveClass(/\bsig-pending\b/);
        await expect(status(page)).toHaveClass(/\berror\b/);
        await expect(status(page)).toContainText('ERR_VERIFICATION_KEY');
        await page.locator('#language').selectOption('de');
        await expect(status(page)).toContainText('Ungültiger Prüfschlüssel');
        await input(page).fill('01');
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(verifyKey(page)).toBeHidden();
        const report = JSON.parse((await download(page, 'exportReport')).data);
        expect(report.diagnostics).toEqual([]);
        expect(report.document.keyError).toBeNull();
    });
});

test.describe('external data, private keys and hexdumps', () => {
    const key = CoseKey.fromOkpPrivateKey(CoseCurves.Ed25519, new Uint8Array(32).fill(7), {
        algorithm: CoseAlgorithms.Ed25519,
    });
    const message = bytesToHex(
        CoseSign1.sign(hexToBytes(README.fiveMilliampere), key, {
            externalAad: new TextEncoder().encode('meter-1'),
        }).toBytes()
    );
    const aad = (page) => page.getByLabel(/External data \(AAD\)/);

    test('verifies a signature with external data and hands it to the second opinion', async ({ page }) => {
        await input(page).fill(message);
        await verifyKey(page).fill(bytesToHex(key.publicKey().toBytes()));
        await expect(status(page)).toHaveClass(/error/);
        await expect(signatures(page)).toContainText('may have included data that is not part of the message');

        // Text without quotes is not guessed, and the page says what it took it for.
        await aad(page).fill('meter-1');
        await expect(page.locator('#aadStatus')).toHaveText('5 bytes (Base64). Put text in double quotes.');
        await expect(status(page)).toHaveClass(/error/);
        await aad(page).fill('');
        await aad(page).pressSequentially('meter.1');
        await expect(status(page)).toContainText('Put text in double quotes');
        await expect(aad(page)).toBeFocused();
        await aad(page).fill('"meter-1"');
        await expect(page.locator('#aadStatus')).toHaveText('7 bytes (text)');
        await expect(status(page)).toHaveClass(/ok/);
        await expect(status(page)).toContainText('1 with the external data');
        await expect(signatures(page)).toContainText('The signature covers the external data');

        const [download] = await Promise.all([page.waitForEvent('download'), page.locator('#exportReport').click()]);
        const report = JSON.parse(
            await (await download.createReadStream()).setEncoding('utf8').reduce((a, b) => a + b)
        );
        assertCurrentReport(report);
        expect(report.document.externalAadBytes).toBe(7);
        expect(JSON.stringify(report)).not.toContain('meter-1');

        const [opinion] = await Promise.all([page.waitForEvent('popup'), page.locator('#secondOpinion').click()]);
        await expect(status(opinion)).toHaveClass(/ok/);
        await expect(aad(opinion)).toHaveValue('"meter-1"');
        await expect(opinion.locator('#opinionRows tr').last()).toContainText('covers the external data');
        await aad(opinion).fill('meter.1');
        await expect(status(opinion)).toContainText('Put text in double quotes');
        await aad(opinion).fill('00');
        await expect(status(opinion)).toHaveClass(/error/);
        await expect(status(opinion)).toContainText('Both programs agree');

        await page.locator('#language').selectOption('de');
        await expect(page.locator('#aadStatus')).toHaveText('7 Byte (Text)');
        await expect(status(page)).toContainText('1 mit den Zusatzdaten');

        // An example brings everything it needs.
        await page.getByRole('button', { name: 'Signierte Transaktion' }).click();
        await expect(status(page)).toHaveClass(/ok/);
        await expect(page.locator('#externalAad')).toHaveValue('');
    });

    test('warns about a private key and shows where it is', async ({ page }) => {
        await input(page).fill('81' + bytesToHex(key.toBytes()));
        await expect(status(page)).toHaveClass(/warn/);
        await expect(status(page)).toContainText('contains a private key');
        await expect(page.locator('#notices')).toContainText('Do not pass the document on');
        await page.locator('#notices .byte-jump').click();
        await expect(page.locator('#hexOut [aria-current], #hexOut :focus').first()).toBeVisible();
        await page.locator('#language').selectOption('de');
        await expect(page.locator('#notices')).toContainText('Geben Sie das Dokument nicht weiter');
    });

    test('reads a pasted hexdump and names a broken one', async ({ page }) => {
        const dump = '00000000: d9ac dc83 c482 2018 3204 22              ...... .2."';
        await input(page).fill(dump);
        await expect(status(page)).toContainText('11 bytes (hexdump)');
        await expect(readingTexts(page)).toHaveText('5.0 mA');
        await input(page).fill(dump.replace('dc83', 'dc84').replace('3204', '3304'));
        await expect(status(page)).toContainText('looks like a hexdump');
    });

    test('has accessible fields that fit a phone', async ({ page }) => {
        await page.setViewportSize({ width: 375, height: 812 });
        await input(page).fill(message);
        await verifyKey(page).fill(bytesToHex(key.publicKey().toBytes()));
        await aad(page).fill('"meter-1"');
        await expect(status(page)).toHaveClass(/ok/);
        expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
        const { violations } = await new AxeBuilder({ page })
            .include('#sigPanel')
            .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
            .analyze();
        expect(violations.map((violation) => violation.id)).toEqual([]);
    });
});

test.describe('charging session', () => {
    const panel = (page) => page.locator('#sessionPanel');
    const summary = (page) => page.locator('.session-summary');
    const second = (page) => page.getByLabel('Second document');
    // The two readings of the signed example, each as the message the meter signed.
    const start = signedRecord.indexOf('58DDD28445A1');
    const end = signedRecord.indexOf('58DBD28445A1');
    const readings = [
        signedRecord.slice(start + 4, start + 4 + 0xdd * 2),
        signedRecord.slice(end + 4, end + 4 + 0xdb * 2),
    ];

    test('checks a whole transaction and notices a changed reading', async ({ page }) => {
        await page.getByRole('button', { name: '5.0 mA' }).click();
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(panel(page)).toBeHidden();

        await page.getByRole('button', { name: 'Signed transaction' }).click();
        await expect(status(page)).toContainText('4 signatures verified');
        await expect(summary(page)).toHaveText('Charging session confirmed.');
        await expect(page.locator('.session-amount')).toHaveText('25.302 kWh');
        await expect(page.locator('#sessionMeta')).toHaveText('DE*GEF*E12345678*1');
        await expect(panel(page).getByRole('row')).toHaveCount(2);
        await expect(panel(page)).toContainText('signed with the same key');
        await expect(second(page)).toBeHidden();
        await page.locator('#language').selectOption('de');
        await expect(summary(page)).toHaveText('Ladevorgang bestätigt.');
        await expect(panel(page)).toContainText('48 min nach dem Anfang');
        await page.locator('#language').selectOption('en');

        await page.locator('#tamper summary').click();
        await page.locator('#tamper').getByRole('button', { name: 'Reading' }).click();
        await expect(summary(page)).toHaveText('The charging session does not add up.');
        await expect(panel(page)).toContainText('Start reading: the signature is not valid or not trusted.');

        await verifyKey(page).fill('');
        await expect(summary(page)).toHaveText('Charging session not fully confirmed.');
    });

    test('takes the end reading from a second document', async ({ page }) => {
        await input(page).fill(readings[0]);
        await expect(summary(page)).toContainText('Only the start reading is here.');
        await verifyKey(page).fill(publicKeys.meter);
        await expect(status(page)).toHaveClass(/\bok\b/);
        await second(page).fill(readings[1]);
        await expect(summary(page)).toHaveText('Charging session confirmed.');
        await expect(second(page)).toBeFocused();
        await expect(page.locator('.session-amount')).toHaveText('25.302 kWh');
        await expect(panel(page).getByRole('row').nth(1)).toContainText('second document: $ » payload');
        await expect(status(page)).toHaveClass(/\bok\b/);

        await second(page).fill(readings[0]);
        await expect(panel(page)).toContainText('Exactly one start and one end reading are needed');
        await second(page).fill('not hex!');
        await expect(panel(page)).toContainText('The second document cannot be read.');
        await expect(status(page)).toContainText('The charging session does not add up.');
        const report = JSON.parse((await download(page, 'exportReport')).data);
        expect(report.document.diagnostics ?? report.diagnostics).toEqual(
            expect.arrayContaining([expect.objectContaining({ code: 'WARN_CHARGING_SESSION', severity: 'warning' })])
        );

        const buffer = Buffer.from(readings[1], 'hex');
        await page.locator('#secondFile').setInputFiles({ name: 'end.cbor', mimeType: 'application/cbor', buffer });
        await expect(page.locator('#secondStatus')).toHaveText('end.cbor · 219 bytes');
        await expect(summary(page)).toHaveText('Charging session confirmed.');
        await page
            .locator('#secondFile')
            .setInputFiles({ name: 'empty.cbor', mimeType: 'application/cbor', buffer: Buffer.alloc(0) });
        await expect(page.locator('#secondStatus')).toHaveText('Empty CBOR file.');
        await expect(summary(page)).toContainText('Only the start reading is here.');

        await second(page).fill(readings[1]);
        await expect(summary(page)).toHaveText('Charging session confirmed.');
        await page.getByRole('button', { name: 'Remove second document' }).click();
        await expect(second(page)).toBeFocused();
        await expect(second(page)).toHaveValue('');
        await expect(summary(page)).toContainText('Only the start reading is here.');

        // Another first document starts another session.
        await second(page).fill(readings[1]);
        await expect(summary(page)).toHaveText('Charging session confirmed.');
        await input(page).fill(readings[1]);
        await expect(summary(page)).toContainText('Only the end reading is here.');
        await expect(second(page)).toHaveValue('');
    });

    test('is accessible in both colour schemes', async ({ page }) => {
        for (const colorScheme of ['light', 'dark']) {
            await page.emulateMedia({ colorScheme });
            await page.getByRole('button', { name: 'COSE-signed record' }).click();
            await expect(second(page)).toBeVisible();
            const { violations } = await new AxeBuilder({ page })
                .include('#sessionPanel')
                .withTags(['wcag2a', 'wcag2aa', 'wcag21aa'])
                .analyze();
            expect(violations.map((violation) => violation.id)).toEqual([]);
        }
    });
});

test.describe('manipulation demo', () => {
    const demo = (page) => page.locator('#tamper');
    const effect = (page) => page.locator('#tamperResult');
    const restore = (page) => page.getByRole('button', { name: 'Restore the original' });

    test('changes one bit, compares the checks and restores the original', async ({ page }) => {
        await expect(demo(page)).toBeHidden();
        await page.getByRole('button', { name: 'COSE with countersignature' }).click();
        await expect(status(page)).toContainText('2 signatures verified');
        const original = await input(page).inputValue();
        await demo(page).locator('summary').click();

        const reading = demo(page).getByRole('button', { name: 'Reading' });
        // Safari does not focus a button on a click, so use the keyboard.
        await reading.press('Enter');
        await expect(effect(page)).toContainText('Noticed: a signature no longer matches the document.');
        await expect(effect(page)).toContainText('(1234.567 ±12.3) kWh');
        await expect(effect(page)).toContainText('(1234.566 ±12.3) kWh');
        await expect(effect(page).getByText('failed')).toHaveCount(2);
        await expect(reading).toBeFocused();
        await expect(status(page)).toHaveClass(/\berror\b/);
        await expect(status(page)).toContainText('changed for the demo');
        await expect(page.locator('#hexOut .byte-changed.selected')).toHaveCount(1);
        // Neither the changed document nor its report should be taken for a real one.
        await expect(page.locator('#downloadCbor')).toBeHidden();
        await expect(page.locator('#exportReport')).toBeHidden();
        const changed = await input(page).inputValue();
        expect([...changed].filter((digit, i) => digit !== original[i].toUpperCase())).toHaveLength(1);

        // Each change starts from the original.
        await demo(page).getByRole('button', { name: 'Countersignature' }).click();
        await expect(effect(page)).not.toContainText('1234.566');
        await expect(effect(page).getByText('failed')).toHaveCount(1);

        // Without keys the original is judged again, and nobody notices anything.
        await verifyKey(page).fill('');
        await expect(effect(page)).toContainText('Not noticed: no signature was confirmed before the change');
        await page.locator('#language').selectOption('de');
        await expect(effect(page)).toContainText('Nicht bemerkt: Vor der Änderung war keine Signatur bestätigt.');
        await expect(status(page)).toContainText('für die Demo verändert');
        await page.locator('#language').selectOption('en');

        await restore(page).click();
        await expect(input(page)).toHaveValue(original);
        await expect(restore(page)).toBeHidden();
        await expect(effect(page)).toBeEmpty();
        await expect(demo(page).locator('summary')).toBeFocused();
        await expect(status(page)).not.toContainText('changed for the demo');
        await expect(page.locator('#downloadCbor')).toBeVisible();
    });

    test('changes any selected byte, even if the document can no longer be read', async ({ page }) => {
        const button = page.getByRole('button', { name: 'Change one bit of this byte' });
        const text = 'd9 ac dc 83 c4 82 20 18 32 04 22';
        await input(page).fill(text);
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(button).toBeHidden();
        await page.locator('#hexOut [data-byte="3"]').click();
        await button.click();
        await expect(effect(page)).toContainText('Noticed: the document can no longer be read.');
        await expect(effect(page)).toContainText('0x83');
        await expect(effect(page)).toContainText('0x82');
        await expect(status(page)).toHaveClass(/\berror\b/);
        await expect(restore(page)).toBeFocused();
        await page.keyboard.press('Enter');
        await expect(input(page)).toHaveValue(text);
        await expect(status(page)).toHaveClass(/\bok\b/);

        // Editing the changed document makes it an ordinary input.
        await demo(page).getByRole('button', { name: 'Reading' }).click();
        await expect(effect(page)).toContainText('5.1 mA');
        await input(page).fill(README.kilowattHour);
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(status(page)).not.toContainText('changed for the demo');
        await expect(restore(page)).toBeHidden();

        await page.locator('#modeEncode').click();
        await input(page).fill('"5.0 mA"');
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(demo(page)).toBeHidden();
        await page.locator('#hexOut [data-byte="3"]').click();
        await expect(button).toBeHidden();
    });

    test('keeps an imported file and stays accessible', async ({ page }) => {
        await page.emulateMedia({ colorScheme: 'dark' });
        const bytes = Buffer.from(README.fiveMilliampere, 'hex');
        await page
            .locator('#binaryFile')
            .setInputFiles({ name: 'reading.cbor', mimeType: 'application/cbor', buffer: bytes });
        await expect(status(page)).toContainText('(file)');
        await demo(page).locator('summary').click();
        await demo(page).getByRole('button', { name: 'Reading' }).click();
        await expect(effect(page)).toContainText('5.1 mA');
        const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
        expect(violations.map((violation) => violation.id)).toEqual([]);
        await restore(page).click();
        await expect(status(page)).toContainText('11 bytes (file)');
        const saved = await download(page, 'downloadCbor');
        expect(Buffer.from(saved.data).equals(bytes)).toBe(true);
    });
});

test.describe('processing limits', () => {
    test('counts UTF-8 bytes, accepts the exact limit and recovers after a change', async ({ page }) => {
        await page.locator('#modeEncode').click();
        await page.locator('.limits summary').click();
        await page.locator('#maxKiB').fill('1');
        await input(page).fill(JSON.stringify('ä'.repeat(511)));
        await expect(status(page)).toHaveClass(/\bok\b/);
        await input(page).fill(JSON.stringify('ä'.repeat(512)));
        await expect(status(page)).toContainText('Input text exceeds 1 KiB');
        await expect(results(page)).toBeHidden();
        await page.locator('#maxKiB').fill('2');
        await expect(status(page)).toHaveClass(/\bok\b/);
        await page.locator('#maxKiB').fill('1025');
        await expect(status(page)).toHaveClass(/\berror\b/);
        await expect(results(page)).toBeHidden();
    });

    test('enforces depth for strict, lenient, embedded and JSON documents', async ({ page }) => {
        await page.locator('.limits summary').click();
        await page.locator('#maxDepth').fill('2');
        await input(page).fill('818100');
        await expect(status(page)).toHaveClass(/\bok\b/);
        for (const hex of ['81818100', '9F818100FF', 'D818428100']) {
            await input(page).fill(hex);
            await expect(status(page)).toContainText('Nesting deeper than 2 levels');
            await expect(page.locator('#treePanel')).toBeHidden();
            if (hex === 'D818428100') {
                // This limit spans outer and embedded CBOR. No outer decoder offset is available.
                await expect(results(page)).toBeHidden();
                await expect(status(page).getByRole('button')).toHaveCount(0);
            } else {
                await expect(page.locator('#hexOut [data-byte="3"]')).toHaveClass(/byte-error/);
                await expect(page.locator('#hexMeta')).toHaveText(`${hex.length / 2} bytes`);
            }
        }
        await page.locator('#modeEncode').click();
        await input(page).fill(JSON.stringify([['[[[ " ]]]']]));
        await expect(status(page)).toHaveClass(/\bok\b/);
        await input(page).fill('[[[0]]]');
        await expect(status(page)).toContainText('Nesting deeper than 2 levels');
        await expect(results(page)).toBeHidden();
    });

    test('rejects excessive work on either path before displaying partial results', async ({ page }) => {
        await input(page).fill('00'.repeat(262145));
        await expect(status(page)).toContainText('Input text exceeds 512 KiB');
        await input(page).fill('992710' + '00'.repeat(10000));
        await expect(status(page)).toContainText('Processing limit exceeded');
        await expect(status(page)).toContainText('ERR_CBOR_LIMIT_EXCEEDED');
        // 33 tiny decimal fractions, each expanding to over 65,000 digits.
        await input(page).fill('9821' + 'C4821A0001000001'.repeat(33));
        await expect(status(page)).toContainText('Decimal expansion');
        await page.locator('#modeEncode').click();
        await input(page).fill(JSON.stringify(Array(10000).fill(0)));
        await expect(status(page)).toContainText('More than 10,000 data items');
        await expect(results(page)).toBeHidden();
    });

    test('loads a large document, truncates only the tree and accepts the next input', async ({ page }) => {
        await input(page).fill('991388' + '00'.repeat(5000));
        await expect(page.locator('.tree-truncated')).toContainText('4000');
        expect(await shownJson(page)).toHaveLength(5000);
        await input(page).fill('01');
        await expect(page.locator('#jsonOut')).toHaveText('1');
        await expect(page.locator('.tree-truncated')).toHaveCount(0);
    });

    test('reveals a byte in a collapsed list without expanding unrelated lists', async ({ page }) => {
        await input(page).fill('82' + ('983C' + '00'.repeat(60)).repeat(2));
        await expect(page.locator('#tree summary')).toHaveCount(3);
        await page.locator('#hexOut [data-byte="65"]').click();
        await expect(page.locator('#tree .leaf.selected > .offset')).toHaveText('@65');
        await expect(page.locator('#tree .leaf')).toHaveCount(60);
        await page.locator('#tree summary[data-start="1"]').click();
        await expect(page.locator('#tree .leaf')).toHaveCount(120);
    });

    test('cancels a running worker and discards results from an obsolete input', async ({ page }) => {
        // Cancel synchronously after dispatch, before even a fast worker can reply.
        await page.evaluate(() => {
            const field = document.getElementById('input');
            field.value = '991388' + '00'.repeat(5000);
            field.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', ctrlKey: true }));
            document.getElementById('cancelRun').click();
        });
        await expect(status(page)).toContainText('Validation cancelled');
        await expect(results(page)).toBeHidden();
        await input(page).press('Control+Enter');
        await input(page).fill('02');
        await expect(page.locator('#jsonOut')).toHaveText('2');
        await expect(page.locator('#cancelRun')).toBeHidden();
    });

    test('terminates an unresponsive worker after ten seconds and can retry', async ({ page }) => {
        await page.clock.install();
        await page.clock.pauseAt(new Date(Date.now() + 60_000));
        // Hold one request in the page so the real worker cannot reply.
        await page.evaluate(() => {
            const post = Worker.prototype.postMessage;
            Worker.prototype.postMessage = function () {
                Worker.prototype.postMessage = post;
            };
        });
        await input(page).fill('01');
        await input(page).press('Control+Enter');
        await page.clock.fastForward(9999);
        await expect(status(page)).toContainText('Processing …');
        await page.clock.fastForward(1);
        await expect(status(page)).toContainText('longer than 10 seconds');
        await expect(results(page)).toBeHidden();
        await page.clock.resume();
        await input(page).press('Control+Enter');
        await expect(page.locator('#jsonOut')).toHaveText('1');
    });

    test('keeps oversized verification keys editable without stale results', async ({ page }) => {
        await page.getByRole('button', { name: 'COSE-signed record' }).click();
        await expect(signatures(page)).toHaveClass(/\bsig-verified\b/);
        const key = await verifyKey(page).inputValue();
        await verifyKey(page).fill('0'.repeat(65537));
        await expect(status(page)).toContainText('Verification keys exceed 64 KiB');
        await expect(signatures(page)).toHaveCount(0);
        await expect(page.locator('#tree')).toBeHidden();
        const signed = await input(page).inputValue();
        await input(page).fill('01');
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(verifyKey(page)).toBeHidden();
        await input(page).fill(signed);
        await expect(status(page)).toContainText('Verification keys exceed 64 KiB');
        await verifyKey(page).fill(key);
        await expect(signatures(page)).toHaveClass(/\bsig-verified\b/);
        await expect(page.locator('#tree')).toBeVisible();
    });
});

test.describe('JSON → CBOR', () => {
    test.beforeEach(async ({ page }) => {
        await page.locator('#modeEncode').click();
    });

    test('turns a reading-like string into tag 44252 and leaves prose alone', async ({ page }) => {
        await input(page).fill('{ "energy": "1.10 kWh" }');
        await expect(status(page)).toHaveClass(/\bok\b/);
        // {"energy": <1.10 kWh>}: the reading's bytes are the README's.
        await expect.poll(() => shownHex(page)).toBe('A166656E65726779' + README.kilowattHour);

        await input(page).fill('{ "note": "free text stays text" }');
        await expect(status(page)).toContainText('0 readings converted');
        await expect(page.locator('#diagOut')).toHaveText('{"note": "free text stays text"}');
    });

    test('converts no string when reading detection is off', async ({ page }) => {
        await page.locator('#detectReadings').uncheck();
        await input(page).fill('{ "energy": "1.10 kWh" }');
        await expect(status(page)).toContainText('reading detection off');
        await expect(page.locator('#diagOut')).toHaveText('{"energy": "1.10 kWh"}');
    });

    test('rejects input that is not JSON', async ({ page }) => {
        await input(page).fill('{ "a": ');
        await expect(status(page)).toHaveClass(/\berror\b/);
        await expect(status(page)).toContainText('Invalid JSON');
    });

    test('keeps every digit of every number, and refuses a key given twice', async ({ page }) => {
        // JSON.parse would make 9007199254740992 of the first and keep the
        // second "a" alone.
        const text = '{ "n": 9007199254740993, "big": 18446744073709551615, "price": 0.30 }';
        await input(page).fill(text);
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect.poll(() => shownHex(page)).toBe(bytesToHex(jsonTextToMcbor(text)));
        await expect(page.locator('#diagOut')).toHaveText(
            '{"n": 9007199254740993, "big": 18446744073709551615, "price": 4([-2, 30])}'
        );

        await input(page).fill('{ "a": 1, "a": 2 }');
        await expect(status(page)).toHaveClass(/\berror\b/);
        await expect(status(page)).toContainText('the same key twice');
    });

    test('accepts 1,000 mantissa digits and rejects excess digits including exponent padding', async ({ page }) => {
        const digits = '9'.repeat(1000);
        await input(page).fill(digits);
        await expect(page.locator('#diagOut')).toHaveText(digits);
        for (const number of [digits + '9', '1e1000']) {
            await input(page).fill(number);
            await expect(status(page)).toContainText('ERR_JSON_PRECISION');
            await expect(results(page)).toBeHidden();
        }
    });

    test('round-trips a document through CBOR and back', async ({ page }) => {
        const document = {
            meter: '1ISA0000000042',
            time: '2026-08-15T08:14:00Z',
            energy: '(1234.567 ±12.3) kWh, k=2, p=0.95, dist=normal',
            voltage: '230.0 V',
            current: '16 A',
            temperature: '21.5 °C',
            plugged: true,
            phases: [1, 2, 3],
            tariff: null,
        };
        await input(page).fill(JSON.stringify(document));
        await expect(status(page)).toContainText('4 readings converted');
        const hex = await shownHex(page);

        await page.locator('#modeDecode').click();
        await input(page).fill(hex);
        await expect(status(page)).toHaveClass(/\bok\b/);
        expect(await shownJson(page)).toEqual(document);
    });
});

test.describe('accessibility', () => {
    test('supports tabs and keyboard navigation between the tree and bytes', async ({ page }) => {
        await page.locator('#modeDecode').press('ArrowRight');
        await expect(page.locator('#modeEncode')).toBeFocused();
        await expect(page.locator('#modeEncode')).toHaveAttribute('aria-selected', 'true');
        await page.locator('#modeEncode').press('Home');
        await expect(page.locator('#modeDecode')).toBeFocused();
        await input(page).fill('820102');
        const root = page.locator('#tree > details > summary');
        await root.press('ArrowLeft');
        await expect(page.locator('#tree > details')).not.toHaveAttribute('open', '');
        await root.press('ArrowRight');
        await root.press('ArrowDown');
        await expect(page.locator('#tree .leaf').first()).toBeFocused();
        await expect(page.locator('#hexOut .selected')).toHaveText('01');
        await page.locator('#hexOut [data-byte="1"]').press('ArrowRight');
        await expect(page.locator('#hexOut [data-byte="2"]')).toBeFocused();
        await expect(page.locator('#tree .selected')).toContainText('int2');
    });

    test('passes automated WCAG A and AA checks in the editor and results', async ({ page }) => {
        // Four audits of the whole page. WebKit needs up to 10 seconds for each on a busy machine.
        test.slow();
        const audit = async () => {
            const result = await new AxeBuilder({ page })
                .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
                .analyze();
            expect(
                result.violations.map((v) => [v.id, v.nodes.slice(0, 4).map((n) => [n.target, n.failureSummary])])
            ).toEqual([]);
        };
        await audit();
        await input(page).fill('81FF');
        await expect(status(page)).toContainText('ERR_CBOR_MALFORMED');
        await audit();
        await page.getByRole('button', { name: 'COSE with certificate' }).click();
        await expect(page.locator('.sig-untrusted')).toBeVisible();
        await audit();
        await page.locator('#modeEncode').click();
        await input(page).fill('{"value":"5.0 mA"}');
        await expect(status(page)).toHaveClass(/\bok\b/);
        await audit();
    });
});

async function download(page, id) {
    const waiting = page.waitForEvent('download');
    await page.locator('#' + id).click();
    const file = await waiting;
    const stream = await file.createReadStream();
    const chunks = [];
    for await (const chunk of stream) chunks.push(chunk);
    const data = Buffer.concat(chunks);
    if (id === 'exportReport') assertCurrentReport(JSON.parse(data));
    return { name: file.suggestedFilename(), data };
}

test.describe('binary files, byte inspector and reports', () => {
    test('rejects a multi-file drop and clears the drag indicator when leaving the editor', async ({ page }) => {
        const editor = page.locator('#editor');
        const files = await page.evaluateHandle(() => {
            const data = new DataTransfer();
            for (const name of ['first.cbor', 'second.cbor']) data.items.add(new File([new Uint8Array([1])], name));
            return data;
        });
        await editor.dispatchEvent('dragover', { dataTransfer: files });
        await expect(editor).toHaveClass(/dropping/);
        await editor.dispatchEvent('dragleave', { dataTransfer: files });
        await expect(editor).not.toHaveClass(/dropping/);
        await editor.dispatchEvent('drop', { dataTransfer: files });
        await expect(status(page)).toContainText('Drop one binary CBOR file at a time');
        await expect(input(page)).toHaveValue('');
        await expect(results(page)).toBeHidden();
    });

    test('copies the complete hex across pages and clears the imported file', async ({ page }) => {
        // Avoid clipboard permissions and keep the system clipboard untouched.
        await page.evaluate(() => {
            Object.defineProperty(navigator, 'clipboard', {
                value: {
                    writeText: async (text) => {
                        window.copiedHex = text;
                    },
                },
            });
        });
        const buffer = Buffer.from('590101' + 'aa'.repeat(257), 'hex');
        const chooser = page.waitForEvent('filechooser');
        await page.locator('#openFile').click();
        await (await chooser).setFiles({ name: 'blob.cbor', mimeType: 'application/cbor', buffer });
        await page.locator('#nextBytes').click();
        const copy = page.locator('[data-copy="hex"]');
        await copy.click();
        await expect(copy).toContainText('Copied');
        expect(await page.evaluate(() => window.copiedHex)).toBe(bytesToHex(buffer));
        await expect(copy).toHaveText('Copy');
        await page.locator('#clearInput').click();
        await expect(input(page)).toBeFocused();
        await expect(input(page)).toHaveValue('');
        await expect(results(page)).toBeHidden();
        await expect(page.locator('#binaryFile')).toHaveValue('');
    });

    test('jumps to the original failing byte across pages and clears stale results', async ({ page }) => {
        await input(page).fill('1817');
        await expect(status(page)).toContainText('ERR_CBOR_NON_PREFERRED');
        await status(page).getByRole('button', { name: 'Go to byte 0' }).click();
        await expect(page.locator('#hexOut .byte-warning')).toBeFocused();
        await expect(page.locator('#tree .selected .offset')).toHaveText('@0–1');

        const buffer = Buffer.from('590100' + '00'.repeat(256) + 'FF', 'hex');
        await page.locator('#binaryFile').setInputFiles({ name: 'invalid.cbor', mimeType: 'application/cbor', buffer });
        await expect(status(page)).toContainText('ERR_CBOR_TRAILING_DATA');
        await expect(page.locator('#bytePage')).toHaveText('Bytes 256–259');
        for (const id of ['treePanel', 'jsonPanel', 'diagPanel', 'comparison', 'downloadCbor'])
            await expect(page.locator('#' + id)).toBeHidden();
        await page.locator('#prevBytes').click();
        await expect(page.locator('#bytePage')).toHaveText('Bytes 0–255');
        await status(page).getByRole('button', { name: 'Go to byte 259' }).press('Enter');
        const byte = page.locator('#hexOut [data-byte="259"]');
        await expect(byte).toBeFocused();
        await expect(byte).toHaveClass(/byte-error/);
        await expect(byte).toHaveText('FF');
        const report = JSON.parse((await download(page, 'exportReport')).data);
        expect(report.document).toBeNull();
        expect(report.diagnostics).toMatchObject([
            { severity: 'error', source: 'cbor', code: 'ERR_CBOR_TRAILING_DATA', byteOffset: 259, location: 'byte' },
        ]);
        expect(JSON.stringify(report)).not.toContain('00'.repeat(50));
        await input(page).fill('01');
        await expect(status(page)).toHaveClass(/\bok\b/);
        await expect(page.locator('.byte-jump, .byte-error, .byte-warning')).toHaveCount(0);
        await expect(page.locator('#treePanel')).toBeVisible();
        await expect(page.locator('#jsonOut')).toHaveText('1');
    });

    test('marks EOF without accusing the last byte or moving focus while typing', async ({ page }) => {
        await input(page).fill('18');
        await expect(page.locator('#byteEnd')).toContainText('End of input at byte 1');
        await expect(input(page)).toBeFocused();
        await expect(page.locator('#hexOut .byte-error')).toHaveCount(0);
        await status(page).getByRole('button', { name: 'Go to end (byte 1)' }).click();
        await expect(page.locator('#byteEnd')).toBeFocused();
        await input(page).fill('FF');
        await expect(page.locator('#byteEnd')).toBeHidden();
        await expect(page.locator('#hexOut .byte-error')).toHaveText('FF');
        await input(page).fill('FFF');
        await expect(status(page)).toContainText('odd number');
        await expect(status(page).getByRole('button')).toHaveCount(0);
        await expect(results(page)).toBeHidden();
    });

    test('jumps to the original bytes of an invalid reading inside tag 24', async ({ page }) => {
        await input(page).fill('D81846D9ACDC820100');
        await expect(status(page)).toContainText('ERR_UNIT_ID_RESERVED');
        await page.locator('.reading-bad .byte-jump').click();
        await expect(page.locator('#hexOut [data-byte="3"]')).toBeFocused();
        await expect(page.locator('#tree .selected > .offset')).toHaveText('@3–8');
        const report = JSON.parse((await download(page, 'exportReport')).data);
        expect(report.diagnostics).toMatchObject([{ code: 'ERR_UNIT_ID_RESERVED', path: '$ » tag 24', byteOffset: 3 }]);
        await input(page).fill('D28440A04AD81847D9ACDC8301040040');
        await expect(page.locator('.reading-path')).toHaveText('$ » payload » tag 24');
        await expect(page.locator('#tree .badge-reading')).toHaveText(['1 A', 'A — ampere']);
    });

    test('navigates independently to every invalid reading and exports all paths', async ({ page }) => {
        await input(page).fill('82D9ACDC820100D9ACDC82F93E0005');
        await expect(status(page)).toContainText('2 tag-44252 items');
        await page.locator('.reading-bad .byte-jump').nth(1).click();
        await expect(page.locator('#hexOut [data-byte="7"]')).toBeFocused();
        await expect(page.locator('#tree .selected > .offset')).toHaveText('@7–14');
        const report = JSON.parse((await download(page, 'exportReport')).data);
        expect(report.diagnostics).toMatchObject([
            { code: 'ERR_UNIT_ID_RESERVED', path: '$[0]', byteOffset: 1, location: 'item', clause: '4' },
            { code: 'ERR_VALUE_FLOAT', path: '$[1]', byteOffset: 7, location: 'item', clause: '3.1' },
        ]);
    });

    test('drops original bytes, compares them and downloads both encodings', async ({ page }) => {
        await page.locator('#modeEncode').click();
        await page.evaluate(() => {
            const dataTransfer = new DataTransfer();
            dataTransfer.items.add(new File([new Uint8Array([0x82, 0x18, 1, 2])], 'example.cbor'));
            document
                .querySelector('#input')
                .dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer }));
        });
        await expect(input(page)).toHaveValue('82180102');
        await expect(page.locator('#compareStatus')).toContainText('First difference at byte 1');
        await expect(page.locator('#canonicalHex')).toHaveText('820102');
        const original = await download(page, 'downloadCbor');
        expect(original.name).toMatch(/\.cbor$/);
        expect(original.data.toString('hex')).toBe('82180102');
        expect((await download(page, 'saveCanonical')).data.toString('hex')).toBe('820102');
        const report = JSON.parse((await download(page, 'exportReport')).data);
        expect(report.document).toMatchObject({
            bytes: 4,
            strict: false,
            deterministic: false,
            firstDifference: 1,
            deterministicBytes: 3,
        });
        await page.locator('#firstDiff').click();
        await expect(page.locator('#hexOut [data-byte="1"]')).toBeFocused();
        await expect(page.locator('#tree .selected .offset')).toHaveText('@1–2');
        await input(page).fill('01');
        await expect(page.locator('#compareStatus')).toContainText('Identical');
        await expect(page.locator('#saveCanonical')).toBeHidden();
    });

    test('imports CBOR, selects map keys and values in either direction and pages through bytes', async ({ page }) => {
        await page
            .locator('#binaryFile')
            .setInputFiles({ name: 'map.cbor', mimeType: 'application/cbor', buffer: Buffer.from('a1616102', 'hex') });
        await expect(page.locator('#dropHint')).toContainText('map.cbor');
        await page.locator('#tree .key').click();
        await expect(page.locator('#hexOut .selected')).toHaveText(['61', '61']);
        await page.locator('#hexOut [data-byte="3"]').click();
        await expect(page.locator('#tree .leaf.selected > .offset')).toHaveText('@3');
        await input(page).fill('590101' + 'aa'.repeat(257));
        await page.locator('#nextBytes').click();
        await expect(page.locator('#bytePage')).toHaveText('Bytes 256–259');
        await page.locator('#prevBytes').click();
        await expect(page.locator('#bytePage')).toHaveText('Bytes 0–255');
    });

    test('selects only the data bytes of an embedded chunked item', async ({ page }) => {
        await input(page).fill('D8185F4282014102FF');
        await page.locator('#tree summary[data-start="4"]').click();
        expect(
            await page.locator('#hexOut .selected').evaluateAll((nodes) => nodes.map((node) => node.dataset.byte))
        ).toEqual(['4', '5', '7']);
        await page.locator('#hexOut [data-byte="7"]').click();
        await expect(page.locator('#tree .leaf.selected')).toBeVisible();
        await expect(page.locator('#tree .leaf.selected .offset')).toHaveText('@7');
    });

    test('downloads encoded JSON and exports failed validations without stale data', async ({ page }) => {
        await page.locator('#modeEncode').click();
        await input(page).fill('"5.0 mA"');
        expect(bytesToHex((await download(page, 'downloadCbor')).data)).toBe(README.fiveMilliampere);
        const success = JSON.parse((await download(page, 'exportReport')).data);
        expect(success.document.readings[0].text).toBe('5.0 mA');
        await input(page).fill('{');
        await expect(status(page)).toContainText('Invalid JSON');
        await expect(page.locator('#downloadCbor')).toBeHidden();
        const error = JSON.parse((await download(page, 'exportReport')).data);
        expect(error.verdict.kind).toBe('error');
        expect(error.document).toBeNull();
    });

    test('checks binary file size before converting it to text', async ({ page }) => {
        await page.locator('.limits summary').click();
        await page.locator('#maxKiB').fill('1');
        const file = { name: 'blob.cbor', mimeType: 'application/cbor', buffer: Buffer.alloc(1025) };
        await page.locator('#binaryFile').setInputFiles(file);
        await expect(status(page)).toContainText('File exceeds 1 KiB');
        const buffer = Buffer.concat([Buffer.from('5903fd', 'hex'), Buffer.alloc(1021)]);
        await page.locator('#binaryFile').setInputFiles({ ...file, buffer });
        await expect(status(page)).toContainText('1024 bytes (file)');
        await page.locator('#modeEncode').click();
        await page.getByRole('button', { name: 'Simple readings' }).click();
        await page.locator('#modeDecode').click();
        await expect(status(page)).toContainText('1024 bytes (file)');
        await expect(page.locator('#dropHint')).toContainText(file.name);
        expect((await download(page, 'downloadCbor')).data.equals(buffer)).toBe(true);
    });
});

// The refused connection is a console error, which the page fixture would report.
base('the browser refuses every connection of the page and of its worker', async ({ page, baseURL }) => {
    await page.goto('/');
    const blocked = await page.evaluate(async (url) => {
        const violation = new Promise((resolve) =>
            document.addEventListener('securitypolicyviolation', (event) => resolve(event.effectiveDirective), {
                once: true,
            })
        );
        const failed = await fetch(url).then(
            () => false,
            () => true
        );
        return { failed, directive: await violation };
    }, `${baseURL}/styles.css`);
    expect(blocked).toEqual({ failed: true, directive: 'connect-src' });

    // A worker obeys the header it is served with, not the policy of the page.
    const response = await page.request.get(`${baseURL}/validator.js`);
    expect(response.headers()['content-security-policy']).toContain("connect-src 'none'");
});

for (const [name, type] of [
    ['COSE_Sign1', CoseSign1],
    ['COSE_Sign', CoseSign],
]) {
    test(`checks detached ${name} with the exact bytes and clears stale payloads`, async ({ page }) => {
        const key = CoseKey.fromOkpPrivateKey(CoseCurves.Ed25519, new Uint8Array(32), {
            algorithm: CoseAlgorithms.Ed25519,
        });
        const payload = Buffer.from('1801', 'hex');
        const message = type.sign(payload, key, { detachPayload: true, canonicalizePayload: false });
        const hex = bytesToHex(message.toBytes());
        const keyHex = bytesToHex(key.publicKey().toBytes());
        await input(page).fill(hex);
        await verifyKey(page).fill(keyHex);
        await expect(signatures(page)).toContainText('payload is detached');
        const upload = (buffer) =>
            page
                .locator('#payloadFile')
                .setInputFiles({ name: 'payload.bin', mimeType: 'application/octet-stream', buffer });
        await upload(payload);
        await expect(signatures(page)).toHaveClass(/sig-verified/);
        await page.locator('#modeEncode').click();
        await page.getByRole('button', { name: 'Simple readings' }).click();
        await page.locator('#modeDecode').click();
        await expect(page.locator('#payloadStatus')).toContainText('payload.bin');
        await expect(verifyKey(page)).toHaveValue(keyHex);
        await expect(signatures(page)).toHaveClass(/sig-verified/);
        const report = (await download(page, 'exportReport')).data.toString();
        expect(report).not.toContain(keyHex);
        expect(report).not.toContain(hex);
        expect(JSON.parse(report).document).toMatchObject({
            detachedPayloadBytes: 2,
            signatures: [{ detached: true, status: 'verified' }],
        });
        await upload(Buffer.from([1]));
        await expect(signatures(page)).toHaveClass(/sig-failed/);
        await page.locator('#removePayload').click();
        await expect(signatures(page)).toHaveClass(/sig-pending/);
        await upload(payload);
        await expect(signatures(page)).toHaveClass(/sig-verified/);
        await input(page).fill(flipLastDigit(hex));
        await expect(signatures(page)).toHaveClass(/sig-pending/);
        await expect(page.locator('#removePayload')).toBeHidden();
    });
}

test('the script for hosts accepts this server and names what is missing', async ({ baseURL }) => {
    const check = (address) =>
        promisify(execFile)(process.execPath, ['scripts/check-host.mjs', address, '--headers-only']).then(
            ({ stdout }) => stdout,
            ({ stderr }) => stderr
        );
    expect(await check(baseURL)).toContain('serves the validator with all headers');
    const bare = createServer((_, response) => response.end('<!doctype html>'));
    await new Promise((resolve) => bare.listen(0, '127.0.0.1', resolve));
    try {
        const missing = await check(`http://127.0.0.1:${bare.address().port}`);
        expect(missing).toContain('validator.js is sent as nothing instead of text/javascript');
        expect(missing).toContain('index.html lacks X-Content-Type-Options: nosniff');
        expect(missing).toContain('index.html cannot be compared, because index.html states no policy');
    } finally {
        bare.close();
    }
});

test.describe('second opinion', () => {
    const rows = (page) => page.locator('#opinionRows tr');
    const openOpinion = async (page) => {
        const [opened] = await Promise.all([page.waitForEvent('popup'), page.locator('#secondOpinion').click()]);
        return opened;
    };

    test('takes the document and its keys from the validator and agrees with it', async ({ page }) => {
        const app = require('../package.json').version;
        await expect(page.locator('#secondOpinion')).toBeHidden();
        await page.getByRole('button', { name: 'Signed transaction' }).click();
        const opinion = await openOpinion(page);
        await expect(opinion.locator('#appVersion')).toHaveText(`v${app}`);
        await expect(status(opinion)).toHaveText(/Both programs agree on all 8 results \(2 readings, 4 signatures\)/);
        await expect(status(opinion)).toHaveClass(/ok/);
        await expect(opinion.locator('#handoverNote')).toHaveText('Taken from the validator · 713 bytes');
        await expect(opinion.locator('#validatorVerdict')).toContainText('4 signatures verified');
        await expect(opinion.locator('#opinionKeys li')).toHaveCount(3);
        await expect(rows(opinion).last()).toContainText('confirmed by key 1');
        // The document must not end up in the address and so in the history.
        expect(new URL(opinion.url()).pathname + new URL(opinion.url()).search).toBe('/second-opinion.html');
    });

    test('takes an external payload and forgets it once the document is edited', async ({ page }) => {
        const key = CoseKey.fromOkpPrivateKey(CoseCurves.Ed25519, new Uint8Array(32), {
            algorithm: CoseAlgorithms.Ed25519,
        });
        const message = CoseSign1.sign(hexToBytes('1801'), key, { detachPayload: true, canonicalizePayload: false });
        await input(page).fill(bytesToHex(message.toBytes()));
        await verifyKey(page).fill(bytesToHex(key.publicKey().toBytes()));
        await page.locator('#payloadFile').setInputFiles({
            name: 'payload.bin',
            mimeType: 'application/octet-stream',
            buffer: Buffer.from('1801', 'hex'),
        });
        await expect(signatures(page)).toHaveClass(/sig-verified/);
        const opinion = await openOpinion(page);
        await expect(opinion.locator('#handoverNote')).toContainText('with the external payload (2 bytes)');
        await expect(rows(opinion).last()).toContainText('confirmed by key 1');
        await opinion.locator('#input').press('End');
        await opinion.locator('#input').pressSequentially(' ');
        await expect(opinion.locator('#handoverNote')).toBeHidden();
        await expect(rows(opinion).last()).toContainText('not checked, the payload is detached');
        await expect(status(opinion)).toHaveClass(/warn/);
    });

    test('shows a disagreement in both languages without settling it', async ({ page }) => {
        await page.goto('/second-opinion.html');
        await input(page).fill(smallOrderSignature.message);
        await verifyKey(page).fill(smallOrderSignature.key);
        await expect(status(page)).toHaveClass(/error/);
        await expect(status(page)).toContainText('The programs disagree on 1 of 3 results');
        const different = page.locator('#opinionRows .differs');
        await expect(different).toHaveCount(1);
        await expect(different).toContainText('✕ disagree');
        await expect(different).toContainText('not confirmed by any key');
        await page.locator('#language').selectOption('de');
        await expect(status(page)).toContainText('Die Programme sind sich bei 1 von 3 Ergebnissen uneinig');
        await expect(different).toContainText('✕ uneinig');
        await expect(page).toHaveTitle('Zweitmeinung – Validator für metrologisches CBOR');
    });

    test('is not green when both agree that a signature is wrong', async ({ page }) => {
        await page.getByRole('button', { name: 'COSE-signed record' }).click();
        await input(page).fill(flipLastDigit(await input(page).inputValue()));
        await expect(status(page)).toHaveClass(/error/);
        const opinion = await openOpinion(page);
        await expect(status(opinion)).toContainText('Both programs agree');
        await expect(status(opinion)).toHaveClass(/error/);
        await expect(rows(opinion).last()).toContainText('not confirmed by any key');
    });

    test('reports invalid input, an incomplete time and an oversized text', async ({ page }) => {
        await page.goto('/second-opinion.html');
        await expect(status(page)).toContainText('Waiting for input');
        await input(page).fill('xyz!');
        await expect(status(page)).toContainText('No second opinion was obtained');
        await expect(page.locator('#validatorVerdict')).toContainText('neither hexadecimal nor Base64');
        await input(page).fill('D9ACDC83C4822018320422FF');
        await expect(status(page)).toContainText('Both programs refuse the document');
        await expect(status(page)).toHaveClass(/error/);
        await input(page).fill('00'.repeat(600 * 1024));
        await expect(status(page)).toContainText('Input text exceeds 1024 KiB');
        await page.locator('#clearInput').click();
        await expect(status(page)).toContainText('Waiting for input');
        await expect(input(page)).toBeFocused();
        await page.locator('#validationTime').evaluate((field) => (field.type = 'text'));
        await page.locator('#validationTime').fill('2030-02-30');
        await input(page).fill(README.fiveMilliampere);
        await expect(status(page)).toContainText('Enter a complete validation time');
        await page.locator('#validationTime').fill('');
        await expect(status(page)).toContainText('agree on all 3 results (1 reading, 0 signatures)');
    });

    test('stops an unresponsive worker, can be cancelled and runs again', async ({ page }) => {
        await page.goto('/second-opinion.html');
        await page.clock.install();
        await page.evaluate(() => {
            globalThis.RealWorker = globalThis.Worker;
            globalThis.Worker = class {
                postMessage() {}
                terminate() {}
            };
        });
        await input(page).fill(README.fiveMilliampere);
        await page.clock.runFor(200);
        await expect(status(page)).toContainText('Asking both programs');
        await page.clock.runFor(10_000);
        await expect(status(page)).toContainText('longer than 10 seconds');
        await input(page).press('Control+Enter');
        await expect(page.locator('#cancelRun')).toBeVisible();
        await page.keyboard.press('Escape');
        await expect(status(page)).toContainText('Check cancelled');
        await page.evaluate(() => {
            globalThis.Worker = globalThis.RealWorker;
        });
        await input(page).press('Control+Enter');
        await expect(status(page)).toContainText('agree on all 3 results');
    });

    // Firefox reports the blocked module on the console, so this test does without the fixture.
    base('may run WebAssembly but connect to nothing, and only this page may', async ({ page, baseURL }) => {
        await page.goto('/');
        const compiles = () =>
            WebAssembly.compile(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0])).then(
                () => true,
                () => false
            );
        expect(await page.evaluate(compiles)).toBe(false);
        await page.goto('/second-opinion.html');
        expect(await page.evaluate(compiles)).toBe(true);
        for (const [file, wasm] of [
            ['validator.js', false],
            ['second-opinion.js', true],
        ]) {
            const policy = (await page.request.get(`${baseURL}/${file}`)).headers()['content-security-policy'];
            expect(policy).toContain("connect-src 'none'");
            expect(policy.includes("'wasm-unsafe-eval'")).toBe(wasm);
        }
    });

    test('hands the document to a page of the same origin only', async ({ page }) => {
        await page.getByRole('button', { name: 'COSE-signed record' }).click();
        await expect(page.locator('#secondOpinion')).toBeVisible();
        const answers = await page.evaluate(async () => {
            const count = async (origin) => {
                let answered = 0;
                const channel = { postMessage: () => answered++ };
                const event = new MessageEvent('message', { origin, data: { type: 'mcbor.second-opinion' } });
                Object.defineProperty(event, 'source', { value: channel });
                window.dispatchEvent(event);
                return answered;
            };
            return [await count('https://example.org'), await count(location.origin)];
        });
        expect(answers).toEqual([0, 1]);
    });

    test('fits a phone and passes automated WCAG A and AA checks', async ({ page }) => {
        test.slow();
        await page.setViewportSize({ width: 375, height: 812 });
        await page.goto('/second-opinion.html');
        await input(page).fill(smallOrderSignature.message);
        await verifyKey(page).fill(smallOrderSignature.key);
        await expect(rows(page)).toHaveCount(3);
        expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375);
        // The answer stands beside the check, not behind a horizontal scroll.
        const { x, width } = await page.locator('#opinionRows .differs .agreement').boundingBox();
        expect(x + width).toBeLessThanOrEqual(375);
        for (const colorScheme of ['light', 'dark']) {
            await page.emulateMedia({ colorScheme });
            const { violations } = await new AxeBuilder({ page })
                .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
                .analyze();
            expect(violations.map((violation) => violation.id)).toEqual([]);
        }
    });
});
