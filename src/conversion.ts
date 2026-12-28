import { LocalizedError, msg } from './i18n.ts';
import type { CborValue } from '@vanaheimr/metrological-cbor';
import { hexToBytes, encode } from '@vanaheimr/metrological-cbor';
import { readHexdump } from './hexdump.ts';

export function base64ToBytes(text: string) {
    const normalized = text.replaceAll('-', '+').replaceAll('_', '/');
    const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
}

export function formatScaled(mantissa: bigint, exponent: number) {
    if (exponent === 0) return mantissa.toString();
    if (exponent > 0) return exponent > 40 ? `${mantissa}e+${exponent}` : mantissa.toString() + '0'.repeat(exponent);
    const scale = -exponent;
    if (scale > 40) return `${mantissa}e${exponent}`;
    const negative = mantissa < 0n;
    let digits = (negative ? -mantissa : mantissa).toString();
    if (digits.length <= scale) digits = '0'.repeat(scale - digits.length + 1) + digits;
    const point = digits.length - scale;
    return (negative ? '-' : '') + digits.slice(0, point) + '.' + digits.slice(point);
}

const NEITHER = msg(
    'The input is neither hexadecimal nor Base64.',
    'Die Eingabe ist weder hexadezimal noch Base64-kodiert.'
);

/** The digits of a list such as `0xD9, 0xAC`, or null. */
function byteList(text: string) {
    const items = text.split(/[\s,;]+/).filter(Boolean);
    if (!items.length || !items.every((item) => /^0x[0-9a-f]{1,2}$/i.test(item))) return null;
    return items.map((item) => item.slice(2).padStart(2, '0')).join('');
}

/** The digits of a byte array in source code, such as `uint8_t x[] = { 0xD9, 0xAC };`, or null. */
function byteArray(text: string) {
    const arrays = [...text.matchAll(/[{[]([^{}[\]]*)[}\]]/g)]
        .map(([, inner]) => byteList(inner))
        .filter((each) => each);
    if (arrays.length > 1)
        throw new LocalizedError(
            msg(
                `The input contains ${arrays.length} byte arrays. Paste one of them.`,
                `Die Eingabe enthält ${arrays.length} Byte-Arrays. Fügen Sie nur eines davon ein.`
            )
        );
    return arrays[0] ?? null;
}

export function parseBinaryInput(text: string) {
    let candidate = text.trim();

    if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(candidate))
        throw new LocalizedError(
            msg(
                'This is a private key. It must stay with its owner, and nothing here needs it. Use the public key or the certificate.',
                'Dies ist ein privater Schlüssel. Er gehört nur in die Hand seines Inhabers und wird hier nicht gebraucht. Verwenden Sie den öffentlichen Schlüssel oder das Zertifikat.'
            )
        );

    const dataUrl = /^data:[^,]*;base64,/i.exec(candidate);
    if (dataUrl) {
        try {
            return { bytes: base64ToBytes(candidate.slice(dataUrl[0].length)), encoding: 'data URL' };
        } catch {
            throw new LocalizedError(NEITHER);
        }
    }

    const array = byteArray(candidate);
    if (array) return { bytes: hexToBytes(array), encoding: 'byte array' };
    const list = byteList(candidate);
    if (list) return { bytes: hexToBytes(list), encoding: 'hex' };
    const dump = readHexdump(candidate);
    if (dump) return { bytes: hexToBytes(dump), encoding: 'hexdump' };

    // Accept the diagnostic spelling h'…' around plain hex.
    const wrapped = candidate.match(/^h'([\s\S]*)'$/i);
    if (wrapped) candidate = wrapped[1];

    // Hexadecimal, tolerating whitespace, 0x prefixes and , ; : separators.
    const hexish = candidate.replace(/0x/gi, ' ').replace(/[\s,;:]+/g, '');
    if (/^[0-9a-fA-F]+$/.test(hexish)) {
        if (hexish.length % 2 !== 0)
            throw new LocalizedError(
                msg(
                    `Hexadecimal input has an odd number of digits (${hexish.length}).`,
                    `Die hexadezimale Eingabe enthält eine ungerade Anzahl von Ziffern (${hexish.length}).`
                )
            );
        return { bytes: hexToBytes(hexish), encoding: 'hex' };
    }

    // Base64 / base64url.
    const b64 = candidate.replace(/\s+/g, '');
    if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(b64)) {
        try {
            return { bytes: base64ToBytes(b64), encoding: 'Base64' };
        } catch {
            /* fall through to the error below */
        }
    }

    throw new LocalizedError(NEITHER);
}

const MAX_AAD_BYTES = 64 * 1024;

/**
 * Reads external data for signatures: text in double quotes, or bytes in any form
 * the CBOR input takes. Returns null if there is none.
 */
export function parseExternalAad(text: string) {
    const candidate = text.trim();
    if (!candidate) return null;
    const quoted = /^"([\s\S]*)"$/.exec(candidate);
    const tooLarge = () => new LocalizedError(msg('It exceeds 64 KiB.', 'Sie sind größer als 64 KiB.'));
    // A dump takes less than eight characters per byte.
    if (candidate.length > 8 * MAX_AAD_BYTES) throw tooLarge();
    let input;
    try {
        input = quoted ? { bytes: utf8(quoted[1]), encoding: 'text' } : parseBinaryInput(candidate);
    } catch (error) {
        if (!(error instanceof LocalizedError) || error.message !== NEITHER.en) throw error;
        throw new LocalizedError(
            msg(
                'It is neither hexadecimal nor Base64. Put text in double quotes.',
                'Sie sind weder hexadezimal noch Base64-kodiert. Setzen Sie Text in doppelte Anführungszeichen.'
            )
        );
    }
    if (input.bytes.length > MAX_AAD_BYTES) throw tooLarge();
    return input;
}

export function compareEncoding(original: Uint8Array, value: CborValue) {
    const deterministic = encode(value);
    let offset = 0;
    while (offset < original.length && original[offset] === deterministic[offset]) offset++;
    const identical = offset === original.length && offset === deterministic.length;
    return { deterministic, identical, firstDifference: identical ? null : offset };
}

export function jsonTag(tag: bigint) {
    return tag > BigInt(Number.MAX_SAFE_INTEGER) ? tag.toString() : Number(tag);
}

export function validateFileSize(size: number, maxKiB: number) {
    if (!Number.isInteger(maxKiB) || maxKiB < 1 || maxKiB > 1024)
        throw new LocalizedError(
            msg('Choose an input limit from 1 to 1024 KiB.', 'Wählen Sie eine Eingabegrenze von 1 bis 1024 KiB.')
        );
    if (size > maxKiB * 1024)
        throw new LocalizedError(msg(`File exceeds ${maxKiB} KiB.`, `Die Datei ist größer als ${maxKiB} KiB.`));
}

export const utf8 = (text: string) => new TextEncoder().encode(text);

const MAX_KEY_BYTES = 64 * 1024;
export function boundedKeyText(text: string | null) {
    return text !== null && text.length <= MAX_KEY_BYTES && utf8(text).length <= MAX_KEY_BYTES ? text : null;
}

export function printableBytes(bytes: Uint8Array) {
    if (bytes.length === 0 || bytes.length > 64) return null;
    for (const b of bytes) if (b < 0x20 || b > 0x7e) return null;
    return new TextDecoder().decode(bytes);
}

/**
 * Reads the value of a date and time field as UTC, from 1970 on. Browsers without
 * such a field show a text field instead, so its value may be anything. Returns NaN
 * for what is no time, including days that do not exist.
 */
export function parseUtcTime(text: string) {
    const match = /^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d)(:\d\d(?:\.\d{1,3})?)?$/.exec(text.trim());
    if (!match) return NaN;
    const [, day, minutes, seconds = ':00'] = match;
    const time = Date.parse(`${day}T${minutes}${seconds}Z`);
    return time >= 0 && new Date(time).toISOString().startsWith(`${day}T${minutes}`) ? time : NaN;
}
