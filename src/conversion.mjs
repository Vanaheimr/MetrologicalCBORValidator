import { hexToBytes, encode } from '@vanaheimr/metrological-cbor';

/** @typedef {import('@vanaheimr/metrological-cbor').CborValue} CborValue */

/** @param {string} text */
export function base64ToBytes(text) {
    const normalized = text.replaceAll('-', '+').replaceAll('_', '/');
    const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
}

/** @param {bigint} mantissa @param {number} exponent */
export function formatScaled(mantissa, exponent) {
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

/** @param {string} text */
export function parseBinaryInput(text) {
    let candidate = text.trim();

    // Accept the diagnostic spelling h'…' around plain hex.
    const wrapped = candidate.match(/^h'([\s\S]*)'$/i);
    if (wrapped) candidate = wrapped[1];

    // Hexadecimal, tolerating whitespace, 0x prefixes and , ; : separators.
    const hexish = candidate.replace(/0x/gi, ' ').replace(/[\s,;:]+/g, '');
    if (/^[0-9a-fA-F]+$/.test(hexish)) {
        if (hexish.length % 2 !== 0)
            throw new Error(`Hexadecimal input has an odd number of digits (${hexish.length}).`);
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

    throw new Error('The input is neither hexadecimal nor Base64.');
}

/** @param {Uint8Array} original @param {CborValue} value */
export function compareEncoding(original, value) {
    const deterministic = encode(value);
    let offset = 0;
    while (offset < original.length && original[offset] === deterministic[offset]) offset++;
    const identical = offset === original.length && offset === deterministic.length;
    return { deterministic, identical, firstDifference: identical ? null : offset };
}

/** @param {bigint} tag */
export function jsonTag(tag) {
    return tag > BigInt(Number.MAX_SAFE_INTEGER) ? tag.toString() : Number(tag);
}

/** @param {number} size @param {number} maxKiB */
export function validateFileSize(size, maxKiB) {
    if (!Number.isInteger(maxKiB) || maxKiB < 1 || maxKiB > 1024)
        throw new Error('Choose an input limit from 1 to 1024 KiB.');
    if (size > maxKiB * 1024) throw new Error(`File exceeds ${maxKiB} KiB.`);
}
