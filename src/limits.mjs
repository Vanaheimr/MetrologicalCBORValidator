import { CborError, decode } from '@vanaheimr/metrological-cbor';

/** @typedef {import('@vanaheimr/metrological-cbor').CborValue} CborValue */

const MAX_ITEMS = 10_000;
const MAX_OUTPUT = 2 * 1024 * 1024;

export class LimitError extends Error {}

/** @param {string} message */
export function limit(message) {
    throw new LimitError(`Processing limit exceeded. ${message}`);
}

/** @param {string} text */
export function checkOutput(text) {
    if (text.length > MAX_OUTPUT) limit('An output exceeds 2 million characters.');
    return text;
}

/** @param {number} maxDepth */
export function decoderLimits(maxDepth) {
    return { maxDepth, maxItems: MAX_ITEMS, maxArrayItems: MAX_ITEMS, maxMapPairs: MAX_ITEMS / 2 };
}

// Scan tokens before the lossless JSON parser allocates values. Quoted
// brackets, escaped quotes and digits in strings do not count as structure.
/** @param {string} text @param {number} maxDepth @param {RegExp} token */
export function checkJson(text, maxDepth, token) {
    let depth = 0;
    let items = 0;
    token.lastIndex = 0;
    while (token.lastIndex < text.length) {
        const match = token.exec(text);
        if (!match) return; // Let the codec describe malformed JSON.
        const [, string, number, boolean, nil, punctuation] = match;
        if (punctuation === ']' || punctuation === '}') {
            depth--;
            continue;
        }
        const container = punctuation === '[' || punctuation === '{';
        if (container || string || number || boolean || nil) {
            if (++items > MAX_ITEMS) limit('More than 10,000 data items.');
            if (depth > maxDepth) limit(`Nesting deeper than ${maxDepth} levels.`);
            if (container) depth++;
        }
    }
}

// One budget across the outer document, tag 24 and COSE byte strings.
// Cache each decoded child so the tree and the reading list agree and
// neither can restart the decoder with a fresh depth or item allowance.
/** @param {CborValue} root @param {number} maxDepth @param {Record<number,{roles:string[]}>} coseTags */
export function inspectDocument(root, maxDepth, coseTags) {
    /** @type {Map<CborValue,CborValue>} */
    const embedded = new Map();
    let remaining = MAX_ITEMS;
    let bytesLeft = MAX_OUTPUT;
    let decimalDigits = 0;

    /** @param {CborValue} item @param {number} depth @param {string|string[]} [role] */
    function visit(item, depth, role) {
        if (--remaining < 0) limit('More than 10,000 data items including embedded CBOR.');
        if (depth > maxDepth) limit(`Nesting deeper than ${maxDepth} levels including embedded CBOR.`);

        if (item.type === 'tag') {
            if (item.tag === 4n && item.value.type === 'array' && item.value.items[0]?.type === 'int') {
                // A few bytes of tag 4 can expand into thousands of digits.
                const exponent = item.value.items[0].value;
                if (exponent >= -65536n && exponent <= 65536n) decimalDigits += Math.abs(Number(exponent));
                if (decimalDigits > MAX_OUTPUT) limit('Decimal expansion exceeds the output budget.');
            }
            visit(item.value, depth + 1, item.tag === 24n ? 'embedded' : coseTags[Number(item.tag)]?.roles);
        } else if (item.type === 'map') {
            for (const [key, value] of item.entries) {
                visit(key, depth + 1);
                const counter = role === 'unprotected' && key.type === 'int' && (key.value === 7n || key.value === 11n);
                visit(value, depth + 1, counter ? 'counter' : undefined);
            }
        } else if (item.type === 'array') {
            const list =
                role === 'signatures' ||
                role === 'recipients' ||
                (role === 'counter' && item.items[0]?.type === 'array');
            const roles = role === 'counter' ? ['protected', 'unprotected'] : role;
            item.items.forEach((child, i) =>
                visit(
                    child,
                    depth + 1,
                    list
                        ? ['protected', 'unprotected', 'signature', 'recipients']
                        : Array.isArray(roles)
                          ? roles[i]
                          : undefined
                )
            );
        } else if (
            item.type === 'bytes' &&
            item.value.length &&
            (role === 'protected' || role === 'payload' || role === 'embedded')
        ) {
            bytesLeft -= item.value.length;
            if (bytesLeft < 0) limit('Embedded CBOR exceeds 2 MiB in total.');
            let child;
            try {
                child = decode(item.value, { strict: false, limits: decoderLimits(maxDepth) });
            } catch (error) {
                if (error instanceof CborError && error.code === 'ERR_CBOR_LIMIT_EXCEEDED') throw error;
                return; // A COSE payload need not be CBOR.
            }
            embedded.set(item, child);
            visit(child, depth + 1);
        }
    }

    visit(root, 0);
    return embedded;
}
