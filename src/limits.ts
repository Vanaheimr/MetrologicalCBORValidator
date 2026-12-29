import { LocalizedError, msg, type Message } from './i18n.ts';
import type { CborValue } from '@vanaheimr/metrological-cbor';
import { CborError, decode } from '@vanaheimr/metrological-cbor';

const MAX_ITEMS = 10_000;

export const MAX_OUTPUT = 2 * 1024 * 1024;

export class LimitError extends LocalizedError {
    readonly code: string;
    constructor(message: Message, code = 'ERR_PROCESSING_LIMIT') {
        super(message);
        this.code = code;
    }
}

export function limit(message: Message, code?: string): never {
    throw new LimitError(
        msg(`Processing limit exceeded. ${message.en}`, `Verarbeitungsgrenze überschritten. ${message.de}`),
        code
    );
}

export function checkOutput(text: string) {
    if (text.length > MAX_OUTPUT)
        limit(msg('An output exceeds 2 million characters.', 'Eine Ausgabe umfasst mehr als 2 Millionen Zeichen.'));
    return text;
}

export function decoderLimits(maxDepth: number) {
    return { maxDepth, maxItems: MAX_ITEMS, maxArrayItems: MAX_ITEMS, maxMapPairs: MAX_ITEMS / 2 };
}

// Scan tokens before the lossless JSON parser allocates values. Quoted
// brackets, escaped quotes and digits in strings do not count as structure.
export function checkJson(text: string, maxDepth: number, token: RegExp) {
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
            if (++items > MAX_ITEMS) limit(msg('More than 10,000 data items.', 'Mehr als 10.000 Datenelemente.'));
            if (depth > maxDepth)
                limit(
                    msg(
                        `Nesting deeper than ${maxDepth} levels.`,
                        `Die Verschachtelungstiefe überschreitet ${maxDepth}.`
                    )
                );
            if (container) depth++;
        }
    }
}

// Only try opaque byte strings inside payloads if they start with tag 18
// or 98 and an array. Also accept longer tag encodings in lenient mode.
function startsWithSignedMessage(bytes: Uint8Array) {
    if (bytes[0] === 0xd2) return bytes[1] >> 5 === 4;
    if (bytes[0] < 0xd8 || bytes[0] > 0xdb) return false;
    const width = 1 << (bytes[0] - 0xd8);
    return (
        (bytes[width] === 18 || bytes[width] === 98) &&
        bytes.subarray(1, width).every((byte) => byte === 0) &&
        bytes[width + 1] >> 5 === 4
    );
}

// One budget across the outer document, tag 24 and COSE byte strings.
// Cache each decoded child so the tree and the reading list agree and
// neither can restart the decoder with a fresh depth or item allowance.
export function inspectDocument(root: CborValue, maxDepth: number, coseTags: Record<number, { roles: string[] }>) {
    const embedded: Map<CborValue, CborValue> = new Map();
    // The tree also displays protected headers. Validation follows only
    // explicit tag 24 content, payloads and signed messages in payloads.
    const content: Map<CborValue, CborValue> = new Map();
    let remaining = MAX_ITEMS;
    let bytesLeft = MAX_OUTPUT;
    let decimalDigits = 0;

    function visit(item: CborValue, depth: number, role?: string | string[]) {
        if (--remaining < 0)
            limit(
                msg(
                    'More than 10,000 data items including embedded CBOR.',
                    'Mehr als 10.000 Datenelemente einschließlich eingebetteter CBOR-Daten.'
                )
            );
        if (depth > maxDepth)
            limit(
                msg(
                    `Nesting deeper than ${maxDepth} levels including embedded CBOR.`,
                    `Die Verschachtelungstiefe einschließlich eingebetteter CBOR-Daten überschreitet ${maxDepth}.`
                )
            );

        const nested = role === 'content' ? 'content' : undefined;
        if (item.type === 'tag') {
            if (item.tag === 4n && item.value.type === 'array' && item.value.items[0]?.type === 'int') {
                // A few bytes of tag 4 can expand into thousands of digits.
                const exponent = item.value.items[0].value;
                if (exponent >= -65536n && exponent <= 65536n) decimalDigits += Math.abs(Number(exponent));
                if (decimalDigits > MAX_OUTPUT)
                    limit(
                        msg(
                            'Decimal expansion exceeds the output budget.',
                            'Die Dezimaldarstellung ist für die Ausgabe zu lang.'
                        )
                    );
            }
            const roles = coseTags[Number(item.tag)]?.roles;
            const wrapper = nested ? 'embeddedContent' : 'embedded';
            visit(item.value, depth + 1, item.tag === 24n ? wrapper : (roles ?? nested));
            if (item.tag === 24n) {
                const inner = embedded.get(item.value);
                if (inner) content.set(item, inner);
            } else if (roles?.includes('payload') && item.value.type === 'array') {
                const payload = embedded.get(item.value.items[roles.indexOf('payload')]);
                if (payload) content.set(item, payload);
            }
        } else if (item.type === 'map') {
            for (const [key, value] of item.entries) {
                visit(key, depth + 1);
                const counter = role === 'unprotected' && key.type === 'int' && (key.value === 7n || key.value === 11n);
                visit(value, depth + 1, counter ? 'counter' : nested);
            }
        } else if (item.type === 'array') {
            const list =
                role === 'signatures' ||
                role === 'recipients' ||
                (role === 'counter' && item.items[0]?.type === 'array');
            const roles = role === 'counter' ? ['protected', 'unprotected', 'signature'] : role;
            item.items.forEach((child, i) =>
                visit(
                    child,
                    depth + 1,
                    list
                        ? role === 'recipients'
                            ? ['protected', 'unprotected', 'ciphertext', 'recipients']
                            : ['protected', 'unprotected', 'signature']
                        : Array.isArray(roles)
                          ? roles[i]
                          : nested
                )
            );
        } else if (
            item.type === 'bytes' &&
            item.value.length &&
            (role === 'protected' ||
                role === 'payload' ||
                role === 'embedded' ||
                role === 'embeddedContent' ||
                (role === 'content' && startsWithSignedMessage(item.value)))
        ) {
            decodeEmbedded(item, item.value, depth, role);
        }
    }

    function decodeEmbedded(
        node: CborValue,
        bytes: Uint8Array,
        depth: number,
        role: string,
        linkFrom?: CborValue
    ): CborValue | null {
        if (!bytes.length) return null;
        bytesLeft -= bytes.length;
        if (bytesLeft < 0)
            limit(
                msg(
                    'Embedded CBOR exceeds 2 MiB in total.',
                    'Die eingebetteten CBOR-Daten umfassen insgesamt mehr als 2 MiB.'
                )
            );
        let child;
        try {
            child = decode(bytes, { strict: false, limits: decoderLimits(maxDepth) });
        } catch (error) {
            if (error instanceof CborError && error.code === 'ERR_CBOR_LIMIT_EXCEEDED') throw error;
            return null; // A COSE payload need not be CBOR.
        }
        embedded.set(node, child);
        if (linkFrom) content.set(linkFrom, child);
        else if (role === 'content') content.set(node, child);
        visit(child, depth + 1, role === 'payload' || role === 'embeddedContent' ? 'content' : undefined);
        return child;
    }

    visit(root, 0);
    return {
        embedded,
        content,
        /** Decodes a decrypted plaintext as CBOR under the document's shared depth, item and byte budgets. */
        inspectDecrypted(
            tagNode: CborValue,
            ciphertextNode: CborValue | undefined,
            plaintext: Uint8Array,
            depth: number
        ) {
            const target = ciphertextNode ?? tagNode;
            return decodeEmbedded(target, plaintext, depth, 'payload', tagNode);
        },
    };
}
