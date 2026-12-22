import { diagnostic, walk } from '@vanaheimr/metrological-cbor';
import type { CborValue, CborPath } from '@vanaheimr/metrological-cbor';
import type { Embedded } from './model.ts';

export const COSE_TAGS: Record<number, { name: string; roles: string[] }> = {
    16: { name: 'COSE_Encrypt0', roles: ['protected', 'unprotected', 'ciphertext'] },
    17: { name: 'COSE_Mac0', roles: ['protected', 'unprotected', 'payload', 'tag'] },
    18: { name: 'COSE_Sign1', roles: ['protected', 'unprotected', 'payload', 'signature'] },
    96: { name: 'COSE_Encrypt', roles: ['protected', 'unprotected', 'ciphertext', 'recipients'] },
    97: { name: 'COSE_Mac', roles: ['protected', 'unprotected', 'payload', 'tag', 'recipients'] },
    98: { name: 'COSE_Sign', roles: ['protected', 'unprotected', 'payload', 'signatures'] },
};

/** A CBOR path from walk() as a readable pointer, e.g. `$.energy[0]`. */
export function formatPath(prefix: string, path: CborPath, offset?: number) {
    let result = prefix;
    for (const segment of path) {
        if (segment.kind === 'index') result += `[${segment.index}]`;
        else if (segment.kind === 'key') {
            const key = segment.key;
            if (key.type !== 'text') result += `[${diagnostic(key)}]`;
            else if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key.value)) result += `.${key.value}`;
            else result += `[${JSON.stringify(key.value)}]`;
        }
        // tag segments add no name of their own
    }
    if (result.length <= 512) return result;
    // Keep an overlong prefix distinguishable until the final item is known.
    if (offset === undefined) return result.slice(0, 513);
    const suffix = `…@${offset}`;
    return result.slice(0, 512 - suffix.length) + suffix;
}

// The codec's walk stops at byte strings. Follow only the decoded links
// from inspectDocument, keeping a single result list and limit per document.
export function walkContent(
    value: CborValue,
    content: Embedded,
    visitor: (item: CborValue, path: CborPath, prefix: string, inPayload: boolean) => void,
    prefix = '$',
    inPayload = false
) {
    walk(value, (item, path) => {
        visitor(item, path, prefix, inPayload);
        const inner = content.get(item);
        if (inner) {
            const payload = item.type === 'tag' && item.tag !== 24n;
            const boundary = item.type !== 'tag' ? '' : payload ? ' » payload' : ' » tag 24';
            const where = formatPath(prefix, path) + boundary;
            walkContent(inner, content, visitor, where, inPayload || payload);
        }
    });
}
