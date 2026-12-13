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
export function formatPath(prefix: string, path: CborPath) {
    let result = prefix;
    for (const segment of path) {
        if (segment.kind === 'index') result += `[${segment.index}]`;
        else if (segment.kind === 'key')
            result += segment.key.type === 'text' ? `.${segment.key.value}` : `[${diagnostic(segment.key)}]`;
        // tag segments add no name of their own
    }
    return result.length > 512 ? result.slice(0, 509) + '…' : result;
}

// The codec's walk stops at byte strings. Follow only the decoded links
// from inspectDocument, keeping a single result list and limit per document.
export function walkContent(
    value: CborValue,
    content: Embedded,
    visitor: (item: CborValue, path: CborPath, prefix: string) => void,
    prefix = '$'
) {
    walk(value, (item, path) => {
        visitor(item, path, prefix);
        const inner = content.get(item);
        if (inner) {
            const where = formatPath(prefix, path) + (item.type === 'tag' ? ' » payload' : '');
            walkContent(inner, content, visitor, where);
        }
    });
}
