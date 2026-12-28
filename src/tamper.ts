import type { CborValue } from '@vanaheimr/metrological-cbor';
import { walkContent } from './content.ts';
import { msg, type Message } from './i18n.ts';
import { signatureStatus, type SignatureStatus } from './report.ts';
import type { Embedded, Locations, TamperTarget, ValidationResponse, Verdict } from './model.ts';

// The manipulation demo changes one bit of a document and compares the results.
// Everything here works without the page, so that the worker can use it too.

const TARGETS = {
    reading: msg('Reading', 'Messwert'),
    payload: msg('Payload', 'Nutzdaten'),
    protected: msg('Protected header', 'Geschützter Header'),
    unprotected: msg('Unprotected header', 'Ungeschützter Header'),
    signature: msg('Signature', 'Signatur'),
    countersignature: msg('Countersignature', 'Gegensignatur'),
};

const COUNTERSIGNATURE_LABELS = [11n, 7n, 12n, 9n];

/** The number whose last bit changes a reading by its smallest step. */
function mantissa(item: CborValue): CborValue | undefined {
    const value = item.type === 'tag' && item.value.type === 'array' ? item.value.items[0] : undefined;
    return value?.type === 'tag' && value.value.type === 'array' ? value.value.items[1] : value;
}

/** The last simple value within an item. */
function lastLeaf(item: CborValue | undefined): CborValue | undefined {
    if (item?.type === 'array') return lastLeaf(item.items.at(-1));
    if (item?.type === 'map') return lastLeaf(item.entries.at(-1)?.[1]);
    return item?.type === 'tag' ? lastLeaf(item.value) : item;
}

/**
 * Places worth changing: the first reading and the parts of the outermost signed
 * message. Each offset is that of a content byte, so the document usually stays
 * readable and the signature has to notice the change.
 */
export function tamperTargets(bytes: Uint8Array, value: CborValue, content: Embedded, locations: Locations) {
    const targets: TamperTarget[] = [];

    function add(kind: keyof typeof TARGETS, item: CborValue | undefined) {
        const range = item && locations.get(item);
        if (!item || !range || targets.some((target) => target.kind === kind)) return;
        const text = item.type === 'bytes' || item.type === 'text';
        if (text && item.value.length === 0) return;
        const at = (fromEnd: number) => range.positions?.at(-fromEnd) ?? range.end - fromEnd;
        // A string in chunks ends with a break, which is no content.
        const chunked = text && (bytes[range.start] & 31) === 31;
        targets.push({ kind, name: TARGETS[kind], offset: at(chunked ? 2 : 1) });
    }

    let signed = false;
    walkContent(value, content, (item) => {
        if (item.type !== 'tag') return;
        if (item.tag === 44252n) return add('reading', mantissa(item));
        const sign1 = item.tag === 18n;
        if (signed || (!sign1 && item.tag !== 98n) || item.value.type !== 'array') return;
        signed = true;
        const [bucket, headers, payload, last] = item.value.items;
        const signer = last?.type === 'array' ? last.items[0] : undefined;
        add('protected', bucket);
        if (headers?.type === 'map')
            for (const [key, entry] of headers.entries) {
                const counter = key.type === 'int' && COUNTERSIGNATURE_LABELS.includes(key.value);
                add(counter ? 'countersignature' : 'unprotected', lastLeaf(entry));
            }
        if (payload?.type === 'bytes') add('payload', payload);
        add('signature', sign1 ? last : signer?.type === 'array' ? signer.items[2] : undefined);
    });

    const order = Object.keys(TARGETS);
    return targets.sort((a, b) => order.indexOf(a.kind) - order.indexOf(b.kind));
}

/** The same document with the lowest bit of one byte flipped. */
export function flipBit(bytes: Uint8Array, offset: number) {
    const changed = Uint8Array.from(bytes);
    changed[offset] ^= 1;
    return changed;
}

/** What the demo compares: the outcome of a run without its details. */
export interface Snapshot {
    kind: Verdict['kind'];
    readable: boolean;
    readings: { path: string; text: string }[];
    signatures: { title: Message; status: SignatureStatus }[];
}

export function snapshot(result: ValidationResponse): Snapshot {
    if ('error' in result) return { kind: 'error', readable: false, readings: [], signatures: [] };
    return {
        kind: result.verdict.kind,
        readable: true,
        readings: result.readings.map(({ path, text }) => ({ path, text })),
        signatures: result.signatures.map((entry) => ({ title: entry.title, status: signatureStatus(entry) })),
    };
}

const CONFIRMED = ['verified', 'untrusted'];
const SEVERITY = { ok: 0, warn: 1, error: 2 };

/** Whether a check noticed the change, and which. */
export function outcome(before: Snapshot, after: Snapshot): { noticed: boolean; text: Message } {
    const confirmed = before.signatures.some(({ status }) => CONFIRMED.includes(status));
    const lost = before.signatures.flatMap(({ status }, index) => {
        const now = after.signatures[index]?.status ?? 'failed';
        return CONFIRMED.includes(status) && !CONFIRMED.includes(now) ? [now] : [];
    });
    if (before.readable && !after.readable)
        return {
            noticed: true,
            text: msg(
                'Noticed: the document can no longer be read.',
                'Bemerkt: Das Dokument lässt sich nicht mehr lesen.'
            ),
        };
    if (lost.includes('failed'))
        return {
            noticed: true,
            text: msg(
                'Noticed: a signature no longer matches the document.',
                'Bemerkt: Eine Signatur passt nicht mehr zum Dokument.'
            ),
        };
    if (lost.length)
        return {
            noticed: true,
            text: msg(
                'Noticed: a signature can no longer be checked, so it confirms nothing any more.',
                'Bemerkt: Eine Signatur lässt sich nicht mehr prüfen und bestätigt daher nichts mehr.'
            ),
        };
    if (SEVERITY[after.kind] > SEVERITY[before.kind])
        return {
            noticed: true,
            text: msg(
                'Noticed: the document no longer follows the rules. No signature was needed for that.',
                'Bemerkt: Das Dokument entspricht nicht mehr den Regeln. Dafür war keine Signatur nötig.'
            ),
        };
    return {
        noticed: false,
        text: confirmed
            ? msg(
                  'Not noticed: the signatures do not cover this part, so anybody can change it.',
                  'Nicht bemerkt: Die Signaturen decken diese Stelle nicht ab. Sie lässt sich also unbemerkt ändern.'
              )
            : msg(
                  'Not noticed: no signature was confirmed before the change, so none can reveal it.',
                  'Nicht bemerkt: Vor der Änderung war keine Signatur bestätigt. Daher kann auch keine sie aufdecken.'
              ),
    };
}
