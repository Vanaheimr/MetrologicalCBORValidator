import { msg, type Message } from './i18n.ts';
import { $, h } from './dom.ts';
import { outcome, type Snapshot } from './tamper.ts';
import type { TamperTarget } from './model.ts';

/** One changed bit, and what the checks said before it. */
export interface Tamper {
    name: Message;
    offset: number;
    original: Uint8Array;
    changed: Uint8Array;
    // The input as it was, to restore it.
    text: string;
    binary: Uint8Array | null;
    // Null until the original was checked with the current keys and time.
    before: Snapshot | null;
}

const STATUS = {
    verified: msg('confirmed', 'bestätigt'),
    failed: msg('failed', 'fehlgeschlagen'),
    untrusted: msg('valid, trust not established', 'gültig, Vertrauen nicht bestätigt'),
    unchecked: msg('not checked', 'nicht geprüft'),
};

const hex = (byte: number) => '0x' + byte.toString(16).padStart(2, '0').toUpperCase();
const MAX_LINES = 8;

export function renderTargets(targets: TamperTarget[], change: (target: TamperTarget) => void) {
    $('tamperTargets').replaceChildren(
        ...targets.map((target) => {
            const button = h('button', 'action', target.name);
            button.type = 'button';
            button.onclick = () => change(target);
            return button;
        })
    );
    $('tamperTargets').hidden = targets.length === 0;
}

function changeLine(title: string | Message, before: string | Message, after: string | Message) {
    return h(
        'li',
        null,
        h('span', 'tamper-title', title),
        h('span', null, before),
        h('span', 'tamper-arrow', '→'),
        h('strong', null, after)
    );
}

/** Shows the change and, once both documents were checked, its effect. Without a change it clears both. */
export function renderTamper(tamper: Tamper | null, after: Snapshot | null = null, running = false) {
    $('restoreOriginal').hidden = !tamper;
    const host = $('tamperResult');
    if (!tamper) return host.replaceChildren();
    const { name, offset, original, changed, before } = tamper;
    $('tamper').open = true;
    const lines = [
        changeLine(
            msg(`${name.en} · byte ${offset}`, `${name.de} · Byte ${offset}`),
            hex(original[offset]),
            hex(changed[offset])
        ),
    ];
    if (!before || !after)
        return host.replaceChildren(
            ...(running ? [h('p', null, msg('Checking the change …', 'Änderung wird geprüft …'))] : []),
            h('ul', null, ...lines)
        );
    after.readings.forEach((reading, index) => {
        const old = before.readings[index];
        if (old && old.text !== reading.text) lines.push(changeLine(reading.path, old.text, reading.text));
    });
    if (after.readable)
        before.signatures.forEach(({ title, status }, index) =>
            lines.push(changeLine(title, STATUS[status], STATUS[after.signatures[index]?.status ?? 'failed']))
        );
    const hidden = lines.length - MAX_LINES;
    const { noticed, text } = outcome(before, after);
    host.replaceChildren(
        h('p', noticed ? 'tamper-noticed' : 'tamper-unnoticed', text),
        h('ul', null, ...lines.slice(0, MAX_LINES)),
        ...(hidden > 0 ? [h('p', null, msg(`${hidden} more not shown.`, `${hidden} weitere nicht angezeigt.`))] : [])
    );
}

/** Marks a verdict that belongs to a changed document. */
export function markStatus() {
    $('status')
        .querySelector('.status-message')
        ?.after(h('span', 'status-chip', msg('changed for the demo', 'für die Demo verändert')));
}

export function hideDemo() {
    $('tamper').hidden = true;
    renderTamper(null);
}
