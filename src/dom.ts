import { msg, type Message } from './i18n.ts';
import type { Status } from './model.ts';
import { setText } from './language.ts';
// Check the static page contract on lookup, including the element type.
const tags = {
    modeDecode: 'button',
    modeEncode: 'button',
    exampleButtons: 'span',
    editor: 'section',
    inputLabel: 'label',
    openFile: 'button',
    binaryFile: 'input',
    readingsOption: 'label',
    detectReadings: 'input',
    cancelRun: 'button',
    clearInput: 'button',
    input: 'textarea',
    dropHint: 'p',
    encodeNote: 'p',
    maxKiB: 'input',
    maxDepth: 'input',
    status: 'div',
    downloadCbor: 'button',
    exportReport: 'button',
    tamper: 'details',
    tamperTargets: 'div',
    tamperResult: 'div',
    restoreOriginal: 'button',
    tamperByte: 'button',
    results: 'section',
    notices: 'div',
    sessionPanel: 'div',
    sessionMeta: 'span',
    sessionResult: 'div',
    secondDocument: 'div',
    secondInput: 'textarea',
    secondFile: 'input',
    openSecond: 'button',
    clearSecond: 'button',
    secondStatus: 'div',
    readingsPanel: 'div',
    readingsMeta: 'span',
    readingChips: 'div',
    sigPanel: 'div',
    sigMeta: 'span',
    detached: 'div',
    payloadFile: 'input',
    removePayload: 'button',
    payloadStatus: 'div',
    decryptOption: 'div',
    decryptEncrypted: 'input',
    verifyKey: 'textarea',
    keyStatus: 'div',
    externalAad: 'input',
    aadStatus: 'div',
    validationTime: 'input',
    currentTime: 'button',
    sigList: 'div',
    treePanel: 'div',
    treeMeta: 'span',
    tree: 'div',
    hexPanel: 'div',
    hexMeta: 'span',
    prevBytes: 'button',
    bytePage: 'span',
    nextBytes: 'button',
    hexOut: 'div',
    byteEnd: 'div',
    byteHint: 'p',
    selection: 'p',
    comparison: 'div',
    compareStatus: 'p',
    differences: 'div',
    firstDiff: 'button',
    saveCanonical: 'button',
    canonicalHex: 'pre',
    jsonPanel: 'div',
    jsonMeta: 'span',
    jsonNote: 'p',
    jsonOut: 'pre',
    diagPanel: 'div',
    diagOut: 'pre',
    appVersion: 'span',
    mcborVersion: 'span',
    coseVersion: 'span',
    secondOpinion: 'a',
    // Only on the second opinion page.
    handoverNote: 'p',
    opinion: 'section',
    validatorVerdict: 'span',
    opinionKeys: 'ol',
    opinionRows: 'tbody',
    rustMcborVersion: 'span',
    rustCoseVersion: 'span',
} as const;
export function $<K extends keyof typeof tags>(id: K) {
    const element = document.getElementById(id);
    if (!element || element.localName !== tags[id]) throw new Error(`Expected <${tags[id]}> with id "${id}".`);
    return element as HTMLElementTagNameMap[(typeof tags)[K]];
}

export type Child = Node | Message | string | number | null | undefined;

export function h<K extends keyof HTMLElementTagNameMap>(tag: K, className: string | null, ...children: Child[]) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    for (const child of children) {
        if (child == null) continue;
        if (typeof child === 'object' && !(child instanceof Node)) {
            const target = children.length === 1 ? element : document.createElement('span');
            setText(target, child);
            if (target !== element) element.append(target);
        } else element.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return element;
}

export function setStatus(kind: Status, message: Message, details: string[] = []) {
    const status = $('status');
    status.className = `status ${kind}`;
    status.replaceChildren(
        h('span', 'status-icon', { ok: '✓', warn: '△', error: '✕', idle: '·' }[kind] ?? ''),
        h('span', 'status-message', message),
        ...details.map((text) =>
            h('span', 'status-chip', text === 'decoded leniently' ? msg(text, 'tolerant dekodiert') : text)
        )
    );
}
