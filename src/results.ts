import type {
    Diagnostic,
    Reading,
    Signature,
    Status,
    ValidationResult,
    ValidationError,
    VerificationInfo,
} from './model.ts';
import { bytesToHex } from '@vanaheimr/metrological-cbor';
import { isFailed, isVerified, signatureSummary } from './report.ts';
import { renderTree } from './tree.ts';
import { inspectBytes } from './inspector.ts';
import { $, h } from './dom.ts';

export function setStatus(kind: Status, message: string, details: string[] = []) {
    const status = $('status');
    status.className = `status ${kind}`;
    status.replaceChildren(
        h('span', 'status-icon', { ok: '✓', warn: '△', error: '✕', idle: '·' }[kind] ?? ''),
        h('span', 'status-message', message),
        ...details.map((text) => h('span', 'status-chip', text))
    );
}

type Jump = (index: number) => void;

function jumpButton(diagnostic: Diagnostic | undefined, jump: Jump) {
    if (!diagnostic || diagnostic.byteOffset === null) return null;
    const index = diagnostic.byteOffset;
    const text =
        diagnostic.location === 'end'
            ? `Go to end (byte ${index})`
            : diagnostic.location === 'item'
              ? `Show item at byte ${index}`
              : `Go to byte ${index}`;
    const button = h('button', 'byte-jump', text);
    button.type = 'button';
    button.setAttribute('aria-controls', 'hexOut');
    button.title = diagnostic.code;
    button.onclick = () => jump(index);
    return button;
}

function renderReadings(readings: Reading[], jump: Jump) {
    const panel = $('readingsPanel');
    const list = $('readingChips');
    list.replaceChildren();
    if (readings.length === 0) {
        panel.hidden = true;
        return;
    }
    panel.hidden = false;
    $('readingsMeta').textContent = `${readings.length} × tag 44252`;
    for (const reading of readings) {
        list.append(
            h(
                'span',
                reading.ok ? 'reading-chip' : 'reading-chip reading-bad',
                h('code', null, reading.text),
                reading.note ? h('span', 'reading-note', reading.note) : null,
                h('span', 'reading-path', reading.path),
                reading.ok ? null : jumpButton(reading.diagnostic, jump)
            )
        );
    }
}

function renderSignatures(signatures: Signature[], verification: VerificationInfo, jump: Jump) {
    const panel = $('sigPanel');
    panel.hidden = signatures.length === 0;
    if (signatures.length === 0) {
        $('sigList').replaceChildren();
        return;
    }

    const keyStatus = $('keyStatus');
    if (verification.error)
        keyStatus.replaceChildren(
            h('span', 'key-error', `Neither a COSE_Key nor an X.509 certificate: ${verification.error}`)
        );
    else if (verification.descriptions.length > 0)
        keyStatus.replaceChildren(h('span', 'key-ok', `Using the ${verification.descriptions.join(', and the ')}.`));
    else keyStatus.replaceChildren();

    $('sigMeta').textContent = [
        `${signatures.length} signature${signatures.length === 1 ? '' : 's'}`,
        signatureSummary(signatures, true),
    ]
        .filter(Boolean)
        .join(' · ');

    $('sigList').replaceChildren(
        ...signatures.map((entry) =>
            h(
                'div',
                `sig ${isFailed(entry) ? 'sig-failed' : isVerified(entry) ? 'sig-verified' : entry.trust === 'unchecked' ? 'sig-untrusted' : 'sig-pending'}`,
                h(
                    'div',
                    'sig-head',
                    h('span', 'sig-title', entry.title),
                    h('span', 'sig-path', entry.path),
                    jumpButton(entry.diagnostic, jump)
                ),
                ...entry.lines.map((line) =>
                    h(
                        'div',
                        `sig-line sig-${line.kind}`,
                        h('span', 'sig-icon', { ok: '✓', error: '✕', idle: '·', warn: '△' }[line.kind]),
                        h('span', null, line.text)
                    )
                )
            )
        )
    );
}

export const outputs: Record<string, string> = { hex: '', json: '', diag: '' };

export function showFailure(result: ValidationError) {
    setStatus('error', result.error, result.details);
    const { bytes, diagnostics } = result;
    $('results').hidden = !bytes?.length;
    if (!bytes?.length) return;
    $('results').classList.remove('keys-only');
    $('treePanel').hidden = $('diagPanel').hidden = $('jsonPanel').hidden = $('comparison').hidden = true;
    $('tree').replaceChildren();
    $('diagOut').replaceChildren();
    $('jsonOut').replaceChildren();
    $('saveCanonical').onclick = null;
    outputs.hex = bytesToHex(bytes);
    outputs.diag = outputs.json = '';
    const jump = inspectBytes(bytes, null, diagnostics);
    renderReadings([], jump);
    renderSignatures([], { descriptions: [], error: null }, jump);
    const button = jumpButton(diagnostics[0], jump);
    if (button) $('status').append(button);
}

export function showResults(result: ValidationResult) {
    const { value, strict, embedded, readings, signatures, verification, verdict, diag, json, hex } = result;
    renderTree(value, strict, embedded, result.locations);
    $('treePanel').hidden = $('diagPanel').hidden = false;
    const jump = inspectBytes(result.bytes, result.comparison, result.diagnostics);
    $('comparison').hidden = !json;
    $('saveCanonical').onclick = () =>
        download('deterministic.cbor', result.comparison.deterministic, 'application/cbor');
    $('downloadCbor').hidden = false;
    $('downloadCbor').onclick = () => download('document.cbor', result.bytes, 'application/cbor');
    $('detached').hidden = !signatures.some((entry) => entry.detached);

    renderReadings(readings, jump);
    renderSignatures(signatures, verification, jump);

    outputs.diag = diag;
    outputs.hex = hex;
    outputs.json = json?.plain ?? '';
    $('diagOut').textContent = diag;
    $('jsonPanel').hidden = !json;
    if (json) {
        $('jsonMeta').textContent = json.error ? '' : json.note ? 'extended rendering' : 'metrological-text.md §3.1';
        $('jsonNote').hidden = !json.note;
        $('jsonNote').textContent = json.note ?? '';
        if ('error' in json) $('jsonOut').replaceChildren(h('span', 'json-error', json.error));
        else if (json.html === null) $('jsonOut').textContent = json.plain;
        else $('jsonOut').innerHTML = json.html;
    }
    $('results').classList.remove('keys-only');
    $('results').hidden = false;
    setStatus(verdict.kind, verdict.message, verdict.details);
    const primary =
        result.diagnostics.find((d) => d.severity === 'error' && d.byteOffset !== null) ??
        result.diagnostics.find((d) => d.source === 'encoding') ??
        result.diagnostics[0];
    const button = jumpButton(primary, jump);
    if (button) $('status').append(button);
    // Keep an encoding warning reachable even when a semantic error takes priority.
    const encoding = result.diagnostics.find((d) => d.source === 'encoding');
    if (encoding && encoding !== primary) {
        const warning = jumpButton(encoding, jump);
        if (warning) {
            warning.textContent = `Encoding warning at byte ${encoding.byteOffset}`;
            $('status').append(warning);
        }
    }
}

export function download(name: string, data: Uint8Array | string, type: string) {
    const url = URL.createObjectURL(new Blob([typeof data === 'string' ? data : new Uint8Array(data)], { type }));
    const anchor = document.createElement('a');
    anchor.download = name;
    anchor.href = url;
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30_000);
}
