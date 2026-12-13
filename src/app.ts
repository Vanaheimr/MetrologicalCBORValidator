import { bytesToHex } from '@vanaheimr/metrological-cbor';
import { utf8, validateFileSize } from './conversion.ts';
import { validationReport } from './report.ts';
import type { Mode, ValidationRequest, ValidationResponse } from './model.ts';
import { errorMessage, failure, issue } from './errors.ts';
import { buildExamples, type Examples } from './examples.ts';
import { setStatus, showResults, showFailure, download, outputs } from './results.ts';
import { $, h } from './dom.ts';

const MAX_KEY_BYTES = 64 * 1024;

interface PageState {
    mode: Mode;
    binary: Uint8Array | null;
    payload: Uint8Array | null;
    inputs: Record<Mode, string>;
}

const state: PageState = {
    mode: 'decode',
    binary: null,
    payload: null,
    inputs: { decode: '', encode: '' },
};

let examples: Examples = { decode: [], encode: [] };

function renderExampleButtons() {
    const host = $('exampleButtons');
    host.replaceChildren();
    for (const example of examples[state.mode]) {
        const button = h('button', 'example', example.label);
        button.type = 'button';
        button.addEventListener('click', () => {
            resetImports();
            $('input').value = example.value;
            state.inputs[state.mode] = example.value;
            if (example.key !== undefined) $('verifyKey').value = example.key;
            run();
        });
        host.append(button);
    }
}

function applyMode() {
    const decode = state.mode === 'decode';

    $('modeDecode').tabIndex = decode ? 0 : -1;
    $('modeEncode').tabIndex = decode ? -1 : 0;
    $('editor').setAttribute('aria-labelledby', decode ? 'modeDecode' : 'modeEncode');
    $('openFile').hidden = $('dropHint').hidden = !decode;
    $('modeDecode').classList.toggle('active', decode);
    $('modeEncode').classList.toggle('active', !decode);
    $('modeDecode').setAttribute('aria-selected', String(decode));
    $('modeEncode').setAttribute('aria-selected', String(!decode));

    $('inputLabel').textContent = decode ? 'CBOR input — hexadecimal or Base64' : 'JSON input';

    $('input').placeholder = decode
        ? 'Paste CBOR as hexadecimal, e.g.\n\nD9ACDC 83 C482201832 04 22'
        : 'Paste JSON, e.g.\n\n{\n  "voltage": "230.0 V",\n  "energy":  "1.10 kWh"\n}';

    $('readingsOption').hidden = decode;
    $('encodeNote').hidden = decode;

    $('input').value = state.inputs[state.mode];
    renderExampleButtons();
    run();
}

// The same bundle is the page script and the worker entry point. Terminating
// a worker interrupts synchronous decoding and verification immediately.
let worker: Worker | null = null;
let debounce: number | undefined;
let timeout: number | undefined;
let scriptUrl: string;

function stopRun() {
    importId++;
    $('downloadCbor').hidden = $('exportReport').hidden = true;
    $('downloadCbor').onclick = $('exportReport').onclick = null;
    clearTimeout(debounce);
    clearTimeout(timeout);
    worker?.terminate();
    worker = null;
    $('cancelRun').hidden = true;
}

function failRun(message: string, code = 'ERR_VALIDATION') {
    stopRun();
    const result = failure(issue(code === 'ERR_PROCESSING_LIMIT' ? 'limit' : 'validator', code, message));
    showFailure(result);
    prepareReport(result);
}

function run() {
    stopRun();
    if (document.activeElement !== $('verifyKey')) $('results').hidden = true;
    const text = $('input').value;
    state.inputs[state.mode] = text;
    const size = $('maxKiB');
    const depth = $('maxDepth');
    if (!size.validity.valid || !depth.validity.valid)
        return failRun('Choose a whole number from 1 to 1024 KiB and a depth from 1 to 64.');
    const maxKiB = size.valueAsNumber;
    const binary = state.mode === 'decode' ? state.binary : null;
    const payload = state.mode === 'decode' ? state.payload : null;
    if (!binary && text.length > maxKiB * 1024)
        return failRun(`Processing limit exceeded. Input text exceeds ${maxKiB} KiB.`, 'ERR_PROCESSING_LIMIT');
    if (text.trim() === '') {
        setStatus('idle', 'Waiting for input …');
        $('results').hidden = true;
        return;
    }

    const keyText = state.mode === 'decode' ? $('verifyKey').value : '';
    if (keyText.length > MAX_KEY_BYTES || utf8(keyText).length > MAX_KEY_BYTES) {
        // Keep the field accessible so the user can correct the input.
        $('results').hidden = false;
        $('sigPanel').hidden = false;
        $('results').classList.add('keys-only');
        $('sigList').replaceChildren();
        $('sigMeta').textContent = '';
        $('keyStatus').textContent = 'Reduce the verification keys to 64 KiB or less.';
        const error = 'Processing limit exceeded. Verification keys exceed 64 KiB.';
        setStatus('error', error);
        prepareReport(failure(issue('limit', 'ERR_PROCESSING_LIMIT', error)));
        return;
    }
    setStatus('idle', 'Processing …');
    $('cancelRun').hidden = false;
    try {
        const job = new Worker(scriptUrl);
        worker = job;
        job.onmessage = ({ data }: MessageEvent<ValidationResponse>) => {
            if (worker !== job) return;
            stopRun();
            try {
                if ('error' in data) showFailure(data);
                else showResults(data);
                prepareReport(data);
            } catch (error) {
                failRun(`Cannot display the results. ${errorMessage(error)}`);
            }
        };
        job.onerror = (event) => {
            event.preventDefault();
            if (worker === job)
                failRun(
                    'Cannot run the validation worker. Serve the page over HTTP or HTTPS and allow same-origin workers.'
                );
        };
        timeout = setTimeout(
            () => failRun('Processing limit exceeded. Validation took longer than 10 seconds.', 'ERR_PROCESSING_LIMIT'),
            10_000
        );
        job.postMessage({
            mode: state.mode,
            text: binary ? '' : text,
            binary,
            payload,
            keyText,
            maxKiB,
            maxDepth: depth.valueAsNumber,
            detect: $('detectReadings').checked,
        } satisfies ValidationRequest);
    } catch (error) {
        failRun(`Cannot start the validation worker. ${errorMessage(error)}`);
    }
}

function scheduleRun(event: Event) {
    stopRun();
    if (event.target === $('input') && state.mode === 'decode') resetImports();
    state.inputs[state.mode] = $('input').value;
    // Keep the key field focused while the supplied keys are being edited.
    if (event.target === $('verifyKey')) {
        $('sigList').replaceChildren();
        $('sigMeta').textContent = '';
        $('keyStatus').replaceChildren();
    } else {
        $('results').hidden = true;
    }
    setStatus('idle', 'Waiting for changes …');
    $('cancelRun').hidden = false;
    debounce = setTimeout(run, 160);
}

function prepareReport(result: ValidationResponse) {
    const report = validationReport(
        {
            mode: state.mode,
            version: __APP_VERSION__,
            codec: __MCBOR_VERSION__,
            cose: __COSE_VERSION__,
            detachedBytes: state.payload?.length ?? null,
        },
        result
    );
    $('exportReport').hidden = false;
    $('exportReport').onclick = () => download('validation.json', JSON.stringify(report, null, 2), 'application/json');
}

let importId = 0;
function resetPayload() {
    state.payload = null;
    $('payloadFile').value = '';
    $('payloadStatus').textContent = '';
    $('removePayload').hidden = true;
}

function resetImports() {
    resetPayload();
    state.binary = null;
    $('binaryFile').value = '';
    $('dropHint').textContent = 'Drop a binary CBOR file here or use Open .cbor.';
}

async function importFile(file: File | undefined, detached: boolean) {
    if (!file) return;
    stopRun();
    const id = importId;
    if (detached) {
        state.payload = null;
        $('sigList').replaceChildren();
        $('sigMeta').textContent = '';
        $('payloadStatus').textContent = 'Reading payload …';
    } else {
        $('results').hidden = true;
        resetImports();
    }
    try {
        validateFileSize(file.size, $('maxKiB').valueAsNumber);
        if (!detached && !file.size) throw new Error('Empty CBOR file.');
        const bytes = new Uint8Array(await file.arrayBuffer());
        if (id !== importId) return;
        if (detached) {
            state.payload = bytes;
            $('payloadStatus').textContent = `${file.name} · ${bytes.length} bytes`;
            $('removePayload').hidden = false;
        } else {
            state.binary = bytes;
            state.inputs.decode = bytesToHex(bytes);
            $('dropHint').textContent = `${file.name} · ${bytes.length} bytes · binary CBOR`;
            state.mode = 'decode';
            applyMode();
            return;
        }
    } catch (error) {
        if (id !== importId) return;
        if (!detached) return failRun(errorMessage(error));
        resetPayload();
        $('payloadStatus').textContent = errorMessage(error);
    }
    run();
}

function initImports() {
    $('openFile').onclick = () => $('binaryFile').click();
    $('binaryFile').onchange = () => importFile($('binaryFile').files?.[0], false);
    $('payloadFile').onchange = () => importFile($('payloadFile').files?.[0], true);
    $('removePayload').onclick = () => {
        resetPayload();
        run();
    };
    const editor = $('editor');
    editor.ondragover = (event) => {
        if (!event.dataTransfer?.types.includes('Files')) return;
        event.preventDefault();
        editor.classList.add('dropping');
    };
    editor.ondragleave = (event) => {
        if (!(event.relatedTarget instanceof Node) || !editor.contains(event.relatedTarget))
            editor.classList.remove('dropping');
    };
    editor.ondrop = (event) => {
        editor.classList.remove('dropping');
        const files = event.dataTransfer?.files;
        if (!files?.length) return;
        event.preventDefault();
        if (files.length !== 1) return failRun('Drop one binary CBOR file at a time.');
        importFile(files[0], false);
    };
}

export function init(url: string) {
    scriptUrl = url;
    examples = buildExamples();
    initImports();
    document.querySelector<HTMLElement>('.mode-switch')?.addEventListener('keydown', (event) => {
        if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
        event.preventDefault();
        const decode = event.key === 'Home' || (event.key !== 'End' && state.mode === 'encode');
        const tab = $(decode ? 'modeDecode' : 'modeEncode');
        tab.click();
        tab.focus();
    });
    document.addEventListener('keydown', (event) => {
        if (event.key === 'Escape' && !$('cancelRun').hidden) $('cancelRun').click();
    });

    $('modeDecode').addEventListener('click', () => {
        if (state.mode !== 'decode') {
            state.mode = 'decode';
            applyMode();
        }
    });
    $('modeEncode').addEventListener('click', () => {
        if (state.mode !== 'encode') {
            state.mode = 'encode';
            applyMode();
        }
    });

    for (const id of ['input', 'verifyKey', 'maxKiB', 'maxDepth'] as const)
        $(id).addEventListener('input', scheduleRun);
    $('cancelRun').addEventListener('click', () => {
        stopRun();
        $('results').hidden = true;
        setStatus('idle', 'Validation cancelled. Press Ctrl+Enter or ⌘+Enter in the input to retry.');
    });
    $('input').addEventListener('keydown', (event) => {
        if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
            event.preventDefault();
            run();
        }
    });

    $('clearInput').addEventListener('click', () => {
        if (state.mode === 'decode') resetImports();
        $('input').value = '';
        $('input').focus();
        run();
    });

    $('detectReadings').addEventListener('change', run);

    for (const button of document.querySelectorAll<HTMLButtonElement>('button.copy')) {
        button.addEventListener('click', async () => {
            try {
                await navigator.clipboard.writeText(outputs[button.dataset.copy ?? ''] ?? '');
                const original = button.textContent;
                button.textContent = 'Copied ✓';
                setTimeout(() => {
                    button.textContent = original;
                }, 1200);
            } catch {
                /* clipboard unavailable (e.g. http without permission) — ignore */
            }
        });
    }

    $('mcborVersion').textContent = `v${__MCBOR_VERSION__}`;
    $('coseVersion').textContent = `v${__COSE_VERSION__}`;

    applyMode();
}
