import { bytesToHex } from '@vanaheimr/metrological-cbor';
import { utf8, validateFileSize } from './conversion.ts';
import { validationReport } from './report.ts';
import type { Mode, ValidationRequest, ValidationResponse } from './model.ts';
import { errorMessage, failure, issue } from './errors.ts';
import { buildExamples, type Examples } from './examples.ts';
import { setStatus, showResults, showFailure, download, outputs } from './results.ts';
import { msg, LocalizedError, type Message } from './i18n.ts';
import { initLanguage, setText } from './language.ts';
import { $, h } from './dom.ts';

const dropHint = msg(
    'Drop a binary CBOR file here or use Open .cbor.',
    'Binäre CBOR-Datei hier ablegen oder über „.cbor öffnen“ auswählen.'
);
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

    setText(
        $('inputLabel'),
        decode
            ? msg('CBOR input — hexadecimal or Base64', 'CBOR-Eingabe — hexadezimal oder Base64')
            : msg('JSON input', 'JSON-Eingabe')
    );

    const sample = decode ? 'D9ACDC 83 C482201832 04 22' : '{\n  "voltage": "230.0 V",\n  "energy":  "1.10 kWh"\n}';
    setText(
        $('input'),
        msg(
            (decode ? 'Paste CBOR as hexadecimal, e.g.' : 'Paste JSON, e.g.') + '\n\n' + sample,
            (decode ? 'CBOR hexadezimal einfügen, z. B.' : 'JSON einfügen, z. B.') + '\n\n' + sample
        ),
        'placeholder'
    );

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

function failRun(message: Message, code = 'ERR_VALIDATION') {
    stopRun();
    const result = failure(issue(code === 'ERR_PROCESSING_LIMIT' ? 'limit' : 'validator', code, message.en), message);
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
        return failRun(
            msg(
                'Choose a whole number from 1 to 1024 KiB and a depth from 1 to 64.',
                'Wählen Sie ganze Zahlen von 1 bis 1024 KiB und von 1 bis 64 Ebenen.'
            )
        );
    const maxKiB = size.valueAsNumber;
    const binary = state.mode === 'decode' ? state.binary : null;
    const payload = state.mode === 'decode' ? state.payload : null;
    if (!binary && text.length > maxKiB * 1024)
        return failRun(
            msg(
                `Processing limit exceeded. Input text exceeds ${maxKiB} KiB.`,
                `Verarbeitungsgrenze überschritten. Der Eingabetext überschreitet ${maxKiB} KiB.`
            ),
            'ERR_PROCESSING_LIMIT'
        );
    if (text.trim() === '') {
        setStatus('idle', msg('Waiting for input …', 'Warten auf Eingabe …'));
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
        setText($('sigMeta'), '');
        $('keyStatus').replaceChildren(
            h(
                'span',
                null,
                msg('Reduce the verification keys to 64 KiB or less.', 'Begrenzen Sie die Prüfschlüssel auf 64 KiB.')
            )
        );
        const error = 'Processing limit exceeded. Verification keys exceed 64 KiB.';
        const message = msg(error, 'Verarbeitungsgrenze überschritten. Die Prüfschlüssel sind größer als 64 KiB.');
        setStatus('error', message);
        prepareReport(failure(issue('limit', 'ERR_PROCESSING_LIMIT', error), message));
        return;
    }
    setStatus('idle', msg('Processing …', 'Prüfung läuft …'));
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
                failRun(
                    msg(
                        `Cannot display the results. ${errorMessage(error)}`,
                        `Die Ergebnisse können nicht angezeigt werden. ${errorMessage(error)}`
                    )
                );
            }
        };
        job.onerror = (event) => {
            event.preventDefault();
            if (worker === job)
                failRun(
                    msg(
                        'Cannot run the validation worker. Serve the page over HTTP or HTTPS and allow same-origin workers.',
                        'Die Prüfung kann nicht ausgeführt werden. Rufen Sie die Seite über HTTP oder HTTPS auf und erlauben Sie Worker derselben Herkunft.'
                    )
                );
        };
        timeout = setTimeout(
            () =>
                failRun(
                    msg(
                        'Processing limit exceeded. Validation took longer than 10 seconds.',
                        'Verarbeitungsgrenze überschritten. Die Prüfung dauerte länger als 10 Sekunden.'
                    ),
                    'ERR_PROCESSING_LIMIT'
                ),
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
        failRun(
            msg(
                `Cannot start the validation worker. ${errorMessage(error)}`,
                `Der Worker zur Prüfung konnte nicht gestartet werden. ${errorMessage(error)}`
            )
        );
    }
}

function scheduleRun(event: Event) {
    stopRun();
    if (event.target === $('input') && state.mode === 'decode') resetImports();
    state.inputs[state.mode] = $('input').value;
    // Keep the key field focused while the supplied keys are being edited.
    if (event.target === $('verifyKey')) {
        $('sigList').replaceChildren();
        setText($('sigMeta'), '');
        $('keyStatus').replaceChildren();
    } else {
        $('results').hidden = true;
    }
    setStatus('idle', msg('Waiting for changes …', 'Warten auf Änderungen …'));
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
    setText($('payloadStatus'), '');
    $('removePayload').hidden = true;
}

function resetImports() {
    resetPayload();
    state.binary = null;
    $('binaryFile').value = '';
    setText($('dropHint'), dropHint);
}

async function importFile(file: File | undefined, detached: boolean) {
    if (!file) return;
    stopRun();
    const id = importId;
    if (detached) {
        state.payload = null;
        $('sigList').replaceChildren();
        setText($('sigMeta'), '');
        setText($('payloadStatus'), msg('Reading payload …', 'Nutzdaten werden gelesen …'));
    } else {
        $('results').hidden = true;
        resetImports();
    }
    try {
        validateFileSize(file.size, $('maxKiB').valueAsNumber);
        if (!detached && !file.size) throw new LocalizedError(msg('Empty CBOR file.', 'Die CBOR-Datei ist leer.'));
        const bytes = new Uint8Array(await file.arrayBuffer());
        if (id !== importId) return;
        if (detached) {
            state.payload = bytes;
            setText(
                $('payloadStatus'),
                msg(`${file.name} · ${bytes.length} bytes`, `${file.name} · ${bytes.length} Byte`)
            );
            $('removePayload').hidden = false;
        } else {
            state.binary = bytes;
            state.inputs.decode = bytesToHex(bytes);
            setText(
                $('dropHint'),
                msg(
                    `${file.name} · ${bytes.length} bytes · binary CBOR`,
                    `${file.name} · ${bytes.length} Byte · binäres CBOR`
                )
            );
            state.mode = 'decode';
            applyMode();
            return;
        }
    } catch (error) {
        if (id !== importId) return;
        const reason = msg(
            errorMessage(error),
            error instanceof LocalizedError ? error.de : 'Die Datei konnte nicht gelesen werden.'
        );
        if (!detached) return failRun(reason);
        resetPayload();
        setText($('payloadStatus'), reason);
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
        if (files.length !== 1)
            return failRun(
                msg('Drop one binary CBOR file at a time.', 'Bitte nur eine binäre CBOR-Datei auf einmal ablegen.')
            );
        importFile(files[0], false);
    };
}

export function init(url: string) {
    scriptUrl = url;
    initLanguage();
    setText($('dropHint'), dropHint);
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
        setStatus(
            'idle',
            msg(
                'Validation cancelled. Press Ctrl+Enter or ⌘+Enter in the input to retry.',
                'Prüfung abgebrochen. Zum Wiederholen im Eingabefeld Strg+Enter oder ⌘+Enter drücken.'
            )
        );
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
                setText(button, msg('Copied ✓', 'Kopiert ✓'));
                setTimeout(() => {
                    setText(button, msg('Copy', 'Kopieren'));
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
