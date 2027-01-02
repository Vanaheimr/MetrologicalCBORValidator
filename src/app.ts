import { bytesToHex } from '@vanaheimr/metrological-cbor';
import { boundedKeyText, parseUtcTime, validateFileSize } from './conversion.ts';
import { validationReport } from './report.ts';
import type { Mode, TamperTarget, ValidationRequest, ValidationResponse } from './model.ts';
import { errorMessage, failure, issue } from './errors.ts';
import { buildExamples, type Examples } from './examples.ts';
import { selectedByte } from './inspector.ts';
import { flipBit, snapshot } from './tamper.ts';
import { hideDemo, markStatus, renderTamper, renderTargets, type Tamper } from './demo.ts';
import { showResults, showFailure, showVerificationFields, download, outputs } from './results.ts';
import { msg, LocalizedError, type Message } from './i18n.ts';
import { initLanguage, setText } from './language.ts';
import { $, h, setStatus } from './dom.ts';
import { HANDOVER, type Handover } from './handover.ts';
import { readAadField } from './aad-field.ts';

const dropHint = msg(
    'Drop a binary CBOR file here or use Open .cbor.',
    'Binäre CBOR-Datei hier ablegen oder über „.cbor öffnen“ auswählen.'
);

interface PageState {
    mode: Mode;
    binary: Uint8Array | null;
    payload: Uint8Array | null;
    // The size of the external data of the current run, for its report.
    externalAadBytes: number | null;
    inputs: Record<Mode, string>;
    // The change of the manipulation demo. The input then holds the changed document.
    tamper: Tamper | null;
    // The last decoded document, while its results are shown.
    shown: Uint8Array | null;
    // The checked document with everything its check needs, for the second opinion page.
    handover: Handover | null;
}

const state: PageState = {
    mode: 'decode',
    binary: null,
    payload: null,
    externalAadBytes: null,
    inputs: { decode: '', encode: '' },
    tamper: null,
    shown: null,
    handover: null,
};

let examples: Examples = { decode: [], encode: [] };

function renderExampleButtons() {
    const host = $('exampleButtons');
    host.replaceChildren();
    for (const example of examples[state.mode]) {
        const button = h('button', 'example', example.label);
        button.type = 'button';
        button.addEventListener('click', () => {
            if (state.mode === 'decode') resetImports();
            $('input').value = example.value;
            state.inputs[state.mode] = example.value;
            if (example.key !== undefined) {
                $('verifyKey').value = example.key;
                $('validationTime').value = $('externalAad').value = '';
                $('decryptEncrypted').checked = false;
            }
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
            ? msg('CBOR input — hexadecimal, Base64 or hexdump', 'CBOR-Eingabe — hexadezimal, Base64 oder Hexdump')
            : msg('JSON input', 'JSON-Eingabe')
    );

    const sample = decode ? 'D9ACDC 83 C482201832 04 22' : '{\n  "voltage": "230.0 V",\n  "energy":  "1.10 kWh"\n}';
    setText(
        $('input'),
        msg(
            (decode ? 'Paste CBOR as hexadecimal, e.g.' : 'Paste JSON, e.g.') + '\n\n' + sample,
            (decode ? 'CBOR hexadezimal einfügen, z.B.' : 'JSON einfügen, z.B.') + '\n\n' + sample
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
    state.shown = state.handover = null;
    $('secondOpinion').hidden = true;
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
    updateDemo(result);
}

// Keep these fields visible and focused while they are being edited.
const isVerificationField = (target: EventTarget | null) =>
    (['verifyKey', 'externalAad', 'validationTime', 'secondInput', 'decryptEncrypted'] as const).some(
        (id) => target === $(id)
    );

function run() {
    // Other keys, limits or times judge the original differently too.
    if (state.tamper) state.tamper.before = null;
    start();
}

function start() {
    stopRun();
    if (!isVerificationField(document.activeElement)) $('results').hidden = true;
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
        hideDemo();
        return;
    }

    // An incomplete date reads as an empty field. Do not fall back to the current time then.
    const time = $('validationTime');
    const incomplete = time.validity.badInput;
    const validationTime = time.value || incomplete ? parseUtcTime(time.value) : null;
    $('currentTime').hidden = validationTime === null;
    if (state.mode === 'decode' && Number.isNaN(validationTime)) {
        showVerificationFields();
        setStatus(
            'error',
            msg(
                'Enter a complete validation time from 1970 on, or leave the field empty.',
                'Geben Sie einen vollständigen Prüfzeitpunkt ab 1970 an oder lassen Sie das Feld leer.'
            )
        );
        return;
    }

    const aad = readAadField();
    if (state.mode === 'decode' && 'error' in aad) {
        showVerificationFields();
        return setStatus('error', aad.error);
    }
    const externalAad = state.mode === 'decode' && 'bytes' in aad ? aad.bytes : null;
    state.externalAadBytes = externalAad?.length ?? null;

    const keyText = state.mode === 'decode' ? boundedKeyText($('verifyKey').value) : '';
    setStatus('idle', msg('Processing …', 'Prüfung läuft …'));
    $('cancelRun').hidden = false;
    try {
        const tamper = state.mode === 'decode' ? state.tamper : null;
        if (tamper) renderTamper(tamper, null, true);
        const job = new Worker(scriptUrl);
        worker = job;
        job.onmessage = ({ data }: MessageEvent<ValidationResponse>) => {
            if (worker !== job) return;
            if (tamper && !tamper.before) {
                // That was the original. Now check the changed document in the same way.
                tamper.before = snapshot(data);
                job.postMessage(request);
                return;
            }
            stopRun();
            try {
                const options = { editable: state.mode === 'decode', changed: tamper?.offset ?? null };
                if ('error' in data) showFailure(data, options);
                else showResults(data, options);
                prepareReport(data);
                offerSecondOpinion(data);
                updateDemo(data);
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
        const request = {
            mode: state.mode,
            text: binary ? '' : text,
            binary,
            payload,
            externalAad,
            second: state.mode === 'decode' ? $('secondInput').value : null,
            validationTime,
            decrypt: state.mode === 'decode' && $('decryptEncrypted').checked,
            keyText,
            maxKiB,
            maxDepth: depth.valueAsNumber,
            detect: $('detectReadings').checked,
        } satisfies ValidationRequest;
        job.postMessage(tamper && !tamper.before ? { ...request, text: '', binary: tamper.original } : request);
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
    if (event.target === $('secondInput')) setText($('secondStatus'), '');
    if (isVerificationField(event.target)) {
        $('sigList').replaceChildren();
        setText($('sigMeta'), '');
        $('keyStatus').replaceChildren();
        $('sessionResult').replaceChildren();
    } else {
        $('results').hidden = true;
    }
    setStatus('idle', msg('Waiting for changes …', 'Warten auf Änderungen …'));
    $('cancelRun').hidden = false;
    debounce = setTimeout(run, 160);
}

// The demo stays outside the results, so that the original can be restored
// even if the changed document has none.
function updateDemo(result: ValidationResponse) {
    const tamper = state.mode === 'decode' ? state.tamper : null;
    if (state.mode !== 'decode' || (!tamper && 'error' in result)) return hideDemo();
    $('tamper').hidden = false;
    if (tamper) {
        markStatus();
        // Neither file belongs to a document anybody issued.
        $('downloadCbor').hidden = $('exportReport').hidden = true;
        renderTamper(tamper, snapshot(result));
    } else if (!('error' in result)) {
        state.shown = result.bytes;
        renderTargets(result.targets, change);
        renderTamper(null);
    }
}

function change({ name, offset }: Pick<TamperTarget, 'name' | 'offset'>) {
    const previous = state.tamper;
    const original = previous?.original ?? state.shown;
    if (!original) return;
    const changed = flipBit(original, offset);
    state.tamper = {
        name,
        offset,
        original,
        changed,
        text: previous?.text ?? state.inputs.decode,
        binary: previous ? previous.binary : state.binary,
        before: previous?.before ?? null,
    };
    if (state.tamper.binary) state.binary = changed;
    $('input').value = bytesToHex(changed);
    start();
}

function restoreOriginal() {
    if (!state.tamper) return;
    $('input').value = state.tamper.text;
    state.binary = state.tamper.binary;
    state.tamper = null;
    // The button disappears. Keep the focus next to it.
    $('tamper').querySelector('summary')?.focus();
    renderTamper(null);
    run();
}

function prepareReport(result: ValidationResponse) {
    const report = validationReport(
        {
            mode: state.mode,
            version: __APP_VERSION__,
            codec: __MCBOR_VERSION__,
            cose: __COSE_VERSION__,
            detachedBytes: state.payload?.length ?? null,
            externalAadBytes: state.externalAadBytes,
        },
        result
    );
    $('exportReport').hidden = false;
    $('exportReport').onclick = () => download('validation.json', JSON.stringify(report, null, 2), 'application/json');
}

function offerSecondOpinion({ bytes }: ValidationResponse) {
    if (!bytes) return;
    const decode = state.mode === 'decode';
    state.handover = {
        document: bytes,
        payload: decode ? state.payload : null,
        keyText: decode ? $('verifyKey').value : '',
        externalAad: decode ? $('externalAad').value : '',
        validationTime: decode ? $('validationTime').value : '',
        decrypt: decode && $('decryptEncrypted').checked,
    };
    $('secondOpinion').hidden = false;
}

// The second opinion page asks for the document as soon as it is open. That keeps
// the document in memory, while an address would end up in the browser history.
function initHandover() {
    window.addEventListener('message', ({ source, origin, data }) => {
        if (origin !== location.origin || data?.type !== HANDOVER || !state.handover) return;
        (source as Window | null)?.postMessage({ type: HANDOVER, handover: state.handover }, origin);
    });
}

let importId = 0;
function resetPayload() {
    state.payload = null;
    $('payloadFile').value = '';
    setText($('payloadStatus'), '');
    $('removePayload').hidden = true;
}

function resetSecond() {
    $('secondInput').value = '';
    $('secondFile').value = '';
    setText($('secondStatus'), '');
}

function resetImports() {
    resetPayload();
    resetSecond();
    state.tamper = null;
    hideDemo();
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

/** Loads the other document of a charging session into its text field. */
async function importSecond(file: File | undefined) {
    if (!file) return;
    stopRun();
    const id = importId;
    resetSecond();
    try {
        validateFileSize(file.size, $('maxKiB').valueAsNumber);
        if (!file.size) throw new LocalizedError(msg('Empty CBOR file.', 'Die CBOR-Datei ist leer.'));
        const bytes = new Uint8Array(await file.arrayBuffer());
        if (id !== importId) return;
        $('secondInput').value = bytesToHex(bytes);
        setText($('secondStatus'), msg(`${file.name} · ${bytes.length} bytes`, `${file.name} · ${bytes.length} Byte`));
    } catch (error) {
        if (id !== importId) return;
        setText(
            $('secondStatus'),
            msg(
                errorMessage(error),
                error instanceof LocalizedError ? error.de : 'Die Datei konnte nicht gelesen werden.'
            )
        );
    }
    run();
}

function initImports() {
    $('openSecond').onclick = () => $('secondFile').click();
    $('secondFile').onchange = () => importSecond($('secondFile').files?.[0]);
    $('clearSecond').onclick = () => {
        resetSecond();
        // The button disappears. Keep the focus next to it.
        $('secondInput').focus();
        run();
    };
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
    // Accept one bounded public test message on initial navigation only.
    // Never import keys, trust decisions or validation settings from a URL.
    const fragment = location.hash;
    if (fragment.startsWith('#cbor=')) {
        const hex = fragment.slice(6);
        history.replaceState(null, '', location.pathname + location.search);
        if (hex.length <= 65536 && hex.length % 2 === 0 && /^[\da-f]+$/i.test(hex)) state.inputs.decode = hex;
    }
    initLanguage();
    setText($('dropHint'), dropHint);
    examples = buildExamples();
    initImports();
    initHandover();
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

    for (const id of [
        'input',
        'verifyKey',
        'externalAad',
        'validationTime',
        'secondInput',
        'maxKiB',
        'maxDepth',
    ] as const)
        $(id).addEventListener('input', scheduleRun);
    $('cancelRun').addEventListener('click', () => {
        stopRun();
        $('results').hidden = true;
        if (state.tamper) renderTamper(state.tamper);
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

    $('restoreOriginal').addEventListener('click', restoreOriginal);
    $('tamperByte').addEventListener('click', () => {
        const offset = selectedByte();
        if (offset === null) return;
        change({ name: msg('Selected byte', 'Ausgewähltes Byte'), offset });
        // The comparison appears next to this button, and the results are drawn anew.
        $('restoreOriginal').focus();
    });

    $('clearInput').addEventListener('click', () => {
        if (state.mode === 'decode') resetImports();
        $('input').value = '';
        $('input').focus();
        run();
    });

    // Browsers report no input while a date is incomplete. Check when the user leaves
    // the field, so that a verdict for the current time does not stand beside it.
    $('validationTime').addEventListener('blur', () => {
        if ($('validationTime').validity.badInput) run();
    });
    $('currentTime').addEventListener('click', () => {
        $('validationTime').value = '';
        // The button disappears. Keep the focus next to it.
        $('validationTime').focus();
        run();
    });

    $('detectReadings').addEventListener('change', run);
    $('decryptEncrypted').addEventListener('change', run);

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

    $('appVersion').textContent = `v${__APP_VERSION__}`;
    $('mcborVersion').textContent = `v${__MCBOR_VERSION__}`;
    $('coseVersion').textContent = `v${__COSE_VERSION__}`;

    applyMode();
}
