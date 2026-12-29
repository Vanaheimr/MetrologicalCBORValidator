import { bytesToHex } from '@vanaheimr/metrological-cbor';
import { readAadField } from './aad-field.ts';
import { boundedKeyText, parseUtcTime } from './conversion.ts';
import { $, h, setStatus } from './dom.ts';
import { errorMessage } from './errors.ts';
import { HANDOVER, type Handover } from './handover.ts';
import { msg, type Message } from './i18n.ts';
import { initLanguage, setText } from './language.ts';
import type { Opinion, OpinionRequest } from './opinion.ts';

// The largest values of the validator. It has already applied the chosen ones.
const LIMITS = { maxDepth: 64, maxKiB: 1024 };

// What the validator handed over, until the document is edited.
let handover: Handover | null = null;
let scriptUrl: string;
let worker: Worker | null = null;
let debounce: number | undefined;
let timeout: number | undefined;

function stopRun() {
    clearTimeout(debounce);
    clearTimeout(timeout);
    worker?.terminate();
    worker = null;
    $('cancelRun').hidden = true;
    $('opinion').hidden = true;
}

function failRun(message: Message) {
    stopRun();
    setStatus('error', message);
}

function run() {
    stopRun();
    const text = $('input').value;
    if (!handover && !text.trim()) return setStatus('idle', msg('Waiting for input …', 'Warten auf Eingabe …'));
    if (!handover && text.length > LIMITS.maxKiB * 1024)
        return failRun(
            msg(
                `Processing limit exceeded. Input text exceeds ${LIMITS.maxKiB} KiB.`,
                `Verarbeitungsgrenze überschritten. Der Eingabetext überschreitet ${LIMITS.maxKiB} KiB.`
            )
        );
    // An incomplete date reads as an empty field. Do not fall back to the current time then.
    const time = $('validationTime');
    const validationTime = time.value || time.validity.badInput ? parseUtcTime(time.value) : null;
    if (Number.isNaN(validationTime))
        return failRun(
            msg(
                'Enter a complete validation time from 1970 on, or leave the field empty.',
                'Geben Sie einen vollständigen Prüfzeitpunkt ab 1970 an oder lassen Sie das Feld leer.'
            )
        );

    const aad = readAadField();
    if ('error' in aad) return failRun(aad.error);

    setStatus('idle', msg('Asking both programs …', 'Beide Programme werden befragt …'));
    $('cancelRun').hidden = false;
    try {
        const job = new Worker(scriptUrl);
        worker = job;
        job.onmessage = ({ data }: MessageEvent<Opinion>) => {
            if (worker !== job) return;
            stopRun();
            show(data);
        };
        job.onerror = (event) => {
            event.preventDefault();
            if (worker === job)
                failRun(
                    msg(
                        'Cannot run both programs. Serve the page over HTTP or HTTPS and allow same-origin workers and WebAssembly.',
                        'Die beiden Programme können nicht ausgeführt werden. Rufen Sie die Seite über HTTP oder HTTPS auf und erlauben Sie Worker derselben Herkunft sowie WebAssembly.'
                    )
                );
        };
        timeout = setTimeout(
            () =>
                failRun(
                    msg(
                        'Processing limit exceeded. The check took longer than 10 seconds.',
                        'Verarbeitungsgrenze überschritten. Die Prüfung dauerte länger als 10 Sekunden.'
                    )
                ),
            10_000
        );
        job.postMessage({
            ...LIMITS,
            text: handover ? '' : text,
            binary: handover?.document ?? null,
            payload: handover?.payload ?? null,
            externalAad: aad.bytes,
            keyText: boundedKeyText($('verifyKey').value),
            validationTime,
            decrypt: $('decryptEncrypted').checked,
        } satisfies OpinionRequest);
    } catch (error) {
        failRun(
            msg(
                `Cannot start the worker. ${errorMessage(error)}`,
                `Der Worker konnte nicht gestartet werden. ${errorMessage(error)}`
            )
        );
    }
}

function show({ kind, message, validator, keys, rows }: Opinion) {
    setStatus(kind, message);
    setText($('validatorVerdict'), validator);
    $('opinionKeys').replaceChildren(...keys.map((key) => h('li', null, key)));
    $('opinionKeys').hidden = keys.length === 0;
    $('opinionRows').replaceChildren(
        ...rows.map(({ title, typescript, rust, agree }) => {
            const name = h('th', null, title);
            name.scope = 'row';
            return h(
                'tr',
                agree ? null : 'differs',
                name,
                h('td', 'agreement', agree ? msg('✓ agree', '✓ einig') : msg('✕ disagree', '✕ uneinig')),
                h('td', null, typescript),
                h('td', null, rust)
            );
        })
    );
    $('opinion').hidden = false;
}

function scheduleRun(event: Event) {
    stopRun();
    if (event.target === $('input')) forgetHandover();
    setStatus('idle', msg('Waiting for changes …', 'Warten auf Änderungen …'));
    debounce = setTimeout(run, 160);
}

// The external payload belongs to the document it came with.
function forgetHandover() {
    handover = null;
    $('handoverNote').hidden = true;
}

function take(received: Handover) {
    handover = received;
    $('input').value = bytesToHex(received.document);
    $('verifyKey').value = received.keyText;
    $('externalAad').value = received.externalAad;
    $('validationTime').value = received.validationTime;
    $('decryptEncrypted').checked = Boolean(received.decrypt);
    const size = received.document.length;
    const payload = received.payload;
    setText(
        $('handoverNote'),
        msg(
            `Taken from the validator · ${size} bytes` +
                (payload ? ` · with the external payload (${payload.length} bytes)` : ''),
            `Aus dem Validator übernommen · ${size} Byte` +
                (payload ? ` · mit den externen Nutzdaten (${payload.length} Byte)` : '')
        )
    );
    $('handoverNote').hidden = false;
    run();
}

/** Asks the validator that opened this page for its document. It stays in memory. */
function requestHandover() {
    const validator = window.opener as Window | null;
    if (!validator) return;
    window.addEventListener('message', ({ source, origin, data }) => {
        if (source === validator && origin === location.origin && data?.type === HANDOVER) take(data.handover);
    });
    // Only a page of the same origin receives this.
    validator.postMessage({ type: HANDOVER }, location.origin);
}

export function initOpinionPage(url: string) {
    scriptUrl = url;
    initLanguage();
    setStatus('idle', msg('Waiting for input …', 'Warten auf Eingabe …'));
    for (const id of ['input', 'verifyKey', 'externalAad', 'validationTime'] as const)
        $(id).addEventListener('input', scheduleRun);
    $('decryptEncrypted').addEventListener('change', run);
    // Browsers report no input while a date is incomplete.
    $('validationTime').addEventListener('blur', () => {
        if ($('validationTime').validity.badInput) run();
    });
    $('input').addEventListener('keydown', (event) => {
        if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
            event.preventDefault();
            run();
        }
    });
    document.addEventListener('keydown', (event) => {
        if (event.key === 'Escape' && !$('cancelRun').hidden) $('cancelRun').click();
    });
    $('cancelRun').addEventListener('click', () => {
        stopRun();
        setStatus('idle', msg('Check cancelled.', 'Prüfung abgebrochen.'));
    });
    $('clearInput').addEventListener('click', () => {
        forgetHandover();
        $('input').value = '';
        $('input').focus();
        run();
    });
    $('appVersion').textContent = `v${__APP_VERSION__}`;
    $('mcborVersion').textContent = `v${__MCBOR_VERSION__}`;
    $('coseVersion').textContent = `v${__COSE_VERSION__}`;
    $('rustMcborVersion').textContent = __RUST_MCBOR_VERSION__;
    $('rustCoseVersion').textContent = __RUST_COSE_VERSION__;
    requestHandover();
}
