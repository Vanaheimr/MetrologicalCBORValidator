import type {
    CertificateInfo,
    Check,
    Diagnostic,
    Notice,
    Reading,
    Session,
    Signature,
    ValidationResult,
    ValidationError,
    VerificationInfo,
} from './model.ts';
import { bytesToHex } from '@vanaheimr/metrological-cbor';
import { isFailed, isVerified, signatureSummary } from './report.ts';
import { renderTree } from './tree.ts';
import { inspectBytes, type InspectOptions } from './inspector.ts';
import { msg, signatureCount, type Message } from './i18n.ts';
import { explanation } from './diagnostics-de.ts';
import { setText } from './language.ts';
import { $, h, setStatus } from './dom.ts';

type Jump = (index: number) => void;

function jumpButton(diagnostic: Diagnostic | undefined, jump: Jump) {
    if (!diagnostic || diagnostic.byteOffset === null) return null;
    const index = diagnostic.byteOffset;
    const text =
        diagnostic.location === 'end'
            ? msg(`Go to end (byte ${index})`, `Zum Ende (Byte ${index})`)
            : diagnostic.location === 'item'
              ? msg(`Show item at byte ${index}`, `Element bei Byte ${index} anzeigen`)
              : msg(`Go to byte ${index}`, `Zu Byte ${index}`);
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
    setText($('readingsMeta'), msg(`${readings.length} × tag 44252`, `${readings.length} × Tag 44252`));
    for (const reading of readings) {
        list.append(
            h(
                'span',
                reading.ok ? 'reading-chip' : 'reading-chip reading-bad',
                h(
                    'code',
                    null,
                    reading.ok ? reading.text : msg(reading.text, explanation(reading.diagnostic.code, reading.text))
                ),
                reading.note ? h('span', 'reading-note', reading.note) : null,
                h('span', 'reading-path', reading.path),
                reading.ok ? null : jumpButton(reading.diagnostic, jump)
            )
        );
    }
}

const checkLine = ({ kind, text }: Check) =>
    h(
        'div',
        `sig-line sig-${kind}`,
        h('span', 'sig-icon', { ok: '✓', error: '✕', idle: '·', warn: '△' }[kind]),
        h('span', null, text)
    );

function renderSession(session: Session | null) {
    $('sessionPanel').hidden = !session;
    $('sessionResult').replaceChildren();
    $('sessionMeta').replaceChildren();
    if (!session) return;
    const { kind, summary, amount, begin, end, station, checks } = session;
    if (station) $('sessionMeta').textContent = station;
    const rows = [[msg('Start', 'Anfang'), begin] as const, [msg('End', 'Ende'), end] as const].flatMap(
        ([name, reading]) =>
            reading
                ? [
                      h(
                          'tr',
                          null,
                          (() => {
                              const cell = h('th', null, name);
                              cell.scope = 'row';
                              return cell;
                          })(),
                          h('td', null, reading.energy ?? '—'),
                          h('td', null, reading.time ?? '—'),
                          h(
                              'td',
                              'session-path',
                              reading.second
                                  ? msg(`second document: ${reading.path}`, `zweites Dokument: ${reading.path}`)
                                  : reading.path
                          )
                      ),
                  ]
                : []
    );
    $('sessionResult').append(
        h('p', `session-summary sig-${kind}`, summary),
        ...(amount ? [h('p', 'session-amount', amount)] : []),
        h('div', 'session-readings', h('table', null, h('tbody', null, ...rows))),
        h('div', 'session-checks', ...checks.map(checkLine))
    );
    $('secondDocument').hidden = !session.incomplete;
    $('clearSecond').hidden = !$('secondInput').value;
}

// COSE structures without a check would otherwise pass for confirmed ones.
function renderNotices(notices: Notice[], jump: Jump) {
    $('notices').hidden = notices.length === 0;
    $('notices').replaceChildren(
        ...notices.map((notice) =>
            h(
                'p',
                'notice',
                h('span', 'sig-icon', '△'),
                h('span', null, notice.text),
                h('span', 'sig-path', notice.path),
                jumpButton(notice.diagnostic, jump)
            )
        )
    );
}

function certField(label: Message, value: string | Message, mono = false) {
    return [h('dt', null, label), h('dd', mono ? 'mono' : null, value)];
}

function renderCertificates(certificates: CertificateInfo[] | undefined) {
    if (!certificates?.length) return null;
    const multiple = certificates.length > 1;
    const summary = h(
        'summary',
        null,
        multiple
            ? msg(
                  `Inspect certificate chain (${certificates.length})`,
                  `Zertifikatskette untersuchen (${certificates.length})`
              )
            : msg('Inspect certificate (1)', 'Zertifikat untersuchen (1)')
    );
    const list = h('div', 'cert-list');
    if (multiple) {
        const saveChain = h('button', 'action', msg('Download chain (PEM)', 'Kette herunterladen (PEM)'));
        saveChain.type = 'button';
        saveChain.onclick = () =>
            download('certificate-chain.pem', certificates.map((c) => c.pem).join(''), 'application/x-pem-file');
        list.append(h('div', 'cert-chain-actions', saveChain));
    }
    certificates.forEach((cert, index) => {
        const role =
            index === 0
                ? msg('End-entity', 'Endzertifikat')
                : index === certificates.length - 1 && cert.selfIssued
                  ? msg('Root CA', 'Wurzel-CA')
                  : msg(`Intermediate CA #${index}`, `Zwischen-CA #${index}`);
        const copyFp = h('button', 'action', msg('Copy SHA-256', 'SHA-256 kopieren'));
        copyFp.type = 'button';
        copyFp.onclick = async () => {
            try {
                await navigator.clipboard.writeText(cert.fingerprintSha256);
                setText(copyFp, msg('Copied ✓', 'Kopiert ✓'));
                setTimeout(() => setText(copyFp, msg('Copy SHA-256', 'SHA-256 kopieren')), 1200);
            } catch {
                /* clipboard unavailable — ignore */
            }
        };
        const savePem = h('button', 'action', msg('Download PEM', 'PEM herunterladen'));
        savePem.type = 'button';
        savePem.onclick = () => download(`certificate-${index + 1}.pem`, cert.pem, 'application/x-pem-file');

        const constraints = cert.isCa
            ? msg(
                  `CA: yes${cert.pathLength !== null ? `, max path length ${cert.pathLength}` : ''}`,
                  `CA: ja${cert.pathLength !== null ? `, max. Pfadlänge ${cert.pathLength}` : ''}`
              )
            : msg('CA: no', 'CA: nein');

        const fields = h(
            'dl',
            'cert-fields',
            ...certField(msg('Subject', 'Inhaber'), cert.subject),
            ...certField(msg('Issuer', 'Aussteller'), cert.issuer),
            ...certField(msg('Validity (UTC)', 'Gültigkeit (UTC)'), `${cert.notBefore} – ${cert.notAfter}`, true),
            ...certField(msg('Public key', 'Öffentlicher Schlüssel'), cert.publicKey),
            ...certField(msg('Signature algorithm', 'Signaturalgorithmus'), cert.signatureAlgorithm),
            ...certField(msg('Serial number', 'Seriennummer'), `${cert.serialHex} (X.509 v${cert.version})`, true),
            ...certField(msg('SHA-256 fingerprint', 'SHA-256-Fingerabdruck'), cert.fingerprintSha256, true),
            ...certField(msg('Basic constraints', 'Basiseinschränkungen'), constraints),
            ...(cert.keyUsage.length
                ? certField(msg('Key usage', 'Schlüsselverwendung'), cert.keyUsage.join(', '))
                : []),
            ...(cert.extendedKeyUsage.length
                ? certField(msg('Extended key usage', 'Erweiterte Verwendung'), cert.extendedKeyUsage.join(', '))
                : []),
            ...(cert.subjectAltNames.length
                ? certField(msg('Subject alt. names', 'Alternative Namen (SAN)'), cert.subjectAltNames.join(', '))
                : []),
            ...(cert.policies.length
                ? certField(msg('Certificate policies', 'Richtlinien'), cert.policies.join(', '), true)
                : []),
            ...(cert.criticalExtensions.length
                ? certField(msg('Critical extensions', 'Kritische Erweiterungen'), cert.criticalExtensions.join(', '))
                : [])
        );

        const badges = h(
            'div',
            'cert-badges',
            h('span', 'cert-badge cert-role', role),
            cert.selfIssued && index === 0
                ? h('span', 'cert-badge cert-role', msg('Self-signed', 'Selbstsigniert'))
                : null,
            h(
                'span',
                `cert-badge ${cert.validAtCheck ? 'cert-valid' : 'cert-invalid'}`,
                cert.validAtCheck ? msg('Valid', 'Gültig') : msg('Outside validity period', 'Außerhalb der Gültigkeit')
            )
        );

        list.append(
            h('div', 'cert-card', h('div', 'cert-head', badges, h('div', 'cert-actions', copyFp, savePem)), fields)
        );
    });
    const details = h('details', 'cert-inspector', summary, list);
    return details;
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
            h(
                'span',
                'key-error',
                msg(
                    `Neither a COSE_Key nor an X.509 certificate: ${verification.error.en}`,
                    `Weder COSE_Key noch X.509-Zertifikat. ${verification.error.de}`
                )
            )
        );
    else if (verification.descriptions.length > 0)
        keyStatus.replaceChildren(
            h(
                'span',
                'key-ok',
                msg(
                    `Using the ${verification.descriptions.map((d) => d.en).join(', and the ')}.`,
                    `${verification.descriptions.map((d) => d.de).join(' und ')} ${verification.descriptions.length === 1 ? 'wird' : 'werden'} verwendet.`
                )
            )
        );
    else keyStatus.replaceChildren();

    const hasNonSignature = signatures.some((entry) => entry.role && entry.role !== 'signature');
    const count = hasNonSignature
        ? msg(
              `${signatures.length} COSE check${signatures.length === 1 ? '' : 's'}`,
              `${signatures.length} COSE-Prüfung${signatures.length === 1 ? '' : 'en'}`
          )
        : signatureCount(signatures.length);
    const summary = signatureSummary(signatures, true);
    setText(
        $('sigMeta'),
        msg([count.en, summary.en].filter(Boolean).join(' · '), [count.de, summary.de].filter(Boolean).join(' · '))
    );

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
                ...entry.lines.map(checkLine),
                renderCertificates(entry.certificates)
            )
        )
    );
}

export const outputs: Record<string, string> = { hex: '', json: '', diag: '' };

/** Keeps only the fields for keys and time accessible, so that the user can correct them. */
export function showVerificationFields() {
    $('results').hidden = false;
    $('sigPanel').hidden = false;
    $('results').classList.add('keys-only');
    $('sigList').replaceChildren();
    setText($('sigMeta'), '');
}

export function showFailure(result: ValidationError, options?: InspectOptions) {
    setStatus('error', msg(result.error, result.errorDe), result.details);
    const { bytes, diagnostics } = result;
    if (diagnostics[0]?.code === 'ERR_VERIFICATION_KEY_LIMIT') {
        showVerificationFields();
        $('keyStatus').replaceChildren(
            h(
                'span',
                null,
                msg('Reduce the verification keys to 64 KiB or less.', 'Begrenzen Sie die Prüfschlüssel auf 64 KiB.')
            )
        );
        return;
    }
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
    const jump = inspectBytes(bytes, null, diagnostics, options);
    renderNotices([], jump);
    renderSession(null);
    renderReadings([], jump);
    renderSignatures([], { descriptions: [], error: null, certificateTime: null }, jump);
    const button = jumpButton(diagnostics[0], jump);
    if (button) $('status').append(button);
}

export function showResults(result: ValidationResult, options?: InspectOptions) {
    const { value, strict, embedded, readings, signatures, verification, verdict, diag, json, hex } = result;
    renderTree(value, strict, embedded, result.locations);
    $('treePanel').hidden = $('diagPanel').hidden = false;
    const jump = inspectBytes(result.bytes, result.comparison, result.diagnostics, options);
    $('comparison').hidden = !json;
    $('saveCanonical').onclick = () =>
        download('deterministic.cbor', result.comparison.deterministic, 'application/cbor');
    $('downloadCbor').hidden = false;
    $('downloadCbor').onclick = () => download('document.cbor', result.bytes, 'application/cbor');
    $('detached').hidden = !signatures.some((entry) => entry.detached);
    $('decryptOption').hidden = !signatures.some((entry) => entry.role === 'encrypt');

    renderNotices(result.notices, jump);
    renderSession(result.session);
    renderReadings(readings, jump);
    renderSignatures(signatures, verification, jump);

    outputs.diag = diag;
    outputs.hex = hex;
    outputs.json = json?.plain ?? '';
    $('diagOut').textContent = diag;
    $('jsonPanel').hidden = !json;
    if (json) {
        setText(
            $('jsonMeta'),
            json.error
                ? ''
                : json.note
                  ? msg('extended rendering', 'erweiterte Darstellung')
                  : 'metrological-text.md §3.1'
        );
        $('jsonNote').hidden = !json.note;
        setText(
            $('jsonNote'),
            json.note
                ? msg(
                      json.note,
                      'Das Dokument lässt sich nicht nach metrological-text.md §3.1 als JSON darstellen. Die erweiterte Darstellung verwendet Hexadezimaltext für Bytefolgen, Zeichenketten für große Ganzzahlen und Tag-Nummern, Diagnosenotation für andere Schlüssel und {"cbor:tag", "cbor:content"} für unbekannte Tags.'
                  )
                : ''
        );
        if (json.error !== undefined)
            $('jsonOut').replaceChildren(
                h('span', 'json-error', msg(json.error, 'Für dieses Dokument ist keine JSON-Darstellung verfügbar.'))
            );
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
            setText(
                warning,
                msg(
                    `Encoding warning at byte ${encoding.byteOffset}`,
                    `Kodierungswarnung bei Byte ${encoding.byteOffset}`
                )
            );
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
