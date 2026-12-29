import {
    decode as decodeCbor,
    bytesToHex,
    diagnostic,
    jsonTextToMcbor,
    McborError,
} from '@vanaheimr/metrological-cbor';
import { encodingName, LocalizedError, msg, readingCount, utcTime } from './i18n.ts';
import { explanation } from './diagnostics-de.ts';
import { checkJson, checkOutput, decoderLimits, inspectDocument, limit } from './limits.ts';
import { parseBinaryInput, compareEncoding, validateFileSize, utf8 } from './conversion.ts';
import { locateBytes } from './offsets.ts';
import { isFailed, signatureSummary, noticeSummary } from './report.ts';
import type { CborValue } from '@vanaheimr/metrological-cbor';
import type {
    Diagnostic,
    Notice,
    Signature,
    Reading,
    ValidationRequest,
    ValidationResponse,
    ValidationError,
    Verdict,
    VerificationInfo,
} from './model.ts';
import { errorMessage, diagnosticDetails, decoderIssue, failure, issue } from './errors.ts';
import { COSE_TAGS } from './content.ts';
import { collectReadings } from './readings.ts';
import { collectSignatures, type Evidence } from './signatures.ts';
import { tamperTargets } from './tamper.ts';
import { checkSession, type SessionDocument } from './session.ts';
import { JSON_TOKEN, prepareJson } from './json.ts';

type Limits = ReturnType<typeof decoderLimits>;
interface ParsedInput {
    value: CborValue;
    bytes: Uint8Array;
    encoding: string;
    strictError?: Diagnostic;
}

function decodingFailure(error: unknown, bytes: Uint8Array) {
    const diagnostic = decoderIssue(error, bytes);
    if (diagnostic.code === 'ERR_CBOR_LIMIT_EXCEEDED') {
        diagnostic.source = 'limit';
        return failure(
            diagnostic,
            msg(`Processing limit exceeded. ${diagnostic.message}`, explanation(diagnostic.code, diagnostic.message)),
            bytes
        );
    }
    let reason = explanation(diagnostic.code, diagnostic.message);
    if (diagnostic.code === 'ERR_CBOR_TRAILING_DATA' && diagnostic.byteOffset !== null) {
        const extra = bytes.length - diagnostic.byteOffset;
        reason =
            extra === 1
                ? 'Nach dem dekodierten Element folgt ein weiteres Byte.'
                : `Nach dem dekodierten Element folgen ${extra} weitere Byte.`;
        diagnostic.message = `${extra} extra byte${extra === 1 ? '' : 's'} after the decoded item (at byte ${diagnostic.byteOffset}).`;
    }
    return failure(diagnostic, msg(`Invalid CBOR: ${diagnostic.message}`, `Ungültiges CBOR. ${reason}`), bytes);
}

function decodeInput(text: string, limits: Limits, binary: Uint8Array | null): ParsedInput | ValidationError {
    let input;
    try {
        input = binary ? { bytes: binary, encoding: 'file' } : parseBinaryInput(text);
    } catch (error) {
        return failure(
            issue('input', 'ERR_INPUT_ENCODING', error),
            msg(errorMessage(error), error instanceof LocalizedError ? error.de : 'Ungültige Eingabekodierung.')
        );
    }
    try {
        return { ...input, value: decodeCbor(input.bytes, { strict: true, limits }) };
    } catch (strictError) {
        if (!(strictError instanceof McborError)) throw strictError;
        if (strictError.code === 'ERR_CBOR_LIMIT_EXCEEDED') return decodingFailure(strictError, input.bytes);
        try {
            return {
                ...input,
                value: decodeCbor(input.bytes, { strict: false, limits }),
                strictError: decoderIssue(strictError, input.bytes, true),
            };
        } catch (error) {
            return decodingFailure(error, input.bytes);
        }
    }
}

function encodeInput(text: string, detect: boolean, limits: Limits): ParsedInput | ValidationError {
    checkJson(text, limits.maxDepth, JSON_TOKEN);
    let bytes;
    try {
        bytes = jsonTextToMcbor(text, { readings: detect ? 'auto' : 'none' });
    } catch (error) {
        const malformed =
            error instanceof McborError &&
            error.code === 'ERR_JSON_TYPE' &&
            errorMessage(error).startsWith('The JSON text is malformed');
        return failure(
            issue('json', 'ERR_JSON_ENCODE', error),
            msg(
                malformed
                    ? `Invalid JSON: ${errorMessage(error)}`
                    : `Cannot express this document as CBOR: ${errorMessage(error)}`,
                malformed
                    ? 'Ungültiges JSON. Prüfen Sie die Syntax der Eingabe.'
                    : 'Das Dokument lässt sich nicht als CBOR kodieren. ' +
                          explanation(error instanceof McborError ? error.code : '', errorMessage(error))
            )
        );
    }
    // Generated tags and decimal fractions also count towards the budget.
    return { bytes, encoding: 'JSON', value: decodeCbor(bytes, { strict: true, limits }) };
}

function decodeVerdict(
    input: ParsedInput,
    readings: Reading[],
    signatures: Signature[],
    notices: Notice[],
    { error: keyError, certificateTime }: VerificationInfo
): Verdict {
    const invalid = readings.filter((reading) => !reading.ok);
    const failedEntry = signatures.find(isFailed);
    if (invalid.length)
        return {
            kind: 'error',
            message: msg(
                `Well-formed CBOR, but ${
                    invalid.length === 1
                        ? 'a tag-44252 item is not a valid metrological value'
                        : `${invalid.length} tag-44252 items are not valid metrological values`
                }` + ` — ${invalid[0].path}: ${invalid[0].text}`,
                `Syntaktisch gültiges CBOR, aber ${invalid.length === 1 ? 'ein ungültiger Messwert' : invalid.length + ' ungültige Messwerte'} mit Tag 44252 — ${invalid[0].path}: ${explanation(invalid[0].diagnostic.code, invalid[0].text)}`
            ),
            details: diagnosticDetails(invalid[0].diagnostic),
        };
    if (failedEntry) {
        const failure = failedEntry.lines.find((line) => line.kind === 'error')?.text ?? failedEntry.title;
        const reason = failedEntry.trustFailure
            ? msg('certificate trust failed', 'das Zertifikat ist nicht vertrauenswürdig')
            : failedEntry.role === 'mac'
              ? msg('a MAC does not verify', 'ein MAC ist ungültig')
              : failedEntry.role === 'encrypt'
                ? msg('decryption failed', 'die Entschlüsselung ist fehlgeschlagen')
                : msg('a signature does not verify', 'eine Signatur ist ungültig');
        return {
            kind: 'error',
            message: msg(
                `Well-formed CBOR, but ${reason.en} — ${failedEntry.path}: ${failure.en}`,
                `Syntaktisch gültiges CBOR, aber ${reason.de} — ${failedEntry.path}: ${failure.de}`
            ),
        };
    }

    if (keyError)
        return {
            kind: 'error',
            message: msg(`Invalid verification key. ${keyError.en}`, `Ungültiger Prüfschlüssel. ${keyError.de}`),
            details: ['ERR_VERIFICATION_KEY'],
        };
    const checked = signatureSummary(signatures);
    const skipped = noticeSummary(notices);
    // A verdict that holds for another time than now has to say so.
    const time = certificateTime?.chosen ? utcTime(certificateTime.at) : '';
    const summary = msg(
        [checked.en, skipped.en, time && `certificates checked as of ${time}`].filter(Boolean).join(' · '),
        [checked.de, skipped.de, time && `Zertifikate geprüft zum ${time}`].filter(Boolean).join(' · ')
    );
    if (input.strictError)
        return {
            kind: 'warn',
            message: msg(
                [`Well-formed CBOR, but not the deterministic encoding: ${input.strictError.message}`, summary.en]
                    .filter(Boolean)
                    .join(' · '),
                [
                    `Syntaktisch gültiges CBOR, aber keine deterministische Kodierung. ${explanation(input.strictError.code, input.strictError.message)}`,
                    summary.de,
                ]
                    .filter(Boolean)
                    .join(' · ')
            ),
            details: [...diagnosticDetails(input.strictError), 'decoded leniently'],
        };

    return {
        // Green only when nothing was left open.
        kind: notices.length || signatures.some((entry) => entry.diagnostic) ? 'warn' : 'ok',
        message: msg(
            [
                'Valid CBOR — deterministic encoding',
                `${input.bytes.length} bytes (${input.encoding})`,
                readings.length && readingCount(readings.length).en,
                summary.en,
            ]
                .filter(Boolean)
                .join(' · '),
            [
                'Gültiges CBOR — deterministische Kodierung',
                `${input.bytes.length} Byte (${encodingName(input.encoding).de})`,
                readings.length && readingCount(readings.length).de,
                summary.de,
            ]
                .filter(Boolean)
                .join(' · ')
        ),
    };
}

/** Decodes the other document of a charging session and judges it like the first. */
function readSecond(
    text: string,
    evidence: Evidence,
    maxDepth: number,
    maxKiB: number
): SessionDocument | ValidationError {
    // Hexadecimal takes two characters per byte. The limit applies to the document.
    if (text.length > maxKiB * 2048)
        limit(msg(`Second document exceeds ${maxKiB} KiB.`, `Das zweite Dokument überschreitet ${maxKiB} KiB.`));
    const input = decodeInput(text, decoderLimits(maxDepth), null);
    if ('error' in input) return input;
    validateFileSize(input.bytes.length, maxKiB);
    const { value, bytes } = input;
    const strict = !input.strictError;
    const { embedded, content, inspectDecrypted } = inspectDocument(value, maxDepth, COSE_TAGS);
    const locations = locateBytes(bytes, value, embedded);
    const { signatures, notices, verification } = collectSignatures(
        value,
        // The external data may belong to the other document alone.
        { ...evidence, payload: null, aadCovered: true, inspectDecrypted },
        content,
        locations
    );
    const readings = collectReadings(value, strict, content, locations);
    const verdict = decodeVerdict(input, readings, signatures, notices, verification);
    return { value, strict, content, locations, signatures, verification, verdict };
}

const covers = (document: SessionDocument | ValidationError | null) =>
    document !== null && 'signatures' in document && document.signatures.some((entry) => entry.coversAad);

// Worker boundary. Only display data crosses back to the page, never
// parsed keys, certificate objects or library-specific error instances.
export function analyze({
    mode,
    text,
    keyText,
    detect,
    maxDepth,
    maxKiB,
    binary,
    payload,
    externalAad = null,
    second,
    validationTime,
    decrypt = false,
}: ValidationRequest): ValidationResponse {
    if (binary) validateFileSize(binary.length, maxKiB);
    if (payload) validateFileSize(payload.length, maxKiB);
    if (!binary && utf8(text).length > maxKiB * 1024)
        limit(msg(`Input text exceeds ${maxKiB} KiB.`, `Der Eingabetext überschreitet ${maxKiB} KiB.`));

    // One instant for all chains of the document.
    const time = { at: new Date(validationTime ?? Date.now()), chosen: validationTime != null };
    if (Number.isNaN(time.at.getTime()))
        throw new LocalizedError(msg('Invalid validation time.', 'Ungültiger Prüfzeitpunkt.'));

    const decode = mode === 'decode';
    const limits = decoderLimits(maxDepth);
    const input = decode ? decodeInput(text, limits, binary) : encodeInput(text, detect, limits);
    if ('error' in input) return input;

    const { value, bytes } = input;
    const strict = !input.strictError;
    const { embedded, content, inspectDecrypted } = inspectDocument(value, maxDepth, COSE_TAGS);
    const locations = locateBytes(bytes, value, embedded);
    const evidence: Evidence = { keyText, payload, externalAad, time, aadCovered: false, decrypt, inspectDecrypted };
    const other = decode && second?.trim() ? readSecond(second, evidence, maxDepth, maxKiB) : null;
    const { signatures, notices, verification } = collectSignatures(
        value,
        { ...evidence, aadCovered: covers(other) },
        content,
        locations
    );
    const readings = collectReadings(value, strict, content, locations);
    const diagnostics: Diagnostic[] = [];
    for (const reading of readings) if (!reading.ok) diagnostics.push(reading.diagnostic);
    for (const entry of signatures) if (entry.diagnostic) diagnostics.push(entry.diagnostic);
    for (const notice of notices) diagnostics.push(notice.diagnostic);
    if (input.strictError) diagnostics.push(input.strictError);
    if (verification.error) diagnostics.push(issue('key', 'ERR_VERIFICATION_KEY', verification.error.en));

    const verdict: Verdict = decode
        ? decodeVerdict(input, readings, signatures, notices, verification)
        : {
              kind: 'ok',
              message: msg(
                  `Encoded to ${bytes.length} bytes of deterministic CBOR` +
                      (detect
                          ? ` · ${readingCount(readings.length).en} converted to tag 44252`
                          : ' · reading detection off'),
                  `Als ${bytes.length} Byte deterministisches CBOR kodiert · ` +
                      (detect
                          ? `${readingCount(readings.length).de} in Tag 44252 umgewandelt`
                          : 'Messwerterkennung deaktiviert')
              ),
          };
    const session = decode
        ? checkSession({ value, strict, content, locations, signatures, verification, verdict }, other)
        : null;
    // A sound document can still belong to a session that is not. A failed one says so already.
    if (session?.kind === 'error' && verdict.kind !== 'error') {
        const reason = session.checks.find((check) => check.kind === 'error')?.text ?? session.summary;
        const finding = issue('validator', 'WARN_CHARGING_SESSION', `${session.summary.en} ${reason.en}`);
        finding.severity = 'warning';
        diagnostics.push(finding);
        verdict.kind = 'warn';
        verdict.message = msg(
            `${verdict.message.en} · ${session.summary.en}`,
            `${verdict.message.de} · ${session.summary.de}`
        );
    }

    // Translations are presentation data. Keep the validation budget independent of language.
    checkOutput(
        JSON.stringify({ readings, signatures, notices, session, verification }, (_key, value) => value?.en ?? value)
    );
    return {
        value,
        strict,
        embedded,
        readings,
        signatures,
        notices,
        session,
        targets: decode ? tamperTargets(bytes, value, content, locations) : [],
        verification,
        verdict,
        bytes,
        locations,
        diagnostics,
        comparison: compareEncoding(bytes, value),
        diag: checkOutput(diagnostic(value)),
        json: decode ? prepareJson(value) : null,
        hex: checkOutput(bytesToHex(bytes)),
    };
}
