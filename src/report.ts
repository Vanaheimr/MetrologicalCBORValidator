import { msg, signatureCount } from './i18n.ts';
import type { Mode, Notice, Signature, ValidationResponse } from './model.ts';

export interface ReportContext {
    mode: Mode;
    version: string;
    codec: string;
    cose: string;
    detachedBytes: number | null;
    externalAadBytes?: number | null;
}

/** Diagnostic code of a trusted signer whose certificate is not integrity protected. */
export const CERTIFICATE_UNPROTECTED = 'WARN_COSE_CERTIFICATE_UNPROTECTED';

/** Diagnostic code if no signature covers the supplied external data. */
export const AAD_NOT_COVERED = 'WARN_COSE_EXTERNAL_AAD_NOT_COVERED';

export function isFailed(entry: Signature) {
    return entry.lines.some((line) => line.kind === 'error');
}

export function isVerified(entry: Signature) {
    return entry.trust !== 'unchecked' && !isFailed(entry) && entry.lines.some((line) => line.kind === 'ok');
}

/** Neither confirmed nor refuted, and without a certificate that would say more. */
export function isUnchecked(entry: Signature) {
    return entry.trust !== 'unchecked' && !isFailed(entry) && !isVerified(entry);
}

export type SignatureStatus = 'failed' | 'verified' | 'untrusted' | 'unchecked';

export function signatureStatus(entry: Signature): SignatureStatus {
    if (isFailed(entry)) return 'failed';
    if (isVerified(entry)) return 'verified';
    return entry.trust === 'unchecked' ? 'untrusted' : 'unchecked';
}

/** Explicit allowlist. Do not serialize raw messages, imported files, key material or the worker's internal Maps.
 */
export function validationReport(context: ReportContext, result: ValidationResponse) {
    const common = {
        schemaVersion: 1,
        generatedAt: new Date().toISOString(),
        validator: { version: context.version, metrologicalCbor: context.codec, cose: context.cose },
        mode: context.mode,
        diagnostics: result.diagnostics,
    };
    if ('error' in result)
        return {
            ...common,
            verdict: { kind: 'error', message: result.error, details: result.details ?? [] },
            document: null,
        };
    const { comparison, bytes, strict, verdict, readings, signatures, verification } = result;
    return {
        ...common,
        verdict: { kind: verdict.kind, message: verdict.message.en, details: verdict.details },
        document: {
            bytes: bytes.length,
            strict,
            deterministic: comparison.identical,
            deterministicBytes: comparison.deterministic.length,
            firstDifference: comparison.firstDifference,
            detachedPayloadBytes: signatures.some((s) => s.detached) ? context.detachedBytes : null,
            externalAadBytes: signatures.length ? (context.externalAadBytes ?? null) : null,
            keyError: verification.error?.en ?? null,
            certificateTime: verification.certificateTime && {
                at: verification.certificateTime.at.toISOString(),
                source: verification.certificateTime.chosen ? 'chosen' : 'current',
            },
            readings: readings.map(({ path, ok, text, note }) => ({ path, ok, text, note: note ?? null })),
            signatures: signatures.map((s) => ({
                path: s.path,
                title: s.title.en,
                detached: !!s.detached,
                status: signatureStatus(s),
                trust: s.trust ?? null,
                checks: s.lines.map(({ kind, text }) => ({ kind, text: text.en })),
            })),
        },
    };
}

export function signatureSummary(signatures: Signature[], compact = false) {
    const isSig = (entry: Signature) => !entry.role || entry.role === 'signature';
    const isMac = (entry: Signature) => entry.role === 'mac';
    const isEnc = (entry: Signature) => entry.role === 'encrypt';
    const verified = signatures.filter((entry) => isSig(entry) && isVerified(entry)).length;
    const macVerified = signatures.filter((entry) => isMac(entry) && isVerified(entry)).length;
    const decrypted = signatures.filter((entry) => isEnc(entry) && isVerified(entry)).length;
    const trusted = signatures.filter((entry) => entry.trust === 'trusted').length;
    const unchecked = signatures.filter((entry) => entry.trust === 'unchecked' && !isFailed(entry)).length;
    const failures = signatures.filter(isFailed).length;
    const pendingSig = signatures.filter((entry) => isSig(entry) && isUnchecked(entry)).length;
    const pendingMac = signatures.filter((entry) => isMac(entry) && isUnchecked(entry)).length;
    const pendingEnc = signatures.filter((entry) => isEnc(entry) && isUnchecked(entry)).length;
    const unprotected = signatures.filter(
        (entry) => !isFailed(entry) && entry.lines.some((line) => line.code === CERTIFICATE_UNPROTECTED)
    ).length;
    const covering = signatures.filter((entry) => entry.coversAad && !isFailed(entry)).length;
    const uncovered = signatures.some((entry) => entry.lines.some((line) => line.code === AAD_NOT_COVERED));
    const en = [
        verified && (compact ? `${verified} verified` : `${verified} signature${verified === 1 ? '' : 's'} verified`),
        macVerified && `${macVerified} MAC${macVerified === 1 ? '' : 's'} verified`,
        decrypted && `${decrypted} decrypted`,
        trusted && `${trusted} trusted via supplied certificate`,
        unchecked && `${unchecked} valid for embedded certificate · trust not established`,
        unprotected && `${unprotected} certificate${unprotected === 1 ? '' : 's'} not integrity protected`,
        covering && `${covering} with the external data`,
        uncovered && 'external data not covered by any signature',
        pendingSig && (compact ? `${pendingSig} not checked` : `${signatureCount(pendingSig).en} not checked`),
        pendingMac && `${pendingMac} MAC${pendingMac === 1 ? '' : 's'} not checked`,
        pendingEnc && `${pendingEnc} encrypted not decrypted`,
        failures && `${failures} failed`,
    ]
        .filter(Boolean)
        .join(' · ');
    const de = [
        verified && (compact ? `${verified} bestätigt` : `${signatureCount(verified).de} bestätigt`),
        macVerified && `${macVerified} MAC${macVerified === 1 ? '' : 's'} bestätigt`,
        decrypted && `${decrypted} entschlüsselt`,
        trusted && `${trusted} über das angegebene Zertifikat vertrauenswürdig`,
        unchecked && `${unchecked} für das eingebettete Zertifikat gültig · Vertrauen nicht bestätigt`,
        unprotected && `${unprotected} ${unprotected === 1 ? 'Zertifikat' : 'Zertifikate'} ohne Integritätsschutz`,
        covering && `${covering} mit den Zusatzdaten`,
        uncovered && 'Zusatzdaten von keiner Signatur erfasst',
        pendingSig && (compact ? `${pendingSig} nicht geprüft` : `${signatureCount(pendingSig).de} nicht geprüft`),
        pendingMac && `${pendingMac} MAC${pendingMac === 1 ? '' : 's'} nicht geprüft`,
        pendingEnc && `${pendingEnc} verschlüsselt, nicht entschlüsselt`,
        failures && `${failures} fehlgeschlagen`,
    ]
        .filter(Boolean)
        .join(' · ');
    return msg(en, de);
}

export function noticeSummary(notices: Notice[]) {
    const text = (language: 'en' | 'de', suffix: string) => {
        const names = new Set(notices.filter(({ summary }) => !summary).map(({ name }) => name[language]));
        const others = notices.map(({ summary }) => summary?.[language]);
        return [names.size && `${[...names].join(', ')} ${suffix}`, ...others].filter(Boolean).join(' · ');
    };
    return msg(text('en', 'not checked'), text('de', 'nicht geprüft'));
}
