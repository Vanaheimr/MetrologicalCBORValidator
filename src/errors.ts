import type { Message } from './i18n.ts';
import { CborError, McborError } from '@vanaheimr/metrological-cbor';
import type { Diagnostic, ValidationError } from './model.ts';

export function errorMessage(error: unknown) {
    return error instanceof Error ? error.message : String(error);
}

export function diagnosticDetails({ code, clause }: Diagnostic) {
    return clause ? [code, `§${clause}`] : [code];
}

export function issue(
    source: Diagnostic['source'],
    code: string,
    error: unknown,
    path: string | null = null,
    itemStart?: number
): Diagnostic {
    return {
        source,
        severity: 'error',
        code: error instanceof McborError ? error.code : code,
        clause: error instanceof McborError ? (error.clause ?? null) : null,
        message: errorMessage(error),
        path,
        byteOffset: itemStart ?? null,
        location: itemStart === undefined ? null : 'item',
    };
}

// Only the outer CBOR decoder knows offsets in the original input. A
// nested codec or a key parser may use a completely different coordinate system.
export function decoderIssue(error: unknown, bytes: Uint8Array, strictWarning = false) {
    const result = issue(strictWarning ? 'encoding' : 'cbor', 'ERR_CBOR_DECODE', error);
    if (strictWarning) result.severity = 'warning';
    const offset = error instanceof CborError ? error.offset : undefined;
    if (offset !== undefined && Number.isSafeInteger(offset) && offset >= 0 && offset <= bytes.length) {
        result.byteOffset = offset;
        result.location = offset === bytes.length ? 'end' : 'byte';
    }
    return result;
}

export function failure(diagnostic: Diagnostic, message: Message, bytes?: Uint8Array): ValidationError {
    return {
        error: message.en,
        errorDe: message.de,
        details: diagnosticDetails(diagnostic),
        diagnostics: [diagnostic],
        bytes,
    };
}
