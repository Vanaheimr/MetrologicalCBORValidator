import { CborError, McborError } from '@vanaheimr/metrological-cbor';
import { msg, LocalizedError } from './i18n.ts';
import { analyze } from './validation.ts';
import { failure, issue, errorMessage } from './errors.ts';
import { LimitError } from './limits.ts';
import type { ValidationRequest, ValidationResponse } from './model.ts';

export function startWorker() {
    self.onmessage = ({ data }: MessageEvent<ValidationRequest>) => self.postMessage(handleRequest(data));
}

export function handleRequest(request: ValidationRequest): ValidationResponse {
    try {
        return analyze(request);
    } catch (error) {
        if (error instanceof McborError && error.code === 'ERR_JSON_LIMIT_EXCEEDED')
            return failure(
                issue('limit', error.code, error),
                msg(
                    `Processing limit exceeded. ${error.message}`,
                    'Verarbeitungsgrenze für die JSON-Ausgabe überschritten.'
                )
            );
        if (error instanceof CborError && error.code === 'ERR_CBOR_LIMIT_EXCEEDED')
            return failure(
                issue('limit', error.code, error),
                msg(`Processing limit exceeded. ${error.message}`, 'Verarbeitungsgrenze für CBOR-Daten überschritten.')
            );
        const message = msg(
            errorMessage(error),
            error instanceof LocalizedError ? error.de : 'Die Prüfung konnte nicht abgeschlossen werden.'
        );
        if (error instanceof LimitError) return failure(issue('limit', 'ERR_PROCESSING_LIMIT', error), message);
        return failure(issue('validator', 'ERR_VALIDATION', error), message);
    }
}
