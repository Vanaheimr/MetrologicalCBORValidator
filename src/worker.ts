import { CborError } from '@vanaheimr/metrological-cbor';
import { analyze } from './validation.ts';
import { failure, issue } from './errors.ts';
import { LimitError } from './limits.ts';
import type { ValidationRequest, ValidationResponse } from './model.ts';

export function startWorker() {
    self.onmessage = ({ data }: MessageEvent<ValidationRequest>) => self.postMessage(handleRequest(data));
}

export function handleRequest(request: ValidationRequest): ValidationResponse {
    try {
        return analyze(request);
    } catch (error) {
        if (error instanceof CborError && error.code === 'ERR_CBOR_LIMIT_EXCEEDED')
            return failure(issue('limit', error.code, error), `Processing limit exceeded. ${error.message}`);
        if (error instanceof LimitError) return failure(issue('limit', 'ERR_PROCESSING_LIMIT', error));
        return failure(issue('validator', 'ERR_VALIDATION', error));
    }
}
