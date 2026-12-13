/**
 * @typedef {{kind:string, text:string}} Check
 * @typedef {{title:string, path:string, lines:Check[], trust?:string, detached?:boolean}} Signature
 * @typedef {{kind:string,message:string,details?:string[]}} Verdict
 * @typedef {{verdict:Verdict,bytes:Uint8Array, strict:boolean, comparison:{identical:boolean,firstDifference:number|null,deterministic:Uint8Array},readings:{ok:boolean,text:string,path:string,note?:string}[],signatures:Signature[], verification:{error:string|null}}} Result
 * @typedef {{mode:string, version:string, codec:string, cose:string, detachedBytes:number|null}} Context
 */

/** @param {Signature} entry */
export function isFailed(entry) {
    return entry.lines.some((line) => line.kind === 'error');
}

/** @param {Signature} entry */
export function isVerified(entry) {
    return entry.trust !== 'unchecked' && !isFailed(entry) && entry.lines.some((line) => line.kind === 'ok');
}

/** Explicit allowlist. Do not serialize raw messages, imported files, key material or the worker's internal Maps.
 * @param {Context} context
 * @param {Result | {error:string, details?:string[]}} result
 */
export function validationReport(context, result) {
    const common = {
        schemaVersion: 1,
        generatedAt: new Date().toISOString(),
        validator: { version: context.version, metrologicalCbor: context.codec, cose: context.cose },
        mode: context.mode,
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
        verdict,
        document: {
            bytes: bytes.length,
            strict,
            deterministic: comparison.identical,
            deterministicBytes: comparison.deterministic.length,
            firstDifference: comparison.firstDifference,
            detachedPayloadBytes: signatures.some((s) => s.detached) ? context.detachedBytes : null,
            keyError: verification.error,
            readings: readings.map(({ path, ok, text, note }) => ({ path, ok, text, note: note ?? null })),
            signatures: signatures.map((s) => ({
                path: s.path,
                title: s.title,
                detached: !!s.detached,
                status: isFailed(s)
                    ? 'failed'
                    : isVerified(s)
                      ? 'verified'
                      : s.trust === 'unchecked'
                        ? 'untrusted'
                        : 'unchecked',
                trust: s.trust ?? null,
                checks: s.lines,
            })),
        },
    };
}

/** @param {import('@vanaheimr/cose').CoseSign1 | import('@vanaheimr/cose').CoseSign} message
 * @param {Uint8Array|null} payload
 * @returns {import('@vanaheimr/cose').VerifyOptions}
 */
export function verificationOptions(message, payload) {
    return message.isDetached ? { detachedPayload: payload } : {};
}
