/*
 * Metrological CBOR Validator
 *
 * Two directions, one page:
 *
 *   CBOR → JSON   Paste CBOR as hexadecimal (or Base64), get the parse tree,
 *                 the JSON text of metrological-text.md §3.1 with every
 *                 tag-44252 reading as one text ("230 V",
 *                 "(230.00 ±0.12) V, k=2", …), the diagnostic notation of
 *                 RFC 8949 §8, and the verdict on every COSE signature.
 *
 *   JSON → CBOR   Paste JSON, get deterministic CBOR under §3.2 of the same
 *                 document: strings that read as metrological values become
 *                 CBOR tag 44252, and every number keeps the digits it was
 *                 written with.
 *
 * Everything runs locally in the browser.
 */

import { init } from './app.ts';
import { startWorker } from './worker.ts';

if (typeof document === 'undefined') {
    startWorker();
} else {
    const script = document.currentScript;
    if (!(script instanceof HTMLScriptElement)) throw new Error('Missing validator script URL.');
    init(script.src);
}
