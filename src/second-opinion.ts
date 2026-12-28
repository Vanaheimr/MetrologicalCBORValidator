/*
 * The second opinion page. It asks the TypeScript libraries of the validator and
 * the Rust libraries, built as WebAssembly, the same questions about a document.
 * Like validator.js, this bundle is the page script and the worker.
 */

import wasm from 'second-opinion.wasm';
import { opinion, type OpinionRequest } from './opinion.ts';
import { initOpinionPage } from './opinion-page.ts';

if (typeof document === 'undefined') {
    // The module travels inside this script, so the page needs no connection to load it.
    const program = new WebAssembly.Module(wasm);
    self.onmessage = ({ data }: MessageEvent<OpinionRequest>) => self.postMessage(opinion(program, data));
} else {
    const script = document.currentScript;
    if (!(script instanceof HTMLScriptElement)) throw new Error('Missing second opinion script URL.');
    initOpinionPage(script.src);
}
