// The tests import the original .ts URLs. Load the same instrumented code
// that webpack bundles for the browser so that Istanbul's counters match.
import { registerHooks } from 'node:module';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, relative } from 'node:path';

const source = new URL('../src/', import.meta.url);
const work = process.env.VALIDATOR_COVERAGE_DIR;
registerHooks({
    load(url, context, next) {
        if (!url.startsWith(source.href) || !url.endsWith('.ts')) return next(url, context);
        const path = relative(fileURLToPath(source), fileURLToPath(url));
        return { shortCircuit: true, format: 'module', source: readFileSync(join(work, 'src', path), 'utf8') };
    },
});

process.on('exit', () => {
    if (globalThis.__coverage__) {
        writeFileSync(join(work, 'raw', `node-${process.pid}.json`), JSON.stringify(globalThis.__coverage__));
    }
});
