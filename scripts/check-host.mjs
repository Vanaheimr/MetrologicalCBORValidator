// Checks a web server that hosts the validator: types, headers and policies, and
// that it serves the files of this build. No dependencies. See docs/deployment.md.

import { readFile } from 'node:fs/promises';

const types = {
    'index.html': 'text/html',
    'styles.css': 'text/css',
    'validator.js': 'text/javascript',
    'second-opinion.html': 'text/html',
    'second-opinion.js': 'text/javascript',
};
const [address, option] = process.argv.slice(2);
if (!address || (option && option !== '--headers-only')) {
    console.error('Usage: node scripts/check-host.mjs <address> [--headers-only]');
    process.exit(2);
}
const base = new URL(address.endsWith('/') ? address : `${address}/`);
const failures = [];
const unify = (text) => text.replaceAll('\r\n', '\n');
const policies = {};

for (const [name, type] of [['', 'text/html'], ...Object.entries(types)]) {
    const label = name || new URL(base).pathname;
    const file = name || 'index.html';
    const fail = (text) => failures.push(`${label} ${text}`);
    let response;
    let body;
    try {
        response = await fetch(new URL(name, base), { signal: AbortSignal.timeout(15_000) });
        body = await response.text();
    } catch (error) {
        fail(`cannot be loaded: ${error.cause?.message ?? error.message}`);
        continue;
    }
    if (!response.ok) {
        fail(`is answered with status ${response.status}`);
        continue;
    }

    const sent = response.headers.get('Content-Type') ?? 'nothing';
    // The older name works just as well.
    if (sent.split(';')[0].trim().toLowerCase().replace('application/java', 'text/java') !== type)
        fail(`is sent as ${sent} instead of ${type}`);
    if (response.headers.get('X-Content-Type-Options')?.toLowerCase() !== 'nosniff')
        fail('lacks X-Content-Type-Options: nosniff');
    if (!/no-cache|no-store|max-age=0/.test(response.headers.get('Cache-Control') ?? ''))
        fail('lacks Cache-Control: no-cache, so files of two versions may meet');

    // Each page states its own policy, which the header repeats for the worker.
    const page = file.startsWith('second-opinion') ? 'second-opinion.html' : 'index.html';
    policies[page] ??= /http-equiv="Content-Security-Policy"\s+content="([^"]+)"/.exec(
        page === file ? body : await fetch(new URL(page, base)).then((each) => each.text())
    )?.[1];
    const expected = policies[page] && `${policies[page]}; frame-ancestors 'none'`;
    const header = response.headers.get('Content-Security-Policy');
    if (!expected) fail(`cannot be compared, because ${page} states no policy`);
    else if (!header) fail('lacks the header Content-Security-Policy');
    else if (header !== expected) fail(`has another Content-Security-Policy than ${page} demands:\n    ${header}`);

    if (option) continue;
    const built = await readFile(new URL(`../dist/${file}`, import.meta.url), 'utf8').catch(() => null);
    if (built === null) fail('cannot be compared, because dist/ is missing. Build first or add --headers-only');
    else if (unify(built) !== unify(body)) fail(`differs from dist/${file}`);
}

// Only this computer may do without.
if (base.protocol !== 'https:' && !['localhost', '127.0.0.1', '[::1]'].includes(base.hostname))
    failures.push(`${base} is not encrypted. Use HTTPS`);

if (failures.length > 0) {
    console.error(failures.map((failure) => `✕ ${failure}`).join('\n'));
    process.exitCode = 1;
} else console.log(`✓ ${base} serves the validator with all headers`);
