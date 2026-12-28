// The deployment promise of this project is "copy these files onto a web server".
// This checks that the build keeps it: the validator is three files, the second
// opinion adds two, and no page fetches anything from elsewhere.

import { readdir, readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dist = fileURLToPath(new URL('../dist', import.meta.url));
const expected = ['index.html', 'second-opinion.html', 'second-opinion.js', 'styles.css', 'validator.js'];
const failures = [];

const files = (await readdir(dist)).sort();
if (files.join() !== expected.join())
    failures.push(`dist/ holds [${files.join(', ')}], expected exactly [${expected.join(', ')}]`);

for (const name of expected)
    if ((await stat(join(dist, name)).catch(() => ({ size: 0 }))).size === 0)
        failures.push(`dist/${name} is missing or empty`);

for (const [page, script, scriptPolicy] of [
    ['index.html', 'validator.js', "script-src 'self'"],
    // Only the second opinion may run WebAssembly, and it may still connect to nothing.
    ['second-opinion.html', 'second-opinion.js', "script-src 'self' 'wasm-unsafe-eval'"],
]) {
    const html = await readFile(join(dist, page), 'utf8').catch(() => '');

    if (!/<link[^>]+href="styles\.css"/.test(html)) failures.push(`${page} does not load styles.css`);
    if (!html.includes(`<script src="${script}"`)) failures.push(`${page} does not load ${script}`);

    for (const [, attribute, url] of html.matchAll(/<(?:script|link)\b[^>]*\b(src|href)="([^"]+)"/g))
        if (/^(https?:)?\/\//i.test(url)) failures.push(`${page} loads ${attribute}="${url}" from another host`);

    // The page promises to upload nothing. Its policy makes the browser enforce
    // that, but only for what follows it in the document.
    const policy = /<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"/.exec(html);
    if (!policy) {
        failures.push(`${page} has no Content Security Policy`);
        continue;
    }
    const directives = policy[1].split(';').map((directive) => directive.trim());
    for (const required of ["default-src 'none'", scriptPolicy, "connect-src 'none'", "form-action 'none'"])
        if (!directives.includes(required)) failures.push(`the Content Security Policy of ${page} lacks ${required}`);
    if (/unsafe-|https?:|\*/.test(policy[1].replace(scriptPolicy, '')))
        failures.push(`the Content Security Policy of ${page} allows more than this host`);
    if (html.search(/<(script|link)\b/) < policy.index)
        failures.push(`${page} loads a file before its Content Security Policy`);
}

// The licence notices of the bundled packages travel only inside the bundles,
// so a minifier setting that strips the banner would quietly break the
// licences of everything the pages ship.
for (const script of ['validator.js', 'second-opinion.js']) {
    const bundle = await readFile(join(dist, script), 'utf8').catch(() => '');
    const banner = bundle.slice(0, bundle.indexOf('*/'));

    if (!banner.startsWith('/*!\n * Metrological CBOR Validator'))
        failures.push(`${script} does not start with its licence banner`);
    for (const name of ['@vanaheimr/metrological-cbor', '@vanaheimr/cose'])
        if (!banner.includes(` * ${name} `)) failures.push(`the licence banner of ${script} does not name ${name}`);
    if (/ \* @noble\/\S+ \S+ — MIT/.test(banner) && !banner.includes('Permission is hereby granted'))
        failures.push(`${script} bundles MIT-licensed code without the MIT permission notice`);
    // Base64 of the bytes every WebAssembly module starts with.
    if (bundle.includes('AGFzbQEAAAA') !== (script === 'second-opinion.js'))
        failures.push(`${script} ${script === 'validator.js' ? 'contains' : 'lacks'} the WebAssembly module`);
    if (script === 'second-opinion.js')
        for (const text of ['vanaheimr-cose ', 'curve25519-dalek ', 'Redistributions in binary form'])
            if (!banner.includes(text)) failures.push(`the licence banner of ${script} lacks "${text.trim()}"`);
}

if (failures.length > 0) {
    console.error(failures.map((failure) => `✕ ${failure}`).join('\n'));
    process.exit(1);
}

console.log(`✓ dist/ holds exactly ${expected.join(', ')} and loads nothing from elsewhere`);
