// Serves dist/ over HTTP, the way a web server would after its files were
// copied onto it. No dependencies, so the browser tests and the local
// preview need nothing beyond Node itself.

import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { basename, extname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = process.env.VALIDATOR_COVERAGE_DIR
    ? resolve(process.env.VALIDATOR_COVERAGE_DIR, 'site')
    : fileURLToPath(new URL('../dist', import.meta.url));
const port = Number(process.env.PORT ?? process.argv[2] ?? 8137);

const contentTypes = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
};

// The policy of the page does not cover its worker, which only obeys the header
// it is served with. Send the policy of its page with every file, as a host should.
async function contentSecurityPolicy(file) {
    const page = basename(file).startsWith('second-opinion.') ? 'second-opinion.html' : 'index.html';
    const html = await readFile(join(root, page), 'utf8').catch(() => '');
    const policy = /http-equiv="Content-Security-Policy"\s+content="([^"]+)"/.exec(html)?.[1];
    return policy ? { 'Content-Security-Policy': `${policy}; frame-ancestors 'none'` } : {};
}

createServer(async (request, response) => {
    const path = decodeURIComponent(new URL(request.url, 'http://localhost').pathname);
    const file = resolve(join(root, path.endsWith('/') ? `${path}index.html` : path));

    if (file !== root && !file.startsWith(root + sep)) {
        response.writeHead(403).end();
        return;
    }

    try {
        const body = await readFile(file);
        response.writeHead(200, {
            'Content-Type': contentTypes[extname(file)] ?? 'application/octet-stream',
            'Cache-Control': 'no-cache',
            'X-Content-Type-Options': 'nosniff',
            ...(await contentSecurityPolicy(file)),
        });
        response.end(body);
    } catch {
        response.writeHead(404, { 'Content-Type': 'text/plain' }).end('Not found');
    }
}).listen(port, () => console.log(`Serving ${root} at http://localhost:${port}/`));
