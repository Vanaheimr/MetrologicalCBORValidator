// What a release promises: documents that match the pages, and one version everywhere.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), 'utf8').replaceAll('\r\n', '\n');

test('the documented policies are those of the pages', () => {
    const [validator, opinion] = ['src/index.html', 'src/second-opinion.html'].map(
        (page) =>
            `${/http-equiv="Content-Security-Policy"\s+content="([^"]+)"/.exec(read(page))[1]}; frame-ancestors 'none'`
    );
    const quoted = (path) => read(path).match(/default-src 'none';[^"\n]+/g);
    assert.deepEqual(quoted('README.md'), [validator, opinion]);
    // nginx, Apache and Caddy
    assert.deepEqual(quoted('docs/deployment.md'), [validator, opinion, validator, opinion, validator, opinion]);
});

test('the changelog describes the version of the package', () => {
    const { version } = JSON.parse(read('package.json'));
    const lock = JSON.parse(read('package-lock.json'));
    assert.equal(lock.version, version);
    assert.equal(lock.packages[''].version, version);
    assert.ok(read('CHANGELOG.md').includes(`\n## [${version}] - `), `CHANGELOG.md has no section for ${version}`);
});
