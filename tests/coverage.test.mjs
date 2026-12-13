import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const check = fileURLToPath(new URL('../scripts/check-coverage.mjs', import.meta.url));

test('coverage accepts the minimums and rejects each shortfall and missing data', (t) => {
    const path = join(tmpdir(), `coverage-${randomUUID()}.json`);
    t.after(() => unlinkSync(path));
    const metric = (pct) => ({ total: 100, covered: pct, pct });
    const total = { lines: metric(95), statements: metric(92), functions: metric(95), branches: metric(85) };
    const file = 'src/example.ts';
    const report = { total, [file]: { lines: metric(80) } };

    function run(data, error) {
        writeFileSync(path, JSON.stringify(data));
        const result = spawnSync(process.execPath, [check, path], {
            encoding: 'utf8',
            env: { ...process.env, GITHUB_STEP_SUMMARY: '' },
        });
        assert.equal(result.status, error ? 1 : 0, result.stderr);
        if (error) assert.ok(result.stderr.includes(error), result.stderr);
    }

    run(report);
    for (const [key, { pct }] of Object.entries(total)) {
        run({ ...report, total: { ...total, [key]: metric(pct - 1) } }, `${key} coverage is`);
    }
    run({ total, [file]: { lines: metric(79) } }, 'example.ts line coverage');
    run({ total }, 'Empty coverage report');
    run({ ...report, total: { ...total, branches: undefined } }, 'Missing coverage for branches');
});
