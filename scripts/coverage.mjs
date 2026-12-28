import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire, stripTypeScriptTypes } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import istanbul from 'istanbul-lib-coverage';
import instrument from 'istanbul-lib-instrument';
import report from 'istanbul-lib-report';
import reports from 'istanbul-reports';
import webpack from 'webpack';
import config from '../webpack.config.js';

const require = createRequire(import.meta.url);
const coverage = istanbul.createCoverageMap();
const output = resolve('coverage');
mkdirSync(output, { recursive: true });
const work = mkdtempSync(join(output, 'run-'));
const raw = join(work, 'raw');

function prepareSources() {
    const instrumenter = instrument.createInstrumenter({
        esModules: true,
        coverageGlobalScope: 'globalThis',
        coverageGlobalScopeFunc: false,
    });
    for (const name of readdirSync('src', { recursive: true })) {
        if (!name.endsWith('.ts') || name.endsWith('.d.ts')) continue;
        const original = resolve('src', name);
        // Strip mode keeps line and column numbers in the original TypeScript.
        const js = stripTypeScriptTypes(readFileSync(original, 'utf8'), { mode: 'strip' });
        const code = instrumenter.instrumentSync(js, original);
        const destination = join(work, 'src', name);
        mkdirSync(dirname(destination), { recursive: true });
        writeFileSync(destination, code);
        // Seed untouched files with zero hits, including modules outside the import graph.
        coverage.addFileCoverage(instrumenter.lastFileCoverage());
    }
}

function build() {
    return new Promise((accept, reject) => {
        webpack(
            {
                ...config,
                entry: Object.fromEntries(
                    Object.entries(config.entry).map(([name, file]) => [
                        name,
                        ['./scripts/coverage-browser.mjs', join(work, file)],
                    ])
                ),
                output: { ...config.output, path: join(work, 'site') },
                optimization: { minimize: false },
            },
            (error, stats) => {
                if (error) reject(error);
                else if (stats.hasErrors()) reject(new Error(stats.toString({ all: false, errors: true })));
                else accept();
            }
        );
    });
}

function run(args) {
    const result = spawnSync(process.execPath, args, {
        stdio: 'inherit',
        env: { ...process.env, VALIDATOR_COVERAGE_DIR: work, BROWSERS: 'chromium' },
    });
    if (result.error) throw result.error;
    if (result.status !== 0) throw new Error(`Coverage test run failed: ${args.join(' ')}`);
}

try {
    mkdirSync(raw);
    prepareSources();
    await build();
    run(['--experimental-strip-types', '--import', './scripts/coverage-node.mjs', '--test', 'tests/*.test.mjs']);
    run([require.resolve('@playwright/test/cli'), 'test']);
    const files = readdirSync(raw);
    for (const suite of ['node', 'browser']) {
        if (!files.some((file) => file.startsWith(suite + '-'))) throw new Error(`No coverage from ${suite}`);
    }
    for (const file of files) coverage.merge(JSON.parse(readFileSync(join(raw, file), 'utf8')));
    coverage.filter((file) => coverage.fileCoverageFor(file).toSummary().statements.total > 0);
    const context = report.createContext({ dir: output, coverageMap: coverage });
    for (const format of ['text', 'html', 'lcovonly', 'json-summary']) reports.create(format).execute(context);
} finally {
    rmSync(work, { recursive: true, force: true });
}
