import { appendFileSync, readFileSync } from 'node:fs';
import { relative } from 'node:path';

const minimum = { lines: 95, statements: 92, functions: 95, branches: 85 };
const fileLines = 80;
const { total, ...files } = JSON.parse(readFileSync(process.argv[2] ?? 'coverage/coverage-summary.json', 'utf8'));
if (!total || !Object.keys(files).length) throw new Error('Empty coverage report.');

const summary = ['## TypeScript coverage', '', '| Metric | Actual | Minimum |', '| --- | ---: | ---: |'];
function check(name, metric, floor) {
    if (!metric?.total || !Number.isFinite(metric.pct)) throw new Error(`Missing coverage for ${name}.`);
    if (metric.pct < floor) {
        console.error(`${name} coverage is ${metric.pct}%, below the required ${floor}%.`);
        process.exitCode = 1;
    }
}

for (const [name, floor] of Object.entries(minimum)) {
    check(name, total[name], floor);
    summary.push(`| ${name} | ${total[name].pct}% | ${floor}% |`);
}
for (const [file, metrics] of Object.entries(files)) {
    check(`${relative(process.cwd(), file)} line`, metrics.lines, fileLines);
}
const lowest = Math.min(...Object.values(files).map((metrics) => metrics.lines.pct));
summary.push(`| Lowest file (lines) | ${lowest}% | ${fileLines}% |`, '');
console.log(summary.join('\n'));
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary.join('\n'));
