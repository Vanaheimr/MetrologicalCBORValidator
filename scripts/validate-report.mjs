import { readFileSync } from 'node:fs';
import { reportErrors, validateReport } from './report-schema.mjs';

if (process.argv.length !== 3) {
    console.error('Usage: npm run validate:report -- <report.json>');
    process.exitCode = 2;
} else {
    try {
        const report = JSON.parse(readFileSync(process.argv[2], 'utf8'));
        if (validateReport(report)) {
            console.log('Report matches the version 1 schema.');
        } else {
            console.error(reportErrors());
            process.exitCode = 1;
        }
    } catch (error) {
        console.error(error.message);
        process.exitCode = 2;
    }
}
