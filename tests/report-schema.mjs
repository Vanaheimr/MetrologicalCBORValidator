import assert from 'node:assert/strict';
import { reportErrors, validateReport } from '../scripts/report-schema.mjs';

// The public v1 schema also accepts reports from before diagnostics were added.
export function assertCurrentReport(report) {
    assert.ok(validateReport(report), reportErrors());
    assert.ok(Array.isArray(report.diagnostics), 'Current exports must include diagnostics');
    if (report.document)
        assert.ok('externalAadBytes' in report.document, 'Current exports must include externalAadBytes');
}
