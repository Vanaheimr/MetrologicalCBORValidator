import { readFileSync } from 'node:fs';
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';

const schema = JSON.parse(
    readFileSync(new URL('../schemas/validation-report-v1.schema.json', import.meta.url), 'utf8')
);
const ajv = new Ajv2020({ strict: true, allErrors: true, ownProperties: true });
addFormats(ajv, ['date-time']);
export const validateReport = ajv.compile(schema);

export function reportErrors() {
    return ajv.errorsText(validateReport.errors, { separator: '\n', dataVar: 'report' });
}
