import { McborError, mcborToJson, mcborToJsonText, parseMetrologicalValue } from '@vanaheimr/metrological-cbor';
import { checkOutput, MAX_OUTPUT } from './limits.ts';
import { jsonTag } from './conversion.ts';
import type { CborValue, ToJsonOptions } from '@vanaheimr/metrological-cbor';
import type { JsonDisplay } from './model.ts';
import { errorMessage } from './errors.ts';

const escapeHtml = (text: string) => text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
const readingCache = new Map<string, boolean>();

function looksLikeReading(text: string) {
    if (readingCache.has(text)) return readingCache.get(text);
    let result;
    try {
        parseMetrologicalValue(text);
        result = true;
    } catch {
        result = false;
    }
    if (readingCache.size > 5000) readingCache.clear();
    readingCache.set(text, result);
    return result;
}

export const JSON_TOKEN = /\s+|("(?:[^"\\]|\\.)*")|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|(true|false)|(null)|([{}[\],:])/y;

/**
 * Indents JSON text and highlights it, working on the text rather than on a
 * parsed value: JSON.parse would round every integer beyond 2^53, and the
 * JSON text of metrological-text.md §3.1 writes them with all their digits.
 */
function prettyJson(text: string) {
    const tokens: { kind: string; token: string }[] = [];
    JSON_TOKEN.lastIndex = 0;
    while (JSON_TOKEN.lastIndex < text.length) {
        const match = JSON_TOKEN.exec(text);
        if (!match) throw new Error(`Unexpected JSON text at position ${JSON_TOKEN.lastIndex}.`);
        const [token, string, number, bool, nil, punctuation] = match;
        if (string) tokens.push({ kind: 'str', token });
        else if (number) tokens.push({ kind: 'num', token });
        else if (bool) tokens.push({ kind: 'bool', token });
        else if (nil) tokens.push({ kind: 'null', token });
        else if (punctuation) tokens.push({ kind: 'punct', token });
    }

    let plain = '';
    let html = '';
    let depth = 0;
    const emit = (raw: string, marked = escapeHtml(raw)) => {
        plain += raw;
        html += marked;
    };
    const newline = () => emit('\n' + '  '.repeat(depth));

    tokens.forEach(({ kind, token }, index) => {
        const next = tokens[index + 1]?.token;
        switch (token) {
            case '{':
            case '[':
                emit(token);
                if (next === '}' || next === ']') return;
                depth++;
                newline();
                return;
            case '}':
            case ']':
                if (tokens[index - 1]?.token !== '{' && tokens[index - 1]?.token !== '[') {
                    depth--;
                    newline();
                }
                emit(token);
                return;
            case ',':
                emit(',');
                newline();
                return;
            case ':':
                emit(': ');
                return;
        }
        if (kind === 'str' && next === ':') {
            emit(token, `<span class="j-key">${escapeHtml(token)}</span>`);
            return;
        }
        if (kind === 'str' && looksLikeReading(JSON.parse(token))) {
            emit(token, `<span class="j-str j-reading" title="metrological reading">${escapeHtml(token)}</span>`);
            return;
        }
        emit(token, `<span class="j-${kind}">${escapeHtml(token)}</span>`);
    });

    return { plain, html };
}

const toJsonOptions: ToJsonOptions = {
    maxOutputLength: MAX_OUTPUT,
    bytes: 'hex',
    bigIntegers: 'string',
    mapKeys: 'stringify',
    floats: 'number',
    onUnknownTag: (tag, inner) => ({
        'cbor:tag': jsonTag(tag),
        'cbor:content': mcborToJson(inner, toJsonOptions),
    }),
};

/**
 * The JSON panel. The JSON text of metrological-text.md §3.1 where the
 * document has one. Canonical text omits k=1, so preserve the original
 * bytes for verification. The fallback is an extended rendering which also
 * shows what JSON cannot hold (integer keys, undefined, unknown tags, …) and
 * says that it is not that text.
 */
export function prepareJson(value: CborValue): JsonDisplay {
    let text;
    let note = '';
    try {
        text = mcborToJsonText(value, { maxOutputLength: MAX_OUTPUT });
    } catch (specError) {
        // A limit applies to both representations. Never retry a failed budget.
        if (specError instanceof McborError && specError.code === 'ERR_JSON_LIMIT_EXCEEDED') throw specError;
        try {
            text = JSON.stringify(mcborToJson(value, toJsonOptions)) ?? '';
        } catch (error) {
            if (error instanceof McborError && error.code === 'ERR_JSON_LIMIT_EXCEEDED') throw error;
            return { plain: '', error: `No JSON representation: ${errorMessage(error)}` };
        }
        const reason = errorMessage(specError).replace(/\s*(?:Pass|Set) [a-zA-Z]+ [^.]*\./g, '');
        note =
            `Not expressible as the JSON text of metrological-text.md §3.1 — ${reason} ` +
            'Shown with byte strings in hexadecimal, large integers and large tag numbers as strings, ' +
            'other keys in diagnostic notation and unknown tags as {"cbor:tag", "cbor:content"}.';
    }

    const pretty = prettyJson(checkOutput(text));
    checkOutput(pretty.plain);
    // Preserve the entire JSON text without thousands of highlighting spans.
    const html = pretty.plain.length > 16_384 ? null : checkOutput(pretty.html);
    return { plain: pretty.plain, html, note };
}
