/*
 * Metrological CBOR Validator
 *
 * Two directions, one page:
 *
 *   CBOR → JSON   Paste CBOR as hexadecimal (or Base64), get the parse tree,
 *                 the JSON text of metrological-text.md §3.1 with every
 *                 tag-44252 reading as one text ("230 V",
 *                 "(230.00 ±0.12) V, k=2", …), the diagnostic notation of
 *                 RFC 8949 §8, and the verdict on every COSE signature.
 *
 *   JSON → CBOR   Paste JSON, get deterministic CBOR under §3.2 of the same
 *                 document: strings that read as metrological values become
 *                 CBOR tag 44252, and every number keeps the digits it was
 *                 written with.
 *
 * Everything runs locally in the browser.
 */

import {
    decode as decodeCbor,
    bytesToHex,
    hexToBytes,
    diagnostic,
    walk,
    mcborToJson,
    mcborToJsonText,
    jsonToMcbor,
    jsonTextToMcbor,
    metrologicalValueFromCbor,
    formatMetrologicalValue,
    parseMetrologicalValue,
    metrologicalValue,
    encodeMetrologicalValue,
    decimal,
    integer,
    unitById,
    uncertainty,
    prefixName,
    prefixSymbol,
    effectiveCoverageFactor,
    standardUncertainty,
    scaleOf,
    compareDecimal,
    formatDecimal,
    UnitRegistry,
    Units,
    SIPrefix,
    METROLOGICAL_VALUE_TAG,
    McborError,
    cbor,
} from '@vanaheimr/metrological-cbor';

import {
    CoseSign1,
    CoseSign,
    CoseKey,
    CoseCurves,
    CoseAlgorithms,
    CoseHeaders,
    CoseCertificateChain,
    X509Certificate,
    HeaderLabel,
    label,
    algorithmById,
    headerLabelName,
} from '@vanaheimr/cose';

import { checkJson, checkOutput, decoderLimits, inspectDocument, limit, LimitError } from './limits.mjs';

import {
    parseBinaryInput,
    base64ToBytes,
    formatScaled,
    jsonTag,
    compareEncoding,
    validateFileSize,
} from './conversion.mjs';
import { locateBytes } from './offsets.mjs';
import { markRange, inspectBytes } from './inspector.js';
import { isFailed, isVerified, validationReport, verificationOptions } from './report.mjs';

const { isTagged } = cbor;

//  ------------------------------------------------------------------
//  Static knowledge: tag names, COSE structure roles, uncertainty keys
//  ------------------------------------------------------------------

const TAG_NAMES = {
    0: 'standard date/time string',
    1: 'epoch-based date/time',
    2: 'unsigned bignum',
    3: 'negative bignum',
    4: 'decimal fraction',
    5: 'bigfloat',
    16: 'COSE_Encrypt0',
    17: 'COSE_Mac0',
    18: 'COSE_Sign1',
    21: 'expected base64url encoding',
    22: 'expected base64 encoding',
    23: 'expected base16 encoding',
    24: 'encoded CBOR data item',
    32: 'URI',
    36: 'MIME message',
    96: 'COSE_Encrypt',
    97: 'COSE_Mac',
    98: 'COSE_Sign',
    55799: 'self-described CBOR',
    44252: 'Metrological value (mCBOR)',
};

const COSE_TAGS = {
    16: { name: 'COSE_Encrypt0', roles: ['protected', 'unprotected', 'ciphertext'] },
    17: { name: 'COSE_Mac0', roles: ['protected', 'unprotected', 'payload', 'tag'] },
    18: { name: 'COSE_Sign1', roles: ['protected', 'unprotected', 'payload', 'signature'] },
    96: { name: 'COSE_Encrypt', roles: ['protected', 'unprotected', 'ciphertext', 'recipients'] },
    97: { name: 'COSE_Mac', roles: ['protected', 'unprotected', 'payload', 'tag', 'recipients'] },
    98: { name: 'COSE_Sign', roles: ['protected', 'unprotected', 'payload', 'signatures'] },
};

const SIGNATURE_ROLES = ['protected', 'unprotected', 'signature'];
const RECIPIENT_ROLES = ['protected', 'unprotected', 'ciphertext', 'recipients'];

const MCBOR_ROLES = ['value', 'unit', 'prefix', 'uncertainty'];

const UNCERTAINTY_KEYS = {
    1: 'magnitude',
    2: 'coverage factor',
    3: 'coverage probability',
    4: 'distribution',
    5: 'degrees of freedom',
};

const DISTRIBUTION_NAMES = {
    1: 'normal',
    2: 'rectangular',
    3: 'triangular',
    4: 'u-shaped',
    5: 'student-t',
};

const MAX_TREE_NODES = 4000;
const MAX_SIGNATURES = 256;
const MAX_KEY_BYTES = 64 * 1024;

//  ------------------------------------------------------------------
//  Small helpers
//  ------------------------------------------------------------------

const $ = (id) => document.getElementById(id);

function h(tag, className, ...children) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    for (const child of children) {
        if (child == null) continue;
        element.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return element;
}

const escapeHtml = (text) => text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');

const utf8 = (text) => new TextEncoder().encode(text);

function printableBytes(bytes) {
    if (bytes.length === 0 || bytes.length > 64) return null;
    for (const b of bytes) if (b < 0x20 || b > 0x7e) return null;
    return new TextDecoder().decode(bytes);
}

function formatFloat(value, width) {
    const text =
        Number.isFinite(value) && Number.isInteger(value) && Math.abs(value) < 1e15 ? `${value}.0` : String(value);
    return { text, kind: `float${width * 8}` };
}

/** A CBOR path from walk() as a readable pointer, e.g. `$.energy[0]`. */
function formatPath(prefix, path) {
    let result = prefix;
    for (const segment of path) {
        if (segment.kind === 'index') result += `[${segment.index}]`;
        else if (segment.kind === 'key')
            result += segment.key.type === 'text' ? `.${segment.key.value}` : `[${diagnostic(segment.key)}]`;
        // tag segments add no name of their own
    }
    return result.length > 512 ? result.slice(0, 509) + '…' : result;
}

//  ------------------------------------------------------------------
//  Collecting metrological readings, COSE payloads included
//  ------------------------------------------------------------------

/**
 * The standard uncertainty u = U/k of a reading whose coverage factor is not
 * 1, e.g. `u = 0.060 V (U/k, k=2)`, or null.
 *
 * The library leaves the scale to the caller, because most quotients have no
 * exact decimal form. This shows u exactly where a few more digits than the
 * magnitude has suffice, and rounded to two more digits — marked ≈ — where
 * they do not.
 */
function standardUncertaintyNote(reading) {
    const stated = reading.uncertainty;
    if (!stated) return null;

    const k = effectiveCoverageFactor(stated);
    if (compareDecimal(k, integer(1)) === 0) return null;

    const base = Math.max(scaleOf(stated.magnitude), 0) + 1;
    const precise = standardUncertainty(stated, { scale: base + 24, rounding: 'half-even' });
    let shown = null;
    for (let scale = base; scale <= base + 6 && !shown; scale++) {
        const candidate = standardUncertainty(stated, { scale, rounding: 'half-even' });
        if (compareDecimal(candidate, precise) === 0) shown = candidate;
    }
    const exact = shown !== null;
    shown ??= standardUncertainty(stated, { scale: base + 1, rounding: 'half-even' });

    const quantity = formatMetrologicalValue(
        metrologicalValue({ value: shown, unit: reading.unit, prefix: reading.prefix })
    );
    return `u ${exact ? '=' : '≈'} ${quantity} (U/k, k=${formatDecimal(k)})`;
}

function collectReadings(value, strict, embedded, list, prefix = '$') {
    walk(value, (item, path) => {
        if (isTagged(item, METROLOGICAL_VALUE_TAG)) {
            if (list.length >= 1000) limit('More than 1,000 metrological readings.');
            const where = formatPath(prefix, path);
            try {
                const reading = metrologicalValueFromCbor(item, { strict });
                let note = null;
                try {
                    note = standardUncertaintyNote(reading);
                } catch {
                    /* a reading the codec accepts is shown even where u cannot be */
                }
                list.push({ ok: true, text: formatMetrologicalValue(reading), note, path: where });
            } catch (error) {
                list.push({ ok: false, text: error.message, path: where, error });
            }
            return;
        }

        // Look inside COSE payloads, which are byte strings wrapping CBOR.
        if (item.type === 'tag' && COSE_TAGS[Number(item.tag)] && item.value.type === 'array') {
            const roles = COSE_TAGS[Number(item.tag)].roles;
            const payloadIndex = roles.indexOf('payload');
            const payload = payloadIndex >= 0 ? item.value.items[payloadIndex] : undefined;
            if (embedded.has(payload))
                collectReadings(embedded.get(payload), false, embedded, list, formatPath(prefix, path) + ' » payload');
        }
    });
    return list;
}

//  ------------------------------------------------------------------
//  The parse tree
//  ------------------------------------------------------------------

const chip = (text, kind = '') => h('span', `chip ${kind}`.trim(), text);
const badge = (text, kind = 'badge-info') => h('span', `badge ${kind}`, text);

function keyElement(key, ctx) {
    const parts = [];
    if (key.type === 'text') parts.push(h('span', 'key', JSON.stringify(key.value)));
    else if (key.type === 'int') parts.push(h('span', 'key key-int', key.value.toString()));
    else parts.push(h('span', 'key key-complex', diagnostic(key)));

    if (ctx.headerMap && key.type === 'int') {
        const name = headerLabelName(key);
        if (name && !/^-?\d+$/.test(name)) parts.push(badge(name, 'badge-cose'));
    }
    if (ctx.uncertaintyMap && key.type === 'int') {
        const name = UNCERTAINTY_KEYS[Number(key.value)];
        if (name) parts.push(badge(name, 'badge-role'));
    }

    markRange(parts[0], ctx.state.locations.get(key));
    parts.push(h('span', 'colon', ':'));
    return parts;
}

function roleBadgeFor(role) {
    if (!role) return null;
    const label = { signatures: 'signatures', recipients: 'recipients' }[role] ?? role;
    return badge(label, MCBOR_ROLES.includes(role) ? 'badge-role' : 'badge-cose');
}

function leafNode(ctx, parts, badges = []) {
    return h('div', 'node leaf', ...(ctx.label ?? []), ...parts, roleBadgeFor(ctx.role), ...badges);
}

function containerNode(ctx, summaryParts, badges, children, open = true) {
    const details = h('details', 'node');
    if (open) details.open = true;
    details.append(
        h('summary', null, ...(ctx.label ?? []), ...summaryParts, roleBadgeFor(ctx.role), ...badges),
        h('div', 'children', ...children)
    );
    return details;
}

function annotateUnit(item) {
    try {
        if (item.type === 'int') {
            const unit = UnitRegistry.standard.tryById(Number(item.value));
            if (unit) return badge(`${unit.symbol} — ${unit.name}`, 'badge-reading');
            return badge('unknown unit id', 'badge-warn');
        }
        if (item.type === 'text') {
            const unit = UnitRegistry.standard.bySymbol(item.value);
            return badge(unit.name, 'badge-reading');
        }
    } catch {
        return badge('unknown unit symbol', 'badge-warn');
    }
    return null;
}

function annotatePrefix(item) {
    if (item.type !== 'int') return null;
    const exponent = Number(item.value);
    if (exponent === 0) return badge('no prefix', 'badge-role');
    try {
        const name = prefixName(exponent);
        const symbol = prefixSymbol(exponent);
        return badge(`${name.toLowerCase()}${symbol ? ` (${symbol})` : ''} · 10^${exponent}`, 'badge-role');
    } catch {
        return badge('invalid prefix', 'badge-warn');
    }
}

function readingBadgeFor(tagValue, ctx) {
    try {
        const reading = metrologicalValueFromCbor(tagValue, { strict: ctx.state.strict });
        return badge(formatMetrologicalValue(reading), 'badge-reading');
    } catch (error) {
        return badge(error.message, 'badge-error');
    }
}

function coseSummaryFor(tagValue) {
    try {
        const message = CoseSign1.parse(tagValue);
        const parts = [];
        parts.push(message.algorithm ? message.algorithm.name : 'unknown algorithm');
        const kid = message.keyIdentifier;
        if (kid) {
            const printable = printableBytes(kid);
            parts.push(`kid ${printable ? `"${printable}"` : bytesToHex(kid)}`);
        }
        parts.push(message.isDetached ? 'detached payload' : `payload ${message.payload.length} bytes`);
        return badge(parts.join(' · '), 'badge-cose');
    } catch (error) {
        return badge(`not a valid COSE_Sign1: ${error.message}`, 'badge-warn');
    }
}

function renderBytes(value, ctx) {
    const bytes = value.value;
    const hex = bytesToHex(bytes);
    const size = chip(`${bytes.length} ${bytes.length === 1 ? 'byte' : 'bytes'}`, 'chip-size');
    const roleBadge = roleBadgeFor(ctx.role);
    const bareCtx = { ...ctx, role: undefined };

    const inner = ctx.state.embedded.get(value);
    if (inner) {
        const child = renderNode(inner, { state: ctx.state, headerMap: ctx.role === 'protected' });
        if (child) {
            return containerNode(
                bareCtx,
                [
                    chip('bytes', 'chip-type'),
                    size,
                    roleBadge,
                    badge('contains CBOR', 'badge-info'),
                    h('span', 'bytes-preview', shortHex(hex)),
                ],
                [],
                [h('div', 'decoded-caption', 'decoded content:'), child]
            );
        }
    }

    const empty = bytes.length === 0 ? badge(ctx.role === 'protected' ? 'empty bucket' : 'empty', 'badge-info') : null;

    return leafNode(
        bareCtx,
        [chip('bytes', 'chip-type'), size, roleBadge, empty, h('span', 'scalar mono bytes-hex', shortHex(hex))],
        []
    );
}

const shortHex = (hex) => (hex.length > 96 ? `${hex.slice(0, 96)}… (+${(hex.length - 96) / 2} bytes)` : hex);

function renderNode(value, ctx) {
    const state = ctx.state;
    if (state.count >= MAX_TREE_NODES) {
        state.truncated = true;
        return null;
    }
    state.count++;
    const node = buildNode(value, ctx);
    markRange(node.matches('details') ? node.firstElementChild : node, state.locations.get(value));
    return node;
}

function buildNode(value, ctx) {
    const { state } = ctx;
    switch (value.type) {
        case 'int':
            return leafNode(ctx, [chip('int', 'chip-type'), h('span', 'scalar mono num', value.value.toString())]);

        case 'text':
            return leafNode(ctx, [
                chip('text', 'chip-type'),
                h('span', 'scalar mono str', JSON.stringify(value.value)),
            ]);

        case 'bool':
            return leafNode(ctx, [chip('bool', 'chip-type'), h('span', 'scalar mono kw', String(value.value))]);

        case 'null':
            return leafNode(
                ctx,
                [chip('null', 'chip-type'), h('span', 'scalar mono kw', 'null')],
                [ctx.role === 'payload' ? badge('detached payload', 'badge-warn') : null]
            );

        case 'undefined':
            return leafNode(ctx, [chip('undefined', 'chip-type'), h('span', 'scalar mono kw', 'undefined')]);

        case 'simple':
            return leafNode(ctx, [chip('simple', 'chip-type'), h('span', 'scalar mono num', `simple(${value.value})`)]);

        case 'float': {
            const { text, kind } = formatFloat(value.value, value.width);
            return leafNode(ctx, [chip(kind, 'chip-type'), h('span', 'scalar mono num', text)]);
        }

        case 'bytes':
            return renderBytes(value, ctx);

        case 'array': {
            const children = value.items
                .map((item, index) => {
                    const childCtx = { state };
                    if (ctx.listOf) childCtx.roles = ctx.listOf;
                    const role = ctx.roles?.[index];
                    if (role) {
                        childCtx.role = role;
                        if (role === 'unprotected') childCtx.headerMap = true;
                        if (role === 'uncertainty') childCtx.uncertaintyMap = true;
                        if (role === 'signatures') childCtx.listOf = SIGNATURE_ROLES;
                        if (role === 'recipients') childCtx.listOf = RECIPIENT_ROLES;
                        if (role === 'unit' && item.type === 'array') childCtx.unitProduct = true;
                    }
                    const element = renderNode(item, childCtx);
                    if (element && role === 'unit') {
                        const annotation = annotateUnit(item);
                        if (annotation) appendBadge(element, annotation);
                    }
                    if (element && role === 'prefix') {
                        const annotation = annotatePrefix(item);
                        if (annotation) appendBadge(element, annotation);
                    }
                    return element;
                })
                .filter(Boolean);

            return containerNode(
                ctx,
                [
                    chip('array', 'chip-type'),
                    chip(`${value.items.length} ${value.items.length === 1 ? 'item' : 'items'}`, 'chip-size'),
                ],
                [],
                children,
                value.items.length <= 50
            );
        }

        case 'map': {
            const children = value.entries
                .map(([key, entryValue]) => {
                    if (state.count >= MAX_TREE_NODES) {
                        state.truncated = true;
                        return null;
                    }
                    const childCtx = { state, label: keyElement(key, ctx) };

                    if (
                        ctx.uncertaintyMap &&
                        key.type === 'int' &&
                        Number(key.value) === 4 &&
                        entryValue.type === 'int'
                    ) {
                        const name = DISTRIBUTION_NAMES[Number(entryValue.value)];
                        const element = renderNode(entryValue, childCtx);
                        if (element && name) appendBadge(element, badge(name, 'badge-role'));
                        return element;
                    }

                    if (ctx.headerMap && key.type === 'int') {
                        const label = Number(key.value);
                        if (label === 1 && entryValue.type === 'int') {
                            const algorithm = algorithmById(Number(entryValue.value));
                            const element = renderNode(entryValue, childCtx);
                            if (element && algorithm)
                                appendBadge(
                                    element,
                                    badge(algorithm.name + (algorithm.deprecated ? ' (deprecated)' : ''), 'badge-cose')
                                );
                            return element;
                        }
                        if ((label === 7 || label === 11) && entryValue.type === 'array') {
                            if (entryValue.items[0]?.type === 'array')
                                childCtx.listOf = SIGNATURE_ROLES; // several countersignatures
                            else childCtx.roles = SIGNATURE_ROLES; // a single one
                        }
                        if (label === 33 && entryValue.type === 'array') childCtx.role = undefined; // x5chain: leave generic
                    }

                    return renderNode(entryValue, childCtx);
                })
                .filter(Boolean);

            return containerNode(
                ctx,
                [
                    chip('map', 'chip-type'),
                    chip(`${value.entries.length} ${value.entries.length === 1 ? 'entry' : 'entries'}`, 'chip-size'),
                ],
                [],
                children,
                value.entries.length <= 50
            );
        }

        case 'tag': {
            const tagNumber = Number(value.tag);
            const badges = [];
            const name = TAG_NAMES[tagNumber];
            if (name && tagNumber !== 44252)
                badges.push(badge(name, COSE_TAGS[tagNumber] ? 'badge-cose' : 'badge-info'));

            const childCtx = { state };

            if (tagNumber === 44252) {
                badges.push(badge('Metrological value', 'badge-mcbor'));
                badges.push(readingBadgeFor(value, ctx));
                if (value.value.type === 'array') childCtx.roles = MCBOR_ROLES;
            }

            if (COSE_TAGS[tagNumber] && value.value.type === 'array') childCtx.roles = COSE_TAGS[tagNumber].roles;

            if (tagNumber === 18) badges.push(coseSummaryFor(value));

            if (tagNumber === 24) childCtx.embeddedCbor = true;

            if (
                (tagNumber === 4 || tagNumber === 5) &&
                value.value.type === 'array' &&
                value.value.items.length === 2 &&
                value.value.items[0].type === 'int' &&
                value.value.items[1].type === 'int'
            ) {
                const exponent = Number(value.value.items[0].value);
                const mantissa = value.value.items[1].value;
                if (tagNumber === 4) badges.push(badge(`= ${formatScaled(mantissa, exponent)}`, 'badge-role'));
                else badges.push(badge(`= ${mantissa} × 2^${exponent}`, 'badge-role'));
            }

            const child = renderNode(value.value, childCtx);
            return containerNode(ctx, [chip(`tag ${value.tag}`, 'chip-type chip-tag')], badges, child ? [child] : []);
        }

        default:
            return leafNode(ctx, [chip(value.type ?? 'unknown', 'chip-type')]);
    }
}

function appendBadge(element, badgeElement) {
    const target = element.matches('details') ? element.querySelector(':scope > summary') : element;
    target.append(badgeElement);
}

function renderTree(value, strict, embedded, locations) {
    const state = { count: 0, truncated: false, strict, embedded, locations };
    const container = $('tree');
    container.replaceChildren();
    const root = renderNode(value, { state });
    if (root) container.append(root);
    if (state.truncated)
        container.append(
            h('div', 'tree-truncated', `Rendering stopped after ${MAX_TREE_NODES} data items — the document continues.`)
        );
    $('treeMeta').textContent = `${state.count}${state.truncated ? '+' : ''} data items`;
}

//  ------------------------------------------------------------------
//  JSON rendering with reading highlighting
//  ------------------------------------------------------------------

const readingCache = new Map();

function looksLikeReading(text) {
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

const JSON_TOKEN = /\s+|("(?:[^"\\]|\\.)*")|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|(true|false)|(null)|([{}[\],:])/y;

/**
 * Indents JSON text and highlights it, working on the text rather than on a
 * parsed value: JSON.parse would round every integer beyond 2^53, and the
 * JSON text of metrological-text.md §3.1 writes them with all their digits.
 */
function prettyJson(text) {
    const tokens = [];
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
    const emit = (raw, marked = escapeHtml(raw)) => {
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

//  ------------------------------------------------------------------
//  Status line
//  ------------------------------------------------------------------

function setStatus(kind, message, details = []) {
    const status = $('status');
    status.className = `status ${kind}`;
    status.replaceChildren(
        h('span', 'status-icon', { ok: '✓', warn: '△', error: '✕', idle: '·' }[kind] ?? ''),
        h('span', 'status-message', message),
        ...details.map((text) => h('span', 'status-chip', text))
    );
}

function errorDetails(error) {
    const details = [];
    if (error instanceof McborError) {
        details.push(error.code);
        if (error.clause) details.push(`§${error.clause}`);
    }
    return details;
}

//  ------------------------------------------------------------------
//  Reading chips
//  ------------------------------------------------------------------

function renderReadings(readings) {
    const panel = $('readingsPanel');
    const list = $('readingChips');
    list.replaceChildren();
    if (readings.length === 0) {
        panel.hidden = true;
        return;
    }
    panel.hidden = false;
    $('readingsMeta').textContent = `${readings.length} × tag 44252`;
    for (const reading of readings) {
        list.append(
            h(
                'span',
                reading.ok ? 'reading-chip' : 'reading-chip reading-bad',
                h('code', null, reading.text),
                reading.note ? h('span', 'reading-note', reading.note) : null,
                h('span', 'reading-path', reading.path)
            )
        );
    }
}

//  ------------------------------------------------------------------
//  Signatures: COSE_Sign1 and COSE_Sign, checked where a key is known
//  ------------------------------------------------------------------

/**
 * Reads one key: a COSE_Key, or an X.509 certificate as DER. A certificate is
 * also a trust anchor for messages that carry a chain.
 */
function readOneKey(bytes) {
    // DER begins with a SEQUENCE; a COSE_Key is a map and never does.
    if (bytes[0] === 0x30) {
        const certificate = X509Certificate.parse(bytes);
        return {
            key: certificate.publicKey,
            anchor: certificate,
            kid: null,
            description: `certificate ${certificate.subject}`,
        };
    }

    const key = CoseKey.parse(bytes);
    const kid = key.keyIdentifier ? (printableBytes(key.keyIdentifier) ?? bytesToHex(key.keyIdentifier)) : null;
    return {
        key: key.isPrivate ? key.publicKey() : key,
        anchor: null,
        kid: key.keyIdentifier,
        description:
            `COSE_Key${kid ? ` "${kid}"` : ''}${key.curve ? ` on ${key.curve.name}` : ''}` +
            (key.isPrivate ? ' (private — only its public half is used)' : ''),
    };
}

/**
 * Reads the verification key field: one key or several — a message and its
 * countersignature are signed by different parties. Certificates in PEM may
 * stand anywhere; other keys, as hexadecimal or Base64, are separated by an
 * empty line, or stand one per line.
 */
function readVerificationKey(text) {
    const verification = { keys: [], error: null };

    const pems = [...text.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g)];
    const rest = text.replace(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g, '\n\n');

    try {
        for (const pem of pems) verification.keys.push(readOneKey(base64ToBytes(pem[1].replace(/\s+/g, ''))));

        for (const block of rest
            .split(/\n\s*\n/)
            .map((part) => part.trim())
            .filter(Boolean)) {
            // A block is one key, perhaps wrapped over several lines — or,
            // failing that, one key on each of its lines.
            try {
                verification.keys.push(readOneKey(parseBinaryInput(block).bytes));
            } catch (error) {
                const lines = block
                    .split(/\n/)
                    .map((line) => line.trim())
                    .filter(Boolean);
                if (lines.length < 2) throw error;
                try {
                    verification.keys.push(...lines.map((line) => readOneKey(parseBinaryInput(line).bytes)));
                } catch {
                    throw error;
                }
            }
        }
    } catch (error) {
        verification.keys = [];
        verification.error = error.message;
    }
    return verification;
}

const formatDate = (date) => date.toISOString().slice(0, 10);
const kidText = (kid) => (printableBytes(kid) ? `"${printableBytes(kid)}"` : bytesToHex(kid));
const describeKid = (kid) => (kid ? ` · kid ${kidText(kid)}` : '');
const sameBytes = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i]);

const passed = (text) => ({ kind: 'ok', text });
const failed = (text) => ({ kind: 'error', text });
const pending = (text) => ({ kind: 'idle', text });

const NO_KEY = "Not checked: no key. Paste the signer's public key — a COSE_Key, or an X.509 certificate — above.";

/**
 * Checks one signature against the keys supplied. A key identifier is only a
 * hint, but it says which of several keys to try: a COSE_Key that names a
 * different one is passed over, and a signature none of whose candidates is
 * left stays unchecked rather than failed — the person may simply not have
 * the countersigner's key. Returns null when no key was supplied at all.
 */
function checkWithSuppliedKeys(supplied, kid, verify) {
    if (supplied.keys.length === 0) return null;

    const candidates = supplied.keys.filter((entry) => !kid || !entry.kid || sameBytes(entry.kid, kid));
    if (candidates.length === 0)
        return pending(`Not checked: none of the keys you supplied has its key identifier, ${kidText(kid)}.`);

    const reasons = [];
    for (const candidate of candidates) {
        const result = verify(candidate.key);
        if (result.verified) return passed(`Verified with the ${candidate.description} you supplied.`);
        reasons.push(result.reason);
    }

    return candidates.length === 1
        ? failed(`Does not verify with the ${candidates[0].description} you supplied: ${reasons[0]}`)
        : failed(
              `Verifies with none of the ${candidates.length} keys you supplied: ${[...new Set(reasons)].join(' ')}`
          );
}

function checkSign1(message, path, supplied, options) {
    const entry = {
        path,
        title: `COSE_Sign1 · ${message.algorithm?.name ?? 'algorithm unknown'}${describeKid(message.keyIdentifier)}`,
        lines: [],
    };

    if (message.isDetached && options.detachedPayload == null) {
        entry.lines.push(pending('The payload is detached — import the original payload to verify this signature.'));
        return entry;
    }

    let chain;
    try {
        chain = message.certificateChain;
    } catch (error) {
        entry.lines.push(failed(`Invalid certificate chain. ${error.message}`));
        return entry;
    }

    const anchors = supplied.keys.map((key) => key.anchor).filter(Boolean);
    if (!chain || !anchors.length) {
        const line = checkWithSuppliedKeys(supplied, message.keyIdentifier, (key) => message.verify(key, options));
        if (line) entry.lines.push(line);
    }

    if (!chain) {
        if (!entry.lines.length) entry.lines.push(pending(NO_KEY));
        return entry;
    }

    // Chain validation alone says nothing about the message. Keep the
    // library's full binding checks (including x5t and critical headers)
    // as the only way a certificate-backed message can become trusted.
    const at = new Date();
    const validation = anchors.length ? chain.validate(anchors, { at }) : null;
    const binding = validation?.verified ? message.verifyWithCertificateChain(anchors, { at, ...options }) : null;
    const signature = binding?.verified ? binding : message.verify(chain.publicKey(), options);
    const signer = chain.endEntity;
    entry.lines.push(
        signature.verified
            ? passed(
                  `Signature valid for the embedded certificate (x5chain) · ${signer.subject} · ${formatDate(signer.notBefore)} to ${formatDate(signer.notAfter)}`
              )
            : failed(`Signature invalid for the embedded certificate. ${signature.reason}`)
    );

    if (!validation) {
        entry.trust = 'unchecked';
        entry.lines.push(pending('Certificate chain not checked. Supply a trusted certificate to validate it.'), {
            kind: 'warn',
            text: 'Trust not established. The embedded certificate alone cannot establish trust.',
        });
    } else {
        entry.lines.push(
            validation.verified
                ? passed('Certificate chain valid against the supplied certificate.')
                : failed(`Certificate chain validation failed. ${validation.reason}`)
        );
        entry.trust = binding?.verified ? 'trusted' : 'failed';
        entry.trustFailure = signature.verified && !binding?.verified;
        entry.lines.push(
            binding?.verified
                ? passed('Message trusted via the supplied certificate.')
                : failed('Message not trusted.' + (signature.verified && binding ? ' ' + binding.reason : ''))
        );
    }

    return entry;
}

/**
 * The countersignatures a COSE_Sign1 carries: those of RFC 9338 at label 11,
 * and the older ones of RFC 8152 at label 7. Each is its own entry, because
 * whether the message's signature verifies is a separate question.
 */
const COUNTERSIGNATURE_KINDS = [
    {
        label: 11,
        title: 'Countersignature',
        read: (message) => message.countersignatures,
        verify: (message, countersignature, key, options) =>
            message.verifyCountersignature(countersignature, key, options),
        note: null,
    },
    {
        label: 7,
        title: 'Countersignature (RFC 8152)',
        read: (message) => message.rfc8152Countersignatures,
        verify: (message, countersignature, key, options) =>
            message.verifyRfc8152Countersignature(countersignature, key, options),
        note:
            'The countersignature of RFC 8152 covers the payload but not the signature — it does not show that ' +
            'its signer saw this signature, which is why RFC 9338 replaced it.',
    },
];

function checkCountersignatures(message, path, supplied, remaining, options) {
    return COUNTERSIGNATURE_KINDS.flatMap((kind) => {
        let countersignatures;
        try {
            countersignatures = kind.read(message);
        } catch (error) {
            return [
                {
                    path: `${path}[1][${kind.label}]`,
                    title: kind.title,
                    lines: [failed(`Not a countersignature: ${error.message}`)],
                },
            ];
        }

        remaining -= countersignatures.length;
        if (remaining < 0) limit('More than 256 signatures.');
        return countersignatures.map((countersignature, index) => {
            const entry = {
                path:
                    countersignatures.length === 1
                        ? `${path}[1][${kind.label}]`
                        : `${path}[1][${kind.label}][${index}]`,
                title: `${kind.title} · ${countersignature.algorithm?.name ?? 'algorithm unknown'}${describeKid(countersignature.keyIdentifier)}`,
                lines: [],
            };
            if (message.isDetached && options.detachedPayload == null)
                entry.lines.push(
                    pending('The payload is detached — import the original payload to verify this countersignature.')
                );
            else
                entry.lines.push(
                    checkWithSuppliedKeys(supplied, countersignature.keyIdentifier, (key) =>
                        kind.verify(message, countersignature, key, options)
                    ) ??
                        pending(
                            "Not checked: no key. Paste the countersigner's public key — a COSE_Key, or an X.509 certificate — above."
                        )
                );
            if (kind.note) entry.lines.push(pending(kind.note));
            return entry;
        });
    });
}

function checkSign(message, path, supplied, remaining, options) {
    if (message.signatures.length > remaining) limit('More than 256 signatures.');
    return message.signatures.map((signature, index) => {
        const entry = {
            path: `${path}.signatures[${index}]`,
            title: `COSE_Sign · ${signature.algorithm?.name ?? 'algorithm unknown'}${describeKid(signature.keyIdentifier)}`,
            lines: [],
        };
        if (message.isDetached && options.detachedPayload == null)
            entry.lines.push(
                pending('The payload is detached — import the original payload to verify this signature.')
            );
        else
            entry.lines.push(
                checkWithSuppliedKeys(supplied, signature.keyIdentifier, (key) =>
                    message.verify(signature, key, options)
                ) ?? pending(NO_KEY)
            );
        return entry;
    });
}

function collectSignatures(value, supplied, payload) {
    const list = [];

    walk(value, (item, path) => {
        if (item.type !== 'tag' || (Number(item.tag) !== 18 && Number(item.tag) !== 98)) return;
        const remaining = MAX_SIGNATURES - list.length;
        if (remaining <= 0) limit('More than 256 signatures.');
        const where = formatPath('$', path);
        try {
            const sign1 = item.tag === 18n;
            const message = sign1 ? CoseSign1.parse(item) : CoseSign.parse(item);
            const options = verificationOptions(message, payload);
            const entries = sign1
                ? [
                      checkSign1(message, where, supplied, options),
                      ...checkCountersignatures(message, where, supplied, remaining - 1, options),
                  ]
                : checkSign(message, where, supplied, remaining, options);
            for (const entry of entries) list.push({ ...entry, detached: message.isDetached });
        } catch (error) {
            if (error instanceof LimitError) throw error;
            list.push({
                path: where,
                title: Number(item.tag) === 18 ? 'COSE_Sign1' : 'COSE_Sign',
                lines: [failed(`Not a valid COSE message: ${error.message}`)],
            });
        }
    });

    return list;
}

function signatureSummary(signatures, compact = false) {
    const verified = signatures.filter(isVerified).length;
    const trusted = signatures.filter((entry) => entry.trust === 'trusted').length;
    const unchecked = signatures.filter((entry) => entry.trust === 'unchecked' && !isFailed(entry)).length;
    const failures = signatures.filter(isFailed).length;
    return [
        verified && (compact ? `${verified} verified` : `${verified} signature${verified === 1 ? '' : 's'} verified`),
        trusted && `${trusted} trusted via supplied certificate`,
        unchecked && `${unchecked} valid for embedded certificate · trust not established`,
        failures && `${failures} failed`,
    ]
        .filter(Boolean)
        .join(' · ');
}

function renderSignatures(signatures, verification) {
    const panel = $('sigPanel');
    panel.hidden = signatures.length === 0;
    if (signatures.length === 0) return;

    const keyStatus = $('keyStatus');
    if (verification.error)
        keyStatus.replaceChildren(
            h('span', 'key-error', `Neither a COSE_Key nor an X.509 certificate: ${verification.error}`)
        );
    else if (verification.descriptions.length > 0)
        keyStatus.replaceChildren(h('span', 'key-ok', `Using the ${verification.descriptions.join(', and the ')}.`));
    else keyStatus.replaceChildren();

    $('sigMeta').textContent = [
        `${signatures.length} signature${signatures.length === 1 ? '' : 's'}`,
        signatureSummary(signatures, true),
    ]
        .filter(Boolean)
        .join(' · ');

    $('sigList').replaceChildren(
        ...signatures.map((entry) =>
            h(
                'div',
                `sig ${isFailed(entry) ? 'sig-failed' : isVerified(entry) ? 'sig-verified' : entry.trust === 'unchecked' ? 'sig-untrusted' : 'sig-pending'}`,
                h('div', 'sig-head', h('span', 'sig-title', entry.title), h('span', 'sig-path', entry.path)),
                ...entry.lines.map((line) =>
                    h(
                        'div',
                        `sig-line sig-${line.kind}`,
                        h('span', 'sig-icon', { ok: '✓', error: '✕', idle: '·', warn: '△' }[line.kind]),
                        h('span', null, line.text)
                    )
                )
            )
        )
    );
}

//  ------------------------------------------------------------------
//  The two pipelines
//  ------------------------------------------------------------------

const outputs = { hex: '', json: '', diag: '' };

const toJsonOptions = {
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
 * document has one — exact, and read back to the same bytes by the encoder
 * on this page — and otherwise the validator's own rendering, which also
 * shows what JSON cannot hold (integer keys, undefined, unknown tags, …) and
 * says that it is not that text.
 */
function prepareJson(value) {
    let text;
    let note = '';
    try {
        text = mcborToJsonText(value);
    } catch (specError) {
        try {
            text = JSON.stringify(mcborToJson(value, toJsonOptions)) ?? '';
        } catch (error) {
            return { plain: '', error: `No JSON representation: ${error.message}` };
        }
        const reason = specError.message.replace(/\s*(?:Pass|Set) [a-zA-Z]+ [^.]*\./g, '');
        note =
            `Not expressible as the JSON text of metrological-text.md §3.1 — ${reason} ` +
            'Shown with byte strings in hexadecimal, large integers and large tag numbers as strings, ' +
            'other keys in diagnostic notation and unknown tags as {"cbor:tag", "cbor:content"}.';
    }

    const pretty = prettyJson(checkOutput(text));
    checkOutput(pretty.plain);
    // Preserve the entire JSON text without thousands of highlighting spans.
    if (pretty.plain.length > 16_384) pretty.html = null;
    else checkOutput(pretty.html);
    return { ...pretty, note };
}

function decodeInput(text, limits, binary) {
    const input = binary ? { bytes: binary, encoding: 'file' } : parseBinaryInput(text);
    try {
        return { ...input, value: decodeCbor(input.bytes, { strict: true, limits }) };
    } catch (strictError) {
        if (strictError.code === 'ERR_CBOR_LIMIT_EXCEEDED') throw strictError;
        try {
            return { ...input, value: decodeCbor(input.bytes, { strict: false, limits }), strictError };
        } catch (error) {
            if (error.code === 'ERR_CBOR_LIMIT_EXCEEDED') throw error;
            return { error: `Invalid CBOR: ${error.message}`, details: errorDetails(error) };
        }
    }
}

function encodeInput(text, detect, limits) {
    checkJson(text, limits.maxDepth, JSON_TOKEN);
    let bytes;
    try {
        bytes = jsonTextToMcbor(text, { readings: detect ? 'auto' : 'none' });
    } catch (error) {
        const malformed =
            error instanceof McborError &&
            error.code === 'ERR_JSON_TYPE' &&
            error.message.startsWith('The JSON text is malformed');
        return {
            error: malformed
                ? `Invalid JSON: ${error.message}`
                : `Cannot express this document as CBOR: ${error.message}`,
            details: errorDetails(error),
        };
    }
    // Generated tags and decimal fractions also count towards the budget.
    return { bytes, value: decodeCbor(bytes, { strict: true, limits }) };
}

function decodeVerdict(input, readings, signatures) {
    const invalid = readings.filter((reading) => !reading.ok);
    const failedEntry = signatures.find(isFailed);
    if (invalid.length)
        return {
            kind: 'error',
            message:
                `Well-formed CBOR, but ${
                    invalid.length === 1
                        ? 'a tag-44252 item is not a valid metrological value'
                        : `${invalid.length} tag-44252 items are not valid metrological values`
                }` + ` — ${invalid[0].path}: ${invalid[0].text}`,
            details: errorDetails(invalid[0].error),
        };
    if (failedEntry) {
        const failure = failedEntry.lines.find((line) => line.kind === 'error').text;
        const reason = failedEntry.trustFailure ? 'certificate trust failed' : 'a signature does not verify';
        return { kind: 'error', message: `Well-formed CBOR, but ${reason} — ${failedEntry.path}: ${failure}` };
    }

    const summary = signatureSummary(signatures);
    if (input.strictError)
        return {
            kind: 'warn',
            message: [`Well-formed CBOR, but not the deterministic encoding: ${input.strictError.message}`, summary]
                .filter(Boolean)
                .join(' · '),
            details: [...errorDetails(input.strictError), 'decoded leniently'],
        };

    return {
        kind: signatures.some((entry) => entry.trust === 'unchecked') ? 'warn' : 'ok',
        message: [
            'Valid CBOR — deterministic encoding',
            `${input.bytes.length} bytes (${input.encoding})`,
            readings.length && `${readings.length} reading${readings.length === 1 ? '' : 's'}`,
            summary,
        ]
            .filter(Boolean)
            .join(' · '),
    };
}

// Worker boundary. Only display data crosses back to the page, never
// parsed keys, certificate objects or library-specific error instances.
function analyze({ mode, text, keyText, detect, maxDepth, maxKiB, binary, payload }) {
    if (binary) validateFileSize(binary.length, maxKiB);
    if (payload) validateFileSize(payload.length, maxKiB);
    if (!binary && utf8(text).length > maxKiB * 1024) limit(`Input text exceeds ${maxKiB} KiB.`);

    const decode = mode === 'decode';
    const limits = decoderLimits(maxDepth);
    const input = decode ? decodeInput(text, limits, binary) : encodeInput(text, detect, limits);
    if (input.error) return input;

    const { value, bytes } = input;
    const strict = !input.strictError;
    const embedded = inspectDocument(value, maxDepth, COSE_TAGS);
    const readings = collectReadings(value, strict, embedded, []);
    const supplied = readVerificationKey(keyText);
    const signatures = collectSignatures(value, supplied, payload);
    if (signatures.length > MAX_SIGNATURES) limit('More than 256 signatures.');
    const verification = { descriptions: supplied.keys.map((key) => key.description), error: supplied.error };
    const verdict = decode
        ? decodeVerdict(input, readings, signatures)
        : {
              kind: 'ok',
              message:
                  `Encoded to ${bytes.length} bytes of deterministic CBOR` +
                  (detect
                      ? ` · ${readings.length} reading${readings.length === 1 ? '' : 's'} converted to tag 44252`
                      : ' · reading detection off'),
          };
    for (const reading of readings) delete reading.error;
    checkOutput(JSON.stringify({ readings, signatures, verification }));
    return {
        value,
        strict,
        embedded,
        readings,
        signatures,
        verification,
        verdict,
        bytes,
        locations: locateBytes(bytes, value, embedded),
        comparison: compareEncoding(bytes, value),
        diag: checkOutput(diagnostic(value)),
        json: decode ? prepareJson(value) : null,
        hex: checkOutput(bytesToHex(bytes)),
    };
}

function showResults(result) {
    const { value, strict, embedded, readings, signatures, verification, verdict, diag, json, hex } = result;
    renderTree(value, strict, embedded, result.locations);
    inspectBytes(result.bytes, result.comparison);
    $('comparison').hidden = !json;
    $('saveCanonical').onclick = () =>
        download('deterministic.cbor', result.comparison.deterministic, 'application/cbor');
    $('downloadCbor').hidden = false;
    $('downloadCbor').onclick = () => download('document.cbor', result.bytes, 'application/cbor');
    $('detached').hidden = !signatures.some((entry) => entry.detached);
    prepareReport(result);
    renderReadings(readings);
    renderSignatures(signatures, verification);

    outputs.diag = diag;
    outputs.hex = hex;
    outputs.json = json?.plain ?? '';
    $('diagOut').textContent = diag;
    $('jsonPanel').hidden = !json;
    if (json) {
        $('jsonMeta').textContent = json.error ? '' : json.note ? 'extended rendering' : 'metrological-text.md §3.1';
        $('jsonNote').hidden = !json.note;
        $('jsonNote').textContent = json.note ?? '';
        if (json.error) $('jsonOut').replaceChildren(h('span', 'json-error', json.error));
        else if (json.html === null) $('jsonOut').textContent = json.plain;
        else $('jsonOut').innerHTML = json.html;
    }
    $('results').classList.remove('keys-only');
    $('results').hidden = false;
    setStatus(verdict.kind, verdict.message, verdict.details);
}

//  ------------------------------------------------------------------
//  Examples
//  ------------------------------------------------------------------

const SESSION_JSON = {
    meter: '1ISA0000000042',
    transaction: 'a4f1c9e2',
    context: 'Transaction.Begin',
    time: '2026-08-15T08:14:00Z',
    energy: '(1234.567 ±12.3) kWh, k=2, p=0.95, dist=normal',
    voltage: '230.0 V',
    current: '16 A',
    temperature: '21.5 °C',
};

// Two published test keys, for examples only. The first signs with nothing
// but its key identifier; the second belongs to a self-signed P-256
// certificate for "CN=meter-0042, O=Example Meter Vendor", valid 2026 to
// 2035, which its messages carry in x5chain.
const EXAMPLE_KEY_SCALAR = '6C1382765AEC5358F117733D281C1C7BDC39884D04A45A1E6C67C858BC206C19';

const EXAMPLE_CERTIFICATE_SCALAR = '3A0A66762E04F634D22185B56C4B361A7ED242693EAB6CEA8ECB4B0FC80EBD4B';

// A third, for the party that countersigns what the meter signed.
const EXAMPLE_COUNTERSIGNER_SCALAR = 'D7BDB783D0117FF5B3ECAC879989059B23C54B010E8388C9987484F56C3B7323';

const EXAMPLE_CERTIFICATE =
    '308201B83082015DA00302010202012A300A06082A8648CE3D0403023034311D301B060355040A0C144578616D706C65' +
    '204D657465722056656E646F723113301106035504030C0A6D657465722D30303432301E170D32363031303130303030' +
    '30305A170D3335313233313233353935395A3034311D301B060355040A0C144578616D706C65204D657465722056656E' +
    '646F723113301106035504030C0A6D657465722D303034323059301306072A8648CE3D020106082A8648CE3D03010703' +
    '4200049C1F667C139E1539845E093CF7E18544603996C2931E70714AD184310FAFE2728760E32BDBF05FE58B97822F68' +
    '230B7065D25F7229B3F7FD906585148045AA10A360305E301D0603551D0E04160414B44768700E5D2CE83BB74975A484' +
    'CD2861906146301F0603551D23041830168014B44768700E5D2CE83BB74975A484CD2861906146300E0603551D0F0101' +
    'FF040403020780300C0603551D130101FF04023000300A06082A8648CE3D0403020349003046022100E998A1A5C28941' +
    '075394B8E9D194BFBCECD0C5E665A55644BCD0888DAA8683C2022100EEAAAF8C716F5EB2784188CD1215CC23FA2864AB' +
    'FC4211CEAF762913F23BD45F';

function buildExamples() {
    const examples = { decode: [], encode: [] };

    try {
        const reading = metrologicalValue({
            value: decimal(50, -1),
            unit: unitById(Units.Ampere),
            prefix: SIPrefix.Milli,
        });
        examples.decode.push({ label: '5.0 mA', value: bytesToHex(encodeMetrologicalValue(reading)) });
    } catch {
        /* keep the page alive without this example */
    }

    try {
        const calibrated = metrologicalValue({
            value: decimal(23000, -2),
            unit: unitById(Units.Volt),
            uncertainty: uncertainty({ magnitude: decimal(12, -2), coverageFactor: integer(2) }),
        });
        examples.decode.push({ label: '(230.00 ±0.12) V', value: bytesToHex(encodeMetrologicalValue(calibrated)) });
    } catch {
        /* see above */
    }

    let sessionBytes;
    try {
        sessionBytes = jsonToMcbor(SESSION_JSON, { readings: 'auto' });
        examples.decode.push({ label: 'Charging session', value: bytesToHex(sessionBytes) });
    } catch {
        /* see above */
    }

    // A message that names its key only by identifier is checked with the
    // public key the example puts into the key field.
    try {
        if (sessionBytes) {
            const key = CoseKey.fromPrivateScalar(CoseCurves.P256, hexToBytes(EXAMPLE_KEY_SCALAR), {
                algorithm: CoseAlgorithms.ESP256,
                keyIdentifier: utf8('meter-0042'),
            });
            const signed = CoseSign1.sign(sessionBytes, key);
            examples.decode.push({
                label: 'COSE-signed record',
                value: bytesToHex(signed.toBytes()),
                key: bytesToHex(key.publicKey().toBytes()),
            });

            // The same record, countersigned by the operator's backend
            // [RFC 9338]: a second party vouching for the meter's signature.
            // The key field holds both public keys, one per line.
            const backend = CoseKey.fromPrivateScalar(CoseCurves.P256, hexToBytes(EXAMPLE_COUNTERSIGNER_SCALAR), {
                algorithm: CoseAlgorithms.ESP256,
                keyIdentifier: utf8('operator-backend'),
            });
            examples.decode.push({
                label: 'COSE with countersignature',
                value: bytesToHex(signed.addCountersignature(backend).toBytes()),
                key: `${bytesToHex(key.publicKey().toBytes())}\n${bytesToHex(backend.publicKey().toBytes())}`,
            });
        }
    } catch {
        /* see above */
    }

    // A message that carries its certificate is checked against it without
    // any key — and against a trust anchor only when one is supplied.
    try {
        if (sessionBytes) {
            const key = CoseKey.fromPrivateScalar(CoseCurves.P256, hexToBytes(EXAMPLE_CERTIFICATE_SCALAR), {
                algorithm: CoseAlgorithms.ESP256,
            });
            const chain = new CoseCertificateChain([X509Certificate.parse(hexToBytes(EXAMPLE_CERTIFICATE))]);
            const headers = CoseHeaders.create(CoseAlgorithms.ESP256).set(label(HeaderLabel.x5Chain), chain.toCbor());
            const signed = CoseSign1.signWithHeaders(sessionBytes, key, headers, null);
            examples.decode.push({ label: 'COSE with certificate', value: bytesToHex(signed.toBytes()), key: '' });
        }
    } catch {
        /* see above */
    }

    // Examples without a signature leave the key field empty, so that a key
    // from an earlier example does not linger as an unexplained failure.
    for (const example of examples.decode) example.key ??= '';

    examples.encode.push({
        label: 'Simple readings',
        value: JSON.stringify(
            {
                device: 'EVSE-01',
                voltage: '230.0 V',
                current: '16 A',
                power: '3.68 kW',
                note: 'free text stays text',
            },
            null,
            2
        ),
    });

    examples.encode.push({
        label: 'Charging session',
        value: JSON.stringify(SESSION_JSON, null, 2),
    });

    // Written as text: JSON.stringify could not even hold the counter.
    examples.encode.push({
        label: 'Exact numbers',
        value:
            '{\n' +
            '  "registerCount": 18446744073709551615,\n' +
            '  "pricePerKWh":   0.30,\n' +
            '  "energy":        "1.10 kWh"\n' +
            '}',
    });

    return examples;
}

//  ------------------------------------------------------------------
//  Wiring
//  ------------------------------------------------------------------

const state = {
    mode: 'decode',
    binary: null,
    payload: null,
    inputs: { decode: '', encode: '' },
};

let examples = { decode: [], encode: [] };

function renderExampleButtons() {
    const host = $('exampleButtons');
    host.replaceChildren();
    for (const example of examples[state.mode]) {
        const button = h('button', 'example', example.label);
        button.type = 'button';
        button.addEventListener('click', () => {
            resetImports();
            $('input').value = example.value;
            state.inputs[state.mode] = example.value;
            if (example.key !== undefined) $('verifyKey').value = example.key;
            run();
        });
        host.append(button);
    }
}

function applyMode() {
    const decode = state.mode === 'decode';

    $('modeDecode').tabIndex = decode ? 0 : -1;
    $('modeEncode').tabIndex = decode ? -1 : 0;
    $('editor').setAttribute('aria-labelledby', decode ? 'modeDecode' : 'modeEncode');
    $('openFile').hidden = $('dropHint').hidden = !decode;
    $('modeDecode').classList.toggle('active', decode);
    $('modeEncode').classList.toggle('active', !decode);
    $('modeDecode').setAttribute('aria-selected', String(decode));
    $('modeEncode').setAttribute('aria-selected', String(!decode));

    $('inputLabel').textContent = decode ? 'CBOR input — hexadecimal or Base64' : 'JSON input';

    $('input').placeholder = decode
        ? 'Paste CBOR as hexadecimal, e.g.\n\nD9ACDC 83 C482201832 04 22'
        : 'Paste JSON, e.g.\n\n{\n  "voltage": "230.0 V",\n  "energy":  "1.10 kWh"\n}';

    $('readingsOption').hidden = decode;
    $('encodeNote').hidden = decode;

    $('input').value = state.inputs[state.mode];
    renderExampleButtons();
    run();
}

// The same bundle is the page script and the worker entry point. Terminating
// a worker interrupts synchronous decoding and verification immediately.
let worker;
let debounce;
let timeout;
let scriptUrl;

function stopRun() {
    importId++;
    $('downloadCbor').hidden = $('exportReport').hidden = true;
    $('downloadCbor').onclick = $('exportReport').onclick = null;
    clearTimeout(debounce);
    clearTimeout(timeout);
    worker?.terminate();
    worker = null;
    $('cancelRun').hidden = true;
}

function failRun(message, details) {
    stopRun();
    $('results').hidden = true;
    setStatus('error', message, details);
    prepareReport({ error: message, details });
}

function run() {
    stopRun();
    if (document.activeElement !== $('verifyKey')) $('results').hidden = true;
    const text = $('input').value;
    state.inputs[state.mode] = text;
    const size = $('maxKiB');
    const depth = $('maxDepth');
    if (!size.validity.valid || !depth.validity.valid)
        return failRun('Choose a whole number from 1 to 1024 KiB and a depth from 1 to 64.');
    const maxKiB = size.valueAsNumber;
    const binary = state.mode === 'decode' ? state.binary : null;
    const payload = state.mode === 'decode' ? state.payload : null;
    if (!binary && text.length > maxKiB * 1024)
        return failRun(`Processing limit exceeded. Input text exceeds ${maxKiB} KiB.`);
    if (text.trim() === '') {
        setStatus('idle', 'Waiting for input …');
        $('results').hidden = true;
        return;
    }

    const keyText = state.mode === 'decode' ? $('verifyKey').value : '';
    if (keyText.length > MAX_KEY_BYTES || utf8(keyText).length > MAX_KEY_BYTES) {
        // Keep the field accessible so the user can correct the input.
        $('results').hidden = false;
        $('sigPanel').hidden = false;
        $('results').classList.add('keys-only');
        $('sigList').replaceChildren();
        $('sigMeta').textContent = '';
        $('keyStatus').textContent = 'Reduce the verification keys to 64 KiB or less.';
        const error = 'Processing limit exceeded. Verification keys exceed 64 KiB.';
        setStatus('error', error);
        prepareReport({ error });
        return;
    }
    setStatus('idle', 'Processing …');
    $('cancelRun').hidden = false;
    try {
        const job = new Worker(scriptUrl);
        worker = job;
        job.onmessage = ({ data }) => {
            if (worker !== job) return;
            stopRun();
            if (data.error) return failRun(data.error, data.details);
            try {
                showResults(data);
            } catch (error) {
                failRun(`Cannot display the results. ${error.message}`);
            }
        };
        job.onerror = (event) => {
            event.preventDefault();
            if (worker === job)
                failRun(
                    'Cannot run the validation worker. Serve the page over HTTP or HTTPS and allow same-origin workers.'
                );
        };
        timeout = setTimeout(
            () => failRun('Processing limit exceeded. Validation took longer than 10 seconds.'),
            10_000
        );
        job.postMessage({
            mode: state.mode,
            text: binary ? '' : text,
            binary,
            payload,
            keyText,
            maxKiB,
            maxDepth: depth.valueAsNumber,
            detect: $('detectReadings').checked,
        });
    } catch (error) {
        failRun(`Cannot start the validation worker. ${error.message}`);
    }
}

function scheduleRun(event) {
    stopRun();
    if (event.target === $('input') && state.mode === 'decode') resetImports();
    state.inputs[state.mode] = $('input').value;
    // Keep the key field focused while the supplied keys are being edited.
    if (event.target === $('verifyKey')) {
        $('sigList').replaceChildren();
        $('sigMeta').textContent = '';
        $('keyStatus').replaceChildren();
    } else {
        $('results').hidden = true;
    }
    setStatus('idle', 'Waiting for changes …');
    $('cancelRun').hidden = false;
    debounce = setTimeout(run, 160);
}

function download(name, data, type) {
    const url = URL.createObjectURL(new Blob([data], { type }));
    const anchor = document.createElement('a');
    anchor.download = name;
    anchor.href = url;
    document.body.append(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30_000);
}

function prepareReport(result) {
    const report = validationReport(
        {
            mode: state.mode,
            version: __APP_VERSION__,
            codec: __MCBOR_VERSION__,
            cose: __COSE_VERSION__,
            detachedBytes: state.payload?.length ?? null,
        },
        result
    );
    $('exportReport').hidden = false;
    $('exportReport').onclick = () => download('validation.json', JSON.stringify(report, null, 2), 'application/json');
}

let importId = 0;
function resetPayload() {
    state.payload = null;
    $('payloadFile').value = '';
    $('payloadStatus').textContent = '';
    $('removePayload').hidden = true;
}

function resetImports() {
    resetPayload();
    state.binary = null;
    $('binaryFile').value = '';
    $('dropHint').textContent = 'Drop a binary CBOR file here or use Open .cbor.';
}

async function importFile(file, detached) {
    if (!file) return;
    stopRun();
    const id = importId;
    if (detached) {
        state.payload = null;
        $('sigList').replaceChildren();
        $('sigMeta').textContent = '';
        $('payloadStatus').textContent = 'Reading payload …';
    } else {
        $('results').hidden = true;
        resetImports();
    }
    try {
        validateFileSize(file.size, $('maxKiB').valueAsNumber);
        if (!detached && !file.size) throw new Error('Empty CBOR file.');
        const bytes = new Uint8Array(await file.arrayBuffer());
        if (id !== importId) return;
        if (detached) {
            state.payload = bytes;
            $('payloadStatus').textContent = `${file.name} · ${bytes.length} bytes`;
            $('removePayload').hidden = false;
        } else {
            state.binary = bytes;
            state.inputs.decode = bytesToHex(bytes);
            $('dropHint').textContent = `${file.name} · ${bytes.length} bytes · binary CBOR`;
            state.mode = 'decode';
            applyMode();
            return;
        }
    } catch (error) {
        if (id !== importId) return;
        if (!detached) return failRun(error.message);
        resetPayload();
        $('payloadStatus').textContent = error.message;
    }
    run();
}

function initImports() {
    $('openFile').onclick = () => $('binaryFile').click();
    $('binaryFile').onchange = () => importFile($('binaryFile').files[0], false);
    $('payloadFile').onchange = () => importFile($('payloadFile').files[0], true);
    $('removePayload').onclick = () => {
        resetPayload();
        run();
    };
    const editor = $('editor');
    editor.ondragover = (event) => {
        if (!event.dataTransfer.types.includes('Files')) return;
        event.preventDefault();
        editor.classList.add('dropping');
    };
    editor.ondragleave = (event) => {
        if (!editor.contains(event.relatedTarget)) editor.classList.remove('dropping');
    };
    editor.ondrop = (event) => {
        editor.classList.remove('dropping');
        const files = event.dataTransfer.files;
        if (!files.length) return;
        event.preventDefault();
        if (files.length !== 1) return failRun('Drop one binary CBOR file at a time.');
        importFile(files[0], false);
    };
}

function init() {
    examples = buildExamples();
    initImports();
    document.querySelector('.mode-switch').addEventListener('keydown', (event) => {
        if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
        event.preventDefault();
        const decode = event.key === 'Home' || (event.key !== 'End' && state.mode === 'encode');
        const tab = $(decode ? 'modeDecode' : 'modeEncode');
        tab.click();
        tab.focus();
    });
    document.addEventListener('keydown', (event) => {
        if (event.key === 'Escape' && !$('cancelRun').hidden) $('cancelRun').click();
    });

    $('modeDecode').addEventListener('click', () => {
        if (state.mode !== 'decode') {
            state.mode = 'decode';
            applyMode();
        }
    });
    $('modeEncode').addEventListener('click', () => {
        if (state.mode !== 'encode') {
            state.mode = 'encode';
            applyMode();
        }
    });

    for (const id of ['input', 'verifyKey', 'maxKiB', 'maxDepth']) $(id).addEventListener('input', scheduleRun);
    $('cancelRun').addEventListener('click', () => {
        stopRun();
        $('results').hidden = true;
        setStatus('idle', 'Validation cancelled. Press Ctrl+Enter or ⌘+Enter in the input to retry.');
    });
    $('input').addEventListener('keydown', (event) => {
        if (event.key === 'Enter' && (event.ctrlKey || event.metaKey)) {
            event.preventDefault();
            run();
        }
    });

    $('clearInput').addEventListener('click', () => {
        if (state.mode === 'decode') resetImports();
        $('input').value = '';
        $('input').focus();
        run();
    });

    $('detectReadings').addEventListener('change', run);

    for (const button of document.querySelectorAll('button.copy')) {
        button.addEventListener('click', async () => {
            try {
                await navigator.clipboard.writeText(outputs[button.dataset.copy] ?? '');
                const original = button.textContent;
                button.textContent = 'Copied ✓';
                setTimeout(() => {
                    button.textContent = original;
                }, 1200);
            } catch {
                /* clipboard unavailable (e.g. http without permission) — ignore */
            }
        });
    }

    $('mcborVersion').textContent = `v${__MCBOR_VERSION__}`;
    $('coseVersion').textContent = `v${__COSE_VERSION__}`;

    applyMode();
}

if (typeof document === 'undefined') {
    self.onmessage = ({ data }) => {
        try {
            self.postMessage(analyze(data));
        } catch (error) {
            const message =
                error.code === 'ERR_CBOR_LIMIT_EXCEEDED'
                    ? `Processing limit exceeded. ${error.message}`
                    : error.message;
            self.postMessage({ error: message, details: errorDetails(error) });
        }
    };
} else {
    scriptUrl = document.currentScript.src;
    init();
}
