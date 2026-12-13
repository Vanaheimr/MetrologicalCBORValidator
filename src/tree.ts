import type { CborValue } from '@vanaheimr/metrological-cbor';
import { COSE_TAGS } from './content.ts';
import { printableBytes, formatScaled } from './conversion.ts';
import { errorMessage } from './errors.ts';
import { $, h, type Child } from './dom.ts';
import type { Embedded, Locations } from './model.ts';
import {
    bytesToHex,
    diagnostic,
    metrologicalValueFromCbor,
    formatMetrologicalValue,
    prefixName,
    prefixSymbol,
    UnitRegistry,
} from '@vanaheimr/metrological-cbor';
import { CoseSign1, algorithmById, headerLabelName } from '@vanaheimr/cose';
import { markRange } from './inspector.ts';

interface TreeContext {
    state: { count: number; truncated: boolean; strict: boolean; embedded: Embedded; locations: Locations };
    role?: string;
    roles?: string[];
    listOf?: string[];
    label?: HTMLElement[];
    headerMap?: boolean;
    uncertaintyMap?: boolean;
}

const TAG_NAMES: Record<number, string> = {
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

const SIGNATURE_ROLES = ['protected', 'unprotected', 'signature'];
const RECIPIENT_ROLES = ['protected', 'unprotected', 'ciphertext', 'recipients'];

const MCBOR_ROLES = ['value', 'unit', 'prefix', 'uncertainty'];

const UNCERTAINTY_KEYS: Record<number, string> = {
    1: 'magnitude',
    2: 'coverage factor',
    3: 'coverage probability',
    4: 'distribution',
    5: 'degrees of freedom',
};

const DISTRIBUTION_NAMES: Record<number, string> = {
    1: 'normal',
    2: 'rectangular',
    3: 'triangular',
    4: 'u-shaped',
    5: 'student-t',
};

const MAX_TREE_NODES = 4000;

function formatFloat(value: number, width: number) {
    const text =
        Number.isFinite(value) && Number.isInteger(value) && Math.abs(value) < 1e15 ? `${value}.0` : String(value);
    return { text, kind: `float${width * 8}` };
}

const chip = (text: string, kind = '') => h('span', `chip ${kind}`.trim(), text);
const badge = (text: string, kind = 'badge-info') => h('span', `badge ${kind}`, text);

function keyElement(key: CborValue, ctx: TreeContext) {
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

function roleBadgeFor(role?: string) {
    if (!role) return null;

    return badge(role, MCBOR_ROLES.includes(role) ? 'badge-role' : 'badge-cose');
}

function leafNode(ctx: TreeContext, parts: Child[], badges: Child[] = []) {
    return h('div', 'node leaf', ...(ctx.label ?? []), ...parts, roleBadgeFor(ctx.role), ...badges);
}

function containerNode(ctx: TreeContext, summaryParts: Child[], badges: Child[], children: Child[], open = true) {
    const details = h('details', 'node');
    if (open) details.open = true;
    details.append(
        h('summary', null, ...(ctx.label ?? []), ...summaryParts, roleBadgeFor(ctx.role), ...badges),
        h('div', 'children', ...children)
    );
    return details;
}

function annotateUnit(item: CborValue) {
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

function annotatePrefix(item: CborValue) {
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

function readingBadgeFor(tagValue: CborValue, ctx: TreeContext) {
    try {
        const reading = metrologicalValueFromCbor(tagValue, { strict: ctx.state.strict });
        return badge(formatMetrologicalValue(reading), 'badge-reading');
    } catch (error) {
        return badge(errorMessage(error), 'badge-error');
    }
}

function coseSummaryFor(tagValue: CborValue) {
    try {
        const message = CoseSign1.parse(tagValue);
        const parts = [];
        parts.push(message.algorithm ? message.algorithm.name : 'unknown algorithm');
        const kid = message.keyIdentifier;
        if (kid) {
            const printable = printableBytes(kid);
            parts.push(`kid ${printable ? `"${printable}"` : bytesToHex(kid)}`);
        }
        parts.push(message.payload === null ? 'detached payload' : `payload ${message.payload.length} bytes`);
        return badge(parts.join(' · '), 'badge-cose');
    } catch (error) {
        return badge(`not a valid COSE_Sign1: ${errorMessage(error)}`, 'badge-warn');
    }
}

function renderBytes(value: Extract<CborValue, { type: 'bytes' }>, ctx: TreeContext) {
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

const shortHex = (hex: string) => (hex.length > 96 ? `${hex.slice(0, 96)}… (+${(hex.length - 96) / 2} bytes)` : hex);

function renderNode(value: CborValue, ctx: TreeContext): HTMLElement | null {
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

function buildNode(value: CborValue, ctx: TreeContext) {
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
                    const childCtx: TreeContext = { state };
                    if (ctx.listOf) childCtx.roles = ctx.listOf;
                    const role = ctx.roles?.[index];
                    if (role) {
                        childCtx.role = role;
                        if (role === 'unprotected') childCtx.headerMap = true;
                        if (role === 'uncertainty') childCtx.uncertaintyMap = true;
                        if (role === 'signatures') childCtx.listOf = SIGNATURE_ROLES;
                        if (role === 'recipients') childCtx.listOf = RECIPIENT_ROLES;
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
                    const childCtx: TreeContext = { state, label: keyElement(key, ctx) };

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

            const childCtx: TreeContext = { state };

            if (tagNumber === 44252) {
                badges.push(badge('Metrological value', 'badge-mcbor'));
                badges.push(readingBadgeFor(value, ctx));
                if (value.value.type === 'array') childCtx.roles = MCBOR_ROLES;
            }

            if (COSE_TAGS[tagNumber] && value.value.type === 'array') childCtx.roles = COSE_TAGS[tagNumber].roles;

            if (tagNumber === 18) badges.push(coseSummaryFor(value));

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
    }
}

function appendBadge(element: HTMLElement, badgeElement: HTMLElement) {
    const target = element.matches('details') ? element.querySelector(':scope > summary') : element;
    target?.append(badgeElement);
}

export function renderTree(value: CborValue, strict: boolean, embedded: Embedded, locations: Locations) {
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
