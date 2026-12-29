import {
    cbor,
    compareDecimal,
    decimal,
    divideDecimal,
    absoluteValue,
    exponentOf,
    formatMetrologicalValue,
    integer,
    isNamedUnit,
    isNegative,
    mantissaOf,
    metrologicalValue,
    metrologicalValueFromCbor,
    METROLOGICAL_VALUE_TAG,
    negate,
    sameUnitQuantity,
    scaleOf,
    standardUncertainty,
    Units,
} from '@vanaheimr/metrological-cbor';
import type { CborValue, DecimalNumber, MetrologicalValue } from '@vanaheimr/metrological-cbor';
import { formatPath, walkContent } from './content.ts';
import { parseUtcTime } from './conversion.ts';
import { errorMessage } from './errors.ts';
import { msg, utcTime, type Message } from './i18n.ts';
import { signatureStatus } from './report.ts';
import type {
    Check,
    Embedded,
    Locations,
    Session,
    SessionReading,
    Signature,
    ValidationError,
    Verdict,
    VerificationInfo,
} from './model.ts';

// A charging session as in the signed example of the tag 44252 specification:
// one record at the start and one at the end, each a map with "time", "meter",
// "energy", "context" and "transaction". They may stand in one document or two.

const BEGIN = 'Transaction.Begin';
const END = 'Transaction.End';

/** What the session check needs to know about one validated document. */
export interface SessionDocument {
    value: CborValue;
    strict: boolean;
    content: Embedded;
    locations: Locations;
    signatures: Signature[];
    verification: VerificationInfo;
    verdict: Verdict;
}

interface SessionRecord {
    context: string;
    path: string;
    meter: string | null;
    transaction: string | null;
    timeText: string | null;
    time: number;
    energy: MetrologicalValue | null;
    energyError: string | null;
    signatures: Signature[];
    second: boolean;
}

/** What a charging station says about the readings it bundles. */
interface Bundle {
    transaction: string | null;
    station: string | null;
}

type CborMap = Extract<CborValue, { type: 'map' }>;

const member = (map: CborMap, name: string) =>
    map.entries.find(([key]) => key.type === 'text' && key.value === name)?.[1];

function textOf(map: CborMap, name: string) {
    const item = member(map, name);
    return item?.type === 'text' ? item.value : null;
}

/** Milliseconds since 1970 of an RFC 3339 time, or NaN. A time without an offset is no instant. */
export function parseInstant(text: string | null) {
    const match = /^(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)(\.\d+)?(?:Z|([+-])(\d\d):(\d\d))$/i.exec(text ?? '');
    if (!match) return NaN;
    const [, day, clock, fraction = '', sign, hours = '0', minutes = '0'] = match;
    if (Number(hours) > 23 || Number(minutes) > 59) return NaN;
    const offset = (Number(hours) * 60 + Number(minutes)) * 60_000;
    return parseUtcTime(`${day}T${clock}${fraction.slice(0, 4)}`) - (sign === '-' ? -offset : offset);
}

/** The signatures of the innermost message around a record. Its signers saw the record itself. */
function signaturesOf(path: string, signatures: Signature[]) {
    let length = 0;
    let found: Signature[] = [];
    for (const entry of signatures) {
        // MACs and encryption envelopes do not prove meter origin to third parties.
        if (entry.role && entry.role !== 'signature') continue;
        // The signers of a COSE_Sign message are listed below its path.
        const message = entry.path.replace(/\.signatures\[\d+\]$/, '');
        if (message.length < length || !path.startsWith(`${message} » payload`)) continue;
        if (message.length > length) found = [];
        length = message.length;
        found.push(entry);
    }
    return found;
}

function collectRecords({ value, strict, content, locations, signatures }: SessionDocument, second: boolean) {
    const records: SessionRecord[] = [];
    const bundles: Bundle[] = [];
    walkContent(value, content, (item, path, prefix, inPayload) => {
        if (item.type !== 'map') return;
        const context = textOf(item, 'context');
        const transaction = textOf(item, 'transaction');
        if (member(item, 'readings')?.type === 'array')
            bundles.push({ transaction, station: textOf(item, 'chargingStation') });
        if (context !== BEGIN && context !== END) return;

        const where = formatPath(prefix, path, locations.get(item)?.start);
        const time = member(item, 'time');
        const timeItem = time?.type === 'tag' && time.tag === 0n ? time.value : time;
        const timeText = timeItem?.type === 'text' ? timeItem.value : null;
        const energyItem = member(item, 'energy');
        let energy = null;
        let energyError = null;
        if (energyItem && cbor.isTagged(energyItem, METROLOGICAL_VALUE_TAG))
            try {
                energy = metrologicalValueFromCbor(energyItem, { strict: strict && !inPayload });
            } catch (error) {
                energyError = errorMessage(error);
            }
        records.push({
            context,
            path: where,
            meter: textOf(item, 'meter'),
            transaction,
            timeText,
            time: parseInstant(timeText),
            energy,
            energyError,
            signatures: signaturesOf(where, signatures),
            second,
        });
    });
    return { records, bundles };
}

const ok = (en: string, de: string): Check => ({ kind: 'ok', text: msg(en, de) });
const open = (en: string, de: string): Check => ({ kind: 'warn', text: msg(en, de) });
const wrong = (en: string, de: string): Check => ({ kind: 'error', text: msg(en, de) });
const info = (en: string, de: string): Check => ({ kind: 'idle', text: msg(en, de) });

const NAMES: Record<string, Message> = {
    [BEGIN]: msg('Start reading', 'Anfangswert'),
    [END]: msg('End reading', 'Endwert'),
};

function checkSignature({ context, signatures }: SessionRecord): Check {
    const { en, de } = NAMES[context];
    const statuses = signatures.map(signatureStatus);
    if (!statuses.length)
        return open(
            `${en}: not signed. Anybody could have changed it.`,
            `${de}: nicht signiert. Er kann unbemerkt verändert worden sein.`
        );
    if (statuses.includes('failed'))
        return wrong(
            `${en}: the signature is not valid or not trusted.`,
            `${de}: Die Signatur ist ungültig oder nicht vertrauenswürdig.`
        );
    if (statuses.includes('unchecked'))
        return open(
            `${en}: the signature was not checked. Supply the public key of the meter under Signatures.`,
            `${de}: Die Signatur wurde nicht geprüft. Geben Sie unter „Signaturen“ den öffentlichen Schlüssel des Zählers an.`
        );
    if (statuses.includes('untrusted'))
        return open(
            `${en}: unchanged since it was signed, but it is not established who signed it.`,
            `${de}: seit der Signatur unverändert. Wer signiert hat, ist aber nicht bestätigt.`
        );
    return ok(
        `${en}: signature verified, so it is unchanged.`,
        `${de}: Signatur bestätigt, der Wert ist also unverändert.`
    );
}

function checkMeter(begin: SessionRecord, end: SessionRecord): Check {
    if (begin.meter === null || end.meter === null)
        return open(
            'Same meter: not known, because a reading does not name its meter.',
            'Gleicher Zähler: nicht bekannt, weil ein Wert seinen Zähler nicht nennt.'
        );
    if (begin.meter !== end.meter)
        return wrong(
            `The readings come from different meters: ${begin.meter} and ${end.meter}.`,
            `Die Werte stammen von verschiedenen Zählern: ${begin.meter} und ${end.meter}.`
        );
    // Anybody can write down the number of a meter, but only the meter has its key.
    const signers = (record: SessionRecord) => record.signatures.flatMap((entry) => entry.confirmedBy ?? []);
    const [first, last] = [signers(begin), signers(end)];
    if (!first.length || !last.length)
        return ok(
            `Both readings name the same meter: ${begin.meter}.`,
            `Beide Werte nennen denselben Zähler: ${begin.meter}.`
        );
    return first.some((key) => last.includes(key))
        ? ok(
              `Both readings name the same meter, ${begin.meter}, and are signed with the same key.`,
              `Beide Werte nennen denselben Zähler, ${begin.meter}, und sind mit demselben Schlüssel signiert.`
          )
        : open(
              `Both readings name the same meter, ${begin.meter}, but are signed with different keys.`,
              `Beide Werte nennen denselben Zähler, ${begin.meter}, sind aber mit verschiedenen Schlüsseln signiert.`
          );
}

function checkTransaction(begin: SessionRecord, end: SessionRecord, bundles: Bundle[]): Check {
    const stated = [begin.transaction, end.transaction];
    const bundled = bundles.flatMap(({ transaction }) => transaction ?? []);
    const names = [...new Set([...stated, ...bundled].filter((name) => name !== null))];
    if (names.length > 1)
        return wrong(
            `Different transactions are named: ${names.join(', ')}.`,
            `Es werden verschiedene Transaktionen genannt: ${names.join(', ')}.`
        );
    if (stated.includes(null))
        return open(
            'Same transaction: not known, because a reading does not name its transaction.',
            'Gleiche Transaktion: nicht bekannt, weil ein Wert seine Transaktion nicht nennt.'
        );
    return ok(`Both readings belong to transaction ${names[0]}.`, `Beide Werte gehören zur Transaktion ${names[0]}.`);
}

function formatDuration(milliseconds: number) {
    const seconds = Math.floor(milliseconds / 1000);
    const parts = [
        [Math.floor(seconds / 3600), 'h'],
        [Math.floor(seconds / 60) % 60, 'min'],
        [seconds % 60, 's'],
    ].filter(([amount]) => amount);
    return parts.length ? parts.map((part) => part.join(' ')).join(' ') : '0 s';
}

function checkTime(begin: SessionRecord, end: SessionRecord): Check {
    if (Number.isNaN(begin.time) || Number.isNaN(end.time))
        return open(
            'Order in time: not known, because a reading states no complete time with its offset from UTC.',
            'Zeitliche Reihenfolge: nicht bekannt, weil ein Wert keine vollständige Zeit mit Zeitzone nennt.'
        );
    if (end.time < begin.time)
        return wrong('The end reading is older than the start reading.', 'Der Endwert ist älter als der Anfangswert.');
    if (end.time === begin.time)
        return open('Both readings have the same time.', 'Beide Werte haben denselben Zeitpunkt.');
    const duration = formatDuration(end.time - begin.time);
    return ok(
        `The end reading was taken ${duration} after the start.`,
        `Der Endwert wurde ${duration} nach dem Anfang erfasst.`
    );
}

/** A decimal without a fraction or trailing zeros is an integer, and written as one. */
const exactDecimal = (mantissa: bigint, exponent: number) =>
    exponent ? decimal(mantissa, exponent) : integer(mantissa);

/** The exact difference of two decimals, keeping the finer of their scales. */
function subtract(left: DecimalNumber, right: DecimalNumber) {
    const exponent = Math.min(exponentOf(left), exponentOf(right));
    const aligned = (each: DecimalNumber) => mantissaOf(each) * 10n ** BigInt(exponentOf(each) - exponent);
    return exactDecimal(aligned(left) - aligned(right), exponent);
}

/** The same quantity with the prefix of another reading. */
const shift = (value: DecimalNumber, by: number) => exactDecimal(mantissaOf(value), exponentOf(value) + by);

/**
 * The errors of two readings of one meter are related, and tag 44252 leaves out
 * how much on purpose. So nobody can derive a single uncertainty of the
 * difference, only the bounds |u1 − u2| and u1 + u2 of its standard uncertainty.
 */
function describeUncertainty(begin: MetrologicalValue, end: MetrologicalValue): Check | null {
    const [first, last] = [begin.uncertainty, end.uncertainty];
    if (!first && !last) return null;
    if (!first || !last)
        return info(
            'Uncertainty of the amount: not known, because only one reading states its uncertainty.',
            'Messunsicherheit der Menge: nicht bekannt, weil nur ein Wert seine Unsicherheit angibt.'
        );
    const by = end.prefix - begin.prefix;
    const scale = Math.max(scaleOf(first.magnitude), scaleOf(last.magnitude) - by, 0) + 1;
    const exact = { scale: scale + 24 + Math.abs(by), rounding: 'half-even' } as const;
    const u1 = standardUncertainty(first, exact);
    const u2 = shift(standardUncertainty(last, exact), by);
    const bounds = [absoluteValue(subtract(u1, u2)), subtract(u1, negate(u2))].map((bound) => {
        const value = divideDecimal(bound, integer(1), { scale, rounding: 'half-even' });
        const text = formatMetrologicalValue(metrologicalValue({ value, unit: begin.unit, prefix: begin.prefix }));
        return compareDecimal(value, bound) === 0 ? text : `≈ ${text}`;
    });
    return info(
        `Uncertainty of the amount: the errors of two readings of one meter are related, but the document does not say how much. The standard uncertainty lies between ${bounds[0]} and ${bounds[1]}.`,
        `Messunsicherheit der Menge: Die Fehler zweier Werte desselben Zählers hängen zusammen. Wie stark, steht nicht im Dokument. Die Standardunsicherheit liegt zwischen ${bounds[0]} und ${bounds[1]}.`
    );
}

function checkEnergy(begin: SessionRecord, end: SessionRecord): { amount: string | null; checks: Check[] } {
    for (const { context, energy, energyError } of [begin, end]) {
        if (energy) continue;
        const { en, de } = NAMES[context];
        return {
            amount: null,
            checks: [
                energyError
                    ? wrong(
                          `${en}: the energy is not valid. ${energyError}`,
                          `${de}: Die Energie ist ungültig. ${energyError}`
                      )
                    : open(
                          `${en}: no energy as a metrological value (tag 44252).`,
                          `${de}: keine Energie als Messwert (Tag 44252) angegeben.`
                      ),
            ],
        };
    }
    const [first, last] = [begin.energy, end.energy] as MetrologicalValue[];
    const isEnergy = ({ unit }: MetrologicalValue) =>
        isNamedUnit(unit) && (unit.unit.id === Units.WattHour || unit.unit.id === Units.Joule);
    if (!isEnergy(first) || !isEnergy(last))
        return {
            amount: null,
            checks: [wrong('"energy" is not given in Wh or J.', '„energy“ ist nicht in Wh oder J angegeben.')],
        };
    if (!sameUnitQuantity(first.unit, last.unit))
        return {
            amount: null,
            checks: [
                open(
                    'The readings use different units, so no amount was calculated.',
                    'Die Werte haben verschiedene Einheiten. Daher wurde keine Menge berechnet.'
                ),
            ],
        };

    const difference = subtract(shift(last.value, last.prefix - first.prefix), first.value);
    const amount = formatMetrologicalValue(
        metrologicalValue({ value: difference, unit: first.unit, prefix: first.prefix })
    );
    if (isNegative(difference))
        return {
            amount,
            checks: [
                wrong(
                    'The end reading is lower than the start reading. A meter does not count backwards.',
                    'Der Endwert ist kleiner als der Anfangswert. Ein Zähler zählt nicht rückwärts.'
                ),
            ],
        };
    const uncertainty = describeUncertainty(first, last);
    return {
        amount,
        checks: [
            ok(
                `The meter did not count backwards. The amount is the exact difference of both readings.`,
                `Der Zählerstand ist nicht gesunken. Die Menge ist die exakte Differenz beider Werte.`
            ),
            ...(uncertainty ? [uncertainty] : []),
        ],
    };
}

const SEVERITY = { idle: 0, ok: 0, warn: 1, error: 2 };
const worst = (checks: Check[]) => checks.reduce((max, { kind }) => Math.max(max, SEVERITY[kind]), 0);

const display = (record: SessionRecord | undefined): SessionReading | null =>
    record
        ? {
              path: record.path,
              second: record.second,
              energy: record.energy && formatMetrologicalValue(record.energy),
              time: record.timeText,
          }
        : null;

/**
 * Checks the charging session a document belongs to, or returns null if it holds
 * no start or end reading. The second document has been checked with the same keys.
 */
export function checkSession(main: SessionDocument, second: SessionDocument | ValidationError | null): Session | null {
    const own = collectRecords(main, false);
    if (!own.records.length) return null;
    const unreadable = second && 'error' in second ? second : null;
    const other = second && !('error' in second) ? second : null;
    const added = other ? collectRecords(other, true) : { records: [], bundles: [] };
    const records = [...own.records, ...added.records];
    const bundles = [...own.bundles, ...added.bundles];
    const [begins, ends] = [BEGIN, END].map((context) => records.filter((record) => record.context === context));
    const contexts = new Set(own.records.map((record) => record.context));
    const checks: Check[] = [];

    if (unreadable)
        checks.push(
            wrong(
                `The second document cannot be read. ${unreadable.error}`,
                `Das zweite Dokument lässt sich nicht lesen. ${unreadable.errorDe}`
            )
        );
    if (other && !added.records.length)
        checks.push(
            wrong(
                'The second document holds no start or end reading.',
                'Das zweite Dokument enthält keinen Anfangs- oder Endwert.'
            )
        );

    const [begin, end] = [begins[0], ends[0]];
    const single = begins.length === 1 && ends.length === 1;
    let amount = null;
    if (single) {
        checks.push(checkSignature(begin), checkSignature(end));
        checks.push(checkMeter(begin, end), checkTransaction(begin, end, bundles), checkTime(begin, end));
        const energy = checkEnergy(begin, end);
        amount = energy.amount;
        checks.push(...energy.checks);
    } else if (begins.length > 1 || ends.length > 1)
        checks.push(
            open(
                `Exactly one start and one end reading are needed, but there are ${begins.length} and ${ends.length}.`,
                `Nötig sind genau ein Anfangs- und ein Endwert, vorhanden sind ${begins.length} und ${ends.length}.`
            )
        );

    if (single || second) {
        // Nothing the page found elsewhere may stay behind a green session.
        if (other && other.verdict.kind !== 'ok')
            checks.push({
                kind: other.verdict.kind,
                text: msg(
                    `Second document: ${other.verdict.message.en}`,
                    `Zweites Dokument: ${other.verdict.message.de}`
                ),
            });
        if (SEVERITY[main.verdict.kind] > worst(checks))
            checks.push({
                kind: main.verdict.kind,
                text: msg(
                    'The document has further findings. See the status line above.',
                    'Zum Dokument gibt es weitere Befunde. Siehe Statuszeile oben.'
                ),
            });
        const time = [main, other].find((each) => each?.verification.certificateTime?.chosen)?.verification
            .certificateTime;
        if (time)
            checks.push(
                info(`Certificates checked as of ${utcTime(time.at)}.`, `Zertifikate geprüft zum ${utcTime(time.at)}.`)
            );
    }

    const level = worst(checks);
    const kind = level === 2 ? 'error' : level === 1 ? 'warn' : single ? 'ok' : 'idle';
    const summary = {
        ok: msg('Charging session confirmed.', 'Ladevorgang bestätigt.'),
        warn: msg('Charging session not fully confirmed.', 'Ladevorgang nicht vollständig bestätigt.'),
        error: msg('The charging session does not add up.', 'Der Ladevorgang ist nicht schlüssig.'),
        idle: begin
            ? msg(
                  'Only the start reading is here. Add the document with the end reading to check the session.',
                  'Hier liegt nur der Anfangswert vor. Ergänzen Sie das Dokument mit dem Endwert, um den Ladevorgang zu prüfen.'
              )
            : msg(
                  'Only the end reading is here. Add the document with the start reading to check the session.',
                  'Hier liegt nur der Endwert vor. Ergänzen Sie das Dokument mit dem Anfangswert, um den Ladevorgang zu prüfen.'
              ),
    }[kind];
    return {
        kind,
        summary,
        amount,
        begin: display(begins.length === 1 ? begin : undefined),
        end: display(ends.length === 1 ? end : undefined),
        station: bundles.find((bundle) => bundle.station !== null)?.station ?? null,
        checks,
        incomplete: contexts.size < 2,
    };
}
