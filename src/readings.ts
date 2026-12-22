import {
    metrologicalValueFromCbor,
    formatMetrologicalValue,
    metrologicalValue,
    integer,
    effectiveCoverageFactor,
    standardUncertainty,
    scaleOf,
    compareDecimal,
    formatDecimal,
    METROLOGICAL_VALUE_TAG,
    cbor,
} from '@vanaheimr/metrological-cbor';
import { msg } from './i18n.ts';
import { limit } from './limits.ts';
import type { CborValue, MetrologicalValue } from '@vanaheimr/metrological-cbor';
import type { Embedded, Locations, Reading } from './model.ts';
import { walkContent, formatPath } from './content.ts';
import { issue } from './errors.ts';

const { isTagged } = cbor;

/**
 * The standard uncertainty u = U/k of a reading whose coverage factor is not
 * 1, e.g. `u = 0.060 V (U/k, k=2)`, or null.
 *
 * The library leaves the scale to the caller, because most quotients have no
 * exact decimal form. This shows u exactly where a few more digits than the
 * magnitude has suffice, and rounded to two more digits — marked ≈ — where
 * they do not.
 */
function standardUncertaintyNote(reading: MetrologicalValue) {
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

export function collectReadings(value: CborValue, strict: boolean, content: Embedded, locations: Locations) {
    const list: Reading[] = [];
    walkContent(value, content, (item, path, prefix, inPayload) => {
        if (isTagged(item, METROLOGICAL_VALUE_TAG)) {
            if (list.length >= 1000) limit(msg('More than 1,000 metrological readings.', 'Mehr als 1.000 Messwerte.'));
            const where = formatPath(prefix, path, locations.get(item)?.start);
            try {
                const reading = metrologicalValueFromCbor(item, { strict: strict && !inPayload });
                let note = null;
                try {
                    note = standardUncertaintyNote(reading);
                } catch {
                    /* a reading the codec accepts is shown even where u cannot be */
                }
                list.push({ ok: true, text: formatMetrologicalValue(reading), note, path: where });
            } catch (error) {
                const diagnostic = issue('reading', 'ERR_READING', error, where, locations.get(item)?.start);
                list.push({ ok: false, text: diagnostic.message, path: where, diagnostic });
            }
        }
    });
    return list;
}
