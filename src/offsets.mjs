/** @typedef {import('@vanaheimr/metrological-cbor').CborValue} CborValue */
/** @typedef {{start:number, end:number, positions?:Uint32Array}} ByteRange */

/** Walk already validated bytes alongside the codec model. End offsets are
 * exclusive. Only embedded byte strings need a logical-to-physical mapping,
 * since chunk headers can interrupt an embedded item.
 * @param {Uint8Array} bytes
 * @param {CborValue} root
 * @param {Map<CborValue,CborValue>} embedded
 */
export function locateBytes(bytes, root, embedded) {
    /** @type {Map<CborValue,ByteRange>} */
    const locations = new Map();

    /** @param {Uint8Array} source @param {CborValue} value @param {Uint32Array} [positions] */
    function scan(source, value, positions) {
        let cursor = 0;
        function head() {
            const initial = source[cursor++];
            const ai = initial & 31;
            // Only lengths are used below. Integer and float bits are
            // skipped at their original widths, never re-encoded.
            let length = ai;
            if (ai >= 24 && ai <= 27) {
                length = 0;
                for (let n = 1 << (ai - 24); n; n--) length = length * 256 + source[cursor++];
            }
            return { major: initial >>> 5, indefinite: ai === 31, length };
        }

        /** @param {CborValue} item */
        function visit(item) {
            const start = cursor;
            let header = head();
            // The codec folds bignum tags and their byte string into one integer.
            if (header.major === 6 && item.type === 'int') header = head();
            if (header.major === 2 || header.major === 3) {
                const child = embedded.get(item);
                const offsets = child && item.type === 'bytes' ? new Uint32Array(item.value.length) : undefined;
                let index = 0;
                /** @param {number} size */
                function chunk(size) {
                    if (offsets) for (let n = cursor; n < cursor + size; n++) offsets[index++] = positions?.[n] ?? n;
                    cursor += size;
                }
                if (header.indefinite) {
                    while (cursor < source.length && source[cursor] !== 255) chunk(head().length);
                    cursor++;
                } else chunk(header.length);
                if (child && item.type === 'bytes') scan(item.value, child, offsets);
            } else if (item.type === 'tag') visit(item.value);
            else if (item.type === 'array' || item.type === 'map') {
                if (item.type === 'array') item.items.forEach(visit);
                else
                    for (const [key, entry] of item.entries) {
                        visit(key);
                        visit(entry);
                    }
                if (header.indefinite) cursor++;
            }
            locations.set(
                item,
                positions
                    ? {
                          start: positions[start],
                          end: positions[cursor - 1] + 1,
                          positions: positions.subarray(start, cursor),
                      }
                    : { start, end: cursor }
            );
        }
        visit(value);
        if (cursor !== source.length) throw new Error('Byte ranges do not match the decoded document.');
    }
    scan(bytes, root);
    return locations;
}

/** @param {ByteRange} range @param {number} offset */
export function containsByte({ start, end, positions }, offset) {
    return (
        offset >= start &&
        offset < end &&
        (!positions || positions.length === end - start || positions.includes(offset))
    );
}

/** @param {ByteRange} range */
export function rangeLabel({ start, end, positions }) {
    const span = end === start + 1 ? String(start) : `${start}–${end - 1}`;
    return positions && positions.length !== end - start ? `${span} (${positions.length} data bytes)` : span;
}
