import { LocalizedError, msg } from './i18n.ts';

// Reads dumps as printed by xxd, hexdump -C, od -A x -t x1, Wireshark and Format-Hex:
// an address, the bytes and mostly a column of text. Such a dump also looks like
// hexadecimal, so addresses and text have to match the bytes before it is taken for one.

const MAX_ROW = 256;

interface Row {
    address: string;
    colon: boolean;
    data: string;
}

/** The bytes up to the end of one group of digits, and what follows it. */
interface Split {
    hex: string;
    rest: string;
}

function splits(data: string) {
    const list: Split[] = [];
    const group = /\s*((?:[0-9a-f]{2})+)(?=\s|\||$)/iy;
    let hex = '';
    for (let match = group.exec(data); match; match = group.exec(data)) {
        hex += match[1];
        if (hex.length > 2 * MAX_ROW) break;
        list.push({ hex, rest: data.slice(group.lastIndex) });
    }
    return list;
}

const blank = (text: string) => !/\S/.test(text);

// Tools differ in what they print for a byte without a character, and a terminal
// may swallow it. A full stop often stands for such a byte.
const visible = (text: string) => text.replace(/[^!-~]|\./g, '');

/** Whether what follows the bytes is the text column of a dump, with or without a frame. */
function shows(rest: string, hex: string, colon: boolean) {
    const text = rest.trim();
    // A character beyond the 16-bit range takes two units, and a frame two more.
    if (text.length > hex.length + 2) return false;
    const characters = hex.replace(/../g, (pair) => String.fromCharCode(parseInt(pair, 16)));
    // xxd prints one character for every byte. Their order reveals reversed bytes.
    if (colon) {
        const column = (characters: string) =>
            characters
                .replace(/[^ -~]/gu, '.')
                .trim()
                .replace(/ +/g, ' ');
        return column(text) === column(characters);
    }
    return [text, text.replace(/^(?:\|(.*)\||>(.*)<)$/, '$1$2')].some(
        (column) => [...column].length <= characters.length && visible(column) === visible(characters)
    );
}

// An incomplete word of xxd -e stands at the right of its place, two spaces further for every missing byte.
const INDENTED_WORD = /^\s(?:\s\s)+[0-9a-f]{4}/i;

/**
 * Whether bytes behind a colon are spaced evenly. Otherwise they are reversed words,
 * or part of the text column. Single bytes may stand in blocks of four or eight.
 */
const isEven = (bytes: string) =>
    /^\s+(?:(?:[0-9a-f]{2}\s){4}\s*)*(?:[0-9a-f]{2}(?:\s|$)){0,4}$/i.test(bytes) ||
    (/^\s+[0-9a-f]+(?:\s[0-9a-f]+)*$/i.test(bytes) && !INDENTED_WORD.test(bytes));

/** The addresses in the first number base in which they start at 0 and suit `fits`. */
function readAddresses<T>(rows: Row[], fits: (addresses: number[]) => T | null): T | null {
    for (const [radix, digits] of [
        [16, /^[0-9a-f]+$/i],
        // od prints seven digits. Fewer are more likely plain hexadecimal.
        [8, /^[0-7]{6,}$/],
        [10, /^\d{6,}$/],
    ] as const) {
        if (!rows.every(({ address }) => digits.test(address))) continue;
        const addresses = rows.map(({ address }) => parseInt(address, radix));
        // Only a colon makes it clear enough that a dump starts elsewhere.
        if (addresses[0] !== 0 && (rows.length === 1 || !rows[0].colon)) continue;
        const result = fits(addresses);
        if (result !== null) return result;
    }
    return null;
}

/** The digits of all rows, or null if the addresses do not fit them. */
function assemble(rows: Row[], addresses: number[]) {
    let result = '';
    let width = MAX_ROW;
    for (const [i, { data, colon }] of rows.entries()) {
        const last = i === rows.length - 1;
        // The last line may hold nothing but the address of the end.
        if (blank(data)) return last && i > 0 ? result : null;
        const list = splits(data).filter(({ rest }) => !colon || isEven(data.slice(0, data.length - rest.length)));
        let found: Split | undefined;
        if (last) {
            const candidates = list.filter(({ hex }) => hex.length <= 2 * width);
            found = candidates.findLast(({ hex, rest }) => !blank(rest) && shows(rest, hex, colon));
            found ??= candidates.find(({ rest }) => blank(rest));
        } else {
            width = addresses[i + 1] - addresses[i];
            found = list.find(({ hex, rest }) => hex.length === 2 * width && (blank(rest) || shows(rest, hex, colon)));
        }
        if (!found) return null;
        result += found.hex;
    }
    return result;
}

/** Whether the bytes stand in words, as hexdump and od print them unless told otherwise. */
function isWords(rows: Row[]) {
    // xxd groups two bytes in their order, but -e reverses them in groups of four.
    if (rows.every(({ colon }) => colon))
        return rows.some(({ data }) => /^\s+(?:[0-9a-f]{8}){1,2}(?:\s|$)/i.test(data) || INDENTED_WORD.test(data));
    const words = rows.map(({ data }) => data.trim().split(/\s+/).filter(Boolean));
    if (rows.length < 2 || !words.flat().every((word) => /^(?:[0-9a-f]{4}){1,4}$/i.test(word))) return false;
    const size = words[0][0].length / 2;
    return readAddresses(rows, (addresses) =>
        // The last word is filled up.
        words.slice(0, -1).every((row, i) => row.length === Math.ceil((addresses[i + 1] - addresses[i]) / size))
            ? true
            : null
    );
}

const USE_XXD = msg('Create it with “xxd” or “hexdump -v -C”.', 'Erzeugen Sie ihn mit „xxd“ oder „hexdump -v -C“.');

/** Returns the hexadecimal digits of the bytes in a dump, or null if the text is none. */
export function readHexdump(text: string): string | null {
    const lines = text.split(/\r?\n/).filter((line) => !blank(line));
    const pattern = /^\s*([0-9a-f]{4,16})(:?)(\s.*)?$/i;
    const first = lines.findIndex((line) => pattern.test(line));
    // Format-Hex prints a few lines of heading. Other hexadecimal in front makes it no dump.
    const heading = lines.slice(0, Math.max(first, 0));
    if (first < 0 || heading.length > 8) return null;
    if (heading.some((line) => /^[\s0-9a-f]+$/i.test(line) && !/^\s*00 01 02 03/.test(line))) return null;

    const rows: Row[] = [];
    for (const line of lines.slice(first)) {
        if (line.trim() === '*' && rows.length)
            throw new LocalizedError(
                msg(
                    `The hexdump leaves out repeated rows (*). ${USE_XXD.en}`,
                    `Der Hexdump lässt wiederholte Zeilen aus (*). ${USE_XXD.de}`
                )
            );
        const match = pattern.exec(line);
        if (!match) return null;
        rows.push({ address: match[1], colon: match[2] === ':', data: match[3] ?? '' });
    }
    if (blank(rows[0].data)) return null;
    // One line of digits with spaces is plain hexadecimal unless something else speaks for a dump.
    const colons = rows.every(({ colon }) => colon);
    if (rows.length === 1 && !colons && /^[\s0-9a-f]+$/i.test(lines[first])) return null;

    if (isWords(rows))
        throw new LocalizedError(
            msg(
                `The hexdump shows words of several bytes, whose order depends on the computer. ${USE_XXD.en}`,
                `Der Hexdump zeigt Wörter aus mehreren Bytes, deren Reihenfolge vom Computer abhängt. ${USE_XXD.de}`
            )
        );
    const result = readAddresses(rows, (addresses) => assemble(rows, addresses));
    // A colon after every address leaves no other reading.
    if (result === null && colons && (rows.length > 1 || /^0+$/.test(rows[0].address)))
        throw new LocalizedError(
            msg(
                'This looks like a hexdump, but its addresses or its text do not match the bytes.',
                'Dies sieht nach einem Hexdump aus, aber die Adressen oder die Textspalte passen nicht zu den Bytes.'
            )
        );
    return result;
}
