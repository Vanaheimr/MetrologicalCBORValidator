// Only presentation strings are bilingual. Keep document data and report fields verbatim.
export class LocalizedError extends Error {
    readonly de: string;
    constructor(message: Message) {
        super(message.en);
        this.de = message.de;
    }
}

export type Language = 'en' | 'de';
export type Message = Record<Language, string>;
export const msg = (en: string, de: string): Message => ({ en, de });

export function preferredLanguage(saved: string | null, languages: readonly string[]): Language {
    if (saved === 'de' || saved === 'en') return saved;
    for (const locale of languages) {
        const base = locale.toLowerCase().split('-')[0];
        if (base === 'de' || base === 'en') return base;
    }
    return 'en';
}

/** An instant in UTC, as the validity periods of certificates are given. */
export const utcTime = (date: Date) =>
    date
        .toISOString()
        .replace('T', ' ')
        .replace(/(\.0+)?Z$/, ' UTC');
const ENCODINGS: Record<string, string> = {
    file: 'Datei',
    text: 'Text',
    hexdump: 'Hexdump',
    'byte array': 'Byte-Array',
    'data URL': 'Data-URL',
};
/** How an input was read, such as `hex`. */
export const encodingName = (encoding: string) => msg(encoding, ENCODINGS[encoding] ?? encoding);
export const byteCount = (n: number) => msg(`${n} bytes`, `${n} Byte`);
export const readingCount = (n: number) =>
    msg(`${n} reading${n === 1 ? '' : 's'}`, `${n} Messwert${n === 1 ? '' : 'e'}`);
export const signatureCount = (n: number) =>
    msg(`${n} signature${n === 1 ? '' : 's'}`, `${n} Signatur${n === 1 ? '' : 'en'}`);
