import { parseExternalAad } from './conversion.ts';
import { $ } from './dom.ts';
import { errorMessage } from './errors.ts';
import { encodingName, LocalizedError, msg, type Message } from './i18n.ts';
import { setText } from './language.ts';

/** Reads the field for external data on both pages and says below it how it was read. */
export function readAadField(): { bytes: Uint8Array | null } | { error: Message } {
    try {
        const input = parseExternalAad($('externalAad').value);
        const name = input && encodingName(input.encoding);
        // Many a word is valid Base64 as well.
        const hint =
            input?.encoding === 'Base64'
                ? msg('. Put text in double quotes.', '. Setzen Sie Text in doppelte Anführungszeichen.')
                : msg('', '');
        setText(
            $('aadStatus'),
            input && name
                ? msg(
                      `${input.bytes.length} bytes (${name.en})${hint.en}`,
                      `${input.bytes.length} Byte (${name.de})${hint.de}`
                  )
                : ''
        );
        return { bytes: input?.bytes ?? null };
    } catch (error) {
        setText($('aadStatus'), '');
        const reason = errorMessage(error);
        return {
            error: msg(
                `Invalid external data. ${reason}`,
                `Ungültige Zusatzdaten. ${error instanceof LocalizedError ? error.de : reason}`
            ),
        };
    }
}
