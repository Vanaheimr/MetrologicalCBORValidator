// Stable codec codes identify the problem. Keep the original technical
// details available in the English report, including unrecognised errors.
import type { McborErrorCode } from '@vanaheimr/metrological-cbor';

const reasons: Partial<Record<McborErrorCode, string>> = {
    ERR_CBOR_UNEXPECTED_END: 'Die Eingabe endet innerhalb eines Datenelements.',
    ERR_CBOR_MALFORMED: 'Das Datenelement ist fehlerhaft aufgebaut.',
    ERR_CBOR_INVALID_UTF8: 'Die Zeichenfolge ist kein gültiges UTF-8.',
    ERR_CBOR_NON_PREFERRED: 'Die Kodierung ist länger als nötig.',
    ERR_CBOR_INDEFINITE_LENGTH: 'Das Element hat eine unbestimmte Länge.',
    ERR_CBOR_DUPLICATE_KEY: 'Die Map enthält einen doppelten Schlüssel.',
    ERR_CBOR_UNSORTED_KEYS: 'Die Schlüssel der Map sind nicht lexikografisch nach Bytes sortiert.',
    ERR_CBOR_LIMIT_EXCEEDED: 'Verarbeitungsgrenze für CBOR-Daten überschritten.',
    ERR_CBOR_UNENCODABLE: 'Der Wert lässt sich nicht als CBOR kodieren.',
    ERR_UNIT_UNKNOWN: 'Die Einheit ist unbekannt.',
    ERR_UNIT_ID_RESERVED: 'Die Einheitenkennung 0 ist reserviert.',
    ERR_UNIT_ID_OUT_OF_RANGE: 'Die Einheitenkennung muss eine ganze Zahl zwischen 1 und 65535 sein.',
    ERR_VALUE_FLOAT: 'Binäre Gleitkommazahlen sind für Messwerte unzulässig.',
    ERR_VALUE_BIGFLOAT: 'Tag 5 ist für Messwerte unzulässig.',
    ERR_VALUE_TYPE: 'Der Messwert muss eine ganze Zahl oder ein Dezimalbruch sein.',
    ERR_VALUE_EXPONENT_RANGE: 'Der Dezimalexponent liegt außerhalb des unterstützten Bereichs.',
    ERR_VALUE_MANTISSA_RANGE: 'Die Mantisse ist zu lang.',
    ERR_VALUE_SYNTAX: 'Die Dezimalzahl ist ungültig.',
    ERR_TEXT_SYNTAX: 'Der Text ist kein gültiger Messwert.',
    ERR_JSON_UNSUPPORTED: 'Der Wert hat keine JSON-Darstellung.',
    ERR_JSON_KEY: 'Der Schlüssel ist für ein JSON-Objekt ungeeignet.',
    ERR_JSON_PRECISION: 'Die Zahl ist in JSON nicht exakt darstellbar.',
    ERR_JSON_TYPE: 'Der JSON-Wert ist ungültig.',
    ERR_VALUE_INEXACT: 'Der Wert lässt sich nicht exakt darstellen.',
    ERR_PREFIX_INVALID: 'Das Einheitenpräfix ist ungültig.',
    ERR_UNIT_EXPONENT_ZERO: 'Der Exponent einer Einheit darf nicht null sein.',
    ERR_UNIT_EXPONENT_DENOMINATOR: 'Der Nenner des Einheitenexponenten ist ungültig.',
    ERR_UNIT_EXPONENT_NOT_REDUCED: 'Der Einheitenexponent ist nicht vollständig gekürzt.',
    ERR_UNIT_PRODUCT_EMPTY: 'Das Einheitenprodukt ist leer.',
    ERR_UNIT_SINGLE_AS_PRODUCT: 'Die einzelne Einheit ist als Produkt kodiert.',
    ERR_ARITY: 'Tag 44252 erfordert ein Array mit zwei bis vier Elementen.',
    ERR_UNCERTAINTY_NEGATIVE: 'Die Messunsicherheit darf nicht negativ sein.',
    ERR_UNCERTAINTY_NO_MAGNITUDE: 'Der Betrag der Messunsicherheit fehlt.',
    ERR_UNCERTAINTY_COVERAGE_FACTOR: 'Der Erweiterungsfaktor ist ungültig.',
    ERR_UNCERTAINTY_PROBABILITY: 'Die Überdeckungswahrscheinlichkeit ist ungültig.',
    ERR_UNCERTAINTY_DISTRIBUTION: 'Die Wahrscheinlichkeitsverteilung ist ungültig.',
    ERR_UNCERTAINTY_DEGREES_OF_FREEDOM: 'Die Anzahl der Freiheitsgrade ist ungültig.',
    ERR_UNCERTAINTY_UNKNOWN_KEY: 'Unbekannter Schlüssel bei der Messunsicherheit.',
    ERR_UNCERTAINTY_REDUNDANT_MAP: 'Die Map für die Messunsicherheit ist überflüssig.',
    ERR_TAG_MISMATCH: 'Das CBOR-Tag passt nicht zum erwarteten Typ.',
    ERR_PREFIX_REDUNDANT: 'Das Einheitenpräfix ist überflüssig.',
};

export function explanation(code: string, fallback: string) {
    return Object.hasOwn(reasons, code) ? reasons[code as McborErrorCode]! : fallback;
}
