import { msg, type Message } from './i18n.ts';
import { utf8 } from './conversion.ts';
import type { Mode } from './model.ts';
import {
    bytesToHex,
    hexToBytes,
    jsonToMcbor,
    metrologicalValue,
    encodeMetrologicalValue,
    decimal,
    integer,
    unitById,
    uncertainty,
    Units,
    SIPrefix,
} from '@vanaheimr/metrological-cbor';
import {
    CoseSign1,
    CoseKey,
    CoseCurves,
    CoseAlgorithms,
    CoseHeaders,
    CoseCertificateChain,
    X509Certificate,
    HeaderLabel,
    label,
} from '@vanaheimr/cose';

export type Examples = Record<Mode, { label: string | Message; value: string; key?: string }[]>;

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

export function buildExamples() {
    const examples: Examples = { decode: [], encode: [] };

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
        examples.decode.push({ label: msg('Charging session', 'Ladevorgang'), value: bytesToHex(sessionBytes) });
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
                label: msg('COSE-signed record', 'COSE-signierter Datensatz'),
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
                label: msg('COSE with countersignature', 'COSE mit Gegensignatur'),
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
            examples.decode.push({
                label: msg('COSE with certificate', 'COSE mit Zertifikat'),
                value: bytesToHex(signed.toBytes()),
                key: '',
            });
        }
    } catch {
        /* see above */
    }

    // Examples without a signature leave the key field empty, so that a key
    // from an earlier example does not linger as an unexplained failure.
    for (const example of examples.decode) example.key ??= '';

    examples.encode.push({
        label: msg('Simple readings', 'Einfache Messwerte'),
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
        label: msg('Charging session', 'Ladevorgang'),
        value: JSON.stringify(SESSION_JSON, null, 2),
    });

    // Written as text: JSON.stringify could not even hold the counter.
    examples.encode.push({
        label: msg('Exact numbers', 'Exakte Zahlen'),
        value:
            '{\n' +
            '  "registerCount": 18446744073709551615,\n' +
            '  "pricePerKWh":   0.30,\n' +
            '  "energy":        "1.10 kWh"\n' +
            '}',
    });

    return examples;
}
