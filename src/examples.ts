import { msg, type Message } from './i18n.ts';
import { utf8 } from './conversion.ts';
import type { Mode } from './model.ts';
import {
    bytesToHex,
    encode as encodeCbor,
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
    CoseMac0,
    CoseEncrypt0,
    CoseKey,
    CoseCurves,
    CoseAlgorithms,
    CoseHeaders,
    CoseCertificateChain,
    X509Certificate,
    HeaderLabel,
    label,
} from '@vanaheimr/cose';

export interface Example {
    readonly label: string | Message;
    readonly value: string;
    readonly key?: string;
}

export type Examples = Record<Mode, Example[]>;

function once<T>(build: () => T): () => T {
    let cached: { value: T } | undefined;
    return () => (cached ??= { value: build() }).value;
}

function lazyDecodeExample(label: string | Message, build: () => { value: string; key?: string }): Example {
    const resolve = once(build);
    return {
        label,
        get value() {
            return resolve().value;
        },
        get key() {
            return resolve().key ?? '';
        },
    };
}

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

// Published symmetric test keys and IV for the MAC and encryption examples only.
const EXAMPLE_MAC_KEY = '403697DE87AF64611C1D32A05CABAC4C65E182699B03953D3E1C8D5E4A2F9B10';
const EXAMPLE_ENCRYPT_KEY = '849B57219DAE48DE646D07DBB533566E';
const EXAMPLE_ENCRYPT_IV = '02D1F7E6F26C43D4868D87CE';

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

// The signed example of the tag 44252 specification, with its public keys: two
// readings signed by a meter, bundled by a charging station and countersigned by
// the operator.
// https://github.com/OpenChargingTechnology/Whitepapers/tree/master/MetrologicalCBOR
const TRANSACTION =
    'D28443A10126A204484F4E4267CBA434400B8344A1013822A104486B1F337BA0EC88BB586061C12A64FC1DB9E8943FCB' +
    '43F8D9786D2FF7F8FF4EB6BD11AA175068F6DCA81EDC7EF938E169461927DF33CC63E2DD90A9247CB85B5D5D95FAC1B2' +
    '4C5E775482E817D331E84878416C8A43F7C7486692A3CA5F6D8FF8A182D6008BC72B092C595901FFA36872656164696E' +
    '67738258DDD28445A101390108A10448C6738177A6E6D04B5886A56474696D65C074323032362D30382D31355430383A' +
    '31343A30305A656D657465726E314953413030303030303030343266656E65726779D9ACDC84C482221A0012D6870203' +
    'A401C48220187B020203C48221185F040167636F6E74657874715472616E73616374696F6E2E426567696E6B7472616E' +
    '73616374696F6E6861346631633965325840A8C6B9738D3A312248D78467C688147EA583170D25E8F2D14475BA2404C8' +
    'DE62369749AE5425975F50886C3C7C957A154DA788EF46C45276B1BEC4FCE2A00FA558DBD28445A101390108A10448C6' +
    '738177A6E6D04B5884A56474696D65C074323032362D30382D31355430393A30323A30305A656D657465726E31495341' +
    '3030303030303030343266656E65726779D9ACDC84C482221A0013395D0203A401C48220187E020203C48221185F0401' +
    '67636F6E746578746F5472616E73616374696F6E2E456E646B7472616E73616374696F6E686134663163396532584000' +
    '8A537E8890CEF6D909BC832494718173315CC01E48FD779D6897FCC081E83270FCBE16A5E6939D5F8B1D5B80C1C4EC56' +
    '9335D5B175B3B49EB0DEFD994C0A6C6B7472616E73616374696F6E6861346631633965326F6368617267696E67537461' +
    '74696F6E7244452A4745462A4531323334353637382A315840EE16FB2B5B12407D00DFDC582601AE543AFE062D797CE2' +
    '22A1411A00C92EEEB6D68E3EB9F259C02531AB438D6CC65BC7CC888C4DC5DE27DE106AF82AD13E89A7';

const TRANSACTION_KEYS = {
    meter:
        'A601020248C6738177A6E6D04B0339010820190100215820A734FB1962C381113C746BDDBCBC774801E3B73FA7F73479' +
        '615D290E91E488892258208A188C8261A560197B37C73044E3009BA1DAED226C324A35FEE76AA144740678',
    station:
        'A6010202484F4E4267CBA43440032620012158207951E32509303CD4DB14127765B3FC9F32F62AC5C0F12350BD3ED7C7' +
        '46C72FE9225820A35716031E2C44A942D886626C5D4C41E0FF62E44FED7EDA3ACC1408D90720DC',
    operator:
        'A6010202486B1F337BA0EC88BB03382220022158305DEF24F33251A911F43205134D568C1FB3547E2BD0B602D4B18A5F' +
        'A476FF1FB8E6D321CC4ED1DCF754A81159C63389D2225830D8298F873104BC9AE145888BB7DC574AB26501E1E78DC461' +
        '3CCB4B4C1B842720724671655551F9E2918C8943EAE8C2FA',
};

export function buildExamples(): Examples {
    const sessionBytes = once(() => jsonToMcbor(SESSION_JSON, { readings: 'auto' }));
    const signedSession = once(() => {
        const key = CoseKey.fromPrivateScalar(CoseCurves.P256, hexToBytes(EXAMPLE_KEY_SCALAR), {
            algorithm: CoseAlgorithms.ESP256,
            keyIdentifier: utf8('meter-0042'),
        });
        return { key, signed: CoseSign1.sign(sessionBytes(), key) };
    });

    // Decode examples without a signature return an empty key so a key from an
    // earlier example does not linger as an unexplained failure. Each generated
    // example is encoded and signed on first access and cached afterwards.
    const decode: Example[] = [
        lazyDecodeExample('5.0 mA', () => ({
            value: bytesToHex(
                encodeMetrologicalValue(
                    metrologicalValue({
                        value: decimal(50, -1),
                        unit: unitById(Units.Ampere),
                        prefix: SIPrefix.Milli,
                    })
                )
            ),
        })),
        lazyDecodeExample('(230.00 ±0.12) V', () => ({
            value: bytesToHex(
                encodeMetrologicalValue(
                    metrologicalValue({
                        value: decimal(23000, -2),
                        unit: unitById(Units.Volt),
                        uncertainty: uncertainty({ magnitude: decimal(12, -2), coverageFactor: integer(2) }),
                    })
                )
            ),
        })),
        lazyDecodeExample(msg('Charging session', 'Ladevorgang'), () => ({
            value: bytesToHex(sessionBytes()),
        })),
        // A message that names its key only by identifier is checked with the
        // public key the example puts into the key field.
        lazyDecodeExample(msg('COSE-signed record', 'COSE-signierter Datensatz'), () => {
            const { key, signed } = signedSession();
            return {
                value: bytesToHex(signed.toBytes()),
                key: bytesToHex(key.publicKey().toBytes()),
            };
        }),
        // The same record, countersigned by the operator's backend
        // [RFC 9338]: a second party vouching for the meter's signature.
        // The key field holds both public keys, one per line.
        lazyDecodeExample(msg('COSE with countersignature', 'COSE mit Gegensignatur'), () => {
            const { key, signed } = signedSession();
            const backend = CoseKey.fromPrivateScalar(CoseCurves.P256, hexToBytes(EXAMPLE_COUNTERSIGNER_SCALAR), {
                algorithm: CoseAlgorithms.ESP256,
                keyIdentifier: utf8('operator-backend'),
            });
            return {
                value: bytesToHex(signed.addCountersignature(backend).toBytes()),
                key: `${bytesToHex(key.publicKey().toBytes())}\n${bytesToHex(backend.publicKey().toBytes())}`,
            };
        }),
        // A message that carries its certificate is checked against it without
        // any key — and against a trust anchor only when one is supplied.
        lazyDecodeExample(msg('COSE with certificate', 'COSE mit Zertifikat'), () => {
            const key = CoseKey.fromPrivateScalar(CoseCurves.P256, hexToBytes(EXAMPLE_CERTIFICATE_SCALAR), {
                algorithm: CoseAlgorithms.ESP256,
            });
            const chain = new CoseCertificateChain([X509Certificate.parse(hexToBytes(EXAMPLE_CERTIFICATE))]);
            const headers = CoseHeaders.create(CoseAlgorithms.ESP256).set(label(HeaderLabel.x5Chain), chain.toCbor());
            const signed = CoseSign1.signWithHeaders(sessionBytes(), key, headers, null);
            return { value: bytesToHex(signed.toBytes()) };
        }),
        // A message authenticated with a symmetric MAC key (COSE_Mac0).
        lazyDecodeExample(msg('COSE MAC', 'COSE-MAC'), () => {
            const key = CoseKey.fromSymmetricKey(hexToBytes(EXAMPLE_MAC_KEY), {
                algorithm: CoseAlgorithms.HMAC256_256,
                keyIdentifier: utf8('meter-0042-mac'),
            });
            const mac = CoseMac0.create(sessionBytes(), key);
            return {
                value: bytesToHex(encodeCbor(mac.toCbor())),
                key: bytesToHex(key.toBytes()),
            };
        }),
        // An encrypted message (COSE_Encrypt0): the key is placed into the key
        // field, while decryption stays opt-in via the checkbox.
        lazyDecodeExample(msg('COSE encrypted', 'COSE verschlüsselt'), () => {
            const key = CoseKey.fromSymmetricKey(hexToBytes(EXAMPLE_ENCRYPT_KEY), {
                algorithm: CoseAlgorithms.A128GCM,
                keyIdentifier: utf8('meter-0042-enc'),
            });
            const encrypted = CoseEncrypt0.encrypt(sessionBytes(), key, { iv: hexToBytes(EXAMPLE_ENCRYPT_IV) });
            return {
                value: bytesToHex(encodeCbor(encrypted.toCbor())),
                key: bytesToHex(key.toBytes()),
            };
        }),
        {
            label: msg('Signed transaction', 'Signierte Transaktion'),
            value: TRANSACTION,
            key: Object.values(TRANSACTION_KEYS).join('\n'),
        },
    ];

    const encode: Example[] = [
        {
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
        },
        {
            label: msg('Charging session', 'Ladevorgang'),
            value: JSON.stringify(SESSION_JSON, null, 2),
        },
        // Written as text: JSON.stringify could not even hold the counter.
        {
            label: msg('Exact numbers', 'Exakte Zahlen'),
            value:
                '{\n' +
                '  "registerCount": 18446744073709551615,\n' +
                '  "pricePerKWh":   0.30,\n' +
                '  "energy":        "1.10 kWh"\n' +
                '}',
        },
    ];

    return { decode, encode };
}
