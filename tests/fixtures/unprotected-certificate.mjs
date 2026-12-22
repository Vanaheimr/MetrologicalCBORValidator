// The published test key of the example certificate in src/examples.ts
// ("CN=meter-0042, O=Example Meter Vendor"). For tests only.
import { hexToBytes } from '@vanaheimr/metrological-cbor';
import { CoseSign1, CoseKey, CoseCurves, CoseAlgorithms, CoseHeaders, HeaderLabel, label } from '@vanaheimr/cose';

const EXAMPLE_CERTIFICATE_SCALAR = '3A0A66762E04F634D22185B56C4B361A7ED242693EAB6CEA8ECB4B0FC80EBD4B';

/**
 * Re-signs the payload of the "COSE with certificate" example with its own
 * key, but moves its x5chain into the unprotected header, where nothing
 * protects it [RFC 9360, Section 2].
 */
export function withUnprotectedChain(example) {
    const key = CoseKey.fromPrivateScalar(CoseCurves.P256, hexToBytes(EXAMPLE_CERTIFICATE_SCALAR), {
        algorithm: CoseAlgorithms.ESP256,
    });
    const chain = example.certificateChain.toCbor();
    const unprotectedHeader = CoseHeaders.create().set(label(HeaderLabel.x5Chain), chain);
    return CoseSign1.signWithHeaders(
        example.payload,
        key,
        CoseHeaders.create(CoseAlgorithms.ESP256),
        unprotectedHeader
    );
}

/** The end-entity certificate of a message as PEM, for the key field. */
export function certificatePem(message) {
    const der = Buffer.from(message.certificateChain.endEntity.encoded).toString('base64');
    return `-----BEGIN CERTIFICATE-----\n${der.match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
}
