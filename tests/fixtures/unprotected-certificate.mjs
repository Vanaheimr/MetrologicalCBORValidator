// The published test key of the example certificate in src/examples.ts
// ("CN=meter-0042, O=Example Meter Vendor"). For tests only.
import { hexToBytes } from '@vanaheimr/metrological-cbor';
import {
    CoseSign,
    CoseSign1,
    CoseSignature,
    CoseKey,
    CoseCurves,
    CoseAlgorithms,
    CoseHeaders,
    HeaderLabel,
    label,
} from '@vanaheimr/cose';

const EXAMPLE_CERTIFICATE_SCALAR = '3A0A66762E04F634D22185B56C4B361A7ED242693EAB6CEA8ECB4B0FC80EBD4B';

const exampleKey = () =>
    CoseKey.fromPrivateScalar(CoseCurves.P256, hexToBytes(EXAMPLE_CERTIFICATE_SCALAR), {
        algorithm: CoseAlgorithms.ESP256,
    });

/**
 * Re-signs the payload of the "COSE with certificate" example with its own
 * key, but moves its x5chain into the unprotected header, where nothing
 * protects it [RFC 9360, Section 2].
 */
export function withUnprotectedChain(example) {
    const key = exampleKey();
    const chain = example.certificateChain.toCbor();
    const unprotectedHeader = CoseHeaders.create().set(label(HeaderLabel.x5Chain), chain);
    return CoseSign1.signWithHeaders(
        example.payload,
        key,
        CoseHeaders.create(CoseAlgorithms.ESP256),
        unprotectedHeader
    );
}

/** The second signer of the messages below. It has a key identifier and no certificate. */
export const secondSigner = CoseKey.fromOkpPrivateKey(CoseCurves.Ed25519, new Uint8Array(32).fill(7), {
    algorithm: CoseAlgorithms.Ed25519,
    keyIdentifier: new TextEncoder().encode('operator'),
});

/**
 * A COSE_Sign over the payload of the example with two signers: the meter,
 * which carries its certificate, and one known by its key identifier only.
 */
export function withTwoSigners(example, { protectedChain = true } = {}) {
    const certificateChain = protectedChain ? example.certificateChain : null;
    const message = CoseSign.sign(example.payload, exampleKey(), { certificateChain }).addSignature(secondSigner);
    if (protectedChain) return message;

    // The unprotected header is not signed, so the chain can be added afterwards.
    const [meter, operator] = message.signatures;
    const header = CoseHeaders.create().set(label(HeaderLabel.x5Chain), example.certificateChain.toCbor());
    return new CoseSign(message.protectedHeaderBytes, message.unprotectedHeader, message.payload, [
        new CoseSignature(meter.protectedHeaderBytes, header, meter.signature),
        operator,
    ]);
}

/** The end-entity certificate of a message as PEM, for the key field. */
export function certificatePem(message) {
    const der = Buffer.from(message.certificateChain.endEntity.encoded).toString('base64');
    return `-----BEGIN CERTIFICATE-----\n${der.match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
}
