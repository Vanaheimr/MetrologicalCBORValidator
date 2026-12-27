// The published test key of the example certificate in src/examples.ts
// ("CN=meter-0042, O=Example Meter Vendor"). For tests only.
import { createPrivateKey, sign } from 'node:crypto';
import { cbor, hexToBytes } from '@vanaheimr/metrological-cbor';
import {
    CoseSign,
    CoseSign1,
    CoseSignature,
    CoseKey,
    CoseCurves,
    CoseAlgorithms,
    CoseCertificateHash,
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

/** A COSE_Sign1 by the second signer, countersigned by the meter, with or without its chain. */
export function withCountersignature(example, { chain = true } = {}) {
    const message = CoseSign1.sign(example.payload, secondSigner).addCountersignature(exampleKey());
    const [counter] = message.countersignatures;
    const headers = chain ? [[label(HeaderLabel.x5Chain), example.certificateChain.toCbor()]] : [];
    return withHeader(
        message,
        11,
        cbor.array([cbor.bytes(counter.protectedHeaderBytes), cbor.map(headers), cbor.bytes(counter.signature)])
    );
}

/** The same COSE_Sign1 with another parameter in its unprotected header, which no signature covers. */
export const withHeader = (message, id, value) =>
    new CoseSign1(
        message.protectedHeaderBytes,
        message.unprotectedHeader.set(label(id), value),
        message.payload,
        message.signature
    );

/** A COSE_Sign whose first signature or message body carries another unprotected parameter. */
export function signWithHeader(message, where, id, value) {
    const [first, ...others] = message.signatures;
    const signer =
        where === 'signer'
            ? new CoseSignature(
                  first.protectedHeaderBytes,
                  first.unprotectedHeader.set(label(id), value),
                  first.signature
              )
            : first;
    const body = where === 'body' ? message.unprotectedHeader.set(label(id), value) : message.unprotectedHeader;
    return new CoseSign(message.protectedHeaderBytes, body, message.payload, [signer, ...others]);
}

/** The public key of the example certificate as a COSE_Key, for the key field. */
export const meterKey = () => exampleKey().publicKey();

/**
 * Protected headers that hold the chain of the example and a thumbprint, and
 * whose `crit` names the given ones of the two.
 */
function criticalHeaders(example, critical, thumbprint) {
    const chain = example.certificateChain;
    return CoseHeaders.create(CoseAlgorithms.ESP256)
        .set(label(HeaderLabel.critical), cbor.array(critical.map((name) => label(HeaderLabel[name]))))
        .set(label(HeaderLabel.x5Chain), chain.toCbor())
        .set(label(HeaderLabel.x5T), thumbprint ?? CoseCertificateHash.from(chain.endEntity).toCbor());
}

/** The thumbprint of a certificate that is not the one of the example. */
export const otherThumbprint = () => new CoseCertificateHash(CoseAlgorithms.SHA256, new Uint8Array(32)).toCbor();

/** Re-signs the example as a COSE_Sign1 whose `crit` names certificate headers. */
export function withCriticalCertificate(example, critical, thumbprint = null) {
    return CoseSign1.signWithHeaders(example.payload, exampleKey(), criticalHeaders(example, critical, thumbprint));
}

/**
 * The same as a COSE_Sign with one signer. `where` says whether the `crit`
 * stands in the signature or in the message body. The signature carries the
 * chain either way. The library does not write such headers, so Node signs.
 */
export function signWithCriticalCertificate(example, where) {
    const headers = criticalHeaders(example, ['x5Chain'], null).toProtectedBytes();
    const plain = CoseHeaders.create(CoseAlgorithms.ESP256)
        .set(label(HeaderLabel.x5Chain), example.certificateChain.toCbor())
        .toProtectedBytes();
    const body = where === 'body' ? headers : new Uint8Array();
    const signer = where === 'body' ? plain : headers;
    const [x, y, d] = [meterKey().x, meterKey().y, hexToBytes(EXAMPLE_CERTIFICATE_SCALAR)].map((bytes) =>
        Buffer.from(bytes).toString('base64url')
    );
    const key = createPrivateKey({ key: { kty: 'EC', crv: 'P-256', x, y, d }, format: 'jwk' });
    const signature = sign('sha256', CoseSign.toBeSigned(body, signer, example.payload), {
        key,
        dsaEncoding: 'ieee-p1363',
    });
    return new CoseSign(body, CoseHeaders.create(), example.payload, [
        new CoseSignature(signer, CoseHeaders.create(), new Uint8Array(signature)),
    ]);
}

/** The end-entity certificate of a message as PEM, for the key field. */
export function certificatePem(message) {
    const der = Buffer.from(message.certificateChain.endEntity.encoded).toString('base64');
    return `-----BEGIN CERTIFICATE-----\n${der.match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
}
