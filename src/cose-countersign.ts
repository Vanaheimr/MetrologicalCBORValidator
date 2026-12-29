import { cbor, encode } from '@vanaheimr/metrological-cbor';
import type { CborValue } from '@vanaheimr/metrological-cbor';
import {
    CoseSignature,
    HeaderLabel,
    NO_BYTES,
    VERIFIED,
    label,
    notVerified,
    sameAlgorithm,
    verifyCriticalHeaderParameters,
    verifyWith,
} from '@vanaheimr/cose';
import type {
    CertificateChainVerifyOptions,
    CoseAlgorithm,
    CoseHeaders,
    CoseKey,
    Verification,
    VerifyOptions,
    X509Certificate,
} from '@vanaheimr/cose';
import { errorMessage } from './errors.ts';

/** Any COSE structure that can carry countersignatures in its unprotected headers [RFC 9338]. */
export interface CountersignTarget {
    readonly protectedHeaderBytes: Uint8Array;
    readonly unprotectedHeader: CoseHeaders;
    /** Payload, ciphertext, or signature bytes covered by the countersignature (null when detached). */
    readonly payload: Uint8Array | null;
    readonly isDetached: boolean;
    /** Additional bstr fields after the second (e.g. [signature] for COSE_Sign1, [tag] for MAC). */
    readonly otherFields: readonly Uint8Array[];
    readonly what: string;
}

/**
 * Builds the canonical CBOR `Countersign_structure` [RFC 9338 §3.3] or
 * RFC 8152 `Sig_structure` [RFC 8152 §4.4] for any countersignature target.
 *
 * - `signProtectedBytes === null` selects an abbreviated countersignature (labels 12 / 9),
 *   which omits `sign_protected`.
 * - `other_fields` is included only for RFC 9338 (`!rfc8152`) when the target has a third
 *   `bstr` field (`COSE_Sign1`, `COSE_Mac0`, `COSE_Mac`); its presence selects the `*V2` context.
 */
export function toBeCountersigned(
    target: CountersignTarget,
    signProtectedBytes: Uint8Array | null,
    externalAad: Uint8Array | null,
    payload: Uint8Array,
    rfc8152: boolean
): Uint8Array {
    const abbreviated = signProtectedBytes === null;
    const hasOther = !rfc8152 && target.otherFields.length > 0;
    const context = abbreviated
        ? hasOther
            ? 'CounterSignature0V2'
            : 'CounterSignature0'
        : hasOther
          ? 'CounterSignatureV2'
          : 'CounterSignature';
    const items: CborValue[] = [cbor.text(context), cbor.bytes(target.protectedHeaderBytes)];
    if (!abbreviated) items.push(cbor.bytes(signProtectedBytes));
    items.push(cbor.bytes(externalAad ?? NO_BYTES), cbor.bytes(payload));
    if (hasOther) items.push(cbor.array(target.otherFields.map((field) => cbor.bytes(field))));
    return encode(cbor.array(items));
}

function resolveCountersignAlgorithm(
    protectedHeader: CoseHeaders,
    unprotectedHeader: CoseHeaders,
    expected: CoseAlgorithm | null,
    what: string
): { ok: true; value: CoseAlgorithm } | { ok: false; reason: string } {
    const algorithm = expected ?? protectedHeader.algorithm;
    if (algorithm === null) {
        const stated = unprotectedHeader.algorithm;
        return {
            ok: false,
            reason:
                stated !== null
                    ? `${what} states its algorithm '${stated.name}' within the unprotected header bucket only, where it is not covered by the signature.`
                    : `${what} does not state its signature algorithm.`,
        };
    }
    const stated = protectedHeader.algorithm ?? unprotectedHeader.algorithm;
    if (stated !== null && !sameAlgorithm(stated, algorithm))
        return {
            ok: false,
            reason: `${what} was signed with the algorithm '${stated.name}', but '${algorithm.name}' was expected.`,
        };
    if (!protectedHeader.permitsAlgorithm(algorithm) || !unprotectedHeader.permitsAlgorithm(algorithm))
        return { ok: false, reason: `${what} has a conflicting or unsupported alg header.` };
    if (!algorithm.signing)
        return { ok: false, reason: `The COSE algorithm '${algorithm.name}' is not a signature algorithm.` };
    return { ok: true, value: algorithm };
}

function verifyRawSignature(
    algorithm: CoseAlgorithm,
    key: CoseKey,
    toBeSigned: Uint8Array,
    signature: Uint8Array
): Verification {
    let publicKey;
    try {
        publicKey = key.verificationKey(algorithm);
    } catch (error) {
        return notVerified(errorMessage(error));
    }
    try {
        return verifyWith(algorithm, key.curve, toBeSigned, signature, publicKey)
            ? VERIFIED
            : notVerified('The signature is not valid for this payload and this key!');
    } catch (error) {
        return notVerified(errorMessage(error));
    }
}

/** Verifies a full countersignature (`COSE_Signature` at label 11 or 7) on any COSE target. */
export function verifyFullCountersignature(
    target: CountersignTarget,
    countersignature: CoseSignature,
    key: CoseKey,
    options: VerifyOptions,
    rfc8152: boolean
): Verification {
    const critical = verifyCriticalHeaderParameters(
        countersignature.protectedHeader,
        countersignature.unprotectedHeader,
        options.alsoUnderstood ?? []
    );
    if (!critical.verified) return critical;

    const algorithm = resolveCountersignAlgorithm(
        countersignature.protectedHeader,
        countersignature.unprotectedHeader,
        options.expectedAlgorithm ?? key.algorithm,
        'This countersignature'
    );
    if (!algorithm.ok) return notVerified(algorithm.reason);

    const payload = target.payload ?? options.detachedPayload ?? null;
    if (payload === null)
        return notVerified(
            `The payload of ${target.what} is detached, therefore it must be supplied for the signature to be computed!`
        );
    const tbs = toBeCountersigned(
        target,
        countersignature.protectedHeaderBytes,
        options.externalAad ?? null,
        payload,
        rfc8152
    );
    return verifyRawSignature(algorithm.value, key, tbs, countersignature.signature);
}

/** Verifies an abbreviated countersignature (`COSE_Countersignature0` at label 12 or 9). */
export function verifyAbbreviatedCountersignature(
    target: CountersignTarget,
    signatureBytes: Uint8Array,
    key: CoseKey,
    options: VerifyOptions,
    rfc8152: boolean
): Verification {
    const algorithm = options.expectedAlgorithm ?? key.algorithm;
    if (algorithm === null)
        return notVerified(
            'Abbreviated countersignatures carry no headers; supply a COSE_Key that names its signature algorithm.'
        );
    if (!algorithm.signing) return notVerified(`The COSE algorithm '${algorithm.name}' is not a signature algorithm.`);

    const payload = target.payload ?? options.detachedPayload ?? null;
    if (payload === null)
        return notVerified(
            `The payload of ${target.what} is detached, therefore it must be supplied for the signature to be computed!`
        );
    const tbs = toBeCountersigned(target, null, options.externalAad ?? null, payload, rfc8152);
    return verifyRawSignature(algorithm, key, tbs, signatureBytes);
}

/**
 * Validates the X.509 certificate chain carried by a countersignature against supplied
 * trust anchors and verifies the countersignature with the end-entity public key.
 */
export function verifyCountersignatureWithChain(
    countersignature: CoseSignature,
    trustAnchors: readonly X509Certificate[],
    options: CertificateChainVerifyOptions,
    verify: (key: CoseKey, understood: readonly CborValue[]) => Verification
): Verification {
    const understood = [...(options.alsoUnderstood ?? []), label(HeaderLabel.x5Chain), label(HeaderLabel.x5T)];
    const critical = verifyCriticalHeaderParameters(
        countersignature.protectedHeader,
        countersignature.unprotectedHeader,
        understood
    );
    if (!critical.verified) return critical;

    let chain;
    let thumbprint;
    try {
        chain = countersignature.certificateChain;
        thumbprint = countersignature.certificateThumbprint;
    } catch (error) {
        return notVerified(errorMessage(error));
    }
    if (!chain) return notVerified('This countersignature carries no certificate chain!');
    if (thumbprint) {
        const matches = thumbprint.matches(chain.endEntity);
        if (!matches.verified) return matches;
    }
    if (
        (options.requireProtectedCertificate ?? false) &&
        !countersignature.protectedHeader.has(label(HeaderLabel.x5Chain)) &&
        !countersignature.protectedHeader.has(label(HeaderLabel.x5T))
    )
        return notVerified(
            'This countersignature does not protect its end-entity certificate: neither "x5chain" nor "x5t" is in its protected header [RFC 9360, Section 2]!'
        );

    const validated = chain.validate(trustAnchors, options);
    if (!validated.verified) return validated;

    if (chain.endEntity.restrictedToRsassaPss) {
        const algorithm = resolveCountersignAlgorithm(
            countersignature.protectedHeader,
            countersignature.unprotectedHeader,
            options.expectedAlgorithm ?? null,
            'This countersignature'
        );
        if (algorithm.ok && algorithm.value.family !== 'rsapss')
            return notVerified(
                `The end-entity certificate '${chain.endEntity.subject}' restricts its key to RSASSA-PSS, but this countersignature uses '${algorithm.value.name}' [RFC 4055, Section 3.1]!`
            );
    }

    return verify(chain.publicKey(), understood);
}

/** Reads full countersignatures (`COSE_Signature` or `[+COSE_Signature]`) from an unprotected header map. */
export function readFullCountersignatures(headers: CoseHeaders, id: 7 | 11): CoseSignature[] {
    const value = headers.get(label(id));
    if (value === null) return [];
    const items = value.type === 'array' && value.items[0]?.type === 'array' ? value.items : [value];
    return items.map((each) => CoseSignature.parse(each));
}

/** Reads an abbreviated countersignature (`COSE_Countersignature0 = bstr`) from an unprotected header map. */
export function readAbbreviatedCountersignature(
    headers: CoseHeaders,
    id: 9 | 12
): { present: false } | { present: true; bytes: Uint8Array } | { present: true; error: string } {
    const value = headers.get(label(id));
    if (value === null) return { present: false };
    if (value.type !== 'bytes')
        return { present: true, error: 'An abbreviated countersignature must be a byte string.' };
    return { present: true, bytes: value.value };
}

/** Builds a target descriptor for a `COSE_Signature` (for nested countersignatures or COSE_Sign signers). */
export function signatureTarget(signature: CoseSignature, what = 'this COSE_Signature'): CountersignTarget {
    return {
        protectedHeaderBytes: signature.protectedHeaderBytes,
        unprotectedHeader: signature.unprotectedHeader,
        payload: signature.signature,
        isDetached: false,
        otherFields: [],
        what,
    };
}
