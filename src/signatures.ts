import { LocalizedError, msg, utcTime, type Message } from './i18n.ts';
import { bytesToHex, decode } from '@vanaheimr/metrological-cbor';
import {
    CoseSign1,
    CoseSign,
    CoseMac0,
    CoseMac,
    CoseEncrypt0,
    CoseEncrypt,
    CoseKey,
    KEY_TYPE_SYMMETRIC,
    X509Certificate,
    HeaderLabel,
    label,
    sameLabel,
    DEFAULT_COSE_LIMITS,
    verifyCriticalHeaderParameters,
} from '@vanaheimr/cose';
import { limit, LimitError, decoderLimits } from './limits.ts';
import { parseBinaryInput, base64ToBytes, printableBytes, boundedKeyText } from './conversion.ts';
import type { CborValue } from '@vanaheimr/metrological-cbor';
import type {
    Verification,
    VerifyOptions,
    Decryption,
    DecryptOptions,
    Mac0VerifyOptions,
    MacVerifyOptions,
    CertificateChainVerifyOptions,
    CoseCertificateChain,
    CoseSignature,
} from '@vanaheimr/cose';
import type { CertificateTime, Check, Signature, Notice, Embedded, Locations } from './model.ts';
import { errorMessage, issue } from './errors.ts';
import { COSE_TAGS, walkContent, formatPath } from './content.ts';
import { isPrivateKey } from './private-keys.ts';
import { AAD_NOT_COVERED, CERTIFICATE_UNPROTECTED, isUnchecked } from './report.ts';
import { describeCertificate } from './certificates.ts';
import {
    readAbbreviatedCountersignature,
    readFullCountersignatures,
    signatureTarget,
    verifyAbbreviatedCountersignature,
    verifyCountersignatureWithChain,
    verifyFullCountersignature,
    type CountersignTarget,
} from './cose-countersign.ts';

export type SuppliedKey = ReturnType<typeof readOneKey>;

interface VerificationKeys {
    keys: SuppliedKey[];
    error: Message | null;
}

/** What the person supplied to judge the signatures by. */
interface SuppliedKeys extends VerificationKeys {
    time: CertificateTime;
}

export type InspectDecrypted = (
    tagNode: CborValue,
    ciphertextNode: CborValue | undefined,
    plaintext: Uint8Array,
    depth: number
) => CborValue | null;

/** Everything a document is judged by. */
export interface Evidence {
    keyText: string | null;
    payload: Uint8Array | null;
    externalAad: Uint8Array | null;
    time: CertificateTime;
    // Whether a signature elsewhere covers the external data already.
    aadCovered: boolean;
    // Whether to attempt decryption of COSE_Encrypt0 / COSE_Encrypt envelopes.
    decrypt?: boolean;
    // Decodes a decrypted plaintext as CBOR under the document's shared budgets.
    inspectDecrypted?: InspectDecrypted;
}

function verificationOptions(
    isDetached: boolean,
    { payload, externalAad }: Pick<Evidence, 'payload' | 'externalAad'>
): VerifyOptions {
    return { ...(isDetached && { detachedPayload: payload }), ...(externalAad && { externalAad }) };
}

/** Says for a confirmed signature whether it covers the external data, if there is any. */
export type AadVerification = Verification & { coversAad?: boolean };

/** Says for a decrypted message whether it covers the external data, if there is any. */
export type AadDecryption = Decryption & { coversAad?: boolean };

/**
 * Verifies with the external data and, where that fails, without it. A message does
 * not say whether its signer included such data, and the signatures of one document
 * may differ in that.
 */
export function withAndWithoutAad<Options extends { readonly externalAad?: Uint8Array | null }>(
    options: Options,
    verify: (options: Options) => Verification
): AadVerification {
    const result = verify(options);
    if (!options.externalAad) return result;
    if (result.verified) return { ...result, coversAad: true };
    const plain = verify({ ...options, externalAad: null });
    return plain.verified ? { ...plain, coversAad: false } : result;
}

export function withAndWithoutAadDecrypt<Options extends { readonly externalAad?: Uint8Array | null }>(
    options: Options,
    decrypt: (options: Options) => Decryption
): AadDecryption {
    const result = decrypt(options);
    if (!options.externalAad) return result;
    if (result.decrypted) return { ...result, coversAad: true };
    const plain = decrypt({ ...options, externalAad: null });
    return plain.decrypted ? { ...plain, coversAad: false } : result;
}

const MAX_SIGNATURES = 256;
const MAX_COUNTERSIGNATURE_DEPTH = 64;

// The library allows 64 signatures in one message unless told otherwise. The
// budget of this page covers the whole document and is checked before parsing.
export const PARSE_LIMITS = { ...DEFAULT_COSE_LIMITS, maxSignatures: MAX_SIGNATURES };

const tooManySignatures = () => limit(msg('More than 256 signatures.', 'Mehr als 256 Signaturen.'));

/**
 * Reads one key: a COSE_Key, or an X.509 certificate as DER. A certificate is
 * also a trust anchor for messages that carry a chain. Symmetric and private
 * COSE_Keys keep their secret half for MAC verification and decryption while
 * signature verification only ever uses the public half.
 */
function readOneKey(bytes: Uint8Array) {
    // DER begins with a SEQUENCE; a COSE_Key is a map and never does.
    if (bytes[0] === 0x30) {
        const certificate = X509Certificate.parse(bytes);
        return {
            bytes,
            key: certificate.publicKey as CoseKey | null,
            secretKey: null as CoseKey | null,
            anchor: certificate,
            kid: null as Uint8Array | null,
            description: msg(`certificate ${certificate.subject}`, `Zertifikat ${certificate.subject}`),
        };
    }

    const key = CoseKey.parse(bytes);
    const kid = key.keyIdentifier ? (printableBytes(key.keyIdentifier) ?? bytesToHex(key.keyIdentifier)) : null;
    if (key.keyType === KEY_TYPE_SYMMETRIC)
        return {
            bytes,
            key: null as CoseKey | null,
            secretKey: key,
            anchor: null as X509Certificate | null,
            kid: key.keyIdentifier,
            description: msg(
                `symmetric COSE_Key${kid ? ` "${kid}"` : ''}${key.algorithm ? ` (${key.algorithm.name})` : ''}`,
                `symmetrischer COSE_Key${kid ? ` "${kid}"` : ''}${key.algorithm ? ` (${key.algorithm.name})` : ''}`
            ),
        };
    return {
        bytes,
        key: (key.isPrivate ? key.publicKey() : key) as CoseKey | null,
        secretKey: key.isPrivate ? key : null,
        anchor: null as X509Certificate | null,
        kid: key.keyIdentifier,
        description: msg(
            `COSE_Key${kid ? ` "${kid}"` : ''}${key.curve ? ` on ${key.curve.name}` : ''}` +
                (key.isPrivate ? ' (private — public half for signatures, private half for MAC/decryption)' : ''),
            `COSE_Key${kid ? ` "${kid}"` : ''}${key.curve ? ` auf ${key.curve.name}` : ''}` +
                (key.isPrivate
                    ? ' (privat — öffentlicher Teil für Signaturen, privater Teil für MAC/Entschlüsselung)'
                    : '')
        ),
    };
}

/**
 * Reads the verification key field: one key or several — a message and its
 * countersignature are signed by different parties. Certificates in PEM may
 * stand anywhere; other keys, as hexadecimal or Base64, are separated by an
 * empty line, or stand one per line.
 */
export function readVerificationKey(keyText: string | null): VerificationKeys {
    const text = boundedKeyText(keyText);
    if (text === null)
        limit(
            msg('Verification keys exceed 64 KiB.', 'Die Prüfschlüssel sind größer als 64 KiB.'),
            'ERR_VERIFICATION_KEY_LIMIT'
        );
    const verification: VerificationKeys = { keys: [], error: null };

    const pems = [...text.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g)];
    const rest = text.replace(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g, '\n\n');

    try {
        for (const pem of pems) verification.keys.push(readOneKey(base64ToBytes(pem[1].replace(/\s+/g, ''))));

        for (const block of rest
            .split(/\n\s*\n/)
            .map((part) => part.trim())
            .filter(Boolean)) {
            // A block is one key, perhaps wrapped over several lines — or,
            // failing that, one key on each of its lines.
            try {
                verification.keys.push(readOneKey(parseBinaryInput(block).bytes));
            } catch (error) {
                const lines = block
                    .split(/\n/)
                    .map((line) => line.trim())
                    .filter(Boolean);
                if (lines.length < 2) throw error;
                try {
                    verification.keys.push(...lines.map((line) => readOneKey(parseBinaryInput(line).bytes)));
                } catch {
                    throw error;
                }
            }
        }
    } catch (error) {
        verification.keys = [];
        const detail = errorMessage(error);
        verification.error = msg(detail, error instanceof LocalizedError ? error.de : detail);
    }
    return verification;
}

const formatDate = (date: Date) => date.toISOString().slice(0, 10);
const kidText = (kid: Uint8Array) => (printableBytes(kid) ? `"${printableBytes(kid)}"` : bytesToHex(kid));
const describeKid = (kid: Uint8Array | null) => (kid ? ` · kid ${kidText(kid)}` : '');
const sameBytes = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((byte, i) => byte === b[i]);

const passed = (text: Message): Check => ({ kind: 'ok', text });
const failed = (text: Message): Check => ({ kind: 'error', text });
const pending = (text: Message, code?: string): Check => (code ? { kind: 'idle', text, code } : { kind: 'idle', text });

function signatureTitle(name: Message, algorithm: string | undefined, kid: Uint8Array | null, extra?: Message) {
    const suffix = describeKid(kid);
    return msg(
        `${name.en} · ${algorithm ?? 'algorithm unknown'}${suffix}${extra ? ` · ${extra.en}` : ''}`,
        `${name.de} · ${algorithm ?? 'unbekannter Algorithmus'}${suffix}${extra ? ` · ${extra.de}` : ''}`
    );
}
const AAD_HINT = pending(
    msg(
        'The signer may have included data that is not part of the message (external_aad). The message does not say so. If you know such data, enter it above.',
        'Beim Signieren können Daten einbezogen worden sein, die nicht in der Nachricht stehen (external_aad). Die Nachricht selbst verrät das nicht. Falls Sie solche Daten kennen, geben Sie sie oben ein.'
    )
);
const AAD_TRIED = pending(
    msg('Checked with and without the external data you supplied.', 'Mit und ohne die angegebenen Zusatzdaten geprüft.')
);
const AAD_COVERED = passed(
    msg('The signature covers the external data you supplied.', 'Die Signatur erfasst die angegebenen Zusatzdaten.')
);
const AAD_IGNORED = msg(
    'The signature is valid but does not cover the external data you supplied.',
    'Die Signatur ist gültig, erfasst aber die angegebenen Zusatzdaten nicht.'
);
const AAD_COVERED_MAC = passed(
    msg('The MAC covers the external data you supplied.', 'Der MAC erfasst die angegebenen Zusatzdaten.')
);
const AAD_IGNORED_MAC = msg(
    'The MAC is valid but does not cover the external data you supplied.',
    'Der MAC ist gültig, erfasst aber die angegebenen Zusatzdaten nicht.'
);
const AAD_COVERED_ENCRYPT = passed(
    msg(
        'The encrypted message covers the external data you supplied.',
        'Die verschlüsselte Nachricht erfasst die angegebenen Zusatzdaten.'
    )
);
const AAD_IGNORED_ENCRYPT = msg(
    'The message decrypted, but it does not cover the external data you supplied.',
    'Die Nachricht wurde entschlüsselt, erfasst aber die angegebenen Zusatzdaten nicht.'
);
const NO_KEY = msg(
    "Not checked: no key. Paste the signer's public key — a COSE_Key, or an X.509 certificate — above.",
    'Nicht geprüft. Geben Sie oben den öffentlichen Schlüssel der unterzeichnenden Person als COSE_Key oder X.509-Zertifikat ein.'
);
const OTHER_SIGNER = msg(
    'Not checked: none of the keys you supplied belongs to this signature. They may be for another signer.',
    'Nicht geprüft. Keiner der angegebenen Schlüssel gehört zu dieser Signatur. Er kann zu einer anderen Signatur der Nachricht gehören.'
);
const RFC8152_NOTE = msg(
    'The countersignature of RFC 8152 covers the payload but not the signature or authentication tag — it does not show that its signer saw that value, which is why RFC 9338 replaced it.',
    'Die Gegensignatur nach RFC 8152 erfasst nur die Nutzdaten, aber nicht Signatur oder Authentifizierungstag. RFC 9338 ersetzt dieses Verfahren.'
);
const MAC_ORIGIN_NOTE = msg(
    'A MAC proves integrity only to parties holding the shared key — not sender origin to a third party [RFC 9052, §8.2].',
    'Ein MAC belegt Integrität nur gegenüber Inhabern des gemeinsamen Schlüssels — nicht die Urheberschaft gegenüber Dritten [RFC 9052, §8.2].'
);
const ENCRYPT_ORIGIN_NOTE = msg(
    'AEAD encryption proves integrity only to holders of the key — not sender origin to a third party [RFC 9052, §8.3].',
    'AEAD-Verschlüsselung belegt Integrität nur gegenüber Schlüsselinhabern — nicht die Urheberschaft gegenüber Dritten [RFC 9052, §8.3].'
);

/**
 * Checks one signature against the keys supplied. A key identifier is only a
 * hint, but it says which of several keys to try: a COSE_Key that names a
 * different one is passed over, and a signature none of whose candidates is
 * left stays unchecked rather than failed — the person may simply not have
 * the countersigner's key. The same holds for a key that `isForeign` finds to
 * belong to another signer. Returns null when no key was supplied at all.
 */
function checkWithSuppliedKeys(
    supplied: SuppliedKeys,
    kid: Uint8Array | null,
    verify: (key: CoseKey) => Verification,
    isForeign: (entry: SuppliedKey) => boolean
) {
    const publicKeys = supplied.keys.filter((entry): entry is SuppliedKey & { key: CoseKey } => entry.key !== null);
    if (publicKeys.length === 0) return null;

    const candidates = publicKeys.filter((entry) => !kid || !entry.kid || sameBytes(entry.kid, kid));
    if (candidates.length === 0 && kid)
        return pending(
            msg(
                `Not checked: none of the keys you supplied has its key identifier, ${kidText(kid)}.`,
                `Nicht geprüft. Keiner der angegebenen Schlüssel hat die Kennung ${kidText(kid)}.`
            )
        );

    for (const candidate of candidates)
        if (verify(candidate.key).verified)
            return passed(
                msg(
                    `Verified with the ${candidate.description.en} you supplied.`,
                    `Signatur bestätigt mit ${candidate.description.de}.`
                )
            );

    const relevant = candidates.filter((candidate) => !isForeign(candidate));
    if (relevant.length === 0) return pending(OTHER_SIGNER);

    const reasons = relevant.map((candidate) => {
        const result = verify(candidate.key);
        return result.verified ? '' : result.reason;
    });
    return relevant.length === 1
        ? failed(
              msg(
                  `Does not verify with the ${relevant[0].description.en} you supplied: ${reasons[0]}`,
                  `Signaturprüfung mit ${relevant[0].description.de} fehlgeschlagen. ${reasons[0]}`
              )
          )
        : failed(
              msg(
                  `Verifies with none of the ${relevant.length} keys you supplied: ${[...new Set(reasons)].join(' ')}`,
                  `Keiner der ${relevant.length} angegebenen Schlüssel bestätigt die Signatur. ${[...new Set(reasons)].join(' ')}`
              )
          );
}

/** One signer: a COSE_Sign1 message, one signature of a COSE_Sign, or a countersignature. */
interface Signer {
    source: CoseSign1 | CoseSignature;
    detached: boolean;
    trusted: Message;
    untrusted: Message;
    noKey: Message;
    noPayload: Message;
    // `understood` are the header parameters processed here on behalf of a
    // `crit` of this signer.
    verify(key: CoseKey, understood?: readonly CborValue[]): AadVerification;
    // Validates the certificate chain carried by this signer and binds it to the signature.
    verifyChain: ((anchors: X509Certificate[], options: CertificateChainVerifyOptions) => AadVerification) | null;
}

const SIGNATURE_TEXTS = {
    noKey: NO_KEY,
    noPayload: msg(
        'The payload is detached — import the original payload to verify this signature.',
        'Importieren Sie die externen Originalnutzdaten, um diese Signatur zu prüfen.'
    ),
};

function sign1Signer(message: CoseSign1, options: VerifyOptions): Signer {
    return {
        ...SIGNATURE_TEXTS,
        source: message,
        detached: message.isDetached,
        trusted: msg(
            'Message trusted via the supplied certificate.',
            'Die Nachricht ist über das angegebene Zertifikat vertrauenswürdig.'
        ),
        untrusted: msg('Message not trusted.', 'Die Nachricht ist nicht vertrauenswürdig.'),
        verify: (key, understood = []) =>
            withAndWithoutAad({ ...options, alsoUnderstood: understood }, (each) => message.verify(key, each)),
        verifyChain: (anchors, chainOptions) =>
            withAndWithoutAad(chainOptions, (each) => message.verifyWithCertificateChain(anchors, each)),
    };
}

const CERTIFICATE_LABELS = [label(HeaderLabel.x5Chain), label(HeaderLabel.x5T)];

/**
 * Verifies a signature whose chain has been read, whether or not that chain is
 * trusted. Reading it is what a `crit` that names x5chain demands. One that
 * names x5t demands more: the thumbprint has to match the certificate.
 */
export function verifyBesideChain(
    signer: Pick<Signer, 'source' | 'verify'>,
    chain: CoseCertificateChain,
    key: CoseKey
): AadVerification {
    const { source } = signer;
    if (source.protectedHeader.critical?.some((each) => sameLabel(each, label(HeaderLabel.x5T)))) {
        try {
            const named = source.certificateThumbprint?.matches(chain.endEntity);
            if (named && !named.verified) return named;
        } catch (error) {
            return { verified: false, reason: errorMessage(error) };
        }
    }
    return signer.verify(key, CERTIFICATE_LABELS);
}

/**
 * Verifies the signers of one message with a key, each pair at most once. A
 * chain that cannot be read is reported by checkSigner.
 */
class Signers {
    readonly list: Signer[];
    #results = new Map<Signer, Map<CoseKey, AadVerification>>();

    constructor(list: Signer[]) {
        this.list = list;
    }

    verify(signer: Signer, key: CoseKey): AadVerification {
        let results = this.#results.get(signer);
        if (!results) this.#results.set(signer, (results = new Map()));
        let result = results.get(key);
        if (!result) {
            const chain = signer.source.certificateChain;
            result = chain ? verifyBesideChain(signer, chain, key) : signer.verify(key);
            results.set(key, result);
        }
        return result;
    }

    /**
     * Whether a key that did not verify `signer` belongs to somebody else, so
     * that it says nothing about this signature. One that names the signer's
     * key identifier never does.
     */
    isForeign(signer: Signer, { key, kid, anchor }: SuppliedKey) {
        if (!key) return true;
        if (this.list.length < 2 || (kid && signer.source.keyIdentifier)) return false;
        if (anchor?.basicConstraints?.certificateAuthority) return true;
        const { algorithm, keyIdentifier } = signer.source;
        if (algorithm && key.algorithm && algorithm.family !== key.algorithm.family) return true;
        if (algorithm?.curve && key.curve && algorithm.curve.name !== key.curve.name) return true;
        return this.list.some((other) => {
            // Two signatures with one key identifier claim the same signer.
            const name = other.source.keyIdentifier;
            if (other === signer || (name && keyIdentifier && sameBytes(name, keyIdentifier))) return false;
            try {
                return this.verify(other, key).verified;
            } catch {
                return false;
            }
        });
    }

    verifiedAny(key: CoseKey) {
        return this.list.some((other) => {
            try {
                return this.verify(other, key).verified;
            } catch {
                return false;
            }
        });
    }
}

/**
 * Checks one signer against the certificate chain it carries, or else against
 * the keys supplied.
 */
function checkSigner(
    entry: Signature,
    supplied: SuppliedKeys,
    options: VerifyOptions,
    signers: Signers,
    signer: Signer
) {
    if (signer.detached && options.detachedPayload == null) {
        entry.lines.push(pending(signer.noPayload));
        return entry;
    }

    let chain;
    try {
        chain = signer.source.certificateChain;
    } catch (error) {
        entry.lines.push(
            failed(
                msg(
                    `Invalid certificate chain. ${errorMessage(error)}`,
                    `Ungültige Zertifikatskette. ${errorMessage(error)}`
                )
            )
        );
        return entry;
    }

    const { verifyChain } = signer;
    const confirm = (key: CoseKey, { coversAad }: AadVerification) => {
        entry.confirmedBy = bytesToHex(key.thumbprintInput());
        if (coversAad !== undefined) entry.coversAad = coversAad;
    };
    const verify = (key: CoseKey) => {
        const result = signers.verify(signer, key);
        if (result.verified) confirm(key, result);
        return result;
    };
    const refute = (line: Check) => {
        const hint = options.externalAad ? AAD_TRIED : AAD_HINT;
        entry.lines.push(line, ...(entry.lines.includes(hint) ? [] : [hint]));
    };
    const anchors = verifyChain ? supplied.keys.map((key) => key.anchor).filter((anchor) => anchor !== null) : [];
    if (!chain || !anchors.length) {
        const line = checkWithSuppliedKeys(supplied, signer.source.keyIdentifier, verify, (key) =>
            signers.isForeign(signer, key)
        );
        // The certificate already says whose signature this is. With several
        // signers, a key that does not match it is most likely another one's.
        if (line?.kind === 'error' && chain && signers.list.length > 1) entry.lines.push(pending(OTHER_SIGNER));
        else if (line?.kind === 'error') refute(line);
        else if (line) entry.lines.push(line);
    }

    if (!chain) {
        if (!entry.lines.length) entry.lines.push(pending(signer.noKey));
        return entry;
    }

    // Chain validation alone says nothing about the message. Keep the
    // full binding checks (including x5t and critical headers) as the
    // only way a certificate-backed signature can become trusted.
    const { at, chosen } = supplied.time;
    entry.certificates = chain.certificates.map((cert) => describeCertificate(cert, at));
    const validation = anchors.length ? chain.validate(anchors, { at }) : null;
    const binding = verifyChain && validation?.verified ? verifyChain(anchors, { at, ...options }) : null;
    const signature = binding?.verified ? binding : verify(chain.publicKey());
    if (binding?.verified) confirm(chain.publicKey(), binding);
    const certificate = chain.endEntity;
    if (signature.verified)
        entry.lines.push(
            passed(
                msg(
                    `Signature valid for the embedded certificate (x5chain) · ${certificate.subject} · ${formatDate(certificate.notBefore)} to ${formatDate(certificate.notAfter)}`,
                    `Signatur für das eingebettete Zertifikat gültig (x5chain) · ${certificate.subject} · ${formatDate(certificate.notBefore)} bis ${formatDate(certificate.notAfter)}`
                )
            )
        );
    else
        refute(
            failed(
                msg(
                    `Signature invalid for the embedded certificate. ${signature.reason}`,
                    `Die Signatur ist für das eingebettete Zertifikat ungültig. ${signature.reason}`
                )
            )
        );

    if (!validation) {
        entry.trust = 'unchecked';
        entry.lines.push(
            pending(
                msg(
                    'Certificate chain not checked. Supply a trusted certificate to validate it.',
                    'Zertifikatskette nicht geprüft. Geben Sie zur Prüfung ein vertrauenswürdiges Zertifikat an.'
                )
            ),
            {
                kind: 'warn',
                text: msg(
                    'Trust not established. The embedded certificate alone cannot establish trust.',
                    'Vertrauen nicht bestätigt. Das eingebettete Zertifikat allein reicht dafür nicht aus.'
                ),
            }
        );
    } else {
        entry.lines.push(
            validation.verified
                ? passed(
                      msg(
                          'Certificate chain valid against the supplied certificate.',
                          'Die Zertifikatskette ist für das angegebene Zertifikat gültig.'
                      )
                  )
                : failed(
                      msg(
                          `Certificate chain validation failed. ${validation.reason}`,
                          `Die Prüfung der Zertifikatskette ist fehlgeschlagen. ${validation.reason}`
                      )
                  )
        );
        if (chosen)
            entry.lines.push(
                pending(
                    msg(
                        `Certificates checked as of ${utcTime(at)}, the time you chose. The message does not prove when it was signed.`,
                        `Zertifikate geprüft zum gewählten Zeitpunkt ${utcTime(at)}. Wann die Nachricht signiert wurde, ist damit nicht belegt.`
                    )
                )
            );
        else if (!validation.verified && chain.certificates.some((each) => each.notAfter < at))
            entry.lines.push(
                pending(
                    msg(
                        'A certificate has expired. For an older message, choose the time at which the certificates have to be valid.',
                        'Ein Zertifikat ist abgelaufen. Wählen Sie für eine ältere Nachricht den Zeitpunkt, zu dem die Zertifikate gültig sein müssen.'
                    )
                )
            );
        entry.trust = binding?.verified ? 'trusted' : 'failed';
        entry.trustFailure = signature.verified && !binding?.verified;
        entry.lines.push(
            binding?.verified
                ? passed(signer.trusted)
                : failed(
                      msg(
                          signer.untrusted.en + (signature.verified && binding ? ' ' + binding.reason : ''),
                          signer.untrusted.de + (signature.verified && binding ? ' ' + binding.reason : '')
                      )
                  )
        );

        // RFC 9360 asks for the end-entity certificate to be integrity
        // protected. The binding has already passed every other check, so only
        // that one can fail here.
        if (
            verifyChain &&
            binding?.verified &&
            !verifyChain(anchors, { at, ...options, requireProtectedCertificate: true }).verified
        )
            entry.lines.push({
                kind: 'warn',
                code: CERTIFICATE_UNPROTECTED,
                text: msg(
                    'The certificate is not integrity protected: neither x5chain nor x5t is in the protected header. ' +
                        'It could be replaced by another certificate for the same key without breaking the signature ' +
                        '[RFC 9360, Section 2].',
                    'Das Zertifikat ist nicht integritätsgeschützt. Weder x5chain noch x5t steht im geschützten Header. ' +
                        'Es ließe sich gegen ein anderes Zertifikat für denselben Schlüssel austauschen, ohne die Signatur ' +
                        'zu brechen [RFC 9360, Abschnitt 2].'
                ),
            });
    }

    return entry;
}

const headerItem = (headers: CborValue | undefined, id: number) =>
    headers?.type === 'map'
        ? headers.entries.find(([key]) => key.type === 'int' && key.value === BigInt(id))?.[1]
        : undefined;

/** The countersignatures of one header parameter: one written bare, or an array of them. */
function countersignatureItems(bucket: CborValue | undefined): CborValue[] {
    if (!bucket) return [];
    return bucket.type === 'array' && bucket.items[0]?.type === 'array' ? [...bucket.items] : [bucket];
}

interface Entry {
    entry: Signature;
    node: CborValue | undefined;
}

interface Budget {
    count: number;
}

function consumeBudget(budget: Budget) {
    if (++budget.count > MAX_SIGNATURES) tooManySignatures();
}

const FULL_LABELS: { label: 11 | 7; title: Message; rfc8152: boolean }[] = [
    { label: 11, title: msg('Countersignature', 'Gegensignatur'), rfc8152: false },
    { label: 7, title: msg('Countersignature (RFC 8152)', 'Gegensignatur (RFC 8152)'), rfc8152: true },
];

const ABBREVIATED_LABELS: { label: 12 | 9; title: Message; rfc8152: boolean }[] = [
    { label: 12, title: msg('Abbreviated countersignature', 'Verkürzte Gegensignatur'), rfc8152: false },
    {
        label: 9,
        title: msg('Abbreviated countersignature (RFC 8152)', 'Verkürzte Gegensignatur (RFC 8152)'),
        rfc8152: true,
    },
];

/**
 * Checks all countersignatures (labels 11, 7, 12, 9) attached to any COSE
 * structure, including certificate chain validation on full countersignatures
 * and recursive nested countersignatures.
 */
function collectCountersignatures(
    target: CountersignTarget,
    headers: CborValue | undefined,
    path: string,
    supplied: SuppliedKeys,
    options: VerifyOptions,
    list: Signer[],
    checks: ((signers: Signers) => void)[],
    entries: Entry[],
    budget: Budget,
    depth = 0,
    sign1?: CoseSign1
) {
    if (depth > MAX_COUNTERSIGNATURE_DEPTH)
        limit(
            msg(
                `Countersignature nesting deeper than ${MAX_COUNTERSIGNATURE_DEPTH} levels.`,
                `Gegensignaturen sind tiefer als ${MAX_COUNTERSIGNATURE_DEPTH} Ebenen verschachtelt.`
            )
        );
    const detached = target.isDetached;
    const csOptions = detached ? options : { ...(options.externalAad && { externalAad: options.externalAad }) };

    for (const kind of FULL_LABELS) {
        const bucket = headerItem(headers, kind.label);
        const nodes = countersignatureItems(bucket);
        let countersignatures: readonly CoseSignature[];
        try {
            countersignatures = sign1
                ? kind.rfc8152
                    ? sign1.rfc8152Countersignatures
                    : sign1.countersignatures
                : readFullCountersignatures(target.unprotectedHeader, kind.label);
        } catch (error) {
            consumeBudget(budget);
            const reason = msg(
                `Not a countersignature: ${errorMessage(error)}`,
                `Ungültige Gegensignatur. ${errorMessage(error)}`
            );
            const entry: Signature = {
                path: `${path}[1][${kind.label}]`,
                title: kind.title,
                detached,
                lines: [failed(reason)],
            };
            checks.push(() => entries.push({ entry, node: bucket }));
            continue;
        }

        countersignatures.forEach((countersignature, index) => {
            consumeBudget(budget);
            const verifyRaw = (key: CoseKey, verifyOptions: VerifyOptions) =>
                sign1
                    ? kind.rfc8152
                        ? sign1.verifyRfc8152Countersignature(countersignature, key, verifyOptions)
                        : sign1.verifyCountersignature(countersignature, key, verifyOptions)
                    : verifyFullCountersignature(target, countersignature, key, verifyOptions, kind.rfc8152);
            const signer: Signer = {
                source: countersignature,
                detached,
                trusted: msg(
                    'Countersignature trusted via the supplied certificate.',
                    'Die Gegensignatur ist über das angegebene Zertifikat vertrauenswürdig.'
                ),
                untrusted: msg('Countersignature not trusted.', 'Die Gegensignatur ist nicht vertrauenswürdig.'),
                noKey: msg(
                    "Not checked: no key. Paste the countersigner's public key — a COSE_Key, or an X.509 certificate — above.",
                    'Nicht geprüft. Geben Sie oben den öffentlichen Schlüssel für die Gegensignatur als COSE_Key oder X.509-Zertifikat ein.'
                ),
                noPayload: msg(
                    'The payload is detached — import the original payload to verify this countersignature.',
                    'Importieren Sie die externen Originalnutzdaten, um diese Gegensignatur zu prüfen.'
                ),
                verify: (key, understood = []) =>
                    withAndWithoutAad({ ...csOptions, alsoUnderstood: understood }, (each) => verifyRaw(key, each)),
                verifyChain: (anchors, chainOptions) =>
                    withAndWithoutAad(chainOptions, (each) =>
                        verifyCountersignatureWithChain(countersignature, anchors, each, (key, understood) =>
                            verifyRaw(key, { ...each, alsoUnderstood: understood })
                        )
                    ),
            };
            list.push(signer);
            const where = `${path}[1][${kind.label}]${countersignatures.length === 1 ? '' : `[${index}]`}`;
            const node = nodes[index];
            checks.push((signers) => {
                const entry: Signature = {
                    path: where,
                    title: signatureTitle(kind.title, countersignature.algorithm?.name, countersignature.keyIdentifier),
                    detached,
                    lines: [],
                };
                checkSigner(entry, supplied, csOptions, signers, signer);
                if (kind.rfc8152 && target.otherFields.length > 0) entry.lines.push(pending(RFC8152_NOTE));
                entries.push({ entry, node });
            });
            // Nested countersignatures on this countersignature (RFC 9338 §3).
            collectCountersignatures(
                signatureTarget(countersignature, 'this countersignature'),
                node?.type === 'array' ? node.items[1] : undefined,
                where,
                supplied,
                csOptions,
                list,
                checks,
                entries,
                budget,
                depth + 1
            );
        });
    }

    for (const kind of ABBREVIATED_LABELS) {
        const bucket = headerItem(headers, kind.label);
        const parsed = readAbbreviatedCountersignature(target.unprotectedHeader, kind.label);
        if (!parsed.present) continue;
        consumeBudget(budget);
        const where = `${path}[1][${kind.label}]`;
        if ('error' in parsed) {
            const entry: Signature = {
                path: where,
                title: kind.title,
                detached,
                lines: [
                    failed(
                        msg(
                            `Not an abbreviated countersignature: ${parsed.error}`,
                            `Ungültige verkürzte Gegensignatur. ${parsed.error}`
                        )
                    ),
                ],
            };
            checks.push(() => entries.push({ entry, node: bucket }));
            continue;
        }
        const signatureBytes = parsed.bytes;
        checks.push((signers) => {
            const entry: Signature = { path: where, title: kind.title, detached, lines: [] };
            if (detached && csOptions.detachedPayload == null) {
                entry.lines.push(
                    pending(
                        msg(
                            'The payload is detached — import the original payload to verify this countersignature.',
                            'Importieren Sie die externen Originalnutzdaten, um diese Gegensignatur zu prüfen.'
                        )
                    )
                );
            } else {
                const candidates = supplied.keys.filter(
                    (each): each is SuppliedKey & { key: CoseKey } =>
                        each.key !== null && Boolean(each.key.algorithm?.signing)
                );
                if (!candidates.length) {
                    entry.lines.push(
                        pending(
                            msg(
                                'Not checked: abbreviated countersignatures carry no headers. Supply a COSE_Key that names its signature algorithm.',
                                'Nicht geprüft. Verkürzte Gegensignaturen enthalten keine Header. Geben Sie einen COSE_Key mit Signaturalgorithmus an.'
                            )
                        )
                    );
                } else {
                    let verified = false;
                    const results: { candidate: SuppliedKey & { key: CoseKey }; result: AadVerification }[] = [];
                    for (const candidate of candidates) {
                        const result = withAndWithoutAad(csOptions, (each) =>
                            verifyAbbreviatedCountersignature(target, signatureBytes, candidate.key, each, kind.rfc8152)
                        );
                        if (result.verified) {
                            entry.confirmedBy = bytesToHex(candidate.key.thumbprintInput());
                            if (result.coversAad !== undefined) entry.coversAad = result.coversAad;
                            entry.lines.push(
                                passed(
                                    msg(
                                        `Verified with the ${candidate.description.en} you supplied.`,
                                        `Signatur bestätigt mit ${candidate.description.de}.`
                                    )
                                )
                            );
                            verified = true;
                            break;
                        }
                        results.push({ candidate, result });
                    }
                    if (!verified) {
                        const relevant = results.filter(
                            ({ candidate }) =>
                                !candidate.anchor?.basicConstraints?.certificateAuthority &&
                                !signers.verifiedAny(candidate.key)
                        );
                        if (!relevant.length) entry.lines.push(pending(OTHER_SIGNER));
                        else {
                            const hint = csOptions.externalAad ? AAD_TRIED : AAD_HINT;
                            const reasons = relevant.map(({ result }) => (result.verified ? '' : result.reason));
                            const line =
                                relevant.length === 1
                                    ? failed(
                                          msg(
                                              `Does not verify with the ${relevant[0].candidate.description.en} you supplied: ${reasons[0]}`,
                                              `Signaturprüfung mit ${relevant[0].candidate.description.de} fehlgeschlagen. ${reasons[0]}`
                                          )
                                      )
                                    : failed(
                                          msg(
                                              `Verifies with none of the ${relevant.length} keys you supplied: ${[...new Set(reasons)].join(' ')}`,
                                              `Keiner der ${relevant.length} angegebenen Schlüssel bestätigt die Signatur. ${[...new Set(reasons)].join(' ')}`
                                          )
                                      );
                            entry.lines.push(line, hint);
                        }
                    }
                }
            }
            if (kind.rfc8152 && target.otherFields.length > 0) entry.lines.push(pending(RFC8152_NOTE));
            entries.push({ entry, node: bucket });
        });
    }
}

function checkSign1(
    message: CoseSign1,
    item: CborValue,
    headers: CborValue | undefined,
    path: string,
    supplied: SuppliedKeys,
    options: VerifyOptions,
    budget: Budget
): Entry[] {
    consumeBudget(budget);
    const entries: Entry[] = [];
    const main = sign1Signer(message, options);
    const list: Signer[] = [main];
    const checks: ((signers: Signers) => void)[] = [
        (signers) => {
            const title = msg('COSE_Sign1', 'COSE_Sign1');
            const entry: Signature = {
                path,
                title: signatureTitle(title, message.algorithm?.name, message.keyIdentifier),
                detached: message.isDetached,
                lines: [],
            };
            entries.push({ entry: checkSigner(entry, supplied, options, signers, main), node: item });
        },
    ];
    const target: CountersignTarget = {
        protectedHeaderBytes: message.protectedHeaderBytes,
        unprotectedHeader: message.unprotectedHeader,
        payload: message.payload,
        isDetached: message.isDetached,
        otherFields: [message.signature],
        what: 'this COSE_Sign1 message',
    };
    collectCountersignatures(target, headers, path, supplied, options, list, checks, entries, budget, 0, message);
    const signers = new Signers(list);
    for (const check of checks) check(signers);
    return entries;
}

function checkSign(
    message: CoseSign,
    nodes: readonly CborValue[],
    headers: CborValue | undefined,
    path: string,
    supplied: SuppliedKeys,
    options: VerifyOptions,
    budget: Budget
): Entry[] {
    const entries: Entry[] = [];
    const list: Signer[] = [];
    const checks: ((signers: Signers) => void)[] = [];

    message.signatures.forEach((signature, index) => {
        consumeBudget(budget);
        const signer: Signer = {
            ...SIGNATURE_TEXTS,
            source: signature,
            detached: message.isDetached,
            // A success vouches for this one signature, not for the whole message.
            trusted: msg(
                'Signature trusted via the supplied certificate.',
                'Die Signatur ist über das angegebene Zertifikat vertrauenswürdig.'
            ),
            untrusted: msg('Signature not trusted.', 'Die Signatur ist nicht vertrauenswürdig.'),
            verify: (key, understood = []) => {
                // The library applies `alsoUnderstood` to the message body too, but
                // nobody processes a certificate that stands there.
                const body = verifyCriticalHeaderParameters(message.protectedHeader, message.unprotectedHeader);
                if (!body.verified) return body;
                return withAndWithoutAad({ ...options, alsoUnderstood: understood }, (each) =>
                    message.verify(signature, key, each)
                );
            },
            verifyChain: (anchors, chainOptions) =>
                withAndWithoutAad(chainOptions, (each) => message.verifyWithCertificateChain(signature, anchors, each)),
        };
        list.push(signer);
        const where = `${path}.signatures[${index}]`;
        const node = nodes[index];
        checks.push((signers) => {
            const entry: Signature = {
                path: where,
                title: signatureTitle(
                    msg('COSE_Sign', 'COSE_Sign'),
                    signature.algorithm?.name,
                    signature.keyIdentifier
                ),
                detached: message.isDetached,
                lines: [],
            };
            entries.push({ entry: checkSigner(entry, supplied, options, signers, signer), node });
        });
        collectCountersignatures(
            signatureTarget(signature, 'this COSE_Signature'),
            node?.type === 'array' ? node.items[1] : undefined,
            where,
            supplied,
            options,
            list,
            checks,
            entries,
            budget,
            0
        );
    });

    const bodyTarget: CountersignTarget = {
        protectedHeaderBytes: message.protectedHeaderBytes,
        unprotectedHeader: message.unprotectedHeader,
        payload: message.payload,
        isDetached: message.isDetached,
        otherFields: [],
        what: 'this COSE_Sign message',
    };
    collectCountersignatures(bodyTarget, headers, path, supplied, options, list, checks, entries, budget, 0);

    const signers = new Signers(list);
    for (const check of checks) check(signers);
    return entries;
}

/** Finds a supplied certificate whose public key matches a private key, for `x5t` recipient matching. */
function certificateFor(secretKey: CoseKey, supplied: SuppliedKeys): X509Certificate | null {
    if (secretKey.keyType === KEY_TYPE_SYMMETRIC) return null;
    const target = bytesToHex(secretKey.thumbprintInput());
    for (const entry of supplied.keys) {
        if (entry.anchor && bytesToHex(entry.anchor.publicKey.thumbprintInput()) === target) return entry.anchor;
    }
    return null;
}

function recipientCount(n: number) {
    return msg(`${n} recipient${n === 1 ? '' : 's'}`, `${n} Empfänger`);
}

function checkMac(
    message: CoseMac0 | CoseMac,
    item: CborValue,
    headers: CborValue | undefined,
    path: string,
    supplied: SuppliedKeys,
    evidence: Evidence,
    budget: Budget
): Entry[] {
    consumeBudget(budget);
    const mac0 = message instanceof CoseMac0;
    const name = msg(mac0 ? 'COSE_Mac0' : 'COSE_Mac', mac0 ? 'COSE_Mac0' : 'COSE_Mac');
    const kid = mac0 ? message.keyIdentifier : null;
    const extra = mac0 ? undefined : recipientCount(message.recipients.length);
    const entry: Signature = {
        path,
        title: signatureTitle(name, message.algorithm?.name, kid, extra),
        role: 'mac',
        detached: message.isDetached,
        lines: [],
    };
    const options = verificationOptions(message.isDetached, evidence);

    if (message.isDetached && evidence.payload === null) {
        entry.lines.push(
            pending(
                msg(
                    'The payload is detached — import the original payload to verify this MAC.',
                    'Importieren Sie die externen Originalnutzdaten, um diesen MAC zu prüfen.'
                )
            )
        );
    } else {
        const secrets = supplied.keys.filter(
            (each): each is SuppliedKey & { secretKey: CoseKey } =>
                each.secretKey !== null && (!mac0 || each.secretKey.keyType === KEY_TYPE_SYMMETRIC)
        );
        const candidates = mac0 ? secrets.filter((each) => !kid || !each.kid || sameBytes(each.kid, kid)) : secrets;
        if (!secrets.length) {
            entry.lines.push(
                pending(
                    mac0
                        ? msg(
                              'Not checked: no symmetric key. Paste a symmetric COSE_Key above to verify this MAC.',
                              'Nicht geprüft. Geben Sie oben einen symmetrischen COSE_Key ein, um diesen MAC zu prüfen.'
                          )
                        : msg(
                              'Not checked: no key. Paste a symmetric or private recipient COSE_Key above to verify this MAC.',
                              'Nicht geprüft. Geben Sie oben einen symmetrischen oder privaten Empfänger-COSE_Key ein, um diesen MAC zu prüfen.'
                          )
                )
            );
        } else if (!candidates.length && kid) {
            entry.lines.push(
                pending(
                    msg(
                        `Not checked: none of the keys you supplied has its key identifier, ${kidText(kid)}.`,
                        `Nicht geprüft. Keiner der angegebenen Schlüssel hat die Kennung ${kidText(kid)}.`
                    )
                )
            );
        } else {
            let matched = false;
            const reasons: string[] = [];
            for (const candidate of candidates) {
                const result = mac0
                    ? withAndWithoutAad(options as Mac0VerifyOptions, (each) =>
                          message.verify(candidate.secretKey, each)
                      )
                    : withAndWithoutAad(
                          {
                              ...options,
                              recipientCertificate: certificateFor(candidate.secretKey, supplied),
                          } as MacVerifyOptions,
                          (each) => message.verify(candidate.secretKey, each)
                      );
                if (result.verified) {
                    if (result.coversAad !== undefined) entry.coversAad = result.coversAad;
                    entry.lines.push(
                        passed(
                            msg(
                                `MAC verified with the ${candidate.description.en} you supplied.`,
                                `MAC bestätigt mit ${candidate.description.de}.`
                            )
                        ),
                        pending(MAC_ORIGIN_NOTE)
                    );
                    matched = true;
                    break;
                }
                reasons.push(result.reason);
            }
            if (!matched) {
                const hint = options.externalAad ? AAD_TRIED : AAD_HINT;
                const line =
                    candidates.length === 1
                        ? failed(
                              msg(
                                  `MAC does not verify with the ${candidates[0].description.en} you supplied: ${reasons[0]}`,
                                  `MAC-Prüfung mit ${candidates[0].description.de} fehlgeschlagen. ${reasons[0]}`
                              )
                          )
                        : failed(
                              msg(
                                  `MAC verifies with none of the ${candidates.length} keys you supplied: ${[...new Set(reasons)].join(' ')}`,
                                  `Keiner der ${candidates.length} angegebenen Schlüssel bestätigt den MAC. ${[...new Set(reasons)].join(' ')}`
                              )
                          );
                entry.lines.push(line, hint);
            }
        }
    }

    const entries: Entry[] = [{ entry, node: item }];
    const list: Signer[] = [];
    const checks: ((signers: Signers) => void)[] = [];
    const target: CountersignTarget = {
        protectedHeaderBytes: message.protectedHeaderBytes,
        unprotectedHeader: message.unprotectedHeader,
        payload: message.payload,
        isDetached: message.isDetached,
        otherFields: [message.tag],
        what: mac0 ? 'this COSE_Mac0 message' : 'this COSE_Mac message',
    };
    collectCountersignatures(target, headers, path, supplied, options, list, checks, entries, budget, 0);
    const signers = new Signers(list);
    for (const check of checks) check(signers);
    return entries;
}

function describePlaintext(plaintext: Uint8Array, decodedCbor: boolean): Message {
    const size = msg(`${plaintext.length} ${plaintext.length === 1 ? 'byte' : 'bytes'}`, `${plaintext.length} Byte`);
    if (decodedCbor)
        return msg(
            `Decrypted payload (${size.en}) decoded as CBOR and inspected below.`,
            `Entschlüsselte Nutzdaten (${size.de}) wurden als CBOR dekodiert und unten geprüft.`
        );
    const text = printableBytes(plaintext);
    if (text !== null) {
        const preview = text.length > 160 ? `${text.slice(0, 160)}…` : text;
        return msg(
            `Decrypted payload (${size.en}, not CBOR): "${preview}"`,
            `Entschlüsselte Nutzdaten (${size.de}, kein CBOR): „${preview}“`
        );
    }
    const hex = bytesToHex(plaintext.subarray(0, 48));
    const more = plaintext.length > 48 ? '…' : '';
    return msg(
        `Decrypted payload (${size.en}, not CBOR): ${hex}${more}`,
        `Entschlüsselte Nutzdaten (${size.de}, kein CBOR): ${hex}${more}`
    );
}

function checkEncrypt(
    message: CoseEncrypt0 | CoseEncrypt,
    item: CborValue,
    headers: CborValue | undefined,
    ciphertextNode: CborValue | undefined,
    path: string,
    depth: number,
    supplied: SuppliedKeys,
    evidence: Evidence,
    budget: Budget
): Entry[] {
    consumeBudget(budget);
    const enc0 = message instanceof CoseEncrypt0;
    const name = msg(enc0 ? 'COSE_Encrypt0' : 'COSE_Encrypt', enc0 ? 'COSE_Encrypt0' : 'COSE_Encrypt');
    const kid = enc0 ? message.keyIdentifier : null;
    const extra = enc0 ? undefined : recipientCount(message.recipients.length);
    const entry: Signature = {
        path,
        title: signatureTitle(name, message.algorithm?.name, kid, extra),
        role: 'encrypt',
        detached: message.isDetached,
        lines: [],
    };
    const decryptOptions: DecryptOptions = {
        ...(message.isDetached && { detachedCiphertext: evidence.payload }),
        ...(evidence.externalAad && { externalAad: evidence.externalAad }),
    };

    if (!evidence.decrypt) {
        entry.lines.push(
            pending(
                msg(
                    `${name.en} not decrypted. Enable decryption above and supply the key to inspect the encrypted content.`,
                    `${name.de} nicht entschlüsselt. Aktivieren Sie oben die Entschlüsselung und geben Sie den Schlüssel an, um den Inhalt zu prüfen.`
                ),
                'WARN_COSE_NOT_CHECKED'
            )
        );
    } else if (message.isDetached && evidence.payload === null) {
        entry.lines.push(
            pending(
                msg(
                    'The ciphertext is detached — import the original ciphertext to decrypt this message.',
                    'Der Geheimtext liegt extern vor. Importieren Sie den originalen Geheimtext zum Entschlüsseln.'
                )
            )
        );
    } else {
        const secrets = supplied.keys.filter(
            (each): each is SuppliedKey & { secretKey: CoseKey } =>
                each.secretKey !== null && (!enc0 || each.secretKey.keyType === KEY_TYPE_SYMMETRIC)
        );
        const candidates = enc0 ? secrets.filter((each) => !kid || !each.kid || sameBytes(each.kid, kid)) : secrets;
        if (!secrets.length) {
            entry.lines.push(
                pending(
                    enc0
                        ? msg(
                              'Not decrypted: no symmetric key. Paste a symmetric COSE_Key above to decrypt this message.',
                              'Nicht entschlüsselt. Geben Sie oben einen symmetrischen COSE_Key zum Entschlüsseln ein.'
                          )
                        : msg(
                              'Not decrypted: no decryption key. Paste a symmetric or private recipient COSE_Key above to decrypt this message.',
                              'Nicht entschlüsselt. Geben Sie oben einen symmetrischen oder privaten Empfänger-COSE_Key zum Entschlüsseln ein.'
                          )
                )
            );
        } else if (!candidates.length && kid) {
            entry.lines.push(
                pending(
                    msg(
                        `Not decrypted: none of the keys you supplied has its key identifier, ${kidText(kid)}.`,
                        `Nicht entschlüsselt. Keiner der angegebenen Schlüssel hat die Kennung ${kidText(kid)}.`
                    )
                )
            );
        } else {
            let plaintext: Uint8Array | null = null;
            const reasons: string[] = [];
            for (const candidate of candidates) {
                const result = enc0
                    ? withAndWithoutAadDecrypt(decryptOptions, (each) => message.decrypt(candidate.secretKey, each))
                    : withAndWithoutAadDecrypt(
                          {
                              ...decryptOptions,
                              recipientCertificate: certificateFor(candidate.secretKey, supplied),
                          },
                          (each) => message.decrypt(candidate.secretKey, each)
                      );
                if (result.decrypted) {
                    plaintext = result.plaintext;
                    if (result.coversAad !== undefined) entry.coversAad = result.coversAad;
                    const decoded = Boolean(evidence.inspectDecrypted?.(item, ciphertextNode, plaintext, depth + 2));
                    entry.lines.push(
                        passed(
                            msg(
                                `Decrypted and authenticated with the ${candidate.description.en} you supplied.`,
                                `Entschlüsselt und authentifiziert mit ${candidate.description.de}.`
                            )
                        ),
                        pending(describePlaintext(plaintext, decoded)),
                        pending(ENCRYPT_ORIGIN_NOTE)
                    );
                    break;
                }
                reasons.push(result.reason);
            }
            if (plaintext === null) {
                const hint = evidence.externalAad ? AAD_TRIED : AAD_HINT;
                const line =
                    candidates.length === 1
                        ? failed(
                              msg(
                                  `Decryption failed with the ${candidates[0].description.en} you supplied: ${reasons[0]}`,
                                  `Entschlüsselung mit ${candidates[0].description.de} fehlgeschlagen. ${reasons[0]}`
                              )
                          )
                        : failed(
                              msg(
                                  `Decryption failed with all ${candidates.length} keys you supplied: ${[...new Set(reasons)].join(' ')}`,
                                  `Entschlüsselung mit keinem der ${candidates.length} angegebenen Schlüssel erfolgreich. ${[...new Set(reasons)].join(' ')}`
                              )
                          );
                entry.lines.push(line, hint);
            }
        }
    }

    const entries: Entry[] = [{ entry, node: item }];
    const list: Signer[] = [];
    const checks: ((signers: Signers) => void)[] = [];
    const csOptions = verificationOptions(message.isDetached, evidence);
    const target: CountersignTarget = {
        protectedHeaderBytes: message.protectedHeaderBytes,
        unprotectedHeader: message.unprotectedHeader,
        payload: message.ciphertext,
        isDetached: message.isDetached,
        otherFields: [],
        what: enc0 ? 'this COSE_Encrypt0 message' : 'this COSE_Encrypt message',
    };
    collectCountersignatures(target, headers, path, supplied, csOptions, list, checks, entries, budget, 0);
    const signers = new Signers(list);
    for (const check of checks) check(signers);
    return entries;
}

/**
 * Adds the diagnostic of the first problem, or of a check that did not take
 * place. An unreadable key explains the latter once for all signatures.
 */
function diagnose(entry: Signature, start: number | undefined, unreadableKey: boolean) {
    const find = (kind: Check['kind']) => entry.lines.find((line) => line.kind === kind);
    const problem = find('error') ?? find('warn') ?? (isUnchecked(entry) && !unreadableKey ? find('idle') : undefined);
    if (!problem) return;
    const code = {
        ok: '',
        error: entry.trustFailure
            ? 'ERR_COSE_TRUST'
            : entry.role === 'encrypt'
              ? 'ERR_COSE_DECRYPT'
              : 'ERR_COSE_SIGNATURE',
        warn: problem.code ?? 'WARN_COSE_TRUST_UNCHECKED',
        idle: problem.code ?? 'WARN_COSE_SIGNATURE_UNCHECKED',
    }[problem.kind];
    entry.diagnostic = issue('signature', code, problem.text.en, entry.path, start);
    if (problem.kind !== 'error') entry.diagnostic.severity = 'warning';
}

const isMessage = (item: CborValue | undefined, last: 'bytes' | 'array') =>
    item?.type === 'array' &&
    item.items.length === 4 &&
    item.items[0].type === 'bytes' &&
    item.items[1].type === 'map' &&
    (item.items[2].type === 'bytes' || item.items[2].type === 'null') &&
    item.items[3].type === last;

/** Whether one of the two header buckets names an algorithm (label 1). */
function namesAlgorithm(bucket: CborValue, headers: CborValue) {
    if (headerItem(headers, 1)) return true;
    if (bucket.type !== 'bytes' || !bucket.value.length) return false;
    try {
        return Boolean(headerItem(decode(bucket.value, { strict: false, limits: decoderLimits(16) }), 1));
    } catch {
        return false;
    }
}

/** The name of the COSE message an untagged array has the shape of. */
function untaggedMessage(item: CborValue) {
    if (item.type !== 'array') return null;
    const [bucket, headers, , last] = item.items;
    if (isMessage(item, 'bytes')) return namesAlgorithm(bucket, headers) ? 'COSE_Sign1 or COSE_Mac0' : null;
    if (!isMessage(item, 'array') || last.type !== 'array') return null;
    const signer = last.items[0];
    return signer?.type === 'array' &&
        signer.items.length === 3 &&
        signer.items[2].type === 'bytes' &&
        namesAlgorithm(signer.items[0], signer.items[1])
        ? 'COSE_Sign'
        : null;
}

/** One notice for all private keys, at the first of them. */
function privateKeyNotice(count: number, path: string, start: number | undefined): Notice {
    const one = count === 1;
    const text = msg(
        `This document contains ${one ? 'a private or secret key' : `${count} private or secret keys`}. ` +
            'Whoever has it can sign or decrypt in the name of its owner. ' +
            'It did not leave this page. Do not pass the document on, and replace the key if others have seen it.',
        `Dieses Dokument enthält ${one ? 'einen privaten oder geheimen Schlüssel' : `${count} private oder geheime Schlüssel`}. ` +
            'Wer ihn hat, kann im Namen seines Inhabers signieren oder entschlüsseln. ' +
            'Er hat diese Seite nicht verlassen. Geben Sie das Dokument nicht weiter und ersetzen Sie den Schlüssel, falls andere ihn gesehen haben.'
    );
    const diagnostic = issue('key', 'WARN_PRIVATE_KEY', text.en, path, start);
    diagnostic.severity = 'warning';
    return {
        name: msg('private key', 'privater Schlüssel'),
        path,
        text,
        summary: one
            ? msg('contains a private key', 'enthält einen privaten Schlüssel')
            : msg(`contains ${count} private keys`, `enthält ${count} private Schlüssel`),
        diagnostic,
    };
}

export function collectSignatures(value: CborValue, evidence: Evidence, content: Embedded, locations: Locations) {
    const list: Signature[] = [];
    const notices: Notice[] = [];
    const budget: Budget = { count: 0 };
    // Diagnosed once it is known whether any signature covers the external data.
    const undiagnosed: [Signature, number | undefined][] = [];
    const privateKeys: { item: CborValue; path: string }[] = [];
    // The arrays within a COSE message are parts of it, not messages of their own.
    const parts = new Set<CborValue>();
    let supplied: SuppliedKeys | undefined;

    function markParts(item: CborValue) {
        if (item.type === 'array') {
            parts.add(item);
            item.items.forEach(markParts);
        } else if (item.type === 'map') {
            for (const [, each] of item.entries) markParts(each);
        }
    }

    function notice(name: Message, code: string, text: Message, item: CborValue, path: string) {
        if (notices.length === MAX_SIGNATURES)
            limit(msg('More than 256 unchecked COSE messages.', 'Mehr als 256 ungeprüfte COSE-Nachrichten.'));
        const diagnostic = issue('signature', code, text.en, path, locations.get(item)?.start);
        diagnostic.severity = 'warning';
        notices.push({ name, path, text, diagnostic });
    }

    walkContent(value, content, (item, path, prefix) => {
        const where = () => formatPath(prefix, path, locations.get(item)?.start);
        if (isPrivateKey(item)) privateKeys.push({ item, path: where() });
        if (item.type !== 'tag') {
            const name = parts.has(item) ? null : untaggedMessage(item);
            if (name) {
                const text = msg(
                    `Untagged message not checked. This looks like ${name} without its CBOR tag. Only tagged messages are verified.`,
                    `Nachricht ohne Tag nicht geprüft. Dies sieht nach ${name.replace(' or ', ' oder ')} ohne CBOR-Tag aus. Geprüft werden nur Nachrichten mit Tag.`
                );
                notice(
                    msg('untagged COSE message', 'COSE-Nachricht ohne Tag'),
                    'WARN_COSE_UNTAGGED',
                    text,
                    item,
                    where()
                );
            }
            return;
        }
        const tag = Number(item.tag);
        const known = COSE_TAGS[tag];
        if (!known) return;
        const title = msg(known.name, known.name);
        markParts(item.value);

        const fields = item.value.type === 'array' ? item.value.items : [];
        const headers = fields[1];
        const signatures = fields[3]?.type === 'array' ? fields[3].items : [];
        if (tag === 98 && budget.count + Math.max(signatures.length, 1) > MAX_SIGNATURES) tooManySignatures();
        // The key editor is hidden for unsigned documents. Parse its contents only on first use.
        supplied ??= { ...readVerificationKey(evidence.keyText), time: evidence.time };
        try {
            let entries: Entry[];
            if (tag === 18) {
                const message = CoseSign1.parse(item, PARSE_LIMITS);
                entries = checkSign1(
                    message,
                    item,
                    headers,
                    where(),
                    supplied,
                    verificationOptions(message.isDetached, evidence),
                    budget
                );
            } else if (tag === 98) {
                const message = CoseSign.parse(item, PARSE_LIMITS);
                entries = checkSign(
                    message,
                    signatures,
                    headers,
                    where(),
                    supplied,
                    verificationOptions(message.isDetached, evidence),
                    budget
                );
            } else if (tag === 17 || tag === 97) {
                const message = tag === 17 ? CoseMac0.parse(item, PARSE_LIMITS) : CoseMac.parse(item, PARSE_LIMITS);
                entries = checkMac(message, item, headers, where(), supplied, evidence, budget);
            } else {
                const message =
                    tag === 16 ? CoseEncrypt0.parse(item, PARSE_LIMITS) : CoseEncrypt.parse(item, PARSE_LIMITS);
                entries = checkEncrypt(
                    message,
                    item,
                    headers,
                    fields[2],
                    where(),
                    path.length,
                    supplied,
                    evidence,
                    budget
                );
            }
            for (const { entry, node } of entries) {
                undiagnosed.push([entry, locations.get(node ?? item)?.start]);
                list.push(entry);
            }
        } catch (error) {
            if (error instanceof LimitError) throw error;
            consumeBudget(budget);
            const text = msg(
                `Not a valid COSE message: ${errorMessage(error)}`,
                `Ungültige COSE-Nachricht. ${errorMessage(error)}`
            );
            list.push({
                path: where(),
                title,
                ...(tag === 17 || tag === 97 ? { role: 'mac' as const } : {}),
                ...(tag === 16 || tag === 96 ? { role: 'encrypt' as const } : {}),
                lines: [failed(text)],
                diagnostic: issue('signature', 'ERR_COSE_MESSAGE', text.en, where(), locations.get(item)?.start),
            });
        }
    });

    if (list.length > MAX_SIGNATURES) tooManySignatures();
    const covered = evidence.aadCovered || list.some((entry) => entry.coversAad);
    for (const [entry, start] of undiagnosed) {
        if (entry.coversAad)
            entry.lines.push(
                entry.role === 'mac' ? AAD_COVERED_MAC : entry.role === 'encrypt' ? AAD_COVERED_ENCRYPT : AAD_COVERED
            );
        else if (entry.coversAad === false) {
            const ignored =
                entry.role === 'mac' ? AAD_IGNORED_MAC : entry.role === 'encrypt' ? AAD_IGNORED_ENCRYPT : AAD_IGNORED;
            entry.lines.push(covered ? pending(ignored) : { kind: 'warn', code: AAD_NOT_COVERED, text: ignored });
        }
        diagnose(entry, start, Boolean(supplied?.error));
    }
    if (privateKeys.length)
        notices.unshift(
            privateKeyNotice(privateKeys.length, privateKeys[0].path, locations.get(privateKeys[0].item)?.start)
        );
    return {
        signatures: list,
        notices,
        verification: {
            descriptions: supplied?.keys.map((key) => key.description) ?? [],
            error: supplied?.error ?? null,
            certificateTime: list.some((entry) => entry.trust && entry.trust !== 'unchecked') ? evidence.time : null,
        },
    };
}
