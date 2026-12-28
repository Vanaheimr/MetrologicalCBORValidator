import { LocalizedError, msg, utcTime, type Message } from './i18n.ts';
import { bytesToHex, decode } from '@vanaheimr/metrological-cbor';
import {
    CoseSign1,
    CoseSign,
    CoseKey,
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
    CertificateChainVerifyOptions,
    CoseCertificateChain,
    CoseSignature,
} from '@vanaheimr/cose';
import type { CertificateTime, Check, Signature, Notice, Embedded, Locations } from './model.ts';
import { errorMessage, issue } from './errors.ts';
import { COSE_TAGS, walkContent, formatPath } from './content.ts';
import { isPrivateKey } from './private-keys.ts';
import { AAD_NOT_COVERED, CERTIFICATE_UNPROTECTED, isUnchecked } from './report.ts';

type SuppliedKey = ReturnType<typeof readOneKey>;

interface VerificationKeys {
    keys: SuppliedKey[];
    error: Message | null;
}

/** What the person supplied to judge the signatures by. */
interface SuppliedKeys extends VerificationKeys {
    time: CertificateTime;
}

/** Everything a document is judged by. */
export interface Evidence {
    keyText: string | null;
    payload: Uint8Array | null;
    externalAad: Uint8Array | null;
    time: CertificateTime;
    // Whether a signature elsewhere covers the external data already.
    aadCovered: boolean;
}

function verificationOptions(message: CoseSign1 | CoseSign, { payload, externalAad }: Evidence): VerifyOptions {
    return { ...(message.isDetached && { detachedPayload: payload }), ...(externalAad && { externalAad }) };
}

/** Says for a confirmed signature whether it covers the external data, if there is any. */
export type AadVerification = Verification & { coversAad?: boolean };

/**
 * Verifies with the external data and, where that fails, without it. A message does
 * not say whether its signer included such data, and the signatures of one document
 * may differ in that.
 */
export function withAndWithoutAad<Options extends VerifyOptions>(
    options: Options,
    verify: (options: Options) => Verification
): AadVerification {
    const result = verify(options);
    if (!options.externalAad) return result;
    if (result.verified) return { ...result, coversAad: true };
    const plain = verify({ ...options, externalAad: null });
    return plain.verified ? { ...plain, coversAad: false } : result;
}

const MAX_SIGNATURES = 256;

// The library allows 64 signatures in one message unless told otherwise. The
// budget of this page covers the whole document and is checked before parsing.
export const PARSE_LIMITS = { ...DEFAULT_COSE_LIMITS, maxSignatures: MAX_SIGNATURES };

const tooManySignatures = () => limit(msg('More than 256 signatures.', 'Mehr als 256 Signaturen.'));

/**
 * Reads one key: a COSE_Key, or an X.509 certificate as DER. A certificate is
 * also a trust anchor for messages that carry a chain.
 */
function readOneKey(bytes: Uint8Array) {
    // DER begins with a SEQUENCE; a COSE_Key is a map and never does.
    if (bytes[0] === 0x30) {
        const certificate = X509Certificate.parse(bytes);
        return {
            bytes,
            key: certificate.publicKey,
            anchor: certificate,
            kid: null,
            description: msg(`certificate ${certificate.subject}`, `Zertifikat ${certificate.subject}`),
        };
    }

    const key = CoseKey.parse(bytes);
    const kid = key.keyIdentifier ? (printableBytes(key.keyIdentifier) ?? bytesToHex(key.keyIdentifier)) : null;
    return {
        bytes,
        key: key.isPrivate ? key.publicKey() : key,
        anchor: null,
        kid: key.keyIdentifier,
        description: msg(
            `COSE_Key${kid ? ` "${kid}"` : ''}${key.curve ? ` on ${key.curve.name}` : ''}` +
                (key.isPrivate ? ' (private — only its public half is used)' : ''),
            `COSE_Key${kid ? ` "${kid}"` : ''}${key.curve ? ` auf ${key.curve.name}` : ''}` +
                (key.isPrivate ? ' (privat — nur der öffentliche Teil wird verwendet)' : '')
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
const pending = (text: Message): Check => ({ kind: 'idle', text });

function signatureTitle(name: Message, algorithm: string | undefined, kid: Uint8Array | null) {
    const suffix = describeKid(kid);
    return msg(
        `${name.en} · ${algorithm ?? 'algorithm unknown'}${suffix}`,
        `${name.de} · ${algorithm ?? 'unbekannter Algorithmus'}${suffix}`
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
const NO_KEY = msg(
    "Not checked: no key. Paste the signer's public key — a COSE_Key, or an X.509 certificate — above.",
    'Nicht geprüft. Geben Sie oben den öffentlichen Schlüssel der unterzeichnenden Person als COSE_Key oder X.509-Zertifikat ein.'
);
const OTHER_SIGNER = msg(
    'Not checked: none of the keys you supplied belongs to this signature. They may be for another signer.',
    'Nicht geprüft. Keiner der angegebenen Schlüssel gehört zu dieser Signatur. Er kann zu einer anderen Signatur der Nachricht gehören.'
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
    if (supplied.keys.length === 0) return null;

    const candidates = supplied.keys.filter((entry) => !kid || !entry.kid || sameBytes(entry.kid, kid));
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
    // Null where the library cannot bind the chain to the signature.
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
        // The person vouches for this key, so no chain is needed for it.
        if (line?.kind === 'ok' && !verifyChain) return entry;
    }

    if (!chain) {
        if (!entry.lines.length) entry.lines.push(pending(signer.noKey));
        return entry;
    }

    // Chain validation alone says nothing about the message. Keep the
    // library's full binding checks (including x5t and critical headers)
    // as the only way a certificate-backed message can become trusted.
    const { at, chosen } = supplied.time;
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
                verifyChain
                    ? msg(
                          'Certificate chain not checked. Supply a trusted certificate to validate it.',
                          'Zertifikatskette nicht geprüft. Geben Sie zur Prüfung ein vertrauenswürdiges Zertifikat an.'
                      )
                    : msg(
                          "Certificate chain not checked. This page does not validate chains of countersignatures. Supply the countersigner's own certificate to verify with it.",
                          'Zertifikatskette nicht geprüft. Diese Seite prüft keine Ketten von Gegensignaturen. Geben Sie das eigene Zertifikat der gegenzeichnenden Person an, um damit zu prüfen.'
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
        // protected. The library decides whether it is, and the binding has
        // already passed every other check, so only that one can fail here.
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

/**
 * The countersignatures a COSE_Sign1 carries: those of RFC 9338 at label 11,
 * and the older ones of RFC 8152 at label 7. Each is its own entry, because
 * whether the message's signature verifies is a separate question.
 */
interface CounterKind {
    label: 7 | 11;
    title: Message;
    read(message: CoseSign1): readonly CoseSignature[];
    verify(message: CoseSign1, signature: CoseSignature, key: CoseKey, options: VerifyOptions): Verification;
    note: Message | null;
}

const COUNTERSIGNATURE_KINDS: CounterKind[] = [
    {
        label: 11,
        title: msg('Countersignature', 'Gegensignatur'),
        read: (message) => message.countersignatures,
        verify: (message, countersignature, key, options) =>
            message.verifyCountersignature(countersignature, key, options),
        note: null,
    },
    {
        label: 7,
        title: msg('Countersignature (RFC 8152)', 'Gegensignatur (RFC 8152)'),
        read: (message) => message.rfc8152Countersignatures,
        verify: (message, countersignature, key, options) =>
            message.verifyRfc8152Countersignature(countersignature, key, options),
        note: msg(
            'The countersignature of RFC 8152 covers the payload but not the signature — it does not show that ' +
                'its signer saw this signature, which is why RFC 9338 replaced it.',
            'Die Gegensignatur nach RFC 8152 erfasst nur die Nutzdaten. Sie belegt nicht, dass die gegenzeichnende Person die Signatur gesehen hat. RFC 9338 ersetzt dieses Verfahren.'
        ),
    },
];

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

function checkSign1(
    message: CoseSign1,
    item: CborValue,
    headers: CborValue | undefined,
    path: string,
    supplied: SuppliedKeys,
    options: VerifyOptions
): Entry[] {
    const entries: Entry[] = [];
    const main = sign1Signer(message, options);
    const list = [main];
    const checks = [
        () => {
            const title = msg('COSE_Sign1', 'COSE_Sign1');
            const entry: Signature = {
                path,
                title: signatureTitle(title, message.algorithm?.name, message.keyIdentifier),
                lines: [],
            };
            entries.push({ entry: checkSigner(entry, supplied, options, signers, main), node: item });
        },
    ];

    for (const kind of COUNTERSIGNATURE_KINDS) {
        const bucket = headerItem(headers, kind.label);
        const nodes = countersignatureItems(bucket);
        let countersignatures: readonly CoseSignature[];
        try {
            countersignatures = kind.read(message);
        } catch (error) {
            const reason = msg(
                `Not a countersignature: ${errorMessage(error)}`,
                `Ungültige Gegensignatur. ${errorMessage(error)}`
            );
            const entry = { path: `${path}[1][${kind.label}]`, title: kind.title, lines: [failed(reason)] };
            checks.push(() => entries.push({ entry, node: bucket }));
            continue;
        }

        countersignatures.forEach((countersignature, index) => {
            const signer: Signer = {
                source: countersignature,
                detached: message.isDetached,
                // Never shown, as no chain of a countersignature is bound here.
                trusted: kind.title,
                untrusted: kind.title,
                noKey: msg(
                    "Not checked: no key. Paste the countersigner's public key — a COSE_Key, or an X.509 certificate — above.",
                    'Nicht geprüft. Geben Sie oben den öffentlichen Schlüssel für die Gegensignatur als COSE_Key oder X.509-Zertifikat ein.'
                ),
                noPayload: msg(
                    'The payload is detached — import the original payload to verify this countersignature.',
                    'Importieren Sie die externen Originalnutzdaten, um diese Gegensignatur zu prüfen.'
                ),
                verify: (key, understood = []) =>
                    withAndWithoutAad({ ...options, alsoUnderstood: understood }, (each) =>
                        kind.verify(message, countersignature, key, each)
                    ),
                verifyChain: null,
            };
            list.push(signer);
            checks.push(() => {
                const where = `${path}[1][${kind.label}]${countersignatures.length === 1 ? '' : `[${index}]`}`;
                const entry: Signature = {
                    path: where,
                    title: signatureTitle(kind.title, countersignature.algorithm?.name, countersignature.keyIdentifier),
                    lines: [],
                };
                checkSigner(entry, supplied, options, signers, signer);
                if (kind.note) entry.lines.push(pending(kind.note));
                const node = nodes[index];
                entries.push({ entry, node });
                if (node?.type === 'array') entries.push(...uncheckedCountersignatures(node.items[1], where));
            });
        });
    }

    const signers = new Signers(list);
    for (const check of checks) check();
    entries.push(...uncheckedCountersignatures(headers, path, ABBREVIATED));
    return entries;
}

const ABBREVIATED = [12, 9];

const UNCHECKED_TITLES: Record<number, Message> = {
    11: msg('Countersignature', 'Gegensignatur'),
    7: msg('Countersignature (RFC 8152)', 'Gegensignatur (RFC 8152)'),
    12: msg('Abbreviated countersignature', 'Verkürzte Gegensignatur'),
    9: msg('Abbreviated countersignature (RFC 8152)', 'Verkürzte Gegensignatur (RFC 8152)'),
};

/**
 * Countersignatures the COSE library cannot verify: abbreviated ones, and those
 * on anything but a COSE_Sign1 message. Listed, so that nobody takes the
 * silence of this page for a confirmation.
 */
function uncheckedCountersignatures(headers: CborValue | undefined, path: string, ids = [11, 7, ...ABBREVIATED]) {
    return ids.flatMap((id): Entry[] => {
        const nodes = countersignatureItems(headerItem(headers, id));
        return nodes.map((node, index) => ({
            node,
            entry: {
                path: `${path}[1][${id}]${nodes.length === 1 ? '' : `[${index}]`}`,
                title: UNCHECKED_TITLES[id],
                lines: [
                    pending(
                        ABBREVIATED.includes(id)
                            ? msg(
                                  'Not checked: this page cannot verify abbreviated countersignatures.',
                                  'Nicht geprüft. Diese Seite kann verkürzte Gegensignaturen nicht prüfen.'
                              )
                            : msg(
                                  'Not checked: this page verifies countersignatures only on a COSE_Sign1 message itself.',
                                  'Nicht geprüft. Diese Seite prüft Gegensignaturen nur direkt an einer COSE_Sign1-Nachricht.'
                              )
                    ),
                ],
            },
        }));
    });
}

function checkSign(
    message: CoseSign,
    nodes: readonly CborValue[],
    headers: CborValue | undefined,
    path: string,
    supplied: SuppliedKeys,
    options: VerifyOptions
): Entry[] {
    const list = message.signatures.map((signature): Signer => ({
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
    }));
    const signers = new Signers(list);
    const entries = list.flatMap((signer, index): Entry[] => {
        const { algorithm, keyIdentifier } = signer.source;
        const where = `${path}.signatures[${index}]`;
        const entry: Signature = {
            path: where,
            title: signatureTitle(msg('COSE_Sign', 'COSE_Sign'), algorithm?.name, keyIdentifier),
            lines: [],
        };
        const node = nodes[index];
        return [
            { entry: checkSigner(entry, supplied, options, signers, signer), node },
            ...(node?.type === 'array' ? uncheckedCountersignatures(node.items[1], where) : []),
        ];
    });
    return [...entries, ...uncheckedCountersignatures(headers, path)];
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
        error: entry.trustFailure ? 'ERR_COSE_TRUST' : 'ERR_COSE_SIGNATURE',
        warn: problem.code ?? 'WARN_COSE_TRUST_UNCHECKED',
        idle: 'WARN_COSE_SIGNATURE_UNCHECKED',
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

function uncheckedNotice(name: string): Message {
    return name.startsWith('COSE_Encrypt')
        ? msg(
              `${name} not checked. This page does not decrypt messages, so nothing is known about the content.`,
              `${name} nicht geprüft. Diese Seite entschlüsselt keine Nachrichten. Über den Inhalt ist daher nichts bekannt.`
          )
        : msg(
              `${name} not checked. This page does not verify authentication tags, so the payload may have been changed.`,
              `${name} nicht geprüft. Diese Seite prüft keine Authentifizierungscodes. Die Nutzdaten können verändert worden sein.`
          );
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
        const known = COSE_TAGS[Number(item.tag)];
        if (!known) return;
        const title = msg(known.name, known.name);
        markParts(item.value);
        const sign1 = item.tag === 18n;
        if (!sign1 && item.tag !== 98n) {
            notice(title, 'WARN_COSE_NOT_CHECKED', uncheckedNotice(known.name), item, where());
            return;
        }

        const fields = item.value.type === 'array' ? item.value.items : [];
        const headers = fields[1];
        const signatures = fields[3]?.type === 'array' ? fields[3].items : [];
        const count = sign1
            ? 1 + [7, 11].reduce((sum, id) => sum + countersignatureItems(headerItem(headers, id)).length, 0)
            : signatures.length;
        if (list.length + Math.max(count, 1) > MAX_SIGNATURES) tooManySignatures();
        // The key editor is hidden for unsigned documents. Parse its contents only on first use.
        supplied ??= { ...readVerificationKey(evidence.keyText), time: evidence.time };
        try {
            const message = sign1 ? CoseSign1.parse(item, PARSE_LIMITS) : CoseSign.parse(item, PARSE_LIMITS);
            const options = verificationOptions(message, evidence);
            const entries =
                message instanceof CoseSign1
                    ? checkSign1(message, item, headers, where(), supplied, options)
                    : checkSign(message, signatures, headers, where(), supplied, options);
            for (const { entry, node } of entries) {
                entry.detached = message.isDetached;
                undiagnosed.push([entry, locations.get(node ?? item)?.start]);
                list.push(entry);
            }
        } catch (error) {
            if (error instanceof LimitError) throw error;
            const text = msg(
                `Not a valid COSE message: ${errorMessage(error)}`,
                `Ungültige COSE-Nachricht. ${errorMessage(error)}`
            );
            list.push({
                path: where(),
                title,
                lines: [failed(text)],
                diagnostic: issue('signature', 'ERR_COSE_MESSAGE', text.en, where(), locations.get(item)?.start),
            });
        }
    });

    if (list.length > MAX_SIGNATURES) tooManySignatures();
    const covered = evidence.aadCovered || list.some((entry) => entry.coversAad);
    for (const [entry, start] of undiagnosed) {
        if (entry.coversAad) entry.lines.push(AAD_COVERED);
        else if (entry.coversAad === false)
            entry.lines.push(
                covered ? pending(AAD_IGNORED) : { kind: 'warn', code: AAD_NOT_COVERED, text: AAD_IGNORED }
            );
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
