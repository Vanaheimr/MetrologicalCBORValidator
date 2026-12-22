import { LocalizedError, msg, type Message } from './i18n.ts';
import { bytesToHex } from '@vanaheimr/metrological-cbor';
import {
    CoseSign1,
    CoseSign,
    CoseKey,
    X509Certificate,
    HeaderLabel,
    label,
    sameLabel,
    verifyCriticalHeaderParameters,
} from '@vanaheimr/cose';
import { limit, LimitError } from './limits.ts';
import { parseBinaryInput, base64ToBytes, printableBytes, boundedKeyText } from './conversion.ts';
import type { CborValue } from '@vanaheimr/metrological-cbor';
import type {
    Verification,
    VerifyOptions,
    CertificateChainVerifyOptions,
    CoseCertificateChain,
    CoseSignature,
} from '@vanaheimr/cose';
import type { Check, Signature, Embedded, Locations } from './model.ts';
import { errorMessage, issue } from './errors.ts';
import { walkContent, formatPath } from './content.ts';
import { CERTIFICATE_UNPROTECTED } from './report.ts';

interface SuppliedKeys {
    keys: ReturnType<typeof readOneKey>[];
    error: Message | null;
}

function verificationOptions(message: CoseSign1 | CoseSign, payload: Uint8Array | null): VerifyOptions {
    return message.isDetached ? { detachedPayload: payload } : {};
}

const MAX_SIGNATURES = 256;

/**
 * Reads one key: a COSE_Key, or an X.509 certificate as DER. A certificate is
 * also a trust anchor for messages that carry a chain.
 */
function readOneKey(bytes: Uint8Array) {
    // DER begins with a SEQUENCE; a COSE_Key is a map and never does.
    if (bytes[0] === 0x30) {
        const certificate = X509Certificate.parse(bytes);
        return {
            key: certificate.publicKey,
            anchor: certificate,
            kid: null,
            description: msg(`certificate ${certificate.subject}`, `Zertifikat ${certificate.subject}`),
        };
    }

    const key = CoseKey.parse(bytes);
    const kid = key.keyIdentifier ? (printableBytes(key.keyIdentifier) ?? bytesToHex(key.keyIdentifier)) : null;
    return {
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
function readVerificationKey(keyText: string | null) {
    const text = boundedKeyText(keyText);
    if (text === null)
        limit(
            msg('Verification keys exceed 64 KiB.', 'Die Prüfschlüssel sind größer als 64 KiB.'),
            'ERR_VERIFICATION_KEY_LIMIT'
        );
    const verification: SuppliedKeys = { keys: [], error: null };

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
const NO_KEY = msg(
    "Not checked: no key. Paste the signer's public key — a COSE_Key, or an X.509 certificate — above.",
    'Nicht geprüft. Geben Sie oben den öffentlichen Schlüssel der unterzeichnenden Person als COSE_Key oder X.509-Zertifikat ein.'
);

/**
 * Checks one signature against the keys supplied. A key identifier is only a
 * hint, but it says which of several keys to try: a COSE_Key that names a
 * different one is passed over, and a signature none of whose candidates is
 * left stays unchecked rather than failed — the person may simply not have
 * the countersigner's key. Returns null when no key was supplied at all.
 */
function checkWithSuppliedKeys(supplied: SuppliedKeys, kid: Uint8Array | null, verify: (key: CoseKey) => Verification) {
    if (supplied.keys.length === 0) return null;

    const candidates = supplied.keys.filter((entry) => !kid || !entry.kid || sameBytes(entry.kid, kid));
    if (candidates.length === 0 && kid)
        return pending(
            msg(
                `Not checked: none of the keys you supplied has its key identifier, ${kidText(kid)}.`,
                `Nicht geprüft. Keiner der angegebenen Schlüssel hat die Kennung ${kidText(kid)}.`
            )
        );

    const reasons = [];
    for (const candidate of candidates) {
        const result = verify(candidate.key);
        if (result.verified)
            return passed(
                msg(
                    `Verified with the ${candidate.description.en} you supplied.`,
                    `Signatur bestätigt mit ${candidate.description.de}.`
                )
            );
        reasons.push(result.reason);
    }

    return candidates.length === 1
        ? failed(
              msg(
                  `Does not verify with the ${candidates[0].description.en} you supplied: ${reasons[0]}`,
                  `Signaturprüfung mit ${candidates[0].description.de} fehlgeschlagen. ${reasons[0]}`
              )
          )
        : failed(
              msg(
                  `Verifies with none of the ${candidates.length} keys you supplied: ${[...new Set(reasons)].join(' ')}`,
                  `Keiner der ${candidates.length} angegebenen Schlüssel bestätigt die Signatur. ${[...new Set(reasons)].join(' ')}`
              )
          );
}

/** One signer: a COSE_Sign1 message, or one signature of a COSE_Sign message. */
interface Signer {
    source: CoseSign1 | CoseSignature;
    detached: boolean;
    // Whether a key that does not match may belong to another signer.
    shared: boolean;
    trusted: Message;
    untrusted: Message;
    // `understood` are the header parameters processed here on behalf of a
    // `crit` of this signer.
    verify(key: CoseKey, understood?: readonly CborValue[]): Verification;
    verifyChain(anchors: X509Certificate[], options: CertificateChainVerifyOptions): Verification;
}

function checkSign1(message: CoseSign1, path: string, supplied: SuppliedKeys, options: VerifyOptions) {
    const entry: Signature = {
        path,
        title: signatureTitle(msg('COSE_Sign1', 'COSE_Sign1'), message.algorithm?.name, message.keyIdentifier),
        lines: [],
    };
    return checkSigner(entry, supplied, options, {
        source: message,
        detached: message.isDetached,
        shared: false,
        trusted: msg(
            'Message trusted via the supplied certificate.',
            'Die Nachricht ist über das angegebene Zertifikat vertrauenswürdig.'
        ),
        untrusted: msg('Message not trusted.', 'Die Nachricht ist nicht vertrauenswürdig.'),
        verify: (key, understood = []) => message.verify(key, { ...options, alsoUnderstood: understood }),
        verifyChain: (anchors, chainOptions) => message.verifyWithCertificateChain(anchors, chainOptions),
    });
}

const CERTIFICATE_LABELS = [label(HeaderLabel.x5Chain), label(HeaderLabel.x5T)];

/**
 * Verifies a signature whose chain has been read, whether or not that chain is
 * trusted. Reading it is what a `crit` that names x5chain demands. One that
 * names x5t demands more: the thumbprint has to match the certificate.
 */
function verifyBesideChain(signer: Signer, chain: CoseCertificateChain, key: CoseKey): Verification {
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
 * Checks one signer against the certificate chain it carries, or else against
 * the keys supplied.
 */
function checkSigner(entry: Signature, supplied: SuppliedKeys, options: VerifyOptions, signer: Signer) {
    if (signer.detached && options.detachedPayload == null) {
        entry.lines.push(
            pending(
                msg(
                    'The payload is detached — import the original payload to verify this signature.',
                    'Importieren Sie die externen Originalnutzdaten, um diese Signatur zu prüfen.'
                )
            )
        );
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

    const verify = (key: CoseKey) => (chain ? verifyBesideChain(signer, chain, key) : signer.verify(key));
    const anchors = supplied.keys.map((key) => key.anchor).filter((anchor) => anchor !== null);
    if (!chain || !anchors.length) {
        const line = checkWithSuppliedKeys(supplied, signer.source.keyIdentifier, verify);
        // The certificate already says whose signature this is. With several
        // signers, a key that does not match it is most likely another one's.
        if (line?.kind === 'error' && chain && signer.shared)
            entry.lines.push(
                pending(
                    msg(
                        'None of the keys you supplied belongs to this signature. They may be for another signer.',
                        'Keiner der angegebenen Schlüssel gehört zu dieser Signatur. Er kann zu einer anderen Signatur der Nachricht gehören.'
                    )
                )
            );
        else if (line) entry.lines.push(line);
    }

    if (!chain) {
        if (!entry.lines.length) entry.lines.push(pending(NO_KEY));
        return entry;
    }

    // Chain validation alone says nothing about the message. Keep the
    // library's full binding checks (including x5t and critical headers)
    // as the only way a certificate-backed message can become trusted.
    const at = new Date();
    const validation = anchors.length ? chain.validate(anchors, { at }) : null;
    const binding = validation?.verified ? signer.verifyChain(anchors, { at, ...options }) : null;
    const signature = binding?.verified ? binding : verify(chain.publicKey());
    const certificate = chain.endEntity;
    entry.lines.push(
        signature.verified
            ? passed(
                  msg(
                      `Signature valid for the embedded certificate (x5chain) · ${certificate.subject} · ${formatDate(certificate.notBefore)} to ${formatDate(certificate.notAfter)}`,
                      `Signatur für das eingebettete Zertifikat gültig (x5chain) · ${certificate.subject} · ${formatDate(certificate.notBefore)} bis ${formatDate(certificate.notAfter)}`
                  )
              )
            : failed(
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
            binding?.verified &&
            !signer.verifyChain(anchors, { at, ...options, requireProtectedCertificate: true }).verified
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

function checkCountersignatures(
    message: CoseSign1,
    headers: CborValue | undefined,
    path: string,
    supplied: SuppliedKeys,
    remaining: number,
    options: VerifyOptions
) {
    return COUNTERSIGNATURE_KINDS.flatMap((kind) => {
        const bucket =
            headers?.type === 'map'
                ? headers.entries.find(([key]) => key.type === 'int' && key.value === BigInt(kind.label))?.[1]
                : undefined;
        let countersignatures;
        try {
            countersignatures = kind.read(message);
        } catch (error) {
            return [
                {
                    node: bucket,
                    entry: {
                        path: `${path}[1][${kind.label}]`,
                        title: kind.title,
                        lines: [
                            failed(
                                msg(
                                    `Not a countersignature: ${errorMessage(error)}`,
                                    `Ungültige Gegensignatur. ${errorMessage(error)}`
                                )
                            ),
                        ],
                    },
                },
            ];
        }

        remaining -= countersignatures.length;
        if (remaining < 0) limit(msg('More than 256 signatures.', 'Mehr als 256 Signaturen.'));
        return countersignatures.map((countersignature, index) => {
            const entry: Signature = {
                path:
                    countersignatures.length === 1
                        ? `${path}[1][${kind.label}]`
                        : `${path}[1][${kind.label}][${index}]`,
                title: signatureTitle(kind.title, countersignature.algorithm?.name, countersignature.keyIdentifier),
                lines: [],
            };
            if (message.isDetached && options.detachedPayload == null)
                entry.lines.push(
                    pending(
                        msg(
                            'The payload is detached — import the original payload to verify this countersignature.',
                            'Importieren Sie die externen Originalnutzdaten, um diese Gegensignatur zu prüfen.'
                        )
                    )
                );
            else
                entry.lines.push(
                    checkWithSuppliedKeys(supplied, countersignature.keyIdentifier, (key) =>
                        kind.verify(message, countersignature, key, options)
                    ) ??
                        pending(
                            msg(
                                "Not checked: no key. Paste the countersigner's public key — a COSE_Key, or an X.509 certificate — above.",
                                'Nicht geprüft. Geben Sie oben den öffentlichen Schlüssel für die Gegensignatur als COSE_Key oder X.509-Zertifikat ein.'
                            )
                        )
                );
            if (kind.note) entry.lines.push(pending(kind.note));
            const node = bucket?.type === 'array' && bucket.items[0]?.type === 'array' ? bucket.items[index] : bucket;
            return { entry, node };
        });
    });
}

function checkSign(message: CoseSign, path: string, supplied: SuppliedKeys, remaining: number, options: VerifyOptions) {
    if (message.signatures.length > remaining) limit(msg('More than 256 signatures.', 'Mehr als 256 Signaturen.'));
    return message.signatures.map((signature, index) => {
        const entry: Signature = {
            path: `${path}.signatures[${index}]`,
            title: signatureTitle(msg('COSE_Sign', 'COSE_Sign'), signature.algorithm?.name, signature.keyIdentifier),
            lines: [],
        };
        // A success vouches for this one signature, not for the whole message.
        return checkSigner(entry, supplied, options, {
            source: signature,
            detached: message.isDetached,
            shared: message.signatures.length > 1,
            trusted: msg(
                'Signature trusted via the supplied certificate.',
                'Die Signatur ist über das angegebene Zertifikat vertrauenswürdig.'
            ),
            untrusted: msg('Signature not trusted.', 'Die Signatur ist nicht vertrauenswürdig.'),
            verify: (key, understood = []) => {
                // The library applies `alsoUnderstood` to the message body too, but
                // nobody processes a certificate that stands there.
                const body = verifyCriticalHeaderParameters(message.protectedHeader, message.unprotectedHeader);
                return body.verified
                    ? message.verify(signature, key, { ...options, alsoUnderstood: understood })
                    : body;
            },
            verifyChain: (anchors, chainOptions) =>
                message.verifyWithCertificateChain(signature, anchors, chainOptions),
        });
    });
}

export function collectSignatures(
    value: CborValue,
    keyText: string | null,
    payload: Uint8Array | null,
    content: Embedded,
    locations: Locations
) {
    const list: Signature[] = [];
    let supplied: SuppliedKeys | undefined;

    walkContent(value, content, (item, path, prefix) => {
        if (item.type !== 'tag' || (Number(item.tag) !== 18 && Number(item.tag) !== 98)) return;
        const remaining = MAX_SIGNATURES - list.length;
        if (remaining <= 0) limit(msg('More than 256 signatures.', 'Mehr als 256 Signaturen.'));
        // The key editor is hidden for unsigned documents. Parse its contents only on first use.
        supplied ??= readVerificationKey(keyText);
        const where = formatPath(prefix, path, locations.get(item)?.start);
        try {
            const sign1 = item.tag === 18n;
            const message = sign1 ? CoseSign1.parse(item) : CoseSign.parse(item);
            const options = verificationOptions(message, payload);
            const fields = item.value.type === 'array' ? item.value.items : [];
            const signers = fields[3];
            const entries =
                message instanceof CoseSign1
                    ? [
                          { entry: checkSign1(message, where, supplied, options), node: item },
                          ...checkCountersignatures(message, fields[1], where, supplied, remaining - 1, options),
                      ]
                    : checkSign(message, where, supplied, remaining, options).map((entry, index) => ({
                          entry,
                          node: signers?.type === 'array' ? signers.items[index] : item,
                      }));
            for (const { entry, node } of entries) {
                const problem =
                    entry.lines.find((line) => line.kind === 'error') ??
                    entry.lines.find((line) => line.kind === 'warn');
                if (problem) {
                    const warning = problem.kind === 'warn';
                    const code = warning
                        ? (problem.code ?? 'WARN_COSE_TRUST_UNCHECKED')
                        : entry.trustFailure
                          ? 'ERR_COSE_TRUST'
                          : 'ERR_COSE_SIGNATURE';
                    entry.diagnostic = issue(
                        'signature',
                        code,
                        problem.text.en,
                        entry.path,
                        locations.get(node ?? item)?.start
                    );
                    if (warning) entry.diagnostic.severity = 'warning';
                }
                list.push({ ...entry, detached: message.isDetached });
            }
        } catch (error) {
            if (error instanceof LimitError) throw error;
            const text = msg(
                `Not a valid COSE message: ${errorMessage(error)}`,
                `Ungültige COSE-Nachricht. ${errorMessage(error)}`
            );
            list.push({
                path: where,
                title: Number(item.tag) === 18 ? msg('COSE_Sign1', 'COSE_Sign1') : msg('COSE_Sign', 'COSE_Sign'),
                lines: [failed(text)],
                diagnostic: issue('signature', 'ERR_COSE_MESSAGE', text.en, where, locations.get(item)?.start),
            });
        }
    });

    if (list.length > MAX_SIGNATURES) limit(msg('More than 256 signatures.', 'Mehr als 256 Signaturen.'));
    return {
        signatures: list,
        verification: {
            descriptions: supplied?.keys.map((key) => key.description) ?? [],
            error: supplied?.error ?? null,
        },
    };
}
