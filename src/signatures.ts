import { bytesToHex } from '@vanaheimr/metrological-cbor';
import { CoseSign1, CoseSign, CoseKey, X509Certificate } from '@vanaheimr/cose';
import { limit, LimitError } from './limits.ts';
import { parseBinaryInput, base64ToBytes, printableBytes } from './conversion.ts';
import type { CborValue } from '@vanaheimr/metrological-cbor';
import type { Verification, VerifyOptions, CoseSignature } from '@vanaheimr/cose';
import type { Check, Signature, Embedded, Locations } from './model.ts';
import { errorMessage, issue } from './errors.ts';
import { walkContent, formatPath } from './content.ts';

interface SuppliedKeys {
    keys: ReturnType<typeof readOneKey>[];
    error: string | null;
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
            description: `certificate ${certificate.subject}`,
        };
    }

    const key = CoseKey.parse(bytes);
    const kid = key.keyIdentifier ? (printableBytes(key.keyIdentifier) ?? bytesToHex(key.keyIdentifier)) : null;
    return {
        key: key.isPrivate ? key.publicKey() : key,
        anchor: null,
        kid: key.keyIdentifier,
        description:
            `COSE_Key${kid ? ` "${kid}"` : ''}${key.curve ? ` on ${key.curve.name}` : ''}` +
            (key.isPrivate ? ' (private — only its public half is used)' : ''),
    };
}

/**
 * Reads the verification key field: one key or several — a message and its
 * countersignature are signed by different parties. Certificates in PEM may
 * stand anywhere; other keys, as hexadecimal or Base64, are separated by an
 * empty line, or stand one per line.
 */
export function readVerificationKey(text: string) {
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
        verification.error = errorMessage(error);
    }
    return verification;
}

const formatDate = (date: Date) => date.toISOString().slice(0, 10);
const kidText = (kid: Uint8Array) => (printableBytes(kid) ? `"${printableBytes(kid)}"` : bytesToHex(kid));
const describeKid = (kid: Uint8Array | null) => (kid ? ` · kid ${kidText(kid)}` : '');
const sameBytes = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((byte, i) => byte === b[i]);

const passed = (text: string): Check => ({ kind: 'ok', text });
const failed = (text: string): Check => ({ kind: 'error', text });
const pending = (text: string): Check => ({ kind: 'idle', text });

const NO_KEY = "Not checked: no key. Paste the signer's public key — a COSE_Key, or an X.509 certificate — above.";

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
        return pending(`Not checked: none of the keys you supplied has its key identifier, ${kidText(kid)}.`);

    const reasons = [];
    for (const candidate of candidates) {
        const result = verify(candidate.key);
        if (result.verified) return passed(`Verified with the ${candidate.description} you supplied.`);
        reasons.push(result.reason);
    }

    return candidates.length === 1
        ? failed(`Does not verify with the ${candidates[0].description} you supplied: ${reasons[0]}`)
        : failed(
              `Verifies with none of the ${candidates.length} keys you supplied: ${[...new Set(reasons)].join(' ')}`
          );
}

function checkSign1(message: CoseSign1, path: string, supplied: SuppliedKeys, options: VerifyOptions) {
    const entry: Signature = {
        path,
        title: `COSE_Sign1 · ${message.algorithm?.name ?? 'algorithm unknown'}${describeKid(message.keyIdentifier)}`,
        lines: [],
    };

    if (message.isDetached && options.detachedPayload == null) {
        entry.lines.push(pending('The payload is detached — import the original payload to verify this signature.'));
        return entry;
    }

    let chain;
    try {
        chain = message.certificateChain;
    } catch (error) {
        entry.lines.push(failed(`Invalid certificate chain. ${errorMessage(error)}`));
        return entry;
    }

    const anchors = supplied.keys.map((key) => key.anchor).filter((anchor) => anchor !== null);
    if (!chain || !anchors.length) {
        const line = checkWithSuppliedKeys(supplied, message.keyIdentifier, (key) => message.verify(key, options));
        if (line) entry.lines.push(line);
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
    const binding = validation?.verified ? message.verifyWithCertificateChain(anchors, { at, ...options }) : null;
    const signature = binding?.verified ? binding : message.verify(chain.publicKey(), options);
    const signer = chain.endEntity;
    entry.lines.push(
        signature.verified
            ? passed(
                  `Signature valid for the embedded certificate (x5chain) · ${signer.subject} · ${formatDate(signer.notBefore)} to ${formatDate(signer.notAfter)}`
              )
            : failed(`Signature invalid for the embedded certificate. ${signature.reason}`)
    );

    if (!validation) {
        entry.trust = 'unchecked';
        entry.lines.push(pending('Certificate chain not checked. Supply a trusted certificate to validate it.'), {
            kind: 'warn',
            text: 'Trust not established. The embedded certificate alone cannot establish trust.',
        });
    } else {
        entry.lines.push(
            validation.verified
                ? passed('Certificate chain valid against the supplied certificate.')
                : failed(`Certificate chain validation failed. ${validation.reason}`)
        );
        entry.trust = binding?.verified ? 'trusted' : 'failed';
        entry.trustFailure = signature.verified && !binding?.verified;
        entry.lines.push(
            binding?.verified
                ? passed('Message trusted via the supplied certificate.')
                : failed('Message not trusted.' + (signature.verified && binding ? ' ' + binding.reason : ''))
        );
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
    title: string;
    read(message: CoseSign1): readonly CoseSignature[];
    verify(message: CoseSign1, signature: CoseSignature, key: CoseKey, options: VerifyOptions): Verification;
    note: string | null;
}

const COUNTERSIGNATURE_KINDS: CounterKind[] = [
    {
        label: 11,
        title: 'Countersignature',
        read: (message) => message.countersignatures,
        verify: (message, countersignature, key, options) =>
            message.verifyCountersignature(countersignature, key, options),
        note: null,
    },
    {
        label: 7,
        title: 'Countersignature (RFC 8152)',
        read: (message) => message.rfc8152Countersignatures,
        verify: (message, countersignature, key, options) =>
            message.verifyRfc8152Countersignature(countersignature, key, options),
        note:
            'The countersignature of RFC 8152 covers the payload but not the signature — it does not show that ' +
            'its signer saw this signature, which is why RFC 9338 replaced it.',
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
                        lines: [failed(`Not a countersignature: ${errorMessage(error)}`)],
                    },
                },
            ];
        }

        remaining -= countersignatures.length;
        if (remaining < 0) limit('More than 256 signatures.');
        return countersignatures.map((countersignature, index) => {
            const entry: Signature = {
                path:
                    countersignatures.length === 1
                        ? `${path}[1][${kind.label}]`
                        : `${path}[1][${kind.label}][${index}]`,
                title: `${kind.title} · ${countersignature.algorithm?.name ?? 'algorithm unknown'}${describeKid(countersignature.keyIdentifier)}`,
                lines: [],
            };
            if (message.isDetached && options.detachedPayload == null)
                entry.lines.push(
                    pending('The payload is detached — import the original payload to verify this countersignature.')
                );
            else
                entry.lines.push(
                    checkWithSuppliedKeys(supplied, countersignature.keyIdentifier, (key) =>
                        kind.verify(message, countersignature, key, options)
                    ) ??
                        pending(
                            "Not checked: no key. Paste the countersigner's public key — a COSE_Key, or an X.509 certificate — above."
                        )
                );
            if (kind.note) entry.lines.push(pending(kind.note));
            const node = bucket?.type === 'array' && bucket.items[0]?.type === 'array' ? bucket.items[index] : bucket;
            return { entry, node };
        });
    });
}

function checkSign(message: CoseSign, path: string, supplied: SuppliedKeys, remaining: number, options: VerifyOptions) {
    if (message.signatures.length > remaining) limit('More than 256 signatures.');
    return message.signatures.map((signature, index) => {
        const entry: Signature = {
            path: `${path}.signatures[${index}]`,
            title: `COSE_Sign · ${signature.algorithm?.name ?? 'algorithm unknown'}${describeKid(signature.keyIdentifier)}`,
            lines: [],
        };
        if (message.isDetached && options.detachedPayload == null)
            entry.lines.push(
                pending('The payload is detached — import the original payload to verify this signature.')
            );
        else
            entry.lines.push(
                checkWithSuppliedKeys(supplied, signature.keyIdentifier, (key) =>
                    message.verify(signature, key, options)
                ) ?? pending(NO_KEY)
            );
        return entry;
    });
}

export function collectSignatures(
    value: CborValue,
    supplied: SuppliedKeys,
    payload: Uint8Array | null,
    content: Embedded,
    locations: Locations
) {
    const list: Signature[] = [];

    walkContent(value, content, (item, path, prefix) => {
        if (item.type !== 'tag' || (Number(item.tag) !== 18 && Number(item.tag) !== 98)) return;
        const remaining = MAX_SIGNATURES - list.length;
        if (remaining <= 0) limit('More than 256 signatures.');
        const where = formatPath(prefix, path);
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
                        ? 'WARN_COSE_TRUST_UNCHECKED'
                        : entry.trustFailure
                          ? 'ERR_COSE_TRUST'
                          : 'ERR_COSE_SIGNATURE';
                    entry.diagnostic = issue(
                        'signature',
                        code,
                        problem.text,
                        entry.path,
                        locations.get(node ?? item)?.start
                    );
                    if (warning) entry.diagnostic.severity = 'warning';
                }
                list.push({ ...entry, detached: message.isDetached });
            }
        } catch (error) {
            if (error instanceof LimitError) throw error;
            const text = `Not a valid COSE message: ${errorMessage(error)}`;
            list.push({
                path: where,
                title: Number(item.tag) === 18 ? 'COSE_Sign1' : 'COSE_Sign',
                lines: [failed(text)],
                diagnostic: issue('signature', 'ERR_COSE_MESSAGE', text, where, locations.get(item)?.start),
            });
        }
    });

    if (list.length > MAX_SIGNATURES) limit('More than 256 signatures.');
    return list;
}
