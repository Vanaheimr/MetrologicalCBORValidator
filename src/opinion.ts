import {
    bytesToHex,
    decode,
    formatMetrologicalValue,
    metrologicalValueFromCbor,
    METROLOGICAL_VALUE_TAG,
} from '@vanaheimr/metrological-cbor';
import {
    CoseEncrypt,
    CoseEncrypt0,
    CoseMac,
    CoseMac0,
    CoseSign,
    CoseSign1,
    KEY_TYPE_SYMMETRIC,
    digest,
} from '@vanaheimr/cose';
import type { CborValue } from '@vanaheimr/metrological-cbor';
import type {
    CertificateChainVerifyOptions,
    CoseCertificateChain,
    CoseKey,
    CoseSignature,
    DecryptOptions,
    Mac0VerifyOptions,
    MacVerifyOptions,
    Verification,
    VerifyOptions,
    X509Certificate,
} from '@vanaheimr/cose';
import { COSE_TAGS, formatPath, walkContent } from './content.ts';
import {
    readAbbreviatedCountersignature,
    readFullCountersignatures,
    signatureTarget,
    verifyAbbreviatedCountersignature,
    verifyCountersignatureWithChain,
    verifyFullCountersignature,
    type CountersignTarget,
} from './cose-countersign.ts';
import { errorMessage } from './errors.ts';
import { msg, readingCount, signatureCount, type Message } from './i18n.ts';
import { decoderLimits, inspectDocument } from './limits.ts';
import type { Status, ValidationRequest, ValidationResponse } from './model.ts';
import {
    PARSE_LIMITS,
    readVerificationKey,
    verifyBesideChain,
    withAndWithoutAad,
    withAndWithoutAadDecrypt,
    type AadVerification,
} from './signatures.ts';
import { handleRequest } from './worker.ts';

export type OpinionRequest = Pick<
    ValidationRequest,
    'text' | 'binary' | 'keyText' | 'payload' | 'externalAad' | 'validationTime' | 'decrypt' | 'maxDepth' | 'maxKiB'
>;

interface Question {
    document: Uint8Array;
    payload: Uint8Array | null;
    externalAad?: Uint8Array | null;
    decrypt?: boolean;
    keys: ReturnType<typeof readVerificationKey>['keys'];
    at: Date;
    maxDepth: number;
}

/** One signature, MAC or encrypted message. `keys` has an entry for every supplied key. */
export type SignatureAnswer = { kind: string; kid: string | null } & (
    | { state: 'unreadable' | 'no-payload' | 'not-decrypted' }
    | {
          state: 'checked';
          keys: boolean[];
          // The key of the certificate the signature carries, trusted or not.
          certificate: 'none' | 'unreadable' | 'confirmed' | 'refuted';
          trust: 'none' | 'trusted' | 'untrusted';
          // Whether anything confirmed the signature together with the external data. Null if
          // there is none, or nothing confirmed the signature.
          aad?: boolean | null;
          // SHA-256 hex of decrypted plaintext for COSE_Encrypt0 / COSE_Encrypt, or null/undefined.
          plaintext?: string | null;
      }
);

export type Answer =
    | { error: string; limit: boolean }
    | {
          deterministic: boolean;
          keyErrors: (string | null)[];
          // The text of a reading, or null for one that is no metrological value.
          readings: (string | null)[];
          signatures: SignatureAnswer[];
      };

/** One compared result. */
export interface Row {
    title: Message;
    typescript: Message;
    rust: Message;
    agree: boolean;
}

export interface Opinion {
    kind: Status;
    message: Message;
    // The verdict of the validator, which checks more than what is compared here.
    validator: Message;
    // The supplied keys, in the order the rows count them.
    keys: Message[];
    rows: Row[];
}

/** Answers with the TypeScript libraries. `rust/second-opinion` does the same in Rust. */
export function askTypeScript({
    document,
    payload,
    externalAad,
    decrypt = false,
    keys,
    at,
    maxDepth,
}: Question): Answer & { paths: string[] } {
    const limits = decoderLimits(maxDepth);
    const paths: string[] = [];
    let value: CborValue;
    try {
        value = decode(document, { strict: false, limits });
    } catch (error) {
        return { error: errorMessage(error), limit: false, paths };
    }
    let deterministic = true;
    try {
        decode(document, { strict: true, limits });
    } catch {
        deterministic = false;
    }

    const readings: (string | null)[] = [];
    const signatures: SignatureAnswer[] = [];
    const anchors = keys.map((each) => each.anchor).filter((anchor) => anchor !== null);

    function certificateFor(secretKey: CoseKey): X509Certificate | null {
        if (secretKey.keyType === KEY_TYPE_SYMMETRIC) return null;
        const target = bytesToHex(secretKey.thumbprintInput());
        for (const each of keys) {
            if (each.anchor && bytesToHex(each.anchor.publicKey.thumbprintInput()) === target) return each.anchor;
        }
        return null;
    }

    function check(
        kind: string,
        source: CoseSign1 | CoseSignature,
        detached: boolean,
        verify: (key: CoseKey, options: VerifyOptions) => Verification,
        trust?: (anchors: X509Certificate[], options: CertificateChainVerifyOptions) => Verification
    ) {
        const kid = source.keyIdentifier ? bytesToHex(source.keyIdentifier).toLowerCase() : null;
        if (detached && !payload) return signatures.push({ kind, kid, state: 'no-payload' });
        const options: VerifyOptions = { externalAad, ...(detached && { detachedPayload: payload }) };
        let aad: boolean | null = null;
        const confirmed = ({ verified, coversAad }: AadVerification) => {
            if (verified && coversAad !== undefined) aad ||= coversAad;
            return verified;
        };
        let chain: CoseCertificateChain | null | undefined;
        let unreadable = false;
        try {
            chain = source.certificateChain;
        } catch {
            unreadable = true;
        }
        const signer = {
            source,
            verify: (key: CoseKey, understood: readonly CborValue[] = []) =>
                withAndWithoutAad({ ...options, alsoUnderstood: understood }, (each) => verify(key, each)),
        };
        const confirms = (key: CoseKey) =>
            confirmed(chain ? verifyBesideChain(signer, chain, key) : signer.verify(key));
        const answer = {
            kind,
            kid,
            state: 'checked' as const,
            keys: keys.map(({ key }) => (key ? confirms(key) : false)),
            certificate: unreadable
                ? 'unreadable'
                : !chain
                  ? 'none'
                  : confirms(chain.publicKey())
                    ? 'confirmed'
                    : 'refuted',
            trust:
                !trust || !chain || !anchors.length
                    ? 'none'
                    : confirmed(withAndWithoutAad({ at, ...options }, (each) => trust(anchors, each)))
                      ? 'trusted'
                      : 'untrusted',
        } satisfies SignatureAnswer;
        return signatures.push({ ...answer, aad });
    }

    function checkCountersignatures(target: CountersignTarget, depth = 0, sign1?: CoseSign1) {
        if (depth > 64) return;
        const detached = target.isDetached;
        const fullKinds: { label: 11 | 7; kind: string; rfc8152: boolean }[] = [
            { label: 11, kind: 'Countersignature', rfc8152: false },
            { label: 7, kind: 'Countersignature (RFC 8152)', rfc8152: true },
        ];
        for (const { label: id, kind, rfc8152 } of fullKinds) {
            let list: readonly CoseSignature[];
            try {
                list = sign1
                    ? rfc8152
                        ? sign1.rfc8152Countersignatures
                        : sign1.countersignatures
                    : readFullCountersignatures(target.unprotectedHeader, id);
            } catch {
                signatures.push({ kind, kid: null, state: 'unreadable' });
                continue;
            }
            for (const each of list) {
                const verifyRaw = (key: CoseKey, options: VerifyOptions) =>
                    sign1
                        ? rfc8152
                            ? sign1.verifyRfc8152Countersignature(each, key, options)
                            : sign1.verifyCountersignature(each, key, options)
                        : verifyFullCountersignature(target, each, key, options, rfc8152);
                check(kind, each, detached, verifyRaw, (trusted, options) =>
                    verifyCountersignatureWithChain(each, trusted, options, (key, understood) =>
                        verifyRaw(key, { ...options, alsoUnderstood: understood })
                    )
                );
                checkCountersignatures(signatureTarget(each, 'this countersignature'), depth + 1);
            }
        }
        const abbreviatedKinds: { label: 12 | 9; kind: string; rfc8152: boolean }[] = [
            { label: 12, kind: 'Abbreviated countersignature', rfc8152: false },
            { label: 9, kind: 'Abbreviated countersignature (RFC 8152)', rfc8152: true },
        ];
        for (const { label: id, kind, rfc8152 } of abbreviatedKinds) {
            const parsed = readAbbreviatedCountersignature(target.unprotectedHeader, id);
            if (!parsed.present) continue;
            if ('error' in parsed) {
                signatures.push({ kind, kid: null, state: 'unreadable' });
                continue;
            }
            if (detached && !payload) {
                signatures.push({ kind, kid: null, state: 'no-payload' });
                continue;
            }
            const options: VerifyOptions = { externalAad, ...(detached && { detachedPayload: payload }) };
            let aad: boolean | null = null;
            const checked = keys.map(({ key }) => {
                if (!key || !key.algorithm?.signing) return false;
                const result = withAndWithoutAad(options, (each) =>
                    verifyAbbreviatedCountersignature(target, parsed.bytes, key, each, rfc8152)
                );
                if (result.verified && result.coversAad !== undefined) aad ||= result.coversAad;
                return result.verified;
            });
            signatures.push({
                kind,
                kid: null,
                state: 'checked',
                keys: checked,
                certificate: 'none',
                trust: 'none',
                aad,
            });
        }
    }

    function checkSign1(message: CoseSign1) {
        const detached = message.isDetached;
        check(
            'COSE_Sign1',
            message,
            detached,
            (key, options) => message.verify(key, options),
            (trusted, options) => message.verifyWithCertificateChain(trusted, options)
        );
        checkCountersignatures(
            {
                protectedHeaderBytes: message.protectedHeaderBytes,
                unprotectedHeader: message.unprotectedHeader,
                payload: message.payload,
                isDetached: detached,
                otherFields: [message.signature],
                what: 'this COSE_Sign1 message',
            },
            0,
            message
        );
    }

    function checkSign(message: CoseSign) {
        for (const each of message.signatures) {
            check(
                'COSE_Sign',
                each,
                message.isDetached,
                (key, options) => message.verify(each, key, options),
                (trusted, options) => message.verifyWithCertificateChain(each, trusted, options)
            );
            checkCountersignatures(signatureTarget(each, 'this COSE_Signature'));
        }
        checkCountersignatures({
            protectedHeaderBytes: message.protectedHeaderBytes,
            unprotectedHeader: message.unprotectedHeader,
            payload: message.payload,
            isDetached: message.isDetached,
            otherFields: [],
            what: 'this COSE_Sign message',
        });
    }

    function checkMac(message: CoseMac0 | CoseMac) {
        const mac0 = message instanceof CoseMac0;
        const kind = mac0 ? 'COSE_Mac0' : 'COSE_Mac';
        const kid = mac0 && message.keyIdentifier ? bytesToHex(message.keyIdentifier).toLowerCase() : null;
        if (message.isDetached && !payload) {
            signatures.push({ kind, kid, state: 'no-payload' });
        } else {
            const options: VerifyOptions = { externalAad, ...(message.isDetached && { detachedPayload: payload }) };
            let aad: boolean | null = null;
            const checked = keys.map(({ secretKey }) => {
                if (!secretKey || (mac0 && secretKey.keyType !== KEY_TYPE_SYMMETRIC)) return false;
                const result = mac0
                    ? withAndWithoutAad(options as Mac0VerifyOptions, (each) => message.verify(secretKey, each))
                    : withAndWithoutAad(
                          { ...options, recipientCertificate: certificateFor(secretKey) } as MacVerifyOptions,
                          (each) => message.verify(secretKey, each)
                      );
                if (result.verified && result.coversAad !== undefined) aad ||= result.coversAad;
                return result.verified;
            });
            signatures.push({
                kind,
                kid,
                state: 'checked',
                keys: checked,
                certificate: 'none',
                trust: 'none',
                aad,
            });
        }
        checkCountersignatures({
            protectedHeaderBytes: message.protectedHeaderBytes,
            unprotectedHeader: message.unprotectedHeader,
            payload: message.payload,
            isDetached: message.isDetached,
            otherFields: [message.tag],
            what: mac0 ? 'this COSE_Mac0 message' : 'this COSE_Mac message',
        });
    }

    const inspected = inspectDocument(value, maxDepth, COSE_TAGS);

    function checkEncrypt(message: CoseEncrypt0 | CoseEncrypt, item: CborValue, depth: number) {
        const enc0 = message instanceof CoseEncrypt0;
        const kind = enc0 ? 'COSE_Encrypt0' : 'COSE_Encrypt';
        const kid = enc0 && message.keyIdentifier ? bytesToHex(message.keyIdentifier).toLowerCase() : null;
        if (!decrypt) {
            signatures.push({ kind, kid, state: 'not-decrypted' });
        } else if (message.isDetached && !payload) {
            signatures.push({ kind, kid, state: 'no-payload' });
        } else {
            const options: DecryptOptions = {
                externalAad,
                ...(message.isDetached && { detachedCiphertext: payload }),
            };
            let aad: boolean | null = null;
            let decryptedBytes: Uint8Array | null = null;
            const checked = keys.map(({ secretKey }) => {
                if (!secretKey || (enc0 && secretKey.keyType !== KEY_TYPE_SYMMETRIC)) return false;
                const result = enc0
                    ? withAndWithoutAadDecrypt(options, (each) => message.decrypt(secretKey, each))
                    : withAndWithoutAadDecrypt(
                          { ...options, recipientCertificate: certificateFor(secretKey) },
                          (each) => message.decrypt(secretKey, each)
                      );
                if (result.decrypted) {
                    if (result.coversAad !== undefined) aad ||= result.coversAad;
                    decryptedBytes ??= result.plaintext;
                    return true;
                }
                return false;
            });
            const plaintextHash = decryptedBytes ? bytesToHex(digest('sha256', decryptedBytes)).toLowerCase() : null;
            signatures.push({
                kind,
                kid,
                state: 'checked',
                keys: checked,
                certificate: 'none',
                trust: 'none',
                aad,
                plaintext: plaintextHash,
            });
            if (decryptedBytes) {
                const ciphertextNode =
                    item.type === 'tag' && item.value.type === 'array' ? item.value.items[2] : undefined;
                inspected.inspectDecrypted(item, ciphertextNode, decryptedBytes, depth + 2);
            }
        }
        checkCountersignatures({
            protectedHeaderBytes: message.protectedHeaderBytes,
            unprotectedHeader: message.unprotectedHeader,
            payload: message.ciphertext,
            isDetached: message.isDetached,
            otherFields: [],
            what: enc0 ? 'this COSE_Encrypt0 message' : 'this COSE_Encrypt message',
        });
    }

    walkContent(value, inspected.content, (item, path, prefix) => {
        if (item.type !== 'tag') return;
        const tag = Number(item.tag);
        if (item.tag === BigInt(METROLOGICAL_VALUE_TAG)) {
            paths.push(formatPath(prefix, path));
            try {
                readings.push(formatMetrologicalValue(metrologicalValueFromCbor(item, { strict: false })));
            } catch {
                readings.push(null);
            }
        } else if (COSE_TAGS[tag]) {
            try {
                if (tag === 18) checkSign1(CoseSign1.parse(item, PARSE_LIMITS));
                else if (tag === 98) checkSign(CoseSign.parse(item, PARSE_LIMITS));
                else if (tag === 17) checkMac(CoseMac0.parse(item, PARSE_LIMITS));
                else if (tag === 97) checkMac(CoseMac.parse(item, PARSE_LIMITS));
                else if (tag === 16) checkEncrypt(CoseEncrypt0.parse(item, PARSE_LIMITS), item, path.length);
                else if (tag === 96) checkEncrypt(CoseEncrypt.parse(item, PARSE_LIMITS), item, path.length);
            } catch {
                signatures.push({ kind: COSE_TAGS[tag].name, kid: null, state: 'unreadable' });
            }
        }
    });
    return { deterministic, keyErrors: keys.map(() => null), readings, signatures, paths };
}

interface RustExports {
    memory: WebAssembly.Memory;
    alloc(length: number): number;
    check(address: number, length: number): bigint;
}

/** Answers with the Rust libraries. Each question gets an instance and a memory of its own. */
export function askRust(
    module: WebAssembly.Module,
    { document, payload, externalAad, decrypt = false, keys, at, maxDepth }: Question
): Answer {
    try {
        const rust = new WebAssembly.Instance(module, {}).exports as unknown as RustExports;
        const settings = {
            at: at.toISOString().replace(/\.\d+Z$/, 'Z'),
            maxDepth,
            maxItems: decoderLimits(maxDepth).maxItems,
            detached: payload !== null,
            externalAad: Boolean(externalAad),
            decrypt: Boolean(decrypt),
        };
        const parts = [
            new TextEncoder().encode(JSON.stringify(settings)),
            document,
            payload ?? new Uint8Array(),
            externalAad ?? new Uint8Array(),
            ...keys.map((each) => each.bytes),
        ];
        const length = parts.reduce((sum, part) => sum + 4 + part.length, 0);
        // Addresses arrive as signed numbers.
        const address = rust.alloc(length) >>> 0;
        const view = new DataView(rust.memory.buffer);
        let offset = address;
        for (const part of parts) {
            view.setUint32(offset, part.length, true);
            new Uint8Array(rust.memory.buffer, offset + 4, part.length).set(part);
            offset += 4 + part.length;
        }
        const reply = BigInt.asUintN(64, rust.check(address, length));
        const text = new Uint8Array(rust.memory.buffer, Number(reply >> 32n), Number(reply & 0xffffffffn));
        return JSON.parse(new TextDecoder().decode(text)) as Answer;
    } catch (error) {
        return { error: `The Rust program stopped: ${errorMessage(error)}`, limit: false };
    }
}

const YES = msg('yes', 'ja');
const NO = msg('no', 'nein');
const NOTHING = msg('not found', 'nicht gefunden');
const list = (parts: Message[]) => msg(parts.map(({ en }) => en).join(', '), parts.map(({ de }) => de).join(', '));

const KINDS: Record<string, string> = {
    Countersignature: 'Gegensignatur',
    'Countersignature (RFC 8152)': 'Gegensignatur (RFC 8152)',
    'Abbreviated countersignature': 'Verkürzte Gegensignatur',
    'Abbreviated countersignature (RFC 8152)': 'Verkürzte Gegensignatur (RFC 8152)',
};

function describeSignature(signature: SignatureAnswer | undefined): Message {
    if (!signature) return NOTHING;
    if (signature.state !== 'checked')
        return signature.state === 'unreadable'
            ? msg('cannot be read', 'nicht lesbar')
            : signature.state === 'not-decrypted'
              ? msg('not decrypted', 'nicht entschlüsselt')
              : msg('not checked, the payload is detached', 'nicht geprüft, die Nutzdaten liegen extern');
    const { keys, certificate, trust, aad, plaintext } = signature;
    const confirming = keys.flatMap((confirmed, i) => (confirmed ? [i + 1] : []));
    const parts = [];
    const encrypted = signature.kind === 'COSE_Encrypt0' || signature.kind === 'COSE_Encrypt';
    if (confirming.length)
        parts.push(
            encrypted
                ? msg(
                      `decrypted by key ${confirming.join(', ')}`,
                      `entschlüsselt durch Schlüssel ${confirming.join(', ')}`
                  )
                : msg(`confirmed by key ${confirming.join(', ')}`, `bestätigt durch Schlüssel ${confirming.join(', ')}`)
        );
    // With a chain, a supplied certificate is usually the authority and signs nothing itself.
    else if (keys.length && certificate !== 'confirmed')
        parts.push(
            encrypted
                ? msg('not decrypted by any key', 'durch keinen Schlüssel entschlüsselt')
                : msg('not confirmed by any key', 'durch keinen Schlüssel bestätigt')
        );
    else if (certificate === 'none') parts.push(msg('not checked, no key', 'nicht geprüft, kein Schlüssel'));
    if (plaintext) parts.push(msg(`plaintext ${plaintext.slice(0, 12)}…`, `Klartext ${plaintext.slice(0, 12)}…`));
    if (certificate === 'unreadable') parts.push(msg('certificate cannot be read', 'Zertifikat nicht lesbar'));
    if (certificate === 'confirmed') parts.push(msg('matches its own certificate', 'passt zum eigenen Zertifikat'));
    if (certificate === 'refuted')
        parts.push(msg('does not match its own certificate', 'passt nicht zum eigenen Zertifikat'));
    if (trust === 'trusted') parts.push(msg('certificate trusted', 'Zertifikat vertrauenswürdig'));
    if (trust === 'untrusted') parts.push(msg('certificate not trusted', 'Zertifikat nicht vertrauenswürdig'));
    if (aad === true) parts.push(msg('covers the external data', 'erfasst die Zusatzdaten'));
    if (aad === false) parts.push(msg('does not cover the external data', 'erfasst die Zusatzdaten nicht'));
    return list(parts);
}

const describeReading = (reading: string | null | undefined) =>
    reading === undefined
        ? NOTHING
        : reading === null
          ? msg('no valid metrological value', 'kein gültiger Messwert')
          : msg(reading, reading);

/** Puts both answers side by side. A difference is never settled in favour of one. */
export function compare(typescript: Answer & { paths?: string[] }, rust: Answer): Row[] {
    const readable = (answer: Answer) =>
        'error' in answer ? msg(`no: ${answer.error}`, `nein: ${answer.error}`) : YES;
    const rows: Row[] = [
        {
            title: msg('Document can be read', 'Dokument ist lesbar'),
            typescript: readable(typescript),
            rust: readable(rust),
            agree: 'error' in typescript === 'error' in rust,
        },
    ];
    if ('error' in typescript || 'error' in rust) return rows;

    rows.push({
        title: msg('Deterministic encoding', 'Deterministische Kodierung'),
        typescript: typescript.deterministic ? YES : NO,
        rust: rust.deterministic ? YES : NO,
        agree: typescript.deterministic === rust.deterministic,
    });
    rust.keyErrors.forEach((error, i) => {
        if (error !== null)
            rows.push({
                title: msg(`Key ${i + 1} can be read`, `Schlüssel ${i + 1} ist lesbar`),
                typescript: YES,
                rust: msg(`no: ${error}`, `nein: ${error}`),
                agree: false,
            });
    });
    for (let i = 0; i < Math.max(typescript.readings.length, rust.readings.length); i++) {
        const path = typescript.paths?.[i];
        rows.push({
            title: path ? msg(`Reading ${path}`, `Messwert ${path}`) : msg(`Reading ${i + 1}`, `Messwert ${i + 1}`),
            typescript: describeReading(typescript.readings[i]),
            rust: describeReading(rust.readings[i]),
            agree: typescript.readings[i] === rust.readings[i],
        });
    }
    for (let i = 0; i < Math.max(typescript.signatures.length, rust.signatures.length); i++) {
        const [a, b] = [typescript.signatures[i], rust.signatures[i]];
        const { kind, kid } = a ?? b;
        const suffix = kid ? ` · kid ${kid}` : '';
        rows.push({
            title: msg(`${i + 1}. ${kind}${suffix}`, `${i + 1}. ${KINDS[kind] ?? kind}${suffix}`),
            typescript: describeSignature(a),
            rust: describeSignature(b),
            agree: sameSignature(a, b),
        });
    }
    return rows;
}

function sameSignature(a: SignatureAnswer | undefined, b: SignatureAnswer | undefined) {
    if (!a || !b || a.kind !== b.kind || a.kid !== b.kid || a.state !== b.state) return false;
    if (a.state !== 'checked' || b.state !== 'checked') return true;
    return (
        a.certificate === b.certificate &&
        a.trust === b.trust &&
        (a.aad ?? null) === (b.aad ?? null) &&
        (a.plaintext ?? null) === (b.plaintext ?? null) &&
        a.keys.length === b.keys.length &&
        a.keys.every((confirmed, i) => confirmed === b.keys[i])
    );
}

const validatorVerdict = (result: ValidationResponse): { kind: Status; message: Message } =>
    'error' in result
        ? { kind: 'error', message: msg(result.error, result.errorDe) }
        : { kind: result.verdict.kind, message: result.verdict.message };

/**
 * Asks both libraries and states whether they agree. Agreement alone is no good
 * news: both may agree that a signature is wrong. So the colour of the verdict is
 * that of the validator, unless they disagree.
 */
export function opinion(module: WebAssembly.Module, request: OpinionRequest): Opinion {
    // Whole seconds, because a certificate knows nothing finer.
    const at = Math.floor((request.validationTime ?? Date.now()) / 1000) * 1000;
    const result = handleRequest({
        ...request,
        mode: 'decode',
        detect: false,
        validationTime: request.validationTime == null ? null : at,
    });
    const { kind, message: validator } = validatorVerdict(result);
    const unanswered = (message: Message): Opinion => ({ kind: 'error', message, validator, keys: [], rows: [] });

    const failure = 'error' in result ? result.diagnostics[0] : null;
    // Without bytes there is no document, and a limit applies to both.
    if (!result.bytes || (failure && failure.source !== 'cbor'))
        return unanswered(msg('No second opinion was obtained.', 'Es wurde keine zweite Meinung eingeholt.'));

    const question: Question = {
        document: result.bytes,
        payload: request.payload,
        externalAad: request.externalAad,
        decrypt: request.decrypt,
        keys: readVerificationKey(request.keyText).keys,
        at: new Date(at),
        maxDepth: request.maxDepth,
    };
    const keys = question.keys.map((each) => each.description);
    const typescript = askTypeScript(question);
    const rust = askRust(module, question);
    if ('limit' in rust && rust.limit)
        return unanswered(
            msg(
                `The Rust program reached a processing limit: ${rust.error}`,
                `Das Rust-Programm hat eine Verarbeitungsgrenze erreicht: ${rust.error}`
            )
        );

    const rows = compare(typescript, rust);
    const different = rows.filter((row) => !row.agree).length;
    if (different)
        return {
            kind: 'error',
            message: msg(
                `The programs disagree on ${different} of ${rows.length} results. Do not rely on either before the reason is known.`,
                `Die Programme sind sich bei ${different} von ${rows.length} Ergebnissen uneinig. Verlassen Sie sich auf keines von beiden, bevor der Grund geklärt ist.`
            ),
            validator,
            keys,
            rows,
        };
    if ('error' in typescript)
        return {
            kind,
            message: msg('Both programs refuse the document.', 'Beide Programme lehnen das Dokument ab.'),
            validator,
            keys,
            rows,
        };
    const [readings, signatures] = [
        readingCount(typescript.readings.length),
        signatureCount(typescript.signatures.length),
    ];
    return {
        kind,
        message: msg(
            `Both programs agree on all ${rows.length} results (${readings.en}, ${signatures.en}).`,
            `Beide Programme stimmen in allen ${rows.length} Ergebnissen überein (${readings.de}, ${signatures.de}).`
        ),
        validator,
        keys,
        rows,
    };
}
