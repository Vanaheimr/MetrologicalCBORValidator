import type { Message } from './i18n.ts';
import type { CborValue } from '@vanaheimr/metrological-cbor';
import type { ByteRange } from './offsets.ts';
import type { compareEncoding } from './conversion.ts';

export type Mode = 'decode' | 'encode';

export type Embedded = Map<CborValue, CborValue>;

export type Locations = Map<CborValue, ByteRange>;

export type Comparison = ReturnType<typeof compareEncoding>;

export interface ValidationRequest {
    mode: Mode;
    text: string;
    // null means the key field exceeded its budget and was withheld from the worker.
    keyText: string | null;
    binary: Uint8Array | null;
    payload: Uint8Array | null;
    // Data the signers included without sending it along (external_aad).
    externalAad?: Uint8Array | null;
    // The other document of a charging session, as hexadecimal or Base64.
    second?: string | null;
    // Milliseconds since 1970 at which certificate chains have to be valid. Now, if absent.
    validationTime?: number | null;
    // Whether to attempt decryption of COSE_Encrypt0 / COSE_Encrypt with supplied keys.
    decrypt?: boolean;
    detect: boolean;
    maxDepth: number;
    maxKiB: number;
}

export type Status = 'ok' | 'error' | 'warn' | 'idle';

export interface Diagnostic {
    severity: 'error' | 'warning';
    source: 'cbor' | 'encoding' | 'reading' | 'signature' | 'key' | 'json' | 'input' | 'limit' | 'validator';
    code: string;
    clause: string | null;
    message: string;
    path: string | null;
    // Always relative to the original CBOR bytes, never to an inner decoder's buffer.
    byteOffset: number | null;
    location: 'byte' | 'end' | 'item' | null;
}

export interface Check {
    kind: Status;
    text: Message;
    // A diagnostic code for a warning that is not the default one of its kind.
    code?: string;
}

/** Structured X.509 certificate details for the UI certificate inspector (never exported in reports). */
export interface CertificateInfo {
    version: number;
    serialHex: string;
    subject: string;
    issuer: string;
    notBefore: string;
    notAfter: string;
    validAtCheck: boolean;
    signatureAlgorithm: string;
    publicKey: string;
    fingerprintSha256: string;
    isCa: boolean;
    pathLength: number | null;
    selfIssued: boolean;
    keyUsage: string[];
    extendedKeyUsage: string[];
    subjectAltNames: string[];
    policies: string[];
    criticalExtensions: string[];
    pem: string;
}

export interface Signature {
    path: string;
    title: Message;
    lines: Check[];
    // Distinguishes signatures from MACs and encrypted envelopes (only signatures count for charging sessions).
    role?: 'signature' | 'mac' | 'encrypt';
    trust?: 'trusted' | 'failed' | 'unchecked';
    trustFailure?: boolean;
    detached?: boolean;
    // Embedded X.509 chain (end-entity first) for the UI certificate inspector.
    certificates?: CertificateInfo[];
    // Identifies the public key the signature is valid for.
    confirmedBy?: string;
    // Whether the confirmed signature covers the supplied external data. Absent without such data.
    coversAad?: boolean;
    diagnostic?: Diagnostic;
}

/** The instant at which certificate chains were validated. */
export interface CertificateTime {
    at: Date;
    // Whether the person chose it. Otherwise it is the time of the run.
    chosen: boolean;
}

/** Something the verdict has to mention: a COSE structure without a check, or a private key. */
export interface Notice {
    name: Message;
    path: string;
    text: Message;
    // For the verdict, unless the structure was just not checked.
    summary?: Message;
    diagnostic: Diagnostic;
}

/** A byte the manipulation demo offers to change. */
export interface TamperTarget {
    kind: string;
    name: Message;
    offset: number;
}

export type Reading = {
    path: string;
    text: string;
} & ({ ok: true; note: string | null } | { ok: false; diagnostic: Diagnostic; note?: never });

/** A start or end reading of a charging session. */
export interface SessionReading {
    path: string;
    // Whether it stands in the second document.
    second: boolean;
    energy: string | null;
    time: string | null;
}

export interface Session {
    kind: Status;
    summary: Message;
    amount: string | null;
    begin: SessionReading | null;
    end: SessionReading | null;
    station: string | null;
    checks: Check[];
    // Whether the document alone lacks one of the two readings.
    incomplete: boolean;
}

export interface Verdict {
    kind: Exclude<Status, 'idle'>;
    message: Message;
    details?: string[];
}

export interface VerificationInfo {
    descriptions: Message[];
    error: Message | null;
    // Null if no chain was validated.
    certificateTime: CertificateTime | null;
}

export type JsonDisplay =
    | { plain: string; html: string | null; note: string; error?: never }
    | { plain: ''; error: string; note?: never; html?: never };

// Only structured-cloneable display data crosses the worker boundary.
export interface ValidationResult {
    diagnostics: Diagnostic[];
    value: CborValue;
    bytes: Uint8Array;
    strict: boolean;
    embedded: Embedded;
    locations: Locations;
    comparison: Comparison;
    readings: Reading[];
    signatures: Signature[];
    notices: Notice[];
    targets: TamperTarget[];
    session: Session | null;
    verification: VerificationInfo;
    verdict: Verdict;
    diag: string;
    json: JsonDisplay | null;
    hex: string;
}

export interface ValidationError {
    error: string;
    errorDe: string;
    details?: string[];
    diagnostics: Diagnostic[];
    bytes?: Uint8Array;
}

export type ValidationResponse = ValidationResult | ValidationError;
