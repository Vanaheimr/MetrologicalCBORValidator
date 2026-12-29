import { bytesToHex } from '@vanaheimr/metrological-cbor';
import type { GeneralName, X509Certificate } from '@vanaheimr/cose';
import { utcTime } from './i18n.ts';
import type { CertificateInfo } from './model.ts';

const KEY_USAGE_NAMES = [
    'digitalSignature',
    'nonRepudiation',
    'keyEncipherment',
    'dataEncipherment',
    'keyAgreement',
    'keyCertSign',
    'cRLSign',
    'encipherOnly',
    'decipherOnly',
] as const;

const EKU_NAMES: Record<string, string> = {
    '1.3.6.1.5.5.7.3.1': 'serverAuth',
    '1.3.6.1.5.5.7.3.2': 'clientAuth',
    '1.3.6.1.5.5.7.3.3': 'codeSigning',
    '1.3.6.1.5.5.7.3.4': 'emailProtection',
    '1.3.6.1.5.5.7.3.8': 'timeStamping',
    '1.3.6.1.5.5.7.3.9': 'OCSPSigning',
};

const EXTENSION_NAMES: Record<string, string> = {
    '2.5.29.14': 'subjectKeyIdentifier',
    '2.5.29.15': 'keyUsage',
    '2.5.29.17': 'subjectAltName',
    '2.5.29.19': 'basicConstraints',
    '2.5.29.30': 'nameConstraints',
    '2.5.29.31': 'cRLDistributionPoints',
    '2.5.29.32': 'certificatePolicies',
    '2.5.29.35': 'authorityKeyIdentifier',
    '2.5.29.37': 'extKeyUsage',
};

const BASE64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** Pure Uint8Array → Base64 encoder (works in both Web Worker and Node without DOM/Buffer). */
function bytesToBase64(bytes: Uint8Array): string {
    let out = '';
    for (let i = 0; i < bytes.length; i += 3) {
        const a = bytes[i];
        const b = i + 1 < bytes.length ? bytes[i + 1] : 0;
        const c = i + 2 < bytes.length ? bytes[i + 2] : 0;
        const triple = (a << 16) | (b << 8) | c;
        out +=
            BASE64[(triple >> 18) & 63] +
            BASE64[(triple >> 12) & 63] +
            (i + 1 < bytes.length ? BASE64[(triple >> 6) & 63] : '=') +
            (i + 2 < bytes.length ? BASE64[triple & 63] : '=');
    }
    return out;
}

/** Formats DER bytes as a 64-column PEM certificate block. */
export function certificateToPem(der: Uint8Array): string {
    const body =
        bytesToBase64(der)
            .match(/.{1,64}/g)
            ?.join('\n') ?? '';
    return `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----\n`;
}

function formatSerial(serial: bigint): string {
    const sign = serial < 0n ? '-' : '';
    const hex = (serial < 0n ? -serial : serial).toString(16).toUpperCase();
    const padded = hex.length % 2 === 1 ? `0${hex}` : hex;
    return sign + (padded.match(/../g)?.join(':') ?? padded);
}

function formatIp(bytes: Uint8Array): string {
    if (bytes.length === 4) return [...bytes].join('.');
    if (bytes.length === 16) {
        const groups: string[] = [];
        for (let i = 0; i < 16; i += 2) groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
        return groups.join(':');
    }
    return bytesToHex(bytes);
}

function formatGeneralName(name: GeneralName): string {
    switch (name.kind) {
        case 'dns':
            return `DNS:${name.value}`;
        case 'email':
            return `email:${name.value}`;
        case 'uri':
            return `URI:${name.value}`;
        case 'ip':
            return `IP:${formatIp(name.value)}`;
        case 'directory':
            return `DirName:${name.value.toString()}`;
    }
}

function describePublicKey(certificate: X509Certificate): string {
    const { publicKey } = certificate;
    if (publicKey.curve) return publicKey.curve.name;
    if (publicKey.n) {
        const bits = publicKey.n.length * 8;
        return certificate.restrictedToRsassaPss ? `RSA ${bits}-bit (RSASSA-PSS)` : `RSA ${bits}-bit`;
    }
    return publicKey.algorithm?.name ?? `COSE key type ${publicKey.keyType}`;
}

function formatFingerprint(certificate: X509Certificate): string {
    const hex = bytesToHex(certificate.thumbprint('sha256'));
    return hex.match(/../g)?.join(':') ?? hex;
}

/** Extracts display-safe X.509 certificate details for the UI inspector. */
export function describeCertificate(certificate: X509Certificate, at: Date): CertificateInfo {
    const keyUsage = (certificate.keyUsage ?? []).flatMap((set, index) =>
        set ? [KEY_USAGE_NAMES[index] ?? `bit ${index}`] : []
    );
    const extendedKeyUsage = (certificate.extendedKeyUsage ?? []).map((oid) =>
        EKU_NAMES[oid] ? `${EKU_NAMES[oid]} (${oid})` : oid
    );
    const criticalExtensions = certificate.criticalExtensions.map((oid) =>
        EXTENSION_NAMES[oid] ? `${EXTENSION_NAMES[oid]} (${oid})` : oid
    );
    return {
        version: certificate.version,
        serialHex: formatSerial(certificate.serialNumber),
        subject: certificate.subject.toString(),
        issuer: certificate.issuer.toString(),
        notBefore: utcTime(certificate.notBefore),
        notAfter: utcTime(certificate.notAfter),
        validAtCheck: certificate.isValidAt(at).verified,
        signatureAlgorithm: certificate.signatureAlgorithm.name,
        publicKey: describePublicKey(certificate),
        fingerprintSha256: formatFingerprint(certificate),
        isCa: certificate.isCertificateAuthority,
        pathLength: certificate.basicConstraints?.pathLength ?? null,
        selfIssued: certificate.subject.equivalentTo(certificate.issuer),
        keyUsage,
        extendedKeyUsage,
        subjectAltNames: certificate.subjectAltNames.map(formatGeneralName),
        policies: [...(certificate.certificatePolicies ?? [])],
        criticalExtensions,
        pem: certificateToPem(certificate.encoded),
    };
}
