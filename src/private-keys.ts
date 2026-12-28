import { KEY_TYPE_AKP, KEY_TYPE_RSA, KEY_TYPE_SYMMETRIC, KeyLabel } from '@vanaheimr/cose';
import type { CborValue } from '@vanaheimr/metrological-cbor';

// The secret part of a COSE_Key by key type. OKP and EC2 have no constant in the library.
const SECRET_LABELS: Record<number, number> = {
    1: KeyLabel.d,
    2: KeyLabel.d,
    [KEY_TYPE_RSA]: KeyLabel.rsaD,
    [KEY_TYPE_SYMMETRIC]: KeyLabel.k,
    [KEY_TYPE_AKP]: KeyLabel.priv,
};

/**
 * Whether an item is a COSE_Key with its private or secret part. This looks at the
 * labels only, because a key the library cannot read is no less secret.
 */
export function isPrivateKey(item: CborValue) {
    if (item.type !== 'map') return false;
    const parameter = (id: number) => item.entries.find(([key]) => key.type === 'int' && key.value === BigInt(id))?.[1];
    const type = parameter(KeyLabel.keyType);
    const secret = type?.type === 'int' ? SECRET_LABELS[Number(type.value)] : undefined;
    return secret !== undefined && parameter(secret)?.type === 'bytes';
}
