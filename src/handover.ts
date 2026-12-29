/** What the validator passes to the second opinion page. */
export interface Handover {
    document: Uint8Array;
    payload: Uint8Array | null;
    keyText: string;
    externalAad: string;
    validationTime: string;
    decrypt?: boolean;
}

/** Both pages have the same origin, and nobody else gets or sends these messages. */
export const HANDOVER = 'mcbor.second-opinion';
