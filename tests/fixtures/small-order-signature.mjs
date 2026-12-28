// A signature with the nonce zero, so R is the neutral element. COSE.TS accepts it
// and COSE.RS refuses it, both with good reason: RFC 8032 has no rule against it.
// Such a signature gives the private key away, so no signer makes one by accident.
// Case "ed25519-r-is-the-neutral-element" of
// https://github.com/Vanaheimr/MCBORConformanceTests/blob/master/vectors/cose-sign1-messages.json
export const smallOrderSignature = {
    message:
        'D28445A201270300A054546869732069732074686520636F6E74656E742E5840010000000000000000000000000000000000' +
        '0000000000000000000000000000DF98AE85263813A133E31F6C4F1DC75C984986A63EF755B8C0A9F8055EBD2D08',
    // The COSE_Key of the published test key 1 of RFC 8032, Section 7.1.
    key: 'A301012006215820D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A',
};
