//! Answers the questions of the second opinion page with the Rust libraries.
//!
//! `src/opinion.ts` asks the TypeScript libraries the same questions in the same
//! order. Change both together. All decoding, formatting and cryptography is left
//! to the libraries. This file only finds the readings and COSE structures.

use std::cell::Cell;

use metrological_cbor::cbor::{decode_with_options, to_hex_lower, CborValue, DecodeLimits};
use metrological_cbor::registry::UnitRegistry;
use metrological_cbor::text::render_tag;
use metrological_cbor::{BigInt, Error, ErrorCode};
use serde_json::{json, Value};
use vanaheimr_cose::algorithm::{verify_with, AlgorithmFamily};
use vanaheimr_cose::headers::{resolve_algorithm, verify_critical_header_parameters};
use vanaheimr_cose::x5chain::ChainValidationOptions;
use vanaheimr_cose::{
    digest, encode_deterministic, CoseAlgorithm, CoseEncrypt, CoseEncrypt0, CoseHeaders, CoseKey,
    CoseMac, CoseMac0, CoseParseLimits, CoseSign, CoseSign1, CoseSignature, DecryptOptions,
    Decryption, DigestAlgorithm, Mac0VerifyOptions, MacVerifyOptions, UtcTimestamp, Verification,
    VerifyOptions, X509Certificate, KEY_TYPE_SYMMETRIC,
};

const X5CHAIN: i64 = 33;
const X5T: i64 = 34;
const MAX_EMBEDDED_BYTES: usize = 2 * 1024 * 1024;
const MAX_READINGS: usize = 1_000;
const MAX_SIGNATURES: usize = 256;
const MAX_COUNTERSIGNATURE_DEPTH: usize = 64;

/// Verifies a signature together with the chain to a trust anchor.
type VerifyTrust<'a> =
    dyn Fn(&[X509Certificate], &VerifyOptions<'_>, &ChainValidationOptions) -> bool + 'a;

/// Why there is no answer. A limit says nothing about the document.
struct Failure {
    limit: bool,
    message: String,
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self {
            limit: matches!(
                error.code,
                ErrorCode::Depth
                    | ErrorCode::Items
                    | ErrorCode::String
                    | ErrorCode::Array
                    | ErrorCode::Map
                    | ErrorCode::Bignum
                    | ErrorCode::Input
            ),
            message: error.to_string(),
        }
    }
}

fn limit(message: &str) -> Failure {
    Failure {
        limit: true,
        message: message.into(),
    }
}

/// One parsed key entry: public key (for signatures), secret key (for MAC/decryption),
/// and optional X.509 certificate trust anchor.
struct ParsedKey {
    public: Option<CoseKey>,
    secret: Option<CoseKey>,
    anchor: Option<X509Certificate>,
}

/// A key as supplied: a COSE_Key (public, private or symmetric), or a certificate.
fn read_key(bytes: &[u8]) -> Result<ParsedKey, String> {
    if bytes.first() == Some(&0x30) {
        let certificate = X509Certificate::parse(bytes).map_err(|e| e.to_string())?;
        return Ok(ParsedKey {
            public: Some(certificate.public_key.clone()),
            secret: None,
            anchor: Some(certificate),
        });
    }
    let key = CoseKey::parse_bytes(bytes).map_err(|e| e.to_string())?;
    if key.key_type == KEY_TYPE_SYMMETRIC {
        return Ok(ParsedKey {
            public: None,
            secret: Some(key),
            anchor: None,
        });
    }
    if key.is_private() {
        let public = key.public_key().map_err(|e| e.to_string())?;
        return Ok(ParsedKey {
            public: Some(public),
            secret: Some(key),
            anchor: None,
        });
    }
    Ok(ParsedKey {
        public: Some(key),
        secret: None,
        anchor: None,
    })
}

/// Any COSE structure that can carry countersignatures in its unprotected headers (RFC 9338).
struct CountersignTarget<'a> {
    protected_bytes: &'a [u8],
    unprotected: &'a CoseHeaders,
    payload: Option<&'a [u8]>,
    is_detached: bool,
    other_fields: Vec<&'a [u8]>,
}

fn to_be_countersigned(
    target: &CountersignTarget<'_>,
    sign_protected: Option<&[u8]>,
    external_aad: Option<&[u8]>,
    payload: &[u8],
    rfc8152: bool,
) -> Option<Vec<u8>> {
    let abbreviated = sign_protected.is_none();
    let has_other = !rfc8152 && !target.other_fields.is_empty();
    let context = match (abbreviated, has_other) {
        (true, true) => "CounterSignature0V2",
        (true, false) => "CounterSignature0",
        (false, true) => "CounterSignatureV2",
        (false, false) => "CounterSignature",
    };
    let mut items = vec![
        CborValue::Text(context.to_string()),
        CborValue::Bytes(target.protected_bytes.to_vec()),
    ];
    if let Some(sp) = sign_protected {
        items.push(CborValue::Bytes(sp.to_vec()));
    }
    items.push(CborValue::Bytes(external_aad.unwrap_or(&[]).to_vec()));
    items.push(CborValue::Bytes(payload.to_vec()));
    if has_other {
        items.push(CborValue::Array(
            target
                .other_fields
                .iter()
                .map(|field| CborValue::Bytes((*field).to_vec()))
                .collect(),
        ));
    }
    encode_deterministic(&CborValue::Array(items)).ok()
}

fn verify_raw_signature(
    algorithm: CoseAlgorithm,
    key: &CoseKey,
    to_be_signed: &[u8],
    signature: &[u8],
) -> Verification {
    if !algorithm.is_signing() {
        return Verification::not_verified("Not a signature algorithm.");
    }
    let material = match key.check_verification_key(algorithm) {
        Ok(m) => m,
        Err(e) => return Verification::not_verified(e.message()),
    };
    match verify_with(
        algorithm,
        key.curve(),
        to_be_signed,
        signature,
        material.as_borrowed(),
    ) {
        Ok(true) => Verification::verified(),
        Ok(false) => Verification::not_verified("Invalid signature."),
        Err(e) => Verification::not_verified(e.message()),
    }
}

fn verify_full_countersignature(
    target: &CountersignTarget<'_>,
    cs: &CoseSignature,
    key: &CoseKey,
    options: &VerifyOptions<'_>,
    rfc8152: bool,
) -> Verification {
    let crit = verify_critical_header_parameters(
        &cs.protected_header,
        &cs.unprotected_header,
        &options.also_understood,
    );
    if !crit.is_verified() {
        return crit;
    }
    let expected = options.expected_algorithm.or(key.algorithm);
    let alg = match resolve_algorithm(
        &cs.protected_header,
        &cs.unprotected_header,
        expected,
        "This countersignature",
    ) {
        Ok(a) => a,
        Err(reason) => return Verification::not_verified(reason),
    };
    let Some(payload) = target.payload.or(options.detached_payload) else {
        return Verification::not_verified("Detached payload is required.");
    };
    let Some(tbs) = to_be_countersigned(
        target,
        Some(&cs.protected_header_bytes),
        options.external_aad,
        payload,
        rfc8152,
    ) else {
        return Verification::not_verified("Failed to encode Countersign_structure.");
    };
    verify_raw_signature(alg, key, &tbs, &cs.signature)
}

fn verify_abbreviated_countersignature(
    target: &CountersignTarget<'_>,
    sig_bytes: &[u8],
    key: &CoseKey,
    options: &VerifyOptions<'_>,
    rfc8152: bool,
) -> Verification {
    let Some(alg) = options.expected_algorithm.or(key.algorithm) else {
        return Verification::not_verified("No algorithm.");
    };
    let Some(payload) = target.payload.or(options.detached_payload) else {
        return Verification::not_verified("Detached payload is required.");
    };
    let Some(tbs) = to_be_countersigned(target, None, options.external_aad, payload, rfc8152)
    else {
        return Verification::not_verified("Failed to encode Countersign_structure.");
    };
    verify_raw_signature(alg, key, &tbs, sig_bytes)
}

fn verify_countersignature_with_chain(
    cs: &CoseSignature,
    anchors: &[X509Certificate],
    options: &VerifyOptions<'_>,
    chain_options: &ChainValidationOptions,
    verify: impl FnOnce(&CoseKey, &VerifyOptions<'_>) -> Verification,
) -> bool {
    let mut understood = options.also_understood.clone();
    understood.push(label(X5CHAIN));
    understood.push(label(X5T));
    if !verify_critical_header_parameters(&cs.protected_header, &cs.unprotected_header, &understood)
        .is_verified()
    {
        return false;
    }
    let Ok(Some(chain)) = cs.certificate_chain() else {
        return false;
    };
    let Ok(thumbprint) = cs.certificate_thumbprint() else {
        return false;
    };
    if let Some(hash) = thumbprint {
        if !hash.matches(chain.end_entity()).is_verified() {
            return false;
        }
    }
    if !chain.validate(anchors, chain_options).is_verified() {
        return false;
    }
    if chain.end_entity().restricted_to_rsassa_pss {
        if let Ok(alg) = resolve_algorithm(
            &cs.protected_header,
            &cs.unprotected_header,
            options.expected_algorithm,
            "This countersignature",
        ) {
            if alg.family() != AlgorithmFamily::RsaPss {
                return false;
            }
        }
    }
    let with_understood = VerifyOptions {
        also_understood: understood,
        ..options.clone()
    };
    verify(chain.public_key(), &with_understood).is_verified()
}

fn read_full_countersignatures(
    headers: &CoseHeaders,
    id: i64,
) -> Result<Vec<CoseSignature>, String> {
    let Some(value) = headers.get_int(id) else {
        return Ok(Vec::new());
    };
    let items: &[CborValue] = match value {
        CborValue::Array(arr) if matches!(arr.first(), Some(CborValue::Array(_))) => arr,
        other => std::slice::from_ref(other),
    };
    items
        .iter()
        .map(|each| CoseSignature::parse_cbor(each).map_err(|e| e.to_string()))
        .collect()
}

struct Run<'a> {
    limits: DecodeLimits,
    items: usize,
    embedded_bytes: usize,
    // One entry per supplied key. None could not be read.
    keys: Vec<Option<ParsedKey>>,
    anchors: Vec<X509Certificate>,
    payload: Option<&'a [u8]>,
    external_aad: Option<&'a [u8]>,
    decrypt: bool,
    at: UtcTimestamp,
    readings: Vec<Value>,
    signatures: Vec<Value>,
}

/// What a signature says about itself, from a COSE_Sign1 or a COSE_Signature.
macro_rules! described {
    ($source:expr) => {
        Described {
            kid: $source.key_identifier().map(to_hex_lower),
            chain: $source
                .certificate_chain()
                .map(|chain| chain.map(|chain| chain.end_entity().clone())),
            // A `crit` that names x5t demands that it matches the certificate.
            thumbprint: if $source
                .protected_header
                .critical()
                .is_some_and(|labels| labels.contains(&label(X5T)))
            {
                Some($source.certificate_thumbprint())
            } else {
                None
            },
        }
    };
}

struct Described {
    kid: Option<String>,
    chain: vanaheimr_cose::Result<Option<X509Certificate>>,
    thumbprint:
        Option<vanaheimr_cose::Result<Option<vanaheimr_cose::x5chain::CoseCertificateHash>>>,
}

fn label(id: i64) -> CborValue {
    CborValue::Int(BigInt::from_i64(id))
}

impl Run<'_> {
    fn push_signature(&mut self, entry: Value) -> Result<(), Failure> {
        if self.signatures.len() >= MAX_SIGNATURES {
            return Err(limit("more than 256 signatures"));
        }
        self.signatures.push(entry);
        Ok(())
    }

    fn options(&self, detached: bool) -> VerifyOptions<'_> {
        VerifyOptions {
            detached_payload: if detached { self.payload } else { None },
            external_aad: self.external_aad,
            ..Default::default()
        }
    }

    fn certificate_for(&self, secret_key: &CoseKey) -> Option<&X509Certificate> {
        if secret_key.key_type == KEY_TYPE_SYMMETRIC {
            return None;
        }
        let target = secret_key.thumbprint_input().ok()?;
        self.anchors
            .iter()
            .find(|anchor| anchor.public_key.thumbprint_input().ok().as_deref() == Some(&target))
    }

    fn signature(
        &mut self,
        kind: &str,
        detached: bool,
        signer: Described,
        verify: impl Fn(&CoseKey, &VerifyOptions<'_>) -> Verification,
        trust: Option<&VerifyTrust<'_>>,
    ) -> Result<(), Failure> {
        if self.signatures.len() >= MAX_SIGNATURES {
            return Err(limit("more than 256 signatures"));
        }
        if detached && self.payload.is_none() {
            return self
                .push_signature(json!({ "kind": kind, "kid": signer.kid, "state": "no-payload" }));
        }
        let options = self.options(detached);
        // Whether anything confirmed the signature together with the external data.
        let aad = Cell::new(None);
        // A message does not say whether its signer included such data. Try both.
        let with_and_without = |attempt: &dyn Fn(&VerifyOptions<'_>) -> bool| {
            if attempt(&options) {
                if options.external_aad.is_some() {
                    aad.set(Some(true));
                }
                return true;
            }
            let plain = VerifyOptions {
                external_aad: None,
                ..options.clone()
            };
            if options.external_aad.is_none() || !attempt(&plain) {
                return false;
            }
            aad.set(aad.get().or(Some(false)));
            true
        };
        let certificate = signer.chain.as_ref().ok().and_then(Option::as_ref);
        let check = |key: &CoseKey| {
            let Some(certificate) = certificate else {
                return with_and_without(&|options| verify(key, options).is_verified());
            };
            // The chain was read, which is what a `crit` that names it demands.
            let matches = match &signer.thumbprint {
                None | Some(Ok(None)) => true,
                Some(Ok(Some(hash))) => hash.matches(certificate).is_verified(),
                Some(Err(_)) => false,
            };
            matches
                && with_and_without(&|options| {
                    let understood = VerifyOptions {
                        also_understood: vec![label(X5CHAIN), label(X5T)],
                        ..options.clone()
                    };
                    verify(key, &understood).is_verified()
                })
        };
        let keys: Vec<bool> = self
            .keys
            .iter()
            .map(|entry| {
                entry
                    .as_ref()
                    .and_then(|k| k.public.as_ref())
                    .is_some_and(check)
            })
            .collect();
        let own = match &signer.chain {
            Err(_) => "unreadable",
            Ok(None) => "none",
            Ok(Some(certificate)) if check(&certificate.public_key) => "confirmed",
            Ok(Some(_)) => "refuted",
        };
        let trust = match trust {
            Some(trust) if certificate.is_some() && !self.anchors.is_empty() => {
                let chain = ChainValidationOptions {
                    at: Some(self.at),
                    ..Default::default()
                };
                if with_and_without(&|options| trust(&self.anchors, options, &chain)) {
                    "trusted"
                } else {
                    "untrusted"
                }
            }
            _ => "none",
        };
        let row = json!({
            "kind": kind, "kid": signer.kid, "state": "checked",
            "keys": keys, "certificate": own, "trust": trust,
            "aad": aad.get(),
        });
        self.push_signature(row)
    }

    fn countersignatures(
        &mut self,
        target: &CountersignTarget<'_>,
        depth: usize,
        sign1: Option<&CoseSign1>,
    ) -> Result<(), Failure> {
        if depth > MAX_COUNTERSIGNATURE_DEPTH {
            return Err(limit("countersignature nesting too deep"));
        }
        let detached = target.is_detached;
        let full_kinds: [(&str, i64, bool); 2] = [
            ("Countersignature", 11, false),
            ("Countersignature (RFC 8152)", 7, true),
        ];
        for (kind, id, rfc8152) in full_kinds {
            let list = match sign1 {
                Some(msg) if !rfc8152 => msg.countersignatures().map_err(|e| e.to_string()),
                Some(msg) => msg.rfc8152_countersignatures().map_err(|e| e.to_string()),
                None => read_full_countersignatures(target.unprotected, id),
            };
            match list {
                Err(_) => self
                    .push_signature(json!({ "kind": kind, "kid": null, "state": "unreadable" }))?,
                Ok(list) => {
                    for each in &list {
                        let verify_raw = |key: &CoseKey, options: &VerifyOptions<'_>| match sign1 {
                            Some(msg) if !rfc8152 => {
                                msg.verify_countersignature(each, key, options)
                            }
                            Some(msg) => msg.verify_rfc8152_countersignature(each, key, options),
                            None => {
                                verify_full_countersignature(target, each, key, options, rfc8152)
                            }
                        };
                        self.signature(
                            kind,
                            detached,
                            described!(each),
                            verify_raw,
                            Some(&|anchors, options, chain| {
                                verify_countersignature_with_chain(
                                    each, anchors, options, chain, verify_raw,
                                )
                            }),
                        )?;
                        let nested = CountersignTarget {
                            protected_bytes: &each.protected_header_bytes,
                            unprotected: &each.unprotected_header,
                            payload: Some(&each.signature),
                            is_detached: false,
                            other_fields: Vec::new(),
                        };
                        self.countersignatures(&nested, depth + 1, None)?;
                    }
                }
            }
        }

        let abbr_kinds: [(&str, i64, bool); 2] = [
            ("Abbreviated countersignature", 12, false),
            ("Abbreviated countersignature (RFC 8152)", 9, true),
        ];
        for (kind, id, rfc8152) in abbr_kinds {
            let Some(raw) = target.unprotected.get_int(id) else {
                continue;
            };
            let CborValue::Bytes(sig_bytes) = raw else {
                self.push_signature(json!({ "kind": kind, "kid": null, "state": "unreadable" }))?;
                continue;
            };
            if detached && self.payload.is_none() {
                self.push_signature(json!({ "kind": kind, "kid": null, "state": "no-payload" }))?;
                continue;
            }
            let options = self.options(detached);
            let aad = Cell::new(None);
            let checked: Vec<bool> = self
                .keys
                .iter()
                .map(|entry| {
                    let Some(key) = entry.as_ref().and_then(|k| k.public.as_ref()) else {
                        return false;
                    };
                    if !key.algorithm.is_some_and(CoseAlgorithm::is_signing) {
                        return false;
                    }
                    if verify_abbreviated_countersignature(
                        target, sig_bytes, key, &options, rfc8152,
                    )
                    .is_verified()
                    {
                        if options.external_aad.is_some() {
                            aad.set(Some(true));
                        }
                        return true;
                    }
                    if options.external_aad.is_none() {
                        return false;
                    }
                    let plain = VerifyOptions {
                        external_aad: None,
                        ..options.clone()
                    };
                    if verify_abbreviated_countersignature(target, sig_bytes, key, &plain, rfc8152)
                        .is_verified()
                    {
                        aad.set(aad.get().or(Some(false)));
                        return true;
                    }
                    false
                })
                .collect();
            self.push_signature(json!({
                "kind": kind, "kid": null, "state": "checked",
                "keys": checked, "certificate": "none", "trust": "none",
                "aad": aad.get(),
            }))?;
        }
        Ok(())
    }

    fn sign1(&mut self, message: &CoseSign1) -> Result<(), Failure> {
        let detached = message.is_detached();
        self.signature(
            "COSE_Sign1",
            detached,
            described!(message),
            |key, options| message.verify(key, options),
            Some(&|anchors, options, chain| {
                message
                    .verify_with_certificate_chain(anchors, options, chain)
                    .is_verified()
            }),
        )?;
        let target = CountersignTarget {
            protected_bytes: &message.protected_header_bytes,
            unprotected: &message.unprotected_header,
            payload: message.payload.as_deref(),
            is_detached: detached,
            other_fields: vec![&message.signature],
        };
        self.countersignatures(&target, 0, Some(message))
    }

    fn sign(&mut self, message: &CoseSign) -> Result<(), Failure> {
        for each in &message.signatures {
            self.signature(
                "COSE_Sign",
                message.is_detached(),
                described!(each),
                |key, options| message.verify(each, key, options),
                Some(&|anchors, options, chain| {
                    message
                        .verify_with_certificate_chain(each, anchors, options, chain)
                        .is_verified()
                }),
            )?;
            let sig_target = CountersignTarget {
                protected_bytes: &each.protected_header_bytes,
                unprotected: &each.unprotected_header,
                payload: Some(&each.signature),
                is_detached: false,
                other_fields: Vec::new(),
            };
            self.countersignatures(&sig_target, 0, None)?;
        }
        let body_target = CountersignTarget {
            protected_bytes: &message.protected_header_bytes,
            unprotected: &message.unprotected_header,
            payload: message.payload.as_deref(),
            is_detached: message.is_detached(),
            other_fields: Vec::new(),
        };
        self.countersignatures(&body_target, 0, None)
    }

    fn mac0(&mut self, message: &CoseMac0) -> Result<(), Failure> {
        let detached = message.is_detached();
        let kid = message.key_identifier().map(to_hex_lower);
        if detached && self.payload.is_none() {
            self.push_signature(json!({ "kind": "COSE_Mac0", "kid": kid, "state": "no-payload" }))?;
        } else {
            let aad = Cell::new(None);
            let options = Mac0VerifyOptions {
                detached_payload: if detached { self.payload } else { None },
                external_aad: self.external_aad,
                ..Default::default()
            };
            let checked: Vec<bool> = self
                .keys
                .iter()
                .map(|entry| {
                    let Some(key) = entry.as_ref().and_then(|k| k.secret.as_ref()) else {
                        return false;
                    };
                    if key.key_type != KEY_TYPE_SYMMETRIC {
                        return false;
                    }
                    if message.verify(key, &options).is_verified() {
                        if options.external_aad.is_some() {
                            aad.set(Some(true));
                        }
                        return true;
                    }
                    if options.external_aad.is_none() {
                        return false;
                    }
                    let plain = Mac0VerifyOptions {
                        external_aad: None,
                        ..options.clone()
                    };
                    if message.verify(key, &plain).is_verified() {
                        aad.set(aad.get().or(Some(false)));
                        return true;
                    }
                    false
                })
                .collect();
            self.push_signature(json!({
                "kind": "COSE_Mac0", "kid": kid, "state": "checked",
                "keys": checked, "certificate": "none", "trust": "none",
                "aad": aad.get(),
            }))?;
        }
        let target = CountersignTarget {
            protected_bytes: &message.protected_header_bytes,
            unprotected: &message.unprotected_header,
            payload: message.payload.as_deref(),
            is_detached: detached,
            other_fields: vec![&message.tag],
        };
        self.countersignatures(&target, 0, None)
    }

    fn mac(&mut self, message: &CoseMac) -> Result<(), Failure> {
        let detached = message.is_detached();
        if detached && self.payload.is_none() {
            self.push_signature(json!({ "kind": "COSE_Mac", "kid": null, "state": "no-payload" }))?;
        } else {
            let aad = Cell::new(None);
            let checked: Vec<bool> = self
                .keys
                .iter()
                .map(|entry| {
                    let Some(key) = entry.as_ref().and_then(|k| k.secret.as_ref()) else {
                        return false;
                    };
                    let options = MacVerifyOptions {
                        detached_payload: if detached { self.payload } else { None },
                        external_aad: self.external_aad,
                        recipient_certificate: self.certificate_for(key),
                        ..Default::default()
                    };
                    if message.verify(key, &options).is_verified() {
                        if options.external_aad.is_some() {
                            aad.set(Some(true));
                        }
                        return true;
                    }
                    if options.external_aad.is_none() {
                        return false;
                    }
                    let plain = MacVerifyOptions {
                        external_aad: None,
                        ..options
                    };
                    if message.verify(key, &plain).is_verified() {
                        aad.set(aad.get().or(Some(false)));
                        return true;
                    }
                    false
                })
                .collect();
            self.push_signature(json!({
                "kind": "COSE_Mac", "kid": null, "state": "checked",
                "keys": checked, "certificate": "none", "trust": "none",
                "aad": aad.get(),
            }))?;
        }
        let target = CountersignTarget {
            protected_bytes: &message.protected_header_bytes,
            unprotected: &message.unprotected_header,
            payload: message.payload.as_deref(),
            is_detached: detached,
            other_fields: vec![&message.tag],
        };
        self.countersignatures(&target, 0, None)
    }

    fn encrypt0(&mut self, message: &CoseEncrypt0) -> Result<Option<Vec<u8>>, Failure> {
        let detached = message.is_detached();
        let kid = message.key_identifier().map(to_hex_lower);
        let mut plaintext: Option<Vec<u8>> = None;
        if !self.decrypt {
            self.push_signature(
                json!({ "kind": "COSE_Encrypt0", "kid": kid, "state": "not-decrypted" }),
            )?;
        } else if detached && self.payload.is_none() {
            self.push_signature(
                json!({ "kind": "COSE_Encrypt0", "kid": kid, "state": "no-payload" }),
            )?;
        } else {
            let aad = Cell::new(None);
            let options = DecryptOptions {
                detached_ciphertext: if detached { self.payload } else { None },
                external_aad: self.external_aad,
                ..Default::default()
            };
            let mut checked = Vec::with_capacity(self.keys.len());
            for entry in &self.keys {
                let Some(key) = entry.as_ref().and_then(|k| k.secret.as_ref()) else {
                    checked.push(false);
                    continue;
                };
                if key.key_type != KEY_TYPE_SYMMETRIC {
                    checked.push(false);
                    continue;
                }
                match message.decrypt(key, &options) {
                    Decryption::Decrypted { plaintext: pt } => {
                        if options.external_aad.is_some() {
                            aad.set(Some(true));
                        }
                        if plaintext.is_none() {
                            plaintext = Some(pt);
                        }
                        checked.push(true);
                    }
                    Decryption::NotDecrypted { .. } => {
                        if options.external_aad.is_some() {
                            let plain = DecryptOptions {
                                external_aad: None,
                                ..options.clone()
                            };
                            if let Decryption::Decrypted { plaintext: pt } =
                                message.decrypt(key, &plain)
                            {
                                aad.set(aad.get().or(Some(false)));
                                if plaintext.is_none() {
                                    plaintext = Some(pt);
                                }
                                checked.push(true);
                                continue;
                            }
                        }
                        checked.push(false);
                    }
                }
            }
            let hash = plaintext
                .as_ref()
                .map(|pt| to_hex_lower(&digest(DigestAlgorithm::Sha256, pt)));
            self.push_signature(json!({
                "kind": "COSE_Encrypt0", "kid": kid, "state": "checked",
                "keys": checked, "certificate": "none", "trust": "none",
                "aad": aad.get(), "plaintext": hash,
            }))?;
        }
        let target = CountersignTarget {
            protected_bytes: &message.protected_header_bytes,
            unprotected: &message.unprotected_header,
            payload: message.ciphertext.as_deref(),
            is_detached: detached,
            other_fields: Vec::new(),
        };
        self.countersignatures(&target, 0, None)?;
        Ok(plaintext)
    }

    fn encrypt(&mut self, message: &CoseEncrypt) -> Result<Option<Vec<u8>>, Failure> {
        let detached = message.is_detached();
        let mut plaintext: Option<Vec<u8>> = None;
        if !self.decrypt {
            self.push_signature(
                json!({ "kind": "COSE_Encrypt", "kid": null, "state": "not-decrypted" }),
            )?;
        } else if detached && self.payload.is_none() {
            self.push_signature(
                json!({ "kind": "COSE_Encrypt", "kid": null, "state": "no-payload" }),
            )?;
        } else {
            let aad = Cell::new(None);
            let mut checked = Vec::with_capacity(self.keys.len());
            for entry in &self.keys {
                let Some(key) = entry.as_ref().and_then(|k| k.secret.as_ref()) else {
                    checked.push(false);
                    continue;
                };
                let options = DecryptOptions {
                    detached_ciphertext: if detached { self.payload } else { None },
                    external_aad: self.external_aad,
                    recipient_certificate: self.certificate_for(key),
                    ..Default::default()
                };
                match message.decrypt(key, &options) {
                    Decryption::Decrypted { plaintext: pt } => {
                        if options.external_aad.is_some() {
                            aad.set(Some(true));
                        }
                        if plaintext.is_none() {
                            plaintext = Some(pt);
                        }
                        checked.push(true);
                    }
                    Decryption::NotDecrypted { .. } => {
                        if options.external_aad.is_some() {
                            let plain = DecryptOptions {
                                external_aad: None,
                                ..options
                            };
                            if let Decryption::Decrypted { plaintext: pt } =
                                message.decrypt(key, &plain)
                            {
                                aad.set(aad.get().or(Some(false)));
                                if plaintext.is_none() {
                                    plaintext = Some(pt);
                                }
                                checked.push(true);
                                continue;
                            }
                        }
                        checked.push(false);
                    }
                }
            }
            let hash = plaintext
                .as_ref()
                .map(|pt| to_hex_lower(&digest(DigestAlgorithm::Sha256, pt)));
            self.push_signature(json!({
                "kind": "COSE_Encrypt", "kid": null, "state": "checked",
                "keys": checked, "certificate": "none", "trust": "none",
                "aad": aad.get(), "plaintext": hash,
            }))?;
        }
        let target = CountersignTarget {
            protected_bytes: &message.protected_header_bytes,
            unprotected: &message.unprotected_header,
            payload: message.ciphertext.as_deref(),
            is_detached: detached,
            other_fields: Vec::new(),
        };
        self.countersignatures(&target, 0, None)?;
        Ok(plaintext)
    }

    /// Follows embedded CBOR. Only a limit is an error, because it need not be CBOR.
    fn embedded(&mut self, bytes: &[u8], depth: usize, content: bool) -> Result<(), Failure> {
        if bytes.is_empty() {
            return Ok(());
        }
        self.embedded_bytes = self.embedded_bytes.saturating_add(bytes.len());
        if self.embedded_bytes > MAX_EMBEDDED_BYTES {
            return Err(limit("embedded CBOR exceeds 2 MiB in total"));
        }
        match decode_with_options(bytes, &self.limits, false).map_err(Failure::from) {
            Ok(inner) => self.walk(&inner, depth + 1, content),
            Err(failure) if failure.limit => Err(failure),
            Err(_) => Ok(()),
        }
    }

    /// Visits every item in document order. `content` is true inside a COSE payload,
    /// where signed messages may also stand in byte strings.
    fn walk(&mut self, item: &CborValue, depth: usize, content: bool) -> Result<(), Failure> {
        self.items += 1;
        if self.items > self.limits.max_items {
            return Err(limit("too many data items including embedded CBOR"));
        }
        if depth > self.limits.max_depth {
            return Err(limit("nesting too deep including embedded CBOR"));
        }
        match item {
            CborValue::Tag(tag, value) => {
                let decrypted = self.tag(*tag, item)?;
                match (tag, &**value) {
                    (24, CborValue::Bytes(bytes)) => self.embedded(bytes, depth + 1, content)?,
                    (17 | 18 | 97 | 98, CborValue::Array(items)) => {
                        if let Some(CborValue::Bytes(payload)) = items.get(2) {
                            self.embedded(payload, depth + 2, true)?;
                        }
                    }
                    _ => {}
                }
                if let Some(plaintext) = decrypted {
                    self.embedded(&plaintext, depth + 2, true)?;
                }
                let message = matches!(tag, 16..=18 | 96..=98);
                self.walk(value, depth + 1, content && !message && *tag != 24)
            }
            CborValue::Array(items) => items
                .iter()
                .try_for_each(|each| self.walk(each, depth + 1, content)),
            CborValue::Map(entries) => entries.iter().try_for_each(|(key, value)| {
                self.walk(key, depth + 1, false)?;
                self.walk(value, depth + 1, content)
            }),
            CborValue::Bytes(bytes) if content && starts_with_signed_message(bytes) => {
                self.embedded(bytes, depth, false)
            }
            _ => Ok(()),
        }
    }

    fn tag(&mut self, tag: u64, item: &CborValue) -> Result<Option<Vec<u8>>, Failure> {
        let limits = CoseParseLimits {
            max_signatures: MAX_SIGNATURES,
            ..Default::default()
        };
        let unreadable = |kind: &str| json!({ "kind": kind, "kid": null, "state": "unreadable" });
        match tag {
            44252 => {
                if self.readings.len() >= MAX_READINGS {
                    return Err(limit("more than 1,000 metrological readings"));
                }
                self.readings
                    .push(json!(render_tag(item, &UnitRegistry::default()).ok()));
            }
            18 => match CoseSign1::parse_cbor(item, &limits) {
                Ok(message) => self.sign1(&message)?,
                Err(_) => self.push_signature(unreadable("COSE_Sign1"))?,
            },
            98 => {
                if let CborValue::Tag(_, inner) = item {
                    if let CborValue::Array(fields) = &**inner {
                        if let Some(CborValue::Array(signatures)) = fields.get(3) {
                            if self.signatures.len().saturating_add(signatures.len())
                                > MAX_SIGNATURES
                            {
                                return Err(limit("more than 256 signatures"));
                            }
                        }
                    }
                }
                match CoseSign::parse_cbor(item, &limits) {
                    Ok(message) => self.sign(&message)?,
                    Err(_) => self.push_signature(unreadable("COSE_Sign"))?,
                }
            }
            17 => match CoseMac0::parse_cbor_with_limits(item, &limits) {
                Ok(message) => self.mac0(&message)?,
                Err(_) => self.push_signature(unreadable("COSE_Mac0"))?,
            },
            97 => match CoseMac::parse_cbor(item, &limits) {
                Ok(message) => self.mac(&message)?,
                Err(_) => self.push_signature(unreadable("COSE_Mac"))?,
            },
            16 => match CoseEncrypt0::parse_cbor_with_limits(item, &limits) {
                Ok(message) => return self.encrypt0(&message),
                Err(_) => self.push_signature(unreadable("COSE_Encrypt0"))?,
            },
            96 => match CoseEncrypt::parse_cbor(item, &limits) {
                Ok(message) => return self.encrypt(&message),
                Err(_) => self.push_signature(unreadable("COSE_Encrypt"))?,
            },
            _ => {}
        }
        Ok(None)
    }
}

/// Tag 18 or 98 in any length, followed by an array.
fn starts_with_signed_message(bytes: &[u8]) -> bool {
    let is_array = |at: usize| bytes.get(at).is_some_and(|byte| byte >> 5 == 4);
    match bytes.first() {
        Some(0xd2) => is_array(1),
        Some(head @ 0xd8..=0xdb) => {
            let width = 1usize << (head - 0xd8);
            matches!(bytes.get(width), Some(18 | 98))
                && bytes[1..width].iter().all(|byte| *byte == 0)
                && is_array(width + 1)
        }
        _ => false,
    }
}

/// `parts` are the settings as JSON, the document, the detached payload, the external
/// data and the keys.
fn answer(parts: &[&[u8]]) -> Result<Value, Failure> {
    let broken = |message: String| Failure {
        limit: false,
        message,
    };
    let [settings, document, payload, external_aad, keys @ ..] = parts else {
        return Err(broken("incomplete request".into()));
    };
    let settings: Value = serde_json::from_slice(settings).map_err(|e| broken(e.to_string()))?;
    let number = |name: &str| settings[name].as_u64().unwrap_or(0) as usize;
    let limits = DecodeLimits {
        max_depth: number("maxDepth"),
        max_items: number("maxItems"),
        max_array_items: number("maxItems"),
        max_map_pairs: number("maxItems") / 2,
        ..DecodeLimits::DEFAULT
    };
    let at = settings["at"].as_str().unwrap_or_default();
    let at = UtcTimestamp::parse_iso8601(at).map_err(|e| broken(e.to_string()))?;

    let item = decode_with_options(document, &limits, false)?;
    let deterministic = decode_with_options(document, &limits, true).is_ok();

    let parsed_keys: Vec<_> = keys.iter().map(|bytes| read_key(bytes)).collect();
    let key_errors: Vec<_> = parsed_keys
        .iter()
        .map(|key| key.as_ref().err().cloned())
        .collect();
    let anchors: Vec<_> = parsed_keys
        .iter()
        .filter_map(|key| key.as_ref().ok()?.anchor.clone())
        .collect();
    let mut run = Run {
        limits,
        items: 0,
        embedded_bytes: 0,
        anchors,
        payload: settings["detached"]
            .as_bool()
            .unwrap_or(false)
            .then_some(payload),
        external_aad: settings["externalAad"]
            .as_bool()
            .unwrap_or(false)
            .then_some(external_aad),
        decrypt: settings["decrypt"].as_bool().unwrap_or(false),
        keys: parsed_keys.into_iter().map(Result::ok).collect(),
        at,
        readings: Vec::new(),
        signatures: Vec::new(),
    };
    run.walk(&item, 0, false)?;
    Ok(json!({
        "deterministic": deterministic,
        "keyErrors": key_errors,
        "readings": run.readings,
        "signatures": run.signatures,
    }))
}

/// Memory for a request. It is never freed: use a new instance for every request.
#[no_mangle]
pub extern "C" fn alloc(length: usize) -> *mut u8 {
    Box::leak(vec![0u8; length].into_boxed_slice()).as_mut_ptr()
}

/// The request holds several parts, each after its length as four bytes, little
/// endian. Returns the address of a JSON text in the upper and its length in the
/// lower 32 bits.
///
/// # Safety
///
/// `address` has to come from `alloc` with the same `length`.
#[no_mangle]
pub unsafe extern "C" fn check(address: *const u8, length: usize) -> u64 {
    let mut rest = std::slice::from_raw_parts(address, length);
    let mut parts = Vec::new();
    while let Some((head, tail)) = rest.split_first_chunk::<4>() {
        let Some((part, tail)) = tail.split_at_checked(u32::from_le_bytes(*head) as usize) else {
            parts.clear();
            break;
        };
        parts.push(part);
        rest = tail;
    }
    let text = match answer(&parts) {
        Ok(value) => value,
        Err(failure) => json!({ "error": failure.message, "limit": failure.limit }),
    }
    .to_string();
    let text = Box::leak(text.into_bytes().into_boxed_slice());
    ((text.as_ptr() as u64) << 32) | text.len() as u64
}

/// The module only verifies and has no source of randomness. Whatever asks for one
/// is refused.
#[no_mangle]
unsafe extern "Rust" fn __getrandom_v03_custom(
    _address: *mut u8,
    _length: usize,
) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}
