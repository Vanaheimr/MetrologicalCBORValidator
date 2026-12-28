//! Answers the questions of the second opinion page with the Rust libraries.
//!
//! `src/opinion.ts` asks the TypeScript libraries the same questions in the same
//! order. Change both together. All decoding, formatting and cryptography is left
//! to the libraries. This file only finds the readings and signatures.

use std::cell::Cell;

use metrological_cbor::cbor::{decode_with_options, to_hex_lower, CborValue, DecodeLimits};
use metrological_cbor::registry::UnitRegistry;
use metrological_cbor::text::render_tag;
use metrological_cbor::{BigInt, Error, ErrorCode};
use serde_json::{json, Value};
use vanaheimr_cose::x5chain::ChainValidationOptions;
use vanaheimr_cose::{
    CoseKey, CoseParseLimits, CoseSign, CoseSign1, CoseSignature, UtcTimestamp, Verification,
    VerifyOptions, X509Certificate,
};

const X5CHAIN: i64 = 33;
const X5T: i64 = 34;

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

/// A key as supplied: a COSE_Key, or a certificate, which is a trust anchor as well.
fn read_key(bytes: &[u8]) -> Result<(CoseKey, Option<X509Certificate>), String> {
    if bytes.first() == Some(&0x30) {
        let certificate = X509Certificate::parse(bytes).map_err(|e| e.to_string())?;
        return Ok((certificate.public_key.clone(), Some(certificate)));
    }
    let key = CoseKey::parse_bytes(bytes).map_err(|e| e.to_string())?;
    let key = if key.is_private() {
        key.public_key().map_err(|e| e.to_string())?
    } else {
        key
    };
    Ok((key, None))
}

struct Run<'a> {
    limits: DecodeLimits,
    items: usize,
    // One entry per supplied key. None could not be read.
    keys: Vec<Option<CoseKey>>,
    anchors: Vec<X509Certificate>,
    payload: Option<&'a [u8]>,
    external_aad: Option<&'a [u8]>,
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
    fn options(&self, detached: bool) -> VerifyOptions<'_> {
        VerifyOptions {
            detached_payload: if detached { self.payload } else { None },
            external_aad: self.external_aad,
            ..Default::default()
        }
    }

    fn signature(
        &mut self,
        kind: &str,
        detached: bool,
        signer: Described,
        verify: impl Fn(&CoseKey, &VerifyOptions<'_>) -> Verification,
        trust: Option<&VerifyTrust<'_>>,
    ) {
        if detached && self.payload.is_none() {
            self.signatures
                .push(json!({ "kind": kind, "kid": signer.kid, "state": "no-payload" }));
            return;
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
            .map(|key| key.as_ref().is_some_and(check))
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
        self.signatures.push(row);
    }

    fn sign1(&mut self, message: &CoseSign1) {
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
        );
        type Verify = fn(&CoseSign1, &CoseSignature, &CoseKey, &VerifyOptions<'_>) -> Verification;
        let kinds: [(&str, _, Verify); 2] = [
            (
                "Countersignature",
                message.countersignatures(),
                CoseSign1::verify_countersignature,
            ),
            (
                "Countersignature (RFC 8152)",
                message.rfc8152_countersignatures(),
                CoseSign1::verify_rfc8152_countersignature,
            ),
        ];
        for (kind, list, verify) in kinds {
            match list {
                Err(_) => self
                    .signatures
                    .push(json!({ "kind": kind, "kid": null, "state": "unreadable" })),
                Ok(list) => {
                    for each in &list {
                        self.signature(
                            kind,
                            detached,
                            described!(each),
                            |key, options| verify(message, each, key, options),
                            None,
                        );
                    }
                }
            }
        }
    }

    fn sign(&mut self, message: &CoseSign) {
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
            );
        }
    }

    /// Follows embedded CBOR. Only a limit is an error, because it need not be CBOR.
    fn embedded(&mut self, bytes: &[u8], depth: usize, content: bool) -> Result<(), Failure> {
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
                self.tag(*tag, item);
                match (tag, &**value) {
                    (24, CborValue::Bytes(bytes)) => self.embedded(bytes, depth + 1, content)?,
                    (17 | 18 | 97 | 98, CborValue::Array(items)) => {
                        if let Some(CborValue::Bytes(payload)) = items.get(2) {
                            self.embedded(payload, depth + 2, true)?;
                        }
                    }
                    _ => {}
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

    fn tag(&mut self, tag: u64, item: &CborValue) {
        let limits = CoseParseLimits {
            max_signatures: 256,
            ..Default::default()
        };
        let unreadable = |kind: &str| json!({ "kind": kind, "kid": null, "state": "unreadable" });
        match tag {
            44252 => self
                .readings
                .push(json!(render_tag(item, &UnitRegistry::default()).ok())),
            18 => match CoseSign1::parse_cbor(item, &limits) {
                Ok(message) => self.sign1(&message),
                Err(_) => self.signatures.push(unreadable("COSE_Sign1")),
            },
            98 => match CoseSign::parse_cbor(item, &limits) {
                Ok(message) => self.sign(&message),
                Err(_) => self.signatures.push(unreadable("COSE_Sign")),
            },
            _ => {}
        }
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

    let keys: Vec<_> = keys.iter().map(|bytes| read_key(bytes)).collect();
    let mut run = Run {
        limits,
        items: 0,
        anchors: keys
            .iter()
            .filter_map(|key| key.as_ref().ok()?.1.clone())
            .collect(),
        payload: settings["detached"]
            .as_bool()
            .unwrap_or(false)
            .then_some(payload),
        external_aad: settings["externalAad"]
            .as_bool()
            .unwrap_or(false)
            .then_some(external_aad),
        keys: Vec::new(),
        at,
        readings: Vec::new(),
        signatures: Vec::new(),
    };
    let key_errors: Vec<_> = keys.iter().map(|key| key.as_ref().err().cloned()).collect();
    run.keys = keys
        .into_iter()
        .map(|key| key.ok().map(|(key, _)| key))
        .collect();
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
        let (part, tail) = tail.split_at(u32::from_le_bytes(*head) as usize);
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
