use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{crypto::verify as jwt_crypto_verify, DecodingKey, Header};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use serde_json::Value;

use crate::algorithms::{
    algorithm_family, algorithm_name, ensure_single_family, parse_algorithm, parse_algorithm_name,
    KeyFamily,
};
use crate::claims::{deserialize_claims_dict, json_to_py, py_to_json_for_encode};
use crate::claims_validate;
use crate::errors::{self, decode_fail, map_decode_fail, DecodeFail};
use crate::jws;
use crate::keys::{decoding_key_from_py, encoding_key_from_py};
use crate::validation::{self, DecodeValidation};

#[cfg(feature = "aws_lc_rs")]
use crate::keys::cached_rsa_encoding_key_from_py;
#[cfg(feature = "aws_lc_rs")]
use aws_lc_rs::rand::SystemRandom;
#[cfg(feature = "aws_lc_rs")]
use aws_lc_rs::signature::{
    RsaEncoding, RsaKeyPair, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512, RSA_PSS_SHA256,
    RSA_PSS_SHA384, RSA_PSS_SHA512,
};

struct VerifiedTokenParts {
    header: Option<Value>,
    payload: Vec<u8>,
    signature: Option<Vec<u8>>,
}

/// Verify a compact JWT and parse it in a single pass, optionally also
/// returning the decoded signature bytes for callers that need them
/// (`decode_complete`). `jwt_crypto_verify` already base64-decodes the
/// signature segment internally to check it; when `with_signature` is set,
/// this decodes it a second time to hand the bytes back, rather than making
/// the caller re-split the whole token and decode the signature segment
/// itself afterwards (as a separate `extract_signature_bytes` call used to).
/// A second small, bounded decode of the signature segment alone is the
/// trade-off for not re-scanning the (potentially much larger) full token.
fn verify_and_parse_impl(
    token: &str,
    decoding_key: &DecodingKey,
    decode_validation: &DecodeValidation,
    with_header: bool,
    with_signature: bool,
) -> Result<VerifiedTokenParts, DecodeFail> {
    let (header_segment, payload_segment, signature_segment) =
        jws::split_compact_segments(token).map_err(DecodeFail::Decode)?;

    let (header, algorithm) = if with_header {
        let header = jws::decode_header_json(header_segment).map_err(DecodeFail::Decode)?;
        let algorithm = header_algorithm(&header)?;
        if !decode_validation.algorithms().contains(&algorithm) {
            return Err(decode_fail(ErrorKind::InvalidAlgorithm));
        }
        ensure_single_family_for_decode(decode_validation.algorithms())?;
        jws::validate_crit_header(&header, &[]).map_err(DecodeFail::Token)?;
        (Some(header), algorithm)
    } else {
        let summary = jws::resolve_header_alg_and_crit(header_segment)?;
        if !decode_validation.algorithms().contains(&summary.algorithm) {
            return Err(decode_fail(ErrorKind::InvalidAlgorithm));
        }
        ensure_single_family_for_decode(decode_validation.algorithms())?;
        if let Some(crit_val) = summary.crit {
            jws::validate_crit_value(&crit_val, &[]).map_err(DecodeFail::Token)?;
        }
        (None, summary.algorithm)
    };

    let signing_input = jws::signing_input_of(token, header_segment, payload_segment);
    if !jwt_crypto_verify(signature_segment, signing_input, decoding_key, algorithm)? {
        return Err(decode_fail(ErrorKind::InvalidSignature));
    }

    let signature = with_signature
        .then(|| URL_SAFE_NO_PAD.decode(signature_segment))
        .transpose()
        .map_err(|err| DecodeFail::Decode(err.to_string()))?;

    let payload = URL_SAFE_NO_PAD
        .decode(payload_segment)
        .map_err(|err| DecodeFail::Decode(err.to_string()))?;

    Ok(VerifiedTokenParts {
        header,
        payload,
        signature,
    })
}

fn verify_and_parse(
    token: &str,
    decoding_key: &DecodingKey,
    decode_validation: &DecodeValidation,
) -> Result<Vec<u8>, DecodeFail> {
    let parts = verify_and_parse_impl(token, decoding_key, decode_validation, false, false)?;
    Ok(parts.payload)
}

fn verify_and_parse_with_signature(
    token: &str,
    decoding_key: &DecodingKey,
    decode_validation: &DecodeValidation,
) -> Result<(Value, Vec<u8>, Vec<u8>), DecodeFail> {
    let parts = verify_and_parse_impl(token, decoding_key, decode_validation, true, true)?;
    Ok((
        parts.header.expect("with_header=true always returns Some"),
        parts.payload,
        parts
            .signature
            .expect("with_signature=true always returns Some"),
    ))
}

fn header_algorithm(header: &Value) -> Result<jsonwebtoken::Algorithm, DecodeFail> {
    let name = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| DecodeFail::Decode("missing field `alg` in JWT header".to_owned()))?;
    // An unusable `alg` has always surfaced as `DecodeError` on this path, and
    // that class is narrower than `InvalidTokenError`, so keep raising it.
    parse_algorithm_name(name).map_err(DecodeFail::Decode)
}

fn ensure_single_family_for_decode(
    algorithms: &[jsonwebtoken::Algorithm],
) -> Result<(), DecodeFail> {
    ensure_single_family(algorithms)
        .map(|_| ())
        .map_err(|_| decode_fail(ErrorKind::InvalidAlgorithm))
}

/// True when every algorithm in the allow-list is HMAC. Checked against the
/// caller's allow-list rather than the algorithm actually used, because for
/// `decode` the latter is only known after parsing the token header, which
/// happens inside the (possibly GIL-attached) verification step itself; an
/// HMAC-only allow-list already guarantees the verified algorithm is HMAC
/// too (`ensure_single_family_for_decode` rejects a mixed-family list).
fn algorithms_are_all_hmac(algorithms: &[jsonwebtoken::Algorithm]) -> bool {
    algorithms
        .iter()
        .all(|algorithm| algorithm_family(*algorithm) == KeyFamily::Hmac)
}

/// Releases the GIL around `f` unless `skip_detach` is set, in which case `f`
/// runs while still attached. HMAC sign/verify is fast enough (roughly a
/// microsecond) that `py.detach`'s release-and-reacquire can cost as much as
/// the operation itself, for negligible concurrency benefit on that single
/// call; RSA/EC/EdDSA operations are one to several orders of magnitude
/// slower and keep releasing the GIL unconditionally. See #124.
fn maybe_detach<T, F>(py: Python<'_>, skip_detach: bool, f: F) -> T
where
    F: pyo3::marker::Ungil + FnOnce() -> T,
    T: pyo3::marker::Ungil,
{
    if skip_detach {
        f()
    } else {
        py.detach(f)
    }
}

/// Length of URL-safe, unpadded base64 output for `n` input bytes.
fn base64_len_no_pad(n: usize) -> usize {
    (n / 3) * 4
        + match n % 3 {
            0 => 0,
            1 => 2,
            _ => 3,
        }
}

/// Base64url-encode `header` and `payload` directly into one pre-sized
/// `header.payload` string, instead of encoding each half into its own
/// `String` (via `Engine::encode`) and then copying both of those into a
/// third one with `format!`.
fn signing_input_string(header: &[u8], payload: &[u8]) -> String {
    let mut signing_input = String::with_capacity(
        base64_len_no_pad(header.len()) + 1 + base64_len_no_pad(payload.len()),
    );
    URL_SAFE_NO_PAD.encode_string(header, &mut signing_input);
    signing_input.push('.');
    URL_SAFE_NO_PAD.encode_string(payload, &mut signing_input);
    signing_input
}

/// Base64url-encode `payload` appending to a pre-encoded base64 `header_b64` directly into one pre-sized
/// `header.payload` string, skipping header base64 encoding and allocation.
fn signing_input_with_header_b64(header_b64: &str, payload: &[u8]) -> String {
    let mut signing_input =
        String::with_capacity(header_b64.len() + 1 + base64_len_no_pad(payload.len()));
    signing_input.push_str(header_b64);
    signing_input.push('.');
    URL_SAFE_NO_PAD.encode_string(payload, &mut signing_input);
    signing_input
}

/// The `aws_lc_rs` padding/digest scheme for an RSA/RSA-PSS algorithm.
#[cfg(feature = "aws_lc_rs")]
fn rsa_padding_for(algorithm: jsonwebtoken::Algorithm) -> &'static dyn RsaEncoding {
    use jsonwebtoken::Algorithm;
    match algorithm {
        Algorithm::RS256 => &RSA_PKCS1_SHA256,
        Algorithm::RS384 => &RSA_PKCS1_SHA384,
        Algorithm::RS512 => &RSA_PKCS1_SHA512,
        Algorithm::PS256 => &RSA_PSS_SHA256,
        Algorithm::PS384 => &RSA_PSS_SHA384,
        Algorithm::PS512 => &RSA_PSS_SHA512,
        other => unreachable!(
            "cached RSA signer requested for non-RSA algorithm {other:?}; \
             cached_rsa_encoding_key_from_py only returns Some for RSA family keys"
        ),
    }
}

/// Sign `message` with an already-parsed RSA key, skipping the per-call
/// `RsaKeyPair::from_der` parse (and key validation) that
/// `jsonwebtoken::crypto::sign` would otherwise redo on every call. See #120.
#[cfg(feature = "aws_lc_rs")]
fn sign_with_cached_rsa_key(
    key_pair: &RsaKeyPair,
    algorithm: jsonwebtoken::Algorithm,
    message: &[u8],
) -> PyResult<Vec<u8>> {
    let padding = rsa_padding_for(algorithm);
    let mut signature = vec![0u8; key_pair.public_modulus_len()];
    let rng = SystemRandom::new();
    key_pair
        .sign(padding, &rng, message, &mut signature)
        .map_err(|e| errors::encode_error(format!("failed to sign with RSA key: {e}")))?;
    Ok(signature)
}

/// Build a compact JWS (`header.payload.signature`) from already base64url-ready
/// JSON bytes, signing with a cached, pre-parsed RSA key.
#[cfg(feature = "aws_lc_rs")]
fn sign_compact_token_with_cached_rsa(
    mut token: String,
    algorithm: jsonwebtoken::Algorithm,
    key_pair: &RsaKeyPair,
) -> PyResult<String> {
    let signature = sign_with_cached_rsa_key(key_pair, algorithm, token.as_bytes())?;
    token.push('.');
    URL_SAFE_NO_PAD.encode_string(signature, &mut token);
    Ok(token)
}

#[pyfunction]
#[pyo3(signature = (payload, key, algorithm = "HS256", headers = None))]
pub fn encode(
    py: Python<'_>,
    payload: &Bound<'_, PyAny>,
    key: &Bound<'_, PyAny>,
    algorithm: &str,
    headers: Option<&Bound<'_, PyAny>>,
) -> PyResult<String> {
    let algorithm = parse_algorithm(algorithm)?;
    let claims = py_to_json_for_encode(payload)?;
    if !claims.is_object() {
        return Err(errors::encode_error("payload must be a JSON object"));
    }

    let claims_json = serde_json::to_vec(&claims)
        .map_err(|e| errors::encode_error(format!("failed to serialize claims: {e}")))?;

    let has_custom_headers = headers.is_some_and(|h| !h.is_none());

    let mut token = if !has_custom_headers {
        let header_b64 = jws::standard_header_base64(algorithm);
        signing_input_with_header_b64(header_b64, &claims_json)
    } else {
        let mut header = Header::new(algorithm);
        apply_headers(&mut header, headers, algorithm)?;
        let header_json = serde_json::to_vec(&header)
            .map_err(|e| errors::encode_error(format!("failed to serialize header: {e}")))?;
        signing_input_string(&header_json, &claims_json)
    };

    #[cfg(feature = "aws_lc_rs")]
    if let Some(rsa_key) = cached_rsa_encoding_key_from_py(key, algorithm)? {
        return py.detach(move || sign_compact_token_with_cached_rsa(token, algorithm, rsa_key));
    }

    let encoding_key = encoding_key_from_py(key, algorithm)?;
    let skip_detach = algorithm_family(algorithm) == KeyFamily::Hmac;

    maybe_detach(py, skip_detach, move || {
        let signature = jsonwebtoken::crypto::sign(token.as_bytes(), &encoding_key, algorithm)
            .map_err(errors::from_jwt_encode_error)?;
        token.push('.');
        token.push_str(&signature);
        Ok(token)
    })
}

#[pyfunction]
#[pyo3(signature = (
    token,
    key,
    algorithms,
    *,
    audience = None,
    issuer = None,
    subject = None,
    leeway = 0.0,
    options = None,
    require = None
))]
#[allow(clippy::too_many_arguments)]
pub fn decode(
    py: Python<'_>,
    token: &str,
    key: &Bound<'_, PyAny>,
    algorithms: Vec<String>,
    audience: Option<&Bound<'_, PyAny>>,
    issuer: Option<&Bound<'_, PyAny>>,
    subject: Option<String>,
    leeway: f64,
    options: Option<&Bound<'_, PyAny>>,
    require: Option<Vec<String>>,
) -> PyResult<Py<PyAny>> {
    let decode_validation = validation::build_validation(
        algorithms, audience, issuer, subject, leeway, options, require,
    )?;
    let decoding_key = decoding_key_from_py(key, decode_validation.algorithms())?;
    let skip_detach = algorithms_are_all_hmac(decode_validation.algorithms());

    let payload = maybe_detach(py, skip_detach, || {
        verify_and_parse(token, &decoding_key, &decode_validation)
    })
    .map_err(map_decode_fail)?;

    let claims = deserialize_claims_dict(py, &payload)
        .map_err(DecodeFail::Decode)
        .map_err(map_decode_fail)?;

    claims_validate::validate_claims_dict(&claims, &decode_validation)?;

    Ok(claims.into_any().unbind())
}

type DecodeVerifiedCompleteOutput = (Py<PyAny>, Py<PyAny>, Py<PyBytes>);

/// Verified decode for `decode_complete`: one full JWT parse via jsonwebtoken, plus a cheap
/// signature segment extraction (no duplicate header/payload JSON parse).
#[pyfunction]
#[pyo3(signature = (
    token,
    key,
    algorithms,
    *,
    audience = None,
    issuer = None,
    subject = None,
    leeway = 0.0,
    options = None,
    require = None,
    detached_payload = None
))]
#[allow(clippy::too_many_arguments)]
pub fn decode_verified_complete(
    py: Python<'_>,
    token: &str,
    key: &Bound<'_, PyAny>,
    algorithms: Vec<String>,
    audience: Option<&Bound<'_, PyAny>>,
    issuer: Option<&Bound<'_, PyAny>>,
    subject: Option<String>,
    leeway: f64,
    options: Option<&Bound<'_, PyAny>>,
    require: Option<Vec<String>>,
    detached_payload: Option<&Bound<'_, PyBytes>>,
) -> PyResult<DecodeVerifiedCompleteOutput> {
    let decode_validation = validation::build_validation(
        algorithms, audience, issuer, subject, leeway, options, require,
    )?;
    let decoding_key = decoding_key_from_py(key, decode_validation.algorithms())?;

    if let Some(payload) = detached_payload {
        return decode_rfc7797_verified_complete(
            py,
            token,
            payload.as_bytes(),
            &decode_validation,
            &decoding_key,
        );
    }

    let skip_detach = algorithms_are_all_hmac(decode_validation.algorithms());
    let (header, payload, signature) = maybe_detach(py, skip_detach, || {
        verify_and_parse_with_signature(token, &decoding_key, &decode_validation)
    })
    .map_err(map_decode_fail)?;

    let claims = deserialize_claims_dict(py, &payload)
        .map_err(DecodeFail::Decode)
        .map_err(map_decode_fail)?;

    claims_validate::validate_claims_dict(&claims, &decode_validation)?;

    let header_py = json_to_py(py, &header)?;
    let sig_py = PyBytes::new(py, &signature);
    Ok((claims.into_any().unbind(), header_py, sig_py.into()))
}

fn decode_rfc7797_verified_complete(
    py: Python<'_>,
    token: &str,
    detached_payload: &[u8],
    decode_validation: &validation::DecodeValidation,
    decoding_key: &jsonwebtoken::DecodingKey,
) -> PyResult<DecodeVerifiedCompleteOutput> {
    if detached_payload.len() > jws::MAX_COMPACT_JWT_BYTES {
        return Err(errors::decode_error(format!(
            "Detached payload exceeds maximum size ({} bytes)",
            jws::MAX_COMPACT_JWT_BYTES
        )));
    }

    let skip_detach = algorithms_are_all_hmac(decode_validation.algorithms());
    let (parts, signature) = maybe_detach(py, skip_detach, || -> Result<_, DecodeFail> {
        let parts = jws::parse_rfc7797_compact(token).map_err(DecodeFail::Token)?;

        let algorithm = header_algorithm(&parts.header)?;
        if !decode_validation.algorithms().contains(&algorithm) {
            return Err(decode_fail(ErrorKind::InvalidAlgorithm));
        }
        ensure_single_family_for_decode(decode_validation.algorithms())?;

        let signing_input = jws::signing_input_rfc7797(&parts.header_segment, detached_payload);
        if !jwt_crypto_verify(
            &parts.signature_segment,
            &signing_input,
            decoding_key,
            algorithm,
        )? {
            return Err(decode_fail(ErrorKind::InvalidSignature));
        }

        let signature = URL_SAFE_NO_PAD
            .decode(&parts.signature_segment)
            .map_err(|err| DecodeFail::Decode(err.to_string()))?;
        Ok((parts, signature))
    })
    .map_err(map_decode_fail)?;

    let claims = deserialize_claims_dict(py, detached_payload)
        .map_err(DecodeFail::Decode)
        .map_err(map_decode_fail)?;

    claims_validate::validate_claims_dict(&claims, decode_validation)?;

    let header_py = json_to_py(py, &parts.header)?;
    let sig_py = PyBytes::new(py, &signature);
    Ok((claims.into_any().unbind(), header_py, sig_py.into()))
}

#[pyfunction]
pub fn get_unverified_header(py: Python<'_>, token: &str) -> PyResult<Py<PyAny>> {
    let header = jws::parse_compact_header_json(token).map_err(errors::decode_error)?;
    json_to_py(py, &header)
}

#[pyfunction]
pub fn decode_unverified(py: Python<'_>, token: &str) -> PyResult<Py<PyAny>> {
    let (header_segment, payload_segment, _) =
        jws::split_compact_segments(token).map_err(errors::decode_error)?;
    if jws::match_standard_header(header_segment).is_none() {
        jws::decode_header_json(header_segment).map_err(errors::decode_error)?;
    }
    let payload = URL_SAFE_NO_PAD
        .decode(payload_segment)
        .map_err(|e| errors::decode_error(e.to_string()))?;

    let claims = deserialize_claims_dict(py, &payload).map_err(errors::decode_error)?;
    Ok(claims.into_any().unbind())
}

fn apply_headers(
    header: &mut Header,
    headers: Option<&Bound<'_, PyAny>>,
    algorithm: jsonwebtoken::Algorithm,
) -> PyResult<()> {
    let Some(headers) = headers else {
        return Ok(());
    };

    if headers.is_none() {
        return Ok(());
    }

    let value = py_to_json_for_encode(headers)?;
    let Some(object) = value.as_object() else {
        return Err(errors::encode_error("headers must be a JSON object"));
    };

    for (key, value) in object {
        match key.as_str() {
            "alg" => {
                let requested = value
                    .as_str()
                    .ok_or_else(|| errors::encode_error("headers['alg'] must be a string"))?;
                if requested != algorithm_name(algorithm) {
                    return Err(errors::invalid_algorithm(
                        "headers['alg'] cannot override the encode algorithm",
                    ));
                }
            }
            "typ" => header.typ = optional_string("typ", value)?,
            "cty" => header.cty = optional_string("cty", value)?,
            "kid" => header.kid = optional_string("kid", value)?,
            "jku" => header.jku = optional_string("jku", value)?,
            "x5u" => header.x5u = optional_string("x5u", value)?,
            "x5t" => header.x5t = optional_string("x5t", value)?,
            "x5t#S256" => header.x5t_s256 = optional_string("x5t#S256", value)?,
            "url" => header.url = optional_string("url", value)?,
            "nonce" => header.nonce = optional_string("nonce", value)?,
            "jwk" | "x5c" | "crit" | "enc" | "zip" => {
                return Err(errors::encode_error(format!(
                    "JWT header field '{key}' is not supported in encode headers (use supported string fields or custom string parameters)"
                )));
            }
            name => {
                header
                    .extras
                    .insert(name.to_owned(), custom_header_string(name, value)?);
            }
        }
    }

    Ok(())
}

fn optional_string(name: &str, value: &Value) -> PyResult<Option<String>> {
    if value.is_null() {
        return Ok(None);
    }

    value
        .as_str()
        .map(|value| Some(value.to_owned()))
        .ok_or_else(|| errors::encode_error(format!("headers['{name}'] must be a string or None")))
}

fn custom_header_string(name: &str, value: &Value) -> PyResult<String> {
    value.as_str().map(|s| s.to_owned()).ok_or_else(|| {
        errors::encode_error(format!(
            "headers['{name}'] must be a string for custom JWT header parameters"
        ))
    })
}

fn extract_payload_object_bytes<'a>(payload_json: &'a Bound<'_, PyAny>) -> PyResult<&'a [u8]> {
    let bytes = if let Ok(b) = payload_json.extract::<&'a [u8]>() {
        b
    } else if let Ok(s) = payload_json.extract::<&'a str>() {
        s.as_bytes()
    } else {
        return Err(errors::encode_error(
            "payload_json must be a UTF-8 str or bytes containing a JSON object",
        ));
    };

    let first = bytes.iter().find(|b| !b.is_ascii_whitespace());
    let last = bytes.iter().rfind(|b| !b.is_ascii_whitespace());

    if first != Some(&b'{') || last != Some(&b'}') {
        return Err(errors::encode_error(
            "Expecting a dict object, as JWT only supports JSON objects as payloads.",
        ));
    }

    Ok(bytes)
}

/// Encode a JWT from an already-serialized JSON object (str or bytes from Python) without DOM tree allocation.
#[pyfunction]
#[pyo3(signature = (payload_json, key, algorithm = "HS256", headers = None))]
pub fn encode_json(
    py: Python<'_>,
    payload_json: &Bound<'_, PyAny>,
    key: &Bound<'_, PyAny>,
    algorithm: &str,
    headers: Option<&Bound<'_, PyAny>>,
) -> PyResult<String> {
    let payload_bytes = extract_payload_object_bytes(payload_json)?;
    let algorithm = parse_algorithm(algorithm)?;

    let has_custom_headers = headers.is_some_and(|h| !h.is_none());

    let mut token = if !has_custom_headers {
        let header_b64 = jws::standard_header_base64(algorithm);
        signing_input_with_header_b64(header_b64, payload_bytes)
    } else {
        let mut header = Header::new(algorithm);
        apply_headers(&mut header, headers, algorithm)?;
        let header_json = serde_json::to_vec(&header)
            .map_err(|e| errors::encode_error(format!("failed to serialize header: {e}")))?;
        signing_input_string(&header_json, payload_bytes)
    };

    #[cfg(feature = "aws_lc_rs")]
    if let Some(rsa_key) = cached_rsa_encoding_key_from_py(key, algorithm)? {
        return py.detach(move || sign_compact_token_with_cached_rsa(token, algorithm, rsa_key));
    }

    let encoding_key = encoding_key_from_py(key, algorithm)?;
    let skip_detach = algorithm_family(algorithm) == KeyFamily::Hmac;

    maybe_detach(py, skip_detach, move || {
        let signature = jsonwebtoken::crypto::sign(token.as_bytes(), &encoding_key, algorithm)
            .map_err(errors::from_jwt_encode_error)?;
        token.push('.');
        token.push_str(&signature);
        Ok(token)
    })
}
