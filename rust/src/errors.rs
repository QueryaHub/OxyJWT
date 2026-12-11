use jsonwebtoken::errors::{new_error, Error, ErrorKind};
use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;

/// Failure from a decode step that runs with the GIL released.
///
/// Keeping the variants typed (instead of matching on message text) means the
/// Python exception class is chosen from the failure itself.
#[derive(Debug)]
pub enum DecodeFail {
    Jwt(Error),
    Decode(String),
    Token(String),
}

impl From<Error> for DecodeFail {
    fn from(err: Error) -> Self {
        DecodeFail::Jwt(err)
    }
}

pub fn decode_fail(kind: ErrorKind) -> DecodeFail {
    DecodeFail::Jwt(new_error(kind))
}

pub fn map_decode_fail(fail: DecodeFail) -> PyErr {
    match fail {
        DecodeFail::Jwt(err) => from_jwt_decode_error(err),
        DecodeFail::Decode(message) => decode_error(message),
        DecodeFail::Token(message) => invalid_token(message),
    }
}

// Mirrors PyJWT: InvalidTokenError -> DecodeError -> InvalidSignatureError
create_exception!(_oxyjwt, OxyJWTError, PyException);
create_exception!(_oxyjwt, InvalidTokenError, OxyJWTError);
create_exception!(_oxyjwt, DecodeError, InvalidTokenError);
create_exception!(_oxyjwt, InvalidSignatureError, DecodeError);
create_exception!(_oxyjwt, ExpiredSignatureError, InvalidTokenError);
create_exception!(_oxyjwt, ImmatureSignatureError, InvalidTokenError);
create_exception!(_oxyjwt, InvalidAudienceError, InvalidTokenError);
create_exception!(_oxyjwt, InvalidIssuerError, InvalidTokenError);
create_exception!(_oxyjwt, InvalidIssuedAtError, InvalidTokenError);
create_exception!(_oxyjwt, InvalidSubjectError, InvalidTokenError);
create_exception!(_oxyjwt, InvalidJTIError, InvalidTokenError);
create_exception!(_oxyjwt, InvalidAlgorithmError, InvalidTokenError);
create_exception!(_oxyjwt, MissingRequiredClaimError, InvalidTokenError);
create_exception!(_oxyjwt, EncodeError, OxyJWTError);
create_exception!(_oxyjwt, InvalidKeyError, OxyJWTError);

pub fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();

    m.add("OxyJWTError", py.get_type::<OxyJWTError>())?;
    m.add("InvalidTokenError", py.get_type::<InvalidTokenError>())?;
    m.add("DecodeError", py.get_type::<DecodeError>())?;
    m.add(
        "InvalidSignatureError",
        py.get_type::<InvalidSignatureError>(),
    )?;
    m.add(
        "ExpiredSignatureError",
        py.get_type::<ExpiredSignatureError>(),
    )?;
    m.add(
        "ImmatureSignatureError",
        py.get_type::<ImmatureSignatureError>(),
    )?;
    m.add(
        "InvalidAudienceError",
        py.get_type::<InvalidAudienceError>(),
    )?;
    m.add("InvalidIssuerError", py.get_type::<InvalidIssuerError>())?;
    m.add(
        "InvalidIssuedAtError",
        py.get_type::<InvalidIssuedAtError>(),
    )?;
    m.add("InvalidSubjectError", py.get_type::<InvalidSubjectError>())?;
    m.add("InvalidJTIError", py.get_type::<InvalidJTIError>())?;
    m.add(
        "InvalidAlgorithmError",
        py.get_type::<InvalidAlgorithmError>(),
    )?;
    m.add(
        "MissingRequiredClaimError",
        py.get_type::<MissingRequiredClaimError>(),
    )?;
    m.add("EncodeError", py.get_type::<EncodeError>())?;
    m.add("InvalidKeyError", py.get_type::<InvalidKeyError>())?;

    Ok(())
}

pub fn encode_error(message: impl Into<String>) -> PyErr {
    EncodeError::new_err(message.into())
}

/// PyJWT-shaped `MissingRequiredClaimError`: message
/// `Token is missing the "aud" claim` plus a `.claim` attribute carrying
/// the claim name. The attribute is set on the exception instance so
/// `except MissingRequiredClaimError as e: e.claim` works like PyJWT's.
pub fn missing_required_claim(claim: &str) -> PyErr {
    Python::attach(|py| {
        let err =
            MissingRequiredClaimError::new_err(format!("Token is missing the \"{claim}\" claim"));
        let value = err.value(py);
        let _ = value.as_any().setattr("claim", claim);
        err
    })
}

pub fn decode_error(message: impl Into<String>) -> PyErr {
    DecodeError::new_err(message.into())
}

pub fn invalid_token(message: impl Into<String>) -> PyErr {
    InvalidTokenError::new_err(message.into())
}

pub fn invalid_key(message: impl Into<String>) -> PyErr {
    InvalidKeyError::new_err(message.into())
}

pub fn invalid_algorithm(message: impl Into<String>) -> PyErr {
    InvalidAlgorithmError::new_err(message.into())
}

pub fn from_jwt_decode_error(err: Error) -> PyErr {
    use jsonwebtoken::errors::ErrorKind;
    let kind = err.kind();
    let message = err.to_string();

    match kind {
        ErrorKind::ExpiredSignature => ExpiredSignatureError::new_err(message),
        ErrorKind::ImmatureSignature => ImmatureSignatureError::new_err(message),
        ErrorKind::InvalidSignature => InvalidSignatureError::new_err(message),
        ErrorKind::InvalidAudience => InvalidAudienceError::new_err("Invalid audience"),
        ErrorKind::InvalidIssuer => InvalidIssuerError::new_err("Invalid issuer"),
        ErrorKind::InvalidSubject => InvalidSubjectError::new_err("Subject doesn't match"),
        ErrorKind::MissingRequiredClaim(claim) => missing_required_claim(claim.as_str()),
        ErrorKind::InvalidAlgorithm
        | ErrorKind::InvalidAlgorithmName
        | ErrorKind::MissingAlgorithm => InvalidAlgorithmError::new_err(message),
        ErrorKind::Json(_)
        | ErrorKind::Utf8(_)
        | ErrorKind::Base64(_)
        | ErrorKind::InvalidClaimFormat(_) => DecodeError::new_err(message),
        ErrorKind::InvalidToken => InvalidTokenError::new_err(message),
        ErrorKind::InvalidEcdsaKey
        | ErrorKind::InvalidEddsaKey
        | ErrorKind::InvalidKeyFormat
        | ErrorKind::InvalidRsaKey(_) => InvalidKeyError::new_err(message),
        _ => InvalidTokenError::new_err(message),
    }
}

pub fn from_jwt_encode_error(err: Error) -> PyErr {
    // Match ErrorKind variants like from_jwt_decode_error does; the old
    // Debug-string heuristic silently re-routed classes on upstream
    // renames (and mapped RsaFailedSigning — a valid key that failed to
    // sign — to InvalidKeyError).
    let message = err.to_string();
    match err.kind() {
        ErrorKind::InvalidEcdsaKey
        | ErrorKind::InvalidEddsaKey
        | ErrorKind::InvalidKeyFormat
        | ErrorKind::InvalidRsaKey(_) => InvalidKeyError::new_err(message),
        ErrorKind::InvalidAlgorithm | ErrorKind::InvalidAlgorithmName => {
            InvalidAlgorithmError::new_err(message)
        }
        _ => EncodeError::new_err(message),
    }
}
