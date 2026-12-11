"""Exception hierarchy (PyJWT-compatible)."""

from __future__ import annotations

from ._oxyjwt import (
    DecodeError,
    EncodeError,
    ExpiredSignatureError,
    ImmatureSignatureError,
    InvalidAlgorithmError,
    InvalidAudienceError,
    InvalidIssuedAtError,
    InvalidIssuerError,
    InvalidJTIError,
    InvalidKeyError,
    InvalidSignatureError,
    InvalidSubjectError,
    InvalidTokenError,
    MissingRequiredClaimError,
    OxyJWTError,
)

# PyJWT names this class PyJWTError; we keep the Rust type as OxyJWTError.
PyJWTError = OxyJWTError


def missing_required_claim(claim: str) -> MissingRequiredClaimError:
    """Build a PyJWT-shaped `MissingRequiredClaimError`.

    PyJWT's exception carries a `.claim` attribute and formats its message
    as `Token is missing the "aud" claim`; the Rust `create_exception!`
    class is single-message, so construct it here and attach the claim.
    Rust-side raise sites build the same shape via
    `errors::missing_required_claim`.
    """
    exc = MissingRequiredClaimError(f'Token is missing the "{claim}" claim')
    exc.claim = claim
    return exc

from oxyjwt.jwk_exc import (
    PyJWKClientConnectionError,
    PyJWKClientError,
    PyJWKError,
    PyJWKSetError,
)

__all__ = [
    "DecodeError",
    "EncodeError",
    "ExpiredSignatureError",
    "ImmatureSignatureError",
    "InvalidAlgorithmError",
    "InvalidAudienceError",
    "InvalidIssuedAtError",
    "InvalidIssuerError",
    "InvalidJTIError",
    "InvalidKeyError",
    "InvalidSignatureError",
    "InvalidSubjectError",
    "InvalidTokenError",
    "MissingRequiredClaimError",
    "OxyJWTError",
    "PyJWTError",
    "PyJWKError",
    "PyJWKSetError",
    "PyJWKClientError",
    "PyJWKClientConnectionError",
]
