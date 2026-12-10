"""OxyJWT public API (PyJWT-shaped module surface)."""

__version__ = "0.9.0"

from ._oxyjwt import (
    DecodingKey,
    EncodingKey,
    decode_unverified,
    get_unverified_header,
)
from .api_jwt import PyJWT, decode, decode_complete, encode, encode_json
from .exceptions import (
    DecodeError,
    EncodeError,
    ExpiredSignatureError,
    ImmatureSignatureError,
    InvalidAlgorithmError,
    InvalidAudienceError,
    InvalidIssuedAtError,
    InvalidIssuerError,
    InvalidKeyError,
    InvalidSignatureError,
    InvalidSubjectError,
    InvalidTokenError,
    MissingRequiredClaimError,
    OxyJWTError,
    PyJWKClientConnectionError,
    PyJWKClientError,
    PyJWKError,
    PyJWKSetError,
    PyJWTError,
)
from .jwk import PyJWK, PyJWKSet
from .jwks_client import PyJWKClient
from .warnings import (
    InsecureDecodeWarning,
    InsecureJWKSUriWarning,
    PyJWKSetSkipWarning,
    RemovedInPyJWT3Warning,
)

__all__ = [
    "DecodeError",
    "DecodingKey",
    "EncodeError",
    "EncodingKey",
    "ExpiredSignatureError",
    "ImmatureSignatureError",
    "InsecureDecodeWarning",
    "InsecureJWKSUriWarning",
    "InvalidAlgorithmError",
    "InvalidAudienceError",
    "InvalidIssuedAtError",
    "InvalidIssuerError",
    "InvalidKeyError",
    "InvalidSignatureError",
    "InvalidSubjectError",
    "InvalidTokenError",
    "MissingRequiredClaimError",
    "OxyJWTError",
    "PyJWK",
    "PyJWKClient",
    "PyJWKClientConnectionError",
    "PyJWKClientError",
    "PyJWKError",
    "PyJWKSet",
    "PyJWKSetError",
    "PyJWKSetSkipWarning",
    "PyJWT",
    "PyJWTError",
    "RemovedInPyJWT3Warning",
    "__version__",
    "decode",
    "decode_complete",
    "decode_unverified",
    "encode",
    "encode_json",
    "get_unverified_header",
]
