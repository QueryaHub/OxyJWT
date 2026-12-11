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
    InvalidJTIError,
    InvalidKeyError,
    InvalidSignatureError,
    InvalidSubjectError,
    InvalidTokenError,
    MissingRequiredClaimError,
    OxyJWTError,
    PyJWTError,
    PyJWKClientConnectionError,
    PyJWKClientError,
    PyJWKError,
    PyJWKSetError,
)
from .jwk import PyJWK, PyJWKSet
from .jwks_client import PyJWKClient
from .warnings import (
    InsecureDecodeWarning,
    InsecureJWKSUriWarning,
    InsecureKeyLengthWarning,
    PyJWKSetSkipWarning,
    RemovedInPyJWT3Warning,
)

__all__ = [
    "__version__",
    "DecodingKey",
    "EncodeError",
    "EncodingKey",
    "PyJWK",
    "PyJWKClient",
    "PyJWKClientConnectionError",
    "PyJWKClientError",
    "PyJWKError",
    "PyJWKSet",
    "PyJWKSetError",
    "PyJWT",
    "DecodeError",
    "ExpiredSignatureError",
    "ImmatureSignatureError",
    "InsecureDecodeWarning",
    "InsecureJWKSUriWarning",
    "InsecureKeyLengthWarning",
    "PyJWKSetSkipWarning",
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
    "RemovedInPyJWT3Warning",
    "decode",
    "decode_complete",
    "decode_unverified",
    "encode",
    "encode_json",
    "get_unverified_header",
]
