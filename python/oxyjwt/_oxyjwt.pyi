from __future__ import annotations

from typing import TYPE_CHECKING, Any, Mapping, Sequence


# PyJWT-style: InvalidTokenError is the base for token handling errors; DecodeError
# and others nest under it; InvalidSignatureError nests under DecodeError.
class OxyJWTError(Exception): ...
class InvalidTokenError(OxyJWTError): ...
class DecodeError(InvalidTokenError): ...
class InvalidSignatureError(DecodeError): ...
class ExpiredSignatureError(InvalidTokenError): ...
class ImmatureSignatureError(InvalidTokenError): ...
class InvalidAudienceError(InvalidTokenError): ...
class InvalidIssuerError(InvalidTokenError): ...
class InvalidJTIError(InvalidTokenError): ...
class InvalidSubjectError(InvalidTokenError): ...
class InvalidAlgorithmError(InvalidTokenError): ...
class InvalidIssuedAtError(InvalidTokenError): ...

class MissingRequiredClaimError(InvalidTokenError):
    # Set on the instance by errors::missing_required_claim /
    # exceptions.missing_required_claim; PyJWT-shaped .claim attribute.
    if TYPE_CHECKING:
        claim: str
class EncodeError(OxyJWTError): ...
class InvalidKeyError(OxyJWTError): ...


class EncodingKey:
    @staticmethod
    def from_secret(secret: str | bytes) -> EncodingKey: ...
    @staticmethod
    def from_rsa_pem(pem: str | bytes) -> EncodingKey: ...
    @staticmethod
    def from_ec_pem(pem: str | bytes) -> EncodingKey: ...
    @staticmethod
    def from_ed_pem(pem: str | bytes) -> EncodingKey: ...
    @property
    def hmac_secret_len(self) -> int | None: ...


class DecodingKey:
    @staticmethod
    def from_secret(secret: str | bytes) -> DecodingKey: ...
    @staticmethod
    def from_rsa_pem(pem: str | bytes) -> DecodingKey: ...
    @staticmethod
    def from_ec_pem(pem: str | bytes) -> DecodingKey: ...
    @staticmethod
    def from_ed_pem(pem: str | bytes) -> DecodingKey: ...
    @staticmethod
    def from_jwk(jwk: str | bytes | Mapping[str, Any]) -> DecodingKey: ...


def encode(
    payload: Mapping[str, Any],
    key: str | bytes | EncodingKey,
    algorithm: str = "HS256",
    headers: Mapping[str, Any] | None = None,
) -> str: ...


def encode_json(
    payload_json: str | bytes,
    key: str | bytes | EncodingKey,
    algorithm: str = "HS256",
    headers: Mapping[str, Any] | None = None,
) -> str: ...


def decode(
    token: str,
    key: str | bytes | DecodingKey,
    algorithms: Sequence[str],
    *,
    audience: str | Sequence[str] | None = None,
    issuer: str | Sequence[str] | None = None,
    subject: str | None = None,
    leeway: float = 0.0,
    options: Mapping[str, Any] | None = None,
    require: Sequence[str] | None = None,
) -> dict[str, Any]: ...


def decode_verified_complete(
    token: str,
    key: str | bytes | DecodingKey,
    algorithms: Sequence[str],
    *,
    audience: str | Sequence[str] | None = None,
    issuer: str | Sequence[str] | None = None,
    subject: str | None = None,
    leeway: float = 0.0,
    options: Mapping[str, Any] | None = None,
    require: Sequence[str] | None = None,
    detached_payload: bytes | None = None,
) -> tuple[dict[str, Any], dict[str, Any], bytes]: ...


def jws_parse_compact(
    token: str,
) -> tuple[dict[str, Any], bytes, bytes]: ...


def get_unverified_header(token: str) -> dict[str, Any]: ...
def decode_unverified(token: str) -> dict[str, Any]: ...
