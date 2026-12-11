"""RFC 7797 detached payload decode (issue #26)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

import jwt
import pytest
from jwt.api_jws import PyJWS

import oxyjwt


def _make_rfc7797_token(
    payload: dict[str, object] | None = None,
    secret: bytes = b"secret",
) -> tuple[str, bytes]:
    body = json.dumps(
        payload or {"sub": "u", "exp": int(time.time()) + 300},
        separators=(",", ":"),
    ).encode()
    jws = PyJWS()
    token = jws.encode(
        body,
        secret,
        algorithm="HS256",
        headers={"b64": False, "crit": ["b64"]},
        is_payload_detached=True,
    )
    return token, body


def test_detached_decode_parity_with_pyjwt() -> None:
    token, payload = _make_rfc7797_token()
    expected = jwt.decode(
        token, "secret", algorithms=["HS256"], detached_payload=payload
    )
    assert (
        oxyjwt.decode(
            token, "secret", algorithms=["HS256"], detached_payload=payload
        )
        == expected
    )


def test_detached_decode_complete_shape() -> None:
    token, payload = _make_rfc7797_token()
    out = oxyjwt.decode_complete(
        token, "secret", algorithms=["HS256"], detached_payload=payload
    )
    assert out["payload"]["sub"] == "u"
    assert out["header"]["b64"] is False
    assert "b64" in out["header"]["crit"]
    assert isinstance(out["signature"], (bytes, bytearray))


def test_detached_requires_payload_when_b64_false() -> None:
    token, _ = _make_rfc7797_token()
    with pytest.raises(oxyjwt.DecodeError, match="detached_payload"):
        oxyjwt.decode(token, "secret", algorithms=["HS256"])


def test_detached_wrong_payload_fails_verification() -> None:
    token, payload = _make_rfc7797_token()
    tampered = json.dumps({"sub": "other", "exp": 9_999_999_999}).encode()
    with pytest.raises(oxyjwt.InvalidSignatureError):
        oxyjwt.decode(
            token, "secret", algorithms=["HS256"], detached_payload=tampered
        )


def test_detached_expired_payload_rejected_in_rust() -> None:
    token, payload = _make_rfc7797_token({"sub": "u", "exp": 1})
    with pytest.raises(oxyjwt.ExpiredSignatureError):
        oxyjwt.decode(
            token, "secret", algorithms=["HS256"], detached_payload=payload
        )


def test_get_unverified_header_rfc7797() -> None:
    token, _ = _make_rfc7797_token()
    header = oxyjwt.get_unverified_header(token)
    assert header["alg"] == "HS256"
    assert header["b64"] is False


def test_detached_rejects_unsupported_crit_parameter() -> None:
    body = json.dumps({"sub": "u", "exp": 9_999_999_999}).encode()
    jws = PyJWS()
    token = jws.encode(
        body,
        b"secret",
        algorithm="HS256",
        headers={"b64": False, "crit": ["b64", "unsupported_extension"]},
        is_payload_detached=True,
    )
    with pytest.raises(oxyjwt.InvalidTokenError, match="Unsupported critical header"):
        oxyjwt.decode(
            token, "secret", algorithms=["HS256"], detached_payload=body
        )



def test_unverified_decode_requires_detached_payload() -> None:
    # PyJWT errors on unverified decode of a b64:false token without the
    # external payload; OxyJWT used to silently return empty claims.
    token, body = _make_rfc7797_token()
    opts = {"verify_signature": False}
    with pytest.raises(oxyjwt.DecodeError, match="detached_payload"):
        oxyjwt.decode_complete(
            token, "secret", options=opts, detached_payload=None
        )
    with pytest.raises(jwt.DecodeError, match="detached_payload"):
        jwt.decode_complete(
            token, "secret", algorithms=["HS256"], options=opts
        )
    out = oxyjwt.decode_complete(
        token, "secret", options=opts, detached_payload=body
    )
    expected = jwt.decode_complete(
        token, "secret", algorithms=["HS256"], options=opts, detached_payload=body
    )
    assert out["payload"] == expected["payload"]
    # decode() goes through the same path.
    with pytest.raises(oxyjwt.DecodeError, match="detached_payload"):
        oxyjwt.decode(token, "secret", algorithms=["HS256"], options=opts)


def test_unverified_b64_false_requires_crit_b64() -> None:
    # b64:false without "b64" listed in crit: PyJWT raises
    # InvalidTokenError before any signature work; unverified decode must
    # match instead of accepting the header.
    header_b64 = base64.urlsafe_b64encode(
        json.dumps({"alg": "HS256", "b64": False}).encode()
    ).rstrip(b"=")
    body = b'{"sub":"u"}'
    sig = hmac.new(
        b"secret", header_b64 + b"." + body, hashlib.sha256
    ).digest()
    token = (
        header_b64
        + b"."
        + b"."
        + base64.urlsafe_b64encode(sig).rstrip(b"=")
    ).decode()
    opts = {"verify_signature": False}
    with pytest.raises(oxyjwt.InvalidTokenError, match="listed in 'crit'"):
        oxyjwt.decode_complete(
            token, "secret", options=opts, detached_payload=body
        )
    with pytest.raises(jwt.InvalidTokenError, match="listed in 'crit'"):
        jwt.decode_complete(
            token, "secret", algorithms=["HS256"], options=opts, detached_payload=body
        )
