"""Typing smoke checks for the public API (run under mypy in CI)."""

from __future__ import annotations

import ssl
from datetime import timedelta
from typing import Any

import oxyjwt
import oxyjwt._oxyjwt as _oxyjwt
from oxyjwt import (
    DecodingKey,
    EncodingKey,
    PyJWK,
    PyJWKClient,
    PyJWKSet,
    PyJWT,
    encode_json,
)


def exercise_public_api() -> None:
    tok: str = oxyjwt.encode(
        {"sub": "user", "exp": 9_999_999_999},
        "secret",
        algorithm="HS256",
        headers={"kid": "k1"},
    )
    tok_json: str = encode_json(
        b'{"sub": "user", "exp": 9999999999}',
        "secret",
        algorithm="HS256",
        headers={"kid": "k1"},
    )
    _ = tok_json, oxyjwt.encode_json('{"sub": "user"}', "secret")
    claims: dict[str, object] = oxyjwt.decode(
        tok,
        "secret",
        algorithms=["HS256"],
        audience="api",
        issuer="issuer",
        subject="user",
        leeway=timedelta(seconds=5),
        options={"strict_aud": False},
    )
    _ = claims["sub"]

    complete = oxyjwt.decode_complete(tok, "secret", algorithms=["HS256"])
    header: dict[str, object] = complete["header"]
    _ = complete["signature"], header

    inst = PyJWT(options={"verify_exp": False})
    _ = inst.encode({"a": 1}, "secret")
    _ = inst.encode_json('{"a": 1}', "secret")
    _ = inst.decode(tok, "secret", algorithms=["HS256"])

    enc = EncodingKey.from_secret(b"secret")
    _ = DecodingKey.from_rsa_pem(
        b"-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----\n"
    )
    _ = oxyjwt.encode({"x": 1}, enc, algorithm="HS256")

    jwk = PyJWK.from_dict({"kty": "oct", "k": "c2VjcmV0", "kid": "k1"})
    _ = jwk.key_id
    jwks = PyJWKSet.from_dict({"keys": [{"kty": "oct", "k": "c2VjcmV0", "kid": "k1"}]})
    _ = jwks["k1"].key

    client = PyJWKClient(
        "https://example.invalid/jwks.json",
        require_https=True,
        cache_keys=True,
        headers={"X-Custom": "1"},
        ssl_context=ssl.create_default_context(),
    )
    _ = client.get_jwk_set(refresh=False)

    _ = oxyjwt.get_unverified_header(tok)
    _ = oxyjwt.decode_unverified(tok)


def exercise_bytes_jwk_inputs() -> None:
    """JWK constructors accept raw UTF-8 bytes since 0.9.0 (CHANGELOG)."""
    raw = b'{"kty": "oct", "k": "c2VjcmV0", "kid": "k1"}'
    jwk = PyJWK(raw)
    jwk_json = PyJWK.from_json(raw)
    jwks = PyJWKSet.from_json(b'{"keys": [' + raw + b"]}")
    key: DecodingKey = jwk.key
    _ = key, jwk_json.key_id, jwks["k1"].key


def exercise_native_module_surface() -> None:
    """Pin the native module's declared return types (regression guard).

    Plain annotated assignments instead of ``typing.assert_type`` so the
    file keeps type-checking on Python 3.10 (``assert_type`` is 3.11+);
    a return-type regression to ``Any``/``None`` fails mypy here.
    """
    tok = oxyjwt.encode({"sub": "u"}, "secret", algorithm="HS256")
    claims: dict[str, Any] = _oxyjwt.decode(tok, b"secret", ["HS256"])
    header: dict[str, Any] = _oxyjwt.get_unverified_header(tok)
    unverified: dict[str, Any] = _oxyjwt.decode_unverified(tok)
    parsed: tuple[dict[str, Any], bytes, bytes] = _oxyjwt.jws_parse_compact(tok)
    _ = claims, header, unverified, parsed[0]
