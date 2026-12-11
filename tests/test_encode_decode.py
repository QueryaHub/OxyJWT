from __future__ import annotations

import time
import warnings
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from json import JSONEncoder

import orjson
import pytest

import oxyjwt


def _payload() -> dict[str, object]:
    return {
        "sub": "user-123",
        "role": "admin",
        "iss": "issuer",
        "aud": "api",
        "exp": int(time.time()) + 3600,
        "nbf": int(time.time()) - 1,
    }


def test_encode_datetime_claim_roundtrip() -> None:
    exp = datetime.now(timezone.utc)
    token = oxyjwt.encode(
        {"sub": "u", "exp": exp},
        "secret",
        algorithm="HS256",
    )
    decoded = oxyjwt.decode(
        token,
        "secret",
        algorithms=["HS256"],
        options={"verify_exp": False},
    )
    assert decoded["sub"] == "u"
    assert isinstance(decoded["exp"], int)


def test_decode_nested_claim_without_json_roundtrip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    roundtrips: list[int] = []
    original_loads = orjson.loads

    def tracking_loads(data: bytes | bytearray | memoryview) -> object:
        roundtrips.append(1)
        return original_loads(data)

    monkeypatch.setattr(orjson, "loads", tracking_loads)

    payload = {
        "sub": "user-123",
        "exp": int(time.time()) + 3600,
        "meta": {"role": "admin", "scopes": ["read", "write"]},
    }
    token = oxyjwt.encode(payload, "secret", algorithm="HS256")
    out = oxyjwt.decode_complete(
        token,
        "secret",
        algorithms=["HS256"],
        options={"verify_exp": False},
    )
    assert out["payload"]["meta"] == {"role": "admin", "scopes": ["read", "write"]}
    assert roundtrips == []


def test_decode_complete_returns_header_and_signature() -> None:
    token = oxyjwt.encode(_payload(), "secret", algorithm="HS256", headers={"kid": "k1"})
    out = oxyjwt.decode_complete(
        token,
        "secret",
        algorithms=["HS256"],
        audience="api",
        issuer="issuer",
    )
    assert out["payload"]["sub"] == "user-123"
    assert out["header"]["alg"] == "HS256"
    assert out["header"]["kid"] == "k1"
    assert isinstance(out["signature"], (bytes, bytearray, memoryview))
    assert len(out["signature"]) > 0


def test_hs256_roundtrip_with_raw_secret() -> None:
    token = oxyjwt.encode(_payload(), "secret", algorithm="HS256", headers={"kid": "key-1"})

    assert oxyjwt.get_unverified_header(token)["kid"] == "key-1"
    assert oxyjwt.decode(
        token,
        "secret",
        algorithms=["HS256"],
        audience="api",
        issuer="issuer",
    )["sub"] == "user-123"


@pytest.mark.parametrize("algorithm", ["HS256", "HS384", "HS512"])
def test_hmac_key_objects_roundtrip(algorithm: str) -> None:
    token = oxyjwt.encode(
        _payload(),
        oxyjwt.EncodingKey.from_secret("secret"),
        algorithm=algorithm,
    )

    decoded = oxyjwt.decode(
        token,
        oxyjwt.DecodingKey.from_secret("secret"),
        algorithms=[algorithm],
        audience="api",
        issuer="issuer",
    )

    assert decoded["role"] == "admin"


@pytest.mark.parametrize("algorithm", ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"])
def test_rsa_and_pss_roundtrip(algorithm: str, rsa_pair: object) -> None:
    token = oxyjwt.encode(_payload(), rsa_pair.encoding_key, algorithm=algorithm)
    decoded = oxyjwt.decode(
        token,
        rsa_pair.decoding_key,
        algorithms=[algorithm],
        audience="api",
        issuer="issuer",
    )

    assert decoded["sub"] == "user-123"


def test_es256_roundtrip(ec256_pair: object) -> None:
    token = oxyjwt.encode(_payload(), ec256_pair.encoding_key, algorithm="ES256")
    decoded = oxyjwt.decode(
        token,
        ec256_pair.decoding_key,
        algorithms=["ES256"],
        audience="api",
        issuer="issuer",
    )

    assert decoded["aud"] == "api"


def test_es384_roundtrip(ec384_pair: object) -> None:
    token = oxyjwt.encode(_payload(), ec384_pair.encoding_key, algorithm="ES384")
    decoded = oxyjwt.decode(
        token,
        ec384_pair.decoding_key,
        algorithms=["ES384"],
        audience="api",
        issuer="issuer",
    )

    assert decoded["iss"] == "issuer"


def test_eddsa_roundtrip(ed_pair: object) -> None:
    token = oxyjwt.encode(_payload(), ed_pair.encoding_key, algorithm="EdDSA")
    decoded = oxyjwt.decode(
        token,
        ed_pair.decoding_key,
        algorithms=["EdDSA"],
        audience="api",
        issuer="issuer",
    )

    assert decoded["role"] == "admin"


def test_decode_unverified_is_explicit() -> None:
    token = oxyjwt.encode(_payload(), "secret", algorithm="HS256")

    assert oxyjwt.decode_unverified(token)["sub"] == "user-123"


def _b64u(data: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def test_decode_unverified_rejects_non_object_header() -> None:
    """The header must still be a JSON object, even though its value is
    never read: `decode_unverified` never parses the header into
    `jsonwebtoken`'s typed `Header` struct, but still checks its shape.
    """
    header = _b64u(b"not-json-at-all")
    payload = _b64u(orjson.dumps({"sub": "u"}))
    token = f"{header}.{payload}.sig"
    with pytest.raises(oxyjwt.DecodeError):
        oxyjwt.decode_unverified(token)


def test_decode_unverified_accepts_unrecognized_alg() -> None:
    """`decode_unverified` only requires the header to be a JSON object,
    matching `get_unverified_header`, not a recognized `alg` name: nothing
    here is verified, so there is no security reason to be stricter about
    the header than the sibling method that returns it.
    """
    header = _b64u(orjson.dumps({"alg": "made-up-alg", "typ": "JWT"}))
    payload = _b64u(orjson.dumps({"sub": "u"}))
    token = f"{header}.{payload}.sig"
    assert oxyjwt.decode_unverified(token) == {"sub": "u"}
    assert oxyjwt.get_unverified_header(token) == {"alg": "made-up-alg", "typ": "JWT"}


def test_encode_deeply_nested_claims_rejected() -> None:
    nested: dict[str, object] = {"a": 1}
    current = nested
    for _ in range(150):
        next_dict: dict[str, object] = {}
        current["child"] = next_dict
        current = next_dict
    with pytest.raises(oxyjwt.EncodeError, match="maximum recursion depth"):
        oxyjwt._oxyjwt.encode(nested, "secret", "HS256")


@pytest.mark.parametrize("claim", ["exp", "iat", "nbf", "sub", "aud", "iss", "jti"])
def test_standard_claim_key_is_interned(claim: str) -> None:
    """A standard claim name comes back as the same interned `str` object
    pyo3 caches for it, matching a same-spelling literal by identity (`is`)
    rather than just equality.
    """
    token = oxyjwt.encode({claim: "v"}, "secret", "HS256")
    payload = oxyjwt.decode_unverified(token)
    (key,) = payload.keys()
    assert key is claim


@pytest.mark.parametrize("field", ["alg", "typ", "kid"])
def test_standard_header_key_is_interned(field: str) -> None:
    token = oxyjwt.encode({"sub": "u"}, "secret", "HS256", headers={"kid": "k1"})
    header = oxyjwt.get_unverified_header(token)
    (key,) = (k for k in header if k == field)
    assert key is field


def test_custom_claim_key_is_not_interned() -> None:
    """A key outside the standard list must still decode correctly, as an
    ordinary (uninterned) `str` rather than being pulled from the cache.
    """
    custom_key = "a_custom_claim"
    token = oxyjwt.encode({custom_key: "v"}, "secret", "HS256")
    payload = oxyjwt.decode_unverified(token)
    (key,) = payload.keys()
    assert key == custom_key
    assert key is not custom_key


def test_hmac_encode_decode_are_thread_safe_without_gil_release() -> None:
    """HS256 `encode`/`decode` no longer release the GIL around the native
    call (see #124). That is purely a scheduling change on the Rust side, but
    it is worth a concurrency regression test in its own right: each thread
    must still get back exactly the token/payload it asked for, with no
    cross-talk between threads sharing the same secret.
    """
    secret = "concurrent-hmac-secret-with-plenty-of-length"

    def roundtrip(i: int) -> bool:
        payload = {"sub": f"user-{i}", "n": i}
        for _ in range(200):
            token = oxyjwt.encode(payload, secret, "HS256")
            decoded = oxyjwt.decode(token, secret, algorithms=["HS256"])
            if decoded != payload:
                return False
        return True

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(roundtrip, range(32)))
    assert all(results)


def test_decode_complex_claims_streaming_deserialization() -> None:
    payload = {
        "sub": "user-456",
        "aud": "https://api.example.com",
        "iss": "https://auth.example.com",
        "exp": int(time.time()) + 3600,
        "bool_true": True,
        "bool_false": False,
        "null_val": None,
        "int_val": 42,
        "float_val": 3.14159,
        "nested_list": [1, "two", 3.0, [True, False, None]],
        "nested_dict": {
            "level1": {
                "level2": {
                    "tag": "deep",
                    "values": ["a", "b", "c"],
                }
            }
        },
        "unicode": "Привет, мир! 🚀 123",
    }
    secret = "test-secret-with-plenty-of-bytes-for-hs256-security"
    token = oxyjwt.encode(payload, secret, "HS256")
    decoded = oxyjwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        audience="https://api.example.com",
        issuer="https://auth.example.com",
    )
    assert decoded == payload


def test_encode_json_str_payload() -> None:
    payload_str = '{"sub": "user-1", "exp": 2000000000}'
    token = oxyjwt.encode_json(payload_str, "secret", algorithm="HS256")
    decoded = oxyjwt.decode(token, "secret", algorithms=["HS256"])
    assert decoded["sub"] == "user-1"
    assert decoded["exp"] == 2000000000


def test_encode_json_bytes_payload() -> None:
    payload_b = b'{"sub": "user-2", "role": "admin"}'
    token = oxyjwt.encode_json(payload_b, "secret")
    decoded = oxyjwt.decode(
        token,
        "secret",
        algorithms=["HS256"],
        options={"verify_exp": False},
    )
    assert decoded == {"sub": "user-2", "role": "admin"}


def test_encode_json_with_headers_and_key_objects() -> None:
    key = oxyjwt.EncodingKey.from_secret(b"secret-key-123456789012345678901234567890")
    token = oxyjwt.encode_json(
        '{"sub": "user-3"}',
        key,
        algorithm="HS256",
        headers={"kid": "key-id-99", "typ": "JWT"},
    )
    header = oxyjwt.get_unverified_header(token)
    assert header["kid"] == "key-id-99"
    assert header["typ"] == "JWT"
    decoded = oxyjwt.decode(
        token,
        "secret-key-123456789012345678901234567890",
        algorithms=["HS256"],
        options={"verify_exp": False},
    )
    assert decoded["sub"] == "user-3"


def test_encode_json_pyjwt_class_instance() -> None:
    inst = oxyjwt.PyJWT()
    token = inst.encode_json('{"sub": "user-4"}', "secret")
    decoded = inst.decode(token, "secret", algorithms=["HS256"], options={"verify_exp": False})
    assert decoded["sub"] == "user-4"


def test_encode_json_whitespace_tolerance() -> None:
    token = oxyjwt.encode_json("  \n\t {\"sub\": \"ws\"} \r\n ", "secret")
    decoded = oxyjwt.decode(token, "secret", algorithms=["HS256"], options={"verify_exp": False})
    assert decoded["sub"] == "ws"


def test_encode_json_invalid_payload_error() -> None:
    for invalid in ["[1, 2, 3]", "123", '"just-a-string"', "", "   "]:
        with pytest.raises(oxyjwt.EncodeError, match="Expecting a dict object"):
            oxyjwt.encode_json(invalid, "secret")

    with pytest.raises(oxyjwt.EncodeError, match="payload_json must be a UTF-8 str or bytes"):
        oxyjwt.encode_json(12345, "secret")  # type: ignore[arg-type]

    with pytest.raises(oxyjwt.EncodeError, match="payload_json must be a UTF-8 str or bytes"):
        oxyjwt.encode_json({"sub": "dict"}, "secret")  # type: ignore[arg-type]


def test_encode_json_algorithm_override_rejected() -> None:
    with pytest.raises(oxyjwt.InvalidAlgorithmError, match="cannot override"):
        oxyjwt.encode_json('{"sub": "u"}', "secret", algorithm="HS256", headers={"alg": "RS256"})


def test_encode_static_header_equivalence() -> None:
    payload = {"sub": "user-42", "scope": "read"}
    secret = "secret-key-32-bytes-long-for-test"
    token_default = oxyjwt.encode(payload, secret, algorithm="HS256")
    token_explicit = oxyjwt.encode(
        payload, secret, algorithm="HS256", headers={"typ": "JWT", "alg": "HS256"}
    )
    assert token_default == token_explicit
    assert oxyjwt.get_unverified_header(token_default) == {"typ": "JWT", "alg": "HS256"}


def test_encode_json_static_header_equivalence() -> None:
    payload_json = '{"sub":"user-42","scope":"read"}'
    secret = "secret-key-32-bytes-long-for-test"
    token_default = oxyjwt.encode_json(payload_json, secret, algorithm="HS256")
    token_explicit = oxyjwt.encode_json(
        payload_json, secret, algorithm="HS256", headers={"typ": "JWT", "alg": "HS256"}
    )
    assert token_default == token_explicit


def test_sub_non_string_rejected_by_rust() -> None:
    secret = "secret-key-32-bytes-long-for-test"
    token_int_sub = oxyjwt.encode_json('{"sub": 123}', secret)
    with pytest.raises(oxyjwt.InvalidSubjectError, match="Subject must be a string"):
        oxyjwt.decode(token_int_sub, secret, algorithms=["HS256"])

    token_list_sub = oxyjwt.encode_json('{"sub": ["admin"]}', secret)
    with pytest.raises(oxyjwt.InvalidSubjectError, match="Subject must be a string"):
        oxyjwt.decode(token_list_sub, secret, algorithms=["HS256"])


def test_unrequested_aud_rejected_by_rust() -> None:
    secret = "secret-key-32-bytes-long-for-test"
    token_with_aud = oxyjwt.encode_json('{"sub": "u", "aud": "api"}', secret)
    with pytest.raises(oxyjwt.InvalidAudienceError, match="Invalid audience"):
        oxyjwt.decode(token_with_aud, secret, algorithms=["HS256"])






def test_decode_extra_kwargs_warns_removed_in_pyjwt3() -> None:
    # The kwargs deprecation fires on both decode and decode_complete.
    token = oxyjwt.encode({"sub": "u"}, "secret")
    with pytest.warns(oxyjwt.RemovedInPyJWT3Warning, match="is deprecated"):
        oxyjwt.decode(token, "secret", algorithms=["HS256"], bogus=1)
    with pytest.warns(oxyjwt.RemovedInPyJWT3Warning, match="is deprecated"):
        oxyjwt.decode_complete(token, "secret", algorithms=["HS256"], bogus=1)


def test_decode_verify_mismatch_warns_deprecation() -> None:
    # `verify=` only warns when it disagrees with the effective
    # verify_signature option (PyJWT 2.x parity).
    token = oxyjwt.encode({"sub": "u"}, "secret")
    with pytest.warns(DeprecationWarning, match="`verify` argument"):
        oxyjwt.decode(token, "secret", algorithms=["HS256"], verify=False)
    with pytest.warns(DeprecationWarning, match="`verify` argument"):
        oxyjwt.decode_complete(
            token, "secret", algorithms=["HS256"], verify=False
        )
    # A matching verify= is silent.
    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        oxyjwt.decode(token, "secret", algorithms=["HS256"], verify=True)


def test_decode_complete_detached_payload_must_be_bytes() -> None:
    token = oxyjwt.encode({"sub": "u"}, "secret")
    with pytest.raises(TypeError, match="detached_payload must be bytes"):
        oxyjwt.decode_complete(
            token,
            "secret",
            algorithms=["HS256"],
            detached_payload="str",  # type: ignore[arg-type]
        )


def test_json_encoder_default_hook_roundtrip() -> None:
    # A custom (non-orjson-native) object goes through the json_encoder's
    # default() hook — pins the contract that the hook is wired into
    # orjson's default= callback.
    class Marker:
        pass

    class MarkerEncoder(JSONEncoder):
        def default(self, o: object) -> object:
            if isinstance(o, Marker):
                return "marker!"
            return super().default(o)

    payload = {"m": Marker(), "exp": int(time.time()) + 300}
    token = oxyjwt.encode(
        payload,
        "secret",
        algorithm="HS256",
        json_encoder=MarkerEncoder,
    )
    claims = oxyjwt.decode(token, "secret", algorithms=["HS256"])
    assert claims["m"] == "marker!"
