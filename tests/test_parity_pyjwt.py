from __future__ import annotations

import base64
import json
import time
import uuid
import warnings
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from json import JSONEncoder

import jwt
import jwt.api_jwt as pyjwt_api
import pytest

import oxyjwt


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def test_hs256_encode_decode_parity() -> None:
    payload = {
        "sub": "1",
        "exp": int(time.time()) + 300,
    }
    k = "s3cr3t"
    t_j = jwt.encode(payload, k, algorithm="HS256")
    t_o = oxyjwt.encode(payload, k, algorithm="HS256")
    o_j = jwt.decode(
        t_j,
        k,
        algorithms=["HS256"],
        options={"verify_signature": True},
    )
    o_o = oxyjwt.decode(
        t_j,
        k,
        algorithms=["HS256"],
    )
    assert o_j == o_o
    oxyjwt.decode(t_o, k, algorithms=["HS256"])  # must round-trip oxy token


def test_decode_unverified_parity() -> None:
    payload = {"a": 1, "exp": 9_999_999_999}
    t = oxyjwt.encode(payload, "k", algorithm="HS256")
    assert jwt.decode(
        t,
        options={"verify_signature": False},
    ) == oxyjwt.decode(
        t,
        "k",
        options={
            "verify_signature": False,
            "verify_exp": False,
            "verify_nbf": False,
            "verify_iat": False,
            "verify_aud": False,
            "verify_iss": False,
        },
    )


def test_exception_hierarchy_matches_pyjwt_names() -> None:
    import jwt.exceptions as je

    assert issubclass(oxyjwt.InvalidSignatureError, oxyjwt.DecodeError)
    assert issubclass(oxyjwt.DecodeError, oxyjwt.InvalidTokenError)
    assert issubclass(oxyjwt.ExpiredSignatureError, oxyjwt.InvalidTokenError)
    # Same general shape as PyJWT (names differ: PyJWTError vs OxyJWTError).
    assert issubclass(oxyjwt.InvalidTokenError, oxyjwt.PyJWTError)
    assert issubclass(je.InvalidTokenError, je.PyJWTError)
    assert issubclass(je.DecodeError, je.InvalidTokenError)
    assert issubclass(je.InvalidSignatureError, je.DecodeError)


def test_audience_decode_parity() -> None:
    secret = "hmac-secret-32-bytes-long-ok!!!"
    payload = {
        "sub": "u",
        "aud": "api",
        "exp": int(time.time()) + 600,
    }
    token = jwt.encode(payload, secret, algorithm="HS256")
    opts: dict = {}
    assert jwt.decode(
        token, secret, algorithms=["HS256"], audience="api", options=opts
    ) == oxyjwt.decode(
        token, secret, algorithms=["HS256"], audience="api", options=opts
    )


def test_strict_aud_decode_parity() -> None:
    secret = "hmac-secret-32-bytes-long-ok!!!"
    payload = {
        "sub": "u",
        "aud": "api",
        "exp": int(time.time()) + 600,
    }
    token = jwt.encode(payload, secret, algorithm="HS256")
    opts = {"strict_aud": True}
    assert jwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        audience="api",
        options=opts,
    ) == oxyjwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        audience="api",
        options=opts,
    )

    list_aud_token = jwt.encode(
        {**payload, "aud": ["api", "other"]},
        secret,
        algorithm="HS256",
    )
    with pytest.raises(jwt.InvalidAudienceError):
        jwt.decode(
            list_aud_token,
            secret,
            algorithms=["HS256"],
            audience="api",
            options=opts,
        )
    with pytest.raises(oxyjwt.InvalidAudienceError):
        oxyjwt.decode(
            list_aud_token,
            secret,
            algorithms=["HS256"],
            audience="api",
            options=opts,
        )


def test_issuer_decode_parity() -> None:
    secret = "hmac-secret-32-bytes-long-ok!!!"
    payload = {
        "sub": "u",
        "iss": "https://issuer.example",
        "exp": int(time.time()) + 600,
    }
    token = jwt.encode(payload, secret, algorithm="HS256")
    assert jwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        issuer="https://issuer.example",
    ) == oxyjwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        issuer="https://issuer.example",
    )


def test_issuer_list_decode_parity() -> None:
    secret = "hmac-secret-32-bytes-long-ok!!!"
    payload = {
        "sub": "u",
        "iss": "https://issuer.example",
        "exp": int(time.time()) + 600,
    }
    token = jwt.encode(payload, secret, algorithm="HS256")
    issuers = ["https://issuer.example", "https://backup.example"]
    assert jwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        issuer=issuers,
    ) == oxyjwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        issuer=issuers,
    )


def test_subject_decode_parity() -> None:
    secret = "hmac-secret-32-bytes-long-ok!!!"
    payload = {
        "sub": "user-42",
        "exp": int(time.time()) + 600,
    }
    token = jwt.encode(payload, secret, algorithm="HS256")
    assert jwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        subject="user-42",
    ) == oxyjwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        subject="user-42",
    )


def test_require_claim_parity() -> None:
    secret = "hmac-secret-32-bytes-long-ok!!!"
    payload = {
        "sub": "u",
        "custom": 1,
        "exp": 9_999_999_999,
    }
    token = jwt.encode(payload, secret, algorithm="HS256")
    options = {
        "verify_signature": True,
        "verify_exp": False,
        "verify_nbf": False,
        "verify_iat": False,
        "require": ["sub", "custom"],
    }
    assert jwt.decode(
        token, secret, algorithms=["HS256"], options=options
    ) == oxyjwt.decode(token, secret, algorithms=["HS256"], options=options)


def test_falsy_aud_parity() -> None:
    # PyJWT treats a falsy aud claim as absent: it passes when no audience
    # is expected. The Rust path used to reject ""/[] with
    # InvalidAudienceError while OxyJWT's own Python path accepted them.
    secret = "hmac-secret-32-bytes-long-ok!!!"
    exp = int(time.time()) + 600
    for aud in ("", [], None, 0, False):
        payload = {"sub": "u", "exp": exp, "aud": aud}
        token = jwt.encode(payload, secret, algorithm="HS256")
        oxy_token = oxyjwt.encode(payload, secret, algorithm="HS256")
        assert jwt.decode(
            token, secret, algorithms=["HS256"]
        )["sub"] == "u"
        assert oxyjwt.decode(
            oxy_token, secret, algorithms=["HS256"]
        )["sub"] == "u"

    # Non-falsy aud with no expected audience still rejects in both.
    token = oxyjwt.encode(
        {"sub": "u", "exp": exp, "aud": "api"}, secret, algorithm="HS256"
    )
    with pytest.raises(oxyjwt.InvalidAudienceError):
        oxyjwt.decode(token, secret, algorithms=["HS256"])

    # Falsy aud with an expected audience: MissingRequiredClaim in both.
    token = oxyjwt.encode(
        {"sub": "u", "exp": exp, "aud": ""}, secret, algorithm="HS256"
    )
    with pytest.raises(oxyjwt.MissingRequiredClaimError):
        oxyjwt.decode(token, secret, algorithms=["HS256"], audience="api")
def test_negative_and_bool_numeric_claims_parity() -> None:
    # PyJWT runs int(payload[claim]): bools become 1/0, floats truncate
    # toward zero and negatives are accepted. The Rust numeric-claim
    # parser used to reject bools and negatives with DecodeError, so
    # `except ExpiredSignatureError` handlers broke against oxyjwt.
    secret = "hmac-secret-32-bytes-long-ok!!!"
    now = int(time.time())

    def outcomes(payload: dict) -> tuple:
        token = jwt.encode(payload, secret, algorithm="HS256")
        oxy_token = oxyjwt.encode(payload, secret, algorithm="HS256")

        def run(fn, t: str):
            try:
                return ("ok", fn(t))
            except Exception as e:
                return ("err", type(e).__name__)

        return (
            run(
                lambda t: jwt.decode(t, secret, algorithms=["HS256"]), token
            ),
            run(
                lambda t: oxyjwt.decode(t, secret, algorithms=["HS256"]),
                oxy_token,
            ),
        )

    base = {"sub": "u", "exp": now + 300}

    # Negative exp: expired in both.
    a, b = outcomes({**base, "exp": -1})
    assert a[0] == b[0] == "err"
    assert a[1] == b[1] == "ExpiredSignatureError"

    # Negative float exp: int() truncates toward zero (-1.5 -> -1).
    a, b = outcomes({**base, "exp": -1.5})
    assert a[0] == b[0] == "err"
    assert a[1] == b[1] == "ExpiredSignatureError"

    # exp=True: int(True) == 1 -> expired in both.
    a, b = outcomes({**base, "exp": True})
    assert a[0] == b[0] == "err"
    assert a[1] == b[1] == "ExpiredSignatureError"

    # Negative nbf/iat: valid in both.
    a, b = outcomes({**base, "nbf": -1, "iat": -5})
    assert a[0] == b[0] == "ok" and a == b

    # Bool nbf/iat: valid in both (True -> 1).
    a, b = outcomes({**base, "nbf": True, "iat": True})
    assert a[0] == b[0] == "ok" and a == b

    # Positive float exp truncates toward zero in both (now+300.7).
    a, b = outcomes({**base, "exp": now + 300.7})
    assert a[0] == b[0] == "ok" and a == b


def test_big_numeric_claim_validation_parity() -> None:
    # PyJWT validates with int(), accepting arbitrary-precision ints and
    # extreme floats; the Rust cascade (u64 -> i64 -> i128 -> saturating
    # f64) must agree on the outcome. Compare outcome classes only, not
    # decoded values: >64-bit ints may still decode as floats (pinned by
    # the decode-fidelity issue).
    secret = "hmac-secret-32-bytes-long-ok!!!"
    cases = [
        (10**20, "ok"),
        (-(10**20), "ExpiredSignatureError"),
        (2**64, "ok"),
        (1e25, "ok"),
        (-1e25, "ExpiredSignatureError"),
        (10**40, "ok"),
        (-(10**40), "ExpiredSignatureError"),
    ]
    for exp, expected in cases:
        token = jwt.encode(
            {"sub": "u", "exp": exp}, secret, algorithm="HS256"
        )

        def outcome(fn) -> str:
            try:
                fn(token)
                return "ok"
            except Exception as e:
                return type(e).__name__

        assert (
            outcome(lambda t: jwt.decode(t, secret, algorithms=["HS256"]))
            == expected
        ), f"pyjwt disagreeing with expectation for exp={exp!r}"
        assert (
            outcome(lambda t: oxyjwt.decode(t, secret, algorithms=["HS256"]))
            == expected
        ), f"oxyjwt disagreeing with expectation for exp={exp!r}"
def test_non_str_claim_keys_parity() -> None:
    # orjson rejects non-str dict keys by default; json.dumps (and PyJWT)
    # coerce int/float/bool/None keys. OPT_NON_STR_KEYS mirrors that.
    # Decoded claims must match; payload *bytes* only where key ordering
    # cannot diverge (PyJWT keeps insertion order, oxyjwt sorts via
    # serde_json's BTreeMap).
    secret = "hmac-secret-32-bytes-long-ok!!!"
    for payload in (
        {1: "a"},
        {True: "b"},
        {1.5: "c"},
        {None: "d"},
        {1: "a", "b": 2},
        {"z": 1, 1: 2},
    ):
        py_token = jwt.encode(payload, secret, algorithm="HS256")
        oxy_token = oxyjwt.encode(payload, secret, algorithm="HS256")
        assert oxyjwt.decode(
            oxy_token, secret, algorithms=["HS256"]
        ) == jwt.decode(py_token, secret, algorithms=["HS256"]), payload

    # Single non-str key: no ordering freedom — payload segments identical.
    payload = {1: "a"}
    py_token = jwt.encode(payload, secret, algorithm="HS256")
    oxy_token = oxyjwt.encode(payload, secret, algorithm="HS256")
    assert py_token.split(".")[1] == oxy_token.split(".")[1]


def test_missing_required_claim_parity() -> None:
    # PyJWT's MissingRequiredClaimError carries a `.claim` attribute and
    # formats as 'Token is missing the "aud" claim'. The Rust exception was
    # a single-message create_exception: no .claim, and jsonwebtoken's
    # "Missing required claim: aud" wording.
    secret = "hmac-secret-32-bytes-long-ok!!!"

    def outcome(fn) -> tuple:
        try:
            return ("ok", fn())
        except Exception as e:
            return ("err", type(e).__name__, str(e), getattr(e, "claim", None))

    # aud expected but absent: identical message and .claim in both.
    payload = {"sub": "u", "exp": int(time.time()) + 300}
    token = jwt.encode(payload, secret, algorithm="HS256")
    oxy_token = oxyjwt.encode(payload, secret, algorithm="HS256")
    expected = (
        "err",
        "MissingRequiredClaimError",
        'Token is missing the "aud" claim',
        "aud",
    )
    assert outcome(
        lambda: jwt.decode(
            token, secret, algorithms=["HS256"], audience="api"
        )
    ) == expected
    assert outcome(
        lambda: oxyjwt.decode(
            oxy_token, secret, algorithms=["HS256"], audience="api"
        )
    ) == expected

    # Falsy aud with an expected audience, on the Python validation path
    # (strict_aud forces Python-side aud handling).
    falsy_token = oxyjwt.encode(
        {**payload, "aud": ""}, secret, algorithm="HS256"
    )
    got = outcome(
        lambda: oxyjwt.decode(
            falsy_token,
            secret,
            algorithms=["HS256"],
            audience="api",
            options={"strict_aud": True},
        )
    )
    assert got[1:] == expected[1:]

    # require option: the missing claim is named.
    got = outcome(
        lambda: oxyjwt.decode(
            oxy_token,
            secret,
            algorithms=["HS256"],
            options={"require": ["sub", "jti"]},
        )
    )
    assert got[1:] == (
        "MissingRequiredClaimError",
        'Token is missing the "jti" claim',
        "jti",
    )


def test_fractional_leeway_exp_boundary_parity() -> None:
    secret = "hmac-secret-32-bytes-long-ok!!!"
    now = int(time.time())
    # exp must be strictly after int(now): PyJWT compares exp to float time.time(),
    # so exp==now fails for most of each second (parity flake on CI).
    payload = {"sub": "u", "exp": now + 1}
    token = jwt.encode(payload, secret, algorithm="HS256")
    assert jwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        leeway=0.9,
    ) == oxyjwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        leeway=0.9,
    )


def test_fractional_leeway_iat_parity(monkeypatch) -> None:
    # Both libraries read the clock differently (PyJWT: datetime.now,
    # OxyJWT: time.time), so freeze both at base+0.75. An iat of base+1
    # is "slightly in the future": PyJWT accepts it with leeway=0.4, and
    # OxyJWT must too — before the verify_iat handoff fix the Rust path
    # (leeway rounded 0.4 -> 0) rejected it.
    base = 1_800_000_000
    frozen = base + 0.75

    class _FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.fromtimestamp(frozen, tz=tz)

    monkeypatch.setattr(time, "time", lambda: frozen)
    monkeypatch.setattr(pyjwt_api, "datetime", _FrozenDatetime)

    secret = "hmac-secret-32-bytes-long-ok!!!"

    def decode_both(token: str) -> dict:
        return oxyjwt.decode(
            token, secret, algorithms=["HS256"], leeway=0.4
        )

    # Slightly-future iat: both accept.
    payload = {"sub": "u", "iat": base + 1, "exp": base + 3600}
    token = jwt.encode(payload, secret, algorithm="HS256")
    assert jwt.decode(
        token, secret, algorithms=["HS256"], leeway=0.4
    ) == decode_both(token)

    # Clearly-future iat: both reject with the same exception.
    payload2 = {"sub": "u", "iat": base + 2, "exp": base + 3600}
    token2 = jwt.encode(payload2, secret, algorithm="HS256")
    with pytest.raises(jwt.ImmatureSignatureError):
        jwt.decode(token2, secret, algorithms=["HS256"], leeway=0.4)
    with pytest.raises(oxyjwt.ImmatureSignatureError):
        decode_both(token2)


def test_leeway_timedelta_parity() -> None:
    secret = "hmac-secret-32-bytes-long-ok!!!"
    now = int(time.time())
    payload = {"sub": "u", "exp": now + 2}
    token = jwt.encode(payload, secret, algorithm="HS256")
    leeway = timedelta(seconds=10)
    assert jwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        leeway=leeway,
    ) == oxyjwt.decode(
        token,
        secret,
        algorithms=["HS256"],
        leeway=leeway,
    )


def test_decode_complete_shape_parity() -> None:
    secret = "hmac-secret-32-bytes-long-ok!!!"
    payload = {"sub": "1", "exp": int(time.time()) + 300}
    token = jwt.encode(payload, secret, algorithm="HS256")
    cj = jwt.decode_complete(token, secret, algorithms=["HS256"])
    co = oxyjwt.decode_complete(token, secret, algorithms=["HS256"])
    assert cj["payload"] == co["payload"]
    assert json.loads(json.dumps(cj["header"])) == json.loads(
        json.dumps(co["header"])
    )
    assert cj["signature"] == co["signature"]


def test_symmetric_jwk_decode_parity() -> None:
    secret = b"symmetric-key-32-bytes-long-ok"
    jwk_dict = {"kty": "oct", "k": _b64u(secret)}
    payload = {"sub": "1", "exp": int(time.time()) + 300}
    token = jwt.encode(payload, secret, algorithm="HS256")
    j_jwk = jwt.PyJWK.from_dict(jwk_dict)
    o_jwk = oxyjwt.PyJWK.from_dict(jwk_dict)
    assert jwt.decode(token, j_jwk.key, algorithms=["HS256"]) == oxyjwt.decode(
        token, o_jwk.key, algorithms=["HS256"]
    )


def test_jwks_set_decode_parity() -> None:
    secret = b"symmetric-key-32-bytes-long-ok"
    jwks_dict = {
        "keys": [{"kty": "oct", "kid": "k1", "k": _b64u(secret)}],
    }
    j_set = jwt.PyJWKSet.from_dict(jwks_dict)
    o_set = oxyjwt.PyJWKSet.from_dict(jwks_dict)
    token = oxyjwt.encode(
        {"sub": "1", "exp": 9_999_999_999},
        secret,
        algorithm="HS256",
        headers={"kid": "k1"},
    )
    kj = j_set["k1"].key
    ko = o_set["k1"].key
    opts = {"verify_exp": False}
    assert jwt.decode(token, kj, algorithms=["HS256"], options=opts) == oxyjwt.decode(
        token, ko, algorithms=["HS256"], options=opts
    )


def test_custom_string_header_encode_parity() -> None:
    payload = {"sub": "u", "exp": 9_999_999_999}
    headers = {"kid": "k1", "X-Custom": "trace-1", "tenant": "acme"}
    secret = "hmac-secret-32-bytes-long-ok!!!"
    t_j = jwt.encode(payload, secret, algorithm="HS256", headers=headers)
    t_o = oxyjwt.encode(payload, secret, algorithm="HS256", headers=headers)
    assert jwt.get_unverified_header(t_j) == oxyjwt.get_unverified_header(t_o)
    assert jwt.get_unverified_header(t_o) == {
        "alg": "HS256",
        "kid": "k1",
        "typ": "JWT",
        "X-Custom": "trace-1",
        "tenant": "acme",
    }


def test_jti_validation_parity() -> None:
    # PyJWT validates jti (verify_jti defaults True): a present jti must be
    # a string — an explicit null included.
    secret = "parity-secret-key-32-bytes-long!"
    future = int(time.time()) + 300

    def outcome(fn) -> tuple:
        try:
            return ("ok", fn())
        except Exception as e:
            return ("err", type(e).__name__, str(e))

    for jti in ("abc", 123, None, ["x"], True):
        payload = {"jti": jti, "sub": "u", "exp": future}
        o_tok = oxyjwt.encode(payload, secret)
        p_tok = jwt.encode(payload, secret)
        # Fast verified path (Rust claims_validate) ...
        assert outcome(lambda: oxyjwt.decode(o_tok, secret, algorithms=["HS256"])) == (
            outcome(lambda: jwt.decode(p_tok, secret, algorithms=["HS256"]))
        )
        # ... and the general path (Python _validate_jti_field).
        assert outcome(
            lambda: oxyjwt.decode(o_tok, secret, algorithms=["HS256"], options={"verify_jti": True})
        ) == outcome(
            lambda: jwt.decode(p_tok, secret, algorithms=["HS256"], options={"verify_jti": True})
        )

    # verify_jti False accepts a non-string jti in both.
    payload = {"jti": 123, "sub": "u", "exp": future}
    o_tok = oxyjwt.encode(payload, secret)
    p_tok = jwt.encode(payload, secret)
    opts = {"verify_jti": False}
    assert oxyjwt.decode(o_tok, secret, algorithms=["HS256"], options=opts) == (
        jwt.decode(p_tok, secret, algorithms=["HS256"], options=opts)
    )

    # Order lock: a bad jti together with a bad audience — the audience
    # error wins in both libraries (jti validates last, PyJWT order). The
    # fractional-leeway case runs both validation layers, so it pins the
    # cross-layer agreement as well.
    payload = {"jti": 123, "aud": "wrong", "exp": future}
    o_tok = oxyjwt.encode(payload, secret)
    p_tok = jwt.encode(payload, secret)
    for leeway in (0, 0.5):
        o_err = p_err = None
        try:
            oxyjwt.decode(
                o_tok, secret, algorithms=["HS256"], audience="right", leeway=leeway
            )
        except Exception as e:
            o_err = e
        try:
            jwt.decode(
                p_tok, secret, algorithms=["HS256"], audience="right", leeway=leeway
            )
        except Exception as e:
            p_err = e
        assert type(o_err).__name__ == "InvalidAudienceError"
        assert type(p_err).__name__ == "InvalidAudienceError"

    # Unverified decode: verify_jti defaults False when verify_signature is
    # False (PyJWT _merge_options), so a non-string jti is accepted.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        o_unv = oxyjwt.decode(o_tok, secret, options={"verify_signature": False})
        p_unv = jwt.decode(p_tok, secret, options={"verify_signature": False})
    assert o_unv == p_unv


def test_hmac_short_key_warning_parity() -> None:
    # PyJWT (2.10+) warns when an HMAC key is below the RFC 7518 §3.2
    # minimum (the hash digest size); the message is identical.
    cases = [
        ("short-secret-1234", "HS256", 17, 32, "SHA256"),
        (b"x" * 32, "HS256", 32, 32, "SHA256"),  # boundary: silent
        (b"x" * 47, "HS384", 47, 48, "SHA384"),
        (b"x" * 48, "HS384", 48, 48, "SHA384"),  # boundary: silent
        (b"x" * 63, "HS512", 63, 64, "SHA512"),
    ]
    for key, alg, length, min_length, hash_name in cases:
        expected: list[str] = []
        if length < min_length:
            expected = [
                f"The HMAC key is {length} bytes long, which is below "
                f"the minimum recommended length of {min_length} bytes for "
                f"{hash_name}. See RFC 7518 Section 3.2."
            ]
        for mod in (oxyjwt, jwt):
            with warnings.catch_warnings(record=True) as rec:
                warnings.simplefilter("always")
                mod.encode({"sub": "u"}, key, algorithm=alg)
            messages = [
                str(w.message)
                for w in rec
                if w.category.__name__ == "InsecureKeyLengthWarning"
            ]
            assert messages == expected, (mod.__name__, alg, length, messages)

    # enforce_minimum_key_length raises instead of warning (both).
    short = "short-secret-1234"
    o_api = oxyjwt.PyJWT(options={"enforce_minimum_key_length": True})
    p_api = jwt.PyJWT(options={"enforce_minimum_key_length": True})

    def outcome(fn) -> tuple:
        try:
            return ("ok", fn())
        except Exception as e:
            return ("err", type(e).__name__, str(e))

    assert outcome(lambda: o_api.encode({"sub": "u"}, short)) == outcome(
        lambda: p_api.encode({"sub": "u"}, short)
    )

    # OxyJWT extension: EncodingKey.from_secret keys get the same check
    # (the secret length is exposed as EncodingKey.hmac_secret_len).
    with warnings.catch_warnings(record=True) as rec:
        warnings.simplefilter("always")
        oxyjwt.encode(
            {"sub": "u"}, oxyjwt.EncodingKey.from_secret(short), algorithm="HS256"
        )
    assert [
        str(w.message)
        for w in rec
        if w.category.__name__ == "InsecureKeyLengthWarning"
    ] == [
        "The HMAC key is 17 bytes long, which is below "
        "the minimum recommended length of 32 bytes for SHA256. "
        "See RFC 7518 Section 3.2."
    ]
    # A PEM-derived key reports None and never warns on length.
    assert oxyjwt.EncodingKey.from_secret(short).hmac_secret_len == 17


def test_serialization_divergence_matrix() -> None:
    # Every other parity test encodes only int/str claims. These cases pin
    # the three serialization divergences (each decided: document, not pin).
    secret = "parity-secret-key-32-bytes-long!"
    future = int(time.time()) + 300

    # 1a. datetime claim: PyJWT's json.dumps raises TypeError; orjson emits
    #     ISO-8601 natively (documented superset).
    payload = {"d": datetime(2030, 1, 1, tzinfo=timezone.utc), "exp": future}
    with pytest.raises(TypeError):
        jwt.encode(payload, secret)
    claims = oxyjwt.decode(
        oxyjwt.encode(payload, secret), secret, algorithms=["HS256"]
    )
    assert claims["d"] == "2030-01-01T00:00:00+00:00"

    # 1b. UUID claim: same shape; orjson emits str(uuid).
    value = uuid.UUID(int=42)
    payload = {"d": value, "exp": future}
    with pytest.raises(TypeError):
        jwt.encode(payload, secret)
    claims = oxyjwt.decode(
        oxyjwt.encode(payload, secret), secret, algorithms=["HS256"]
    )
    assert claims["d"] == str(value)

    # 1c. Decimal claim: parity — both raise TypeError without a default
    #     hook (orjson does not serialize Decimal natively either), and with
    #     a hook Decimal reaches it in both.
    payload = {"d": Decimal("1.5"), "exp": future}
    for mod in (oxyjwt, jwt):
        with pytest.raises(TypeError):
            mod.encode(payload, secret)

    class DecEncoder(JSONEncoder):
        def default(self, o: object) -> object:
            if isinstance(o, Decimal):
                return float(o)
            return super().default(o)

    payload = {"d": Decimal("1.5"), "exp": future}
    o_tok = oxyjwt.encode(payload, secret, json_encoder=DecEncoder)
    p_tok = jwt.encode(payload, secret, json_encoder=DecEncoder)
    assert oxyjwt.decode(o_tok, secret, algorithms=["HS256"]) == (
        jwt.decode(p_tok, secret, algorithms=["HS256"])
    )

    # 2. json_encoder.default: custom classes reach the hook in both;
    #    datetime is BYPASSED in OxyJWT (orjson-native) while PyJWT calls
    #    the hook — the canonical recipe diverges visibly.
    class Marker:
        pass

    class RecipeEncoder(JSONEncoder):
        def default(self, o: object) -> object:
            if isinstance(o, Marker):
                return "marker!"
            if isinstance(o, datetime):
                return int(o.timestamp())
            return super().default(o)

    dt = datetime(2030, 1, 1, tzinfo=timezone.utc)
    payload = {"m": Marker(), "d": dt, "exp": future}
    o_claims = oxyjwt.decode(
        oxyjwt.encode(payload, secret, json_encoder=RecipeEncoder),
        secret,
        algorithms=["HS256"],
    )
    p_claims = jwt.decode(
        jwt.encode(payload, secret, json_encoder=RecipeEncoder),
        secret,
        algorithms=["HS256"],
    )
    assert o_claims["m"] == p_claims["m"] == "marker!"
    assert p_claims["d"] == int(dt.timestamp())
    assert o_claims["d"] == "2030-01-01T00:00:00+00:00"
def test_deep_nesting_agreement_and_decode_cap() -> None:
    # serde_json's implicit 128-level limit rejected payloads its own
    # encoder (orjson) produced. The Rust claims deserializer now counts
    # nesting itself (MAX_CLAIMS_DEPTH = 4096): everything OxyJWT encodes
    # decodes back on both paths, and pathological payloads fail with a
    # clean error instead of a stack overflow.
    secret = "parity-secret-key-32-bytes-long!"

    def deep(n: int) -> dict:
        d: dict = {}
        x = d
        for _ in range(n):
            y: dict = {}
            x["a"] = y
            x = y
        return d

    payload = deep(200)
    token = oxyjwt.encode(payload, secret)
    assert oxyjwt.decode(token, secret, algorithms=["HS256"]) == payload
    assert oxyjwt.decode_unverified(token) == payload

    def deep_token(n: int) -> str:
        body = '{"a":' * n + "1" + "}" * n
        header = (
            base64.urlsafe_b64encode(json.dumps({"alg": "HS256"}).encode())
            .rstrip(b"=")
            .decode()
        )
        return f"{header}.{base64.urlsafe_b64encode(body.encode()).rstrip(b'=').decode()}."

    assert oxyjwt.decode_unverified(deep_token(4096)) is not None
    with pytest.raises(oxyjwt.DecodeError, match="depth limit"):
        oxyjwt.decode_unverified(deep_token(4097))


def test_bigint_claim_parity_divergence() -> None:
    # orjson/serde_json cap integers at 64 bits; PyJWT's json round-trips
    # arbitrary ints exactly. Pinned divergence: OxyJWT's encode rejects
    # >2^64 with a message naming the limit (snowflake-style IDs go as
    # strings), and its decode widens them to float.
    secret = "parity-secret-key-32-bytes-long!"
    big = 2**70

    p_tok = jwt.encode({"b": big}, secret)
    assert jwt.decode(p_tok, secret, algorithms=["HS256"])["b"] == big

    with pytest.raises(oxyjwt.EncodeError, match="64-bit"):
        oxyjwt.encode({"b": big}, secret)

    header = (
        base64.urlsafe_b64encode(json.dumps({"alg": "HS256"}).encode())
        .rstrip(b"=")
        .decode()
    )
    body = base64.urlsafe_b64encode(
        json.dumps({"b": big}).encode()
    ).rstrip(b"=").decode()
    claims = oxyjwt.decode_unverified(f"{header}.{body}.")
    assert isinstance(claims["b"], float)
    assert claims["b"] == float(big)
