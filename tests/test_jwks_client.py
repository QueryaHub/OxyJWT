from __future__ import annotations

import json
import ssl
import threading
import urllib.request

import jwt
import pytest

import oxyjwt
from conftest import (
    ChunkedHandler,
    DripHandler,
    JWKHandler,
    KeepAliveHandler,
    RotatingJWKHandler,
    b64u,
    serve_jwks,
    serve_jwks_doc,
    serve_large_jwks,
    serve_rotating_jwks,
)
from oxyjwt.jwk import PyJWK, PyJWKSet
from oxyjwt.jwk_exc import PyJWKClientConnectionError, PyJWKClientError
from oxyjwt.jwks_client import PyJWKClient


def test_jwks_client_fetches_key_by_kid() -> None:
    jw = {
        "kty": "oct",
        "k": b64u(b"the-shared-secret-xy"),
        "kid": "alpha",
    }
    uri = serve_jwks_doc({"keys": [jw]})
    c = PyJWKClient(uri, cache_jwk_set=False, timeout=5.0)
    tok = oxyjwt.encode(
        {"sub": "1", "exp": 9_999_999_999},
        b"the-shared-secret-xy",
        algorithm="HS256",
        headers={"kid": "alpha"},
    )
    jwk = c.get_signing_key_from_jwt(tok)
    out = oxyjwt.decode(
        tok,
        jwk.key,
        algorithms=["HS256"],
        options={"verify_exp": False},
    )
    assert out["sub"] == "1"


def test_jwks_client_lru_limits_keys_without_extra_http() -> None:
    jw_a = {
        "kty": "oct",
        "k": b64u(b"secret-a-32-bytes-long-ok!!!!"),
        "kid": "a",
    }
    jw_b = {
        "kty": "oct",
        "k": b64u(b"secret-b-32-bytes-long-ok!!!!"),
        "kid": "b",
    }
    uri = serve_jwks_doc({"keys": [jw_a, jw_b]})
    c = PyJWKClient(
        uri, cache_jwk_set=True, cache_keys=True, max_cached_keys=1, timeout=5.0
    )

    tok_a = oxyjwt.encode(
        {"sub": "1", "exp": 9_999_999_999},
        b"secret-a-32-bytes-long-ok!!!!",
        algorithm="HS256",
        headers={"kid": "a"},
    )
    tok_b = oxyjwt.encode(
        {"sub": "2", "exp": 9_999_999_999},
        b"secret-b-32-bytes-long-ok!!!!",
        algorithm="HS256",
        headers={"kid": "b"},
    )

    c.get_signing_key_from_jwt(tok_a)
    c.get_signing_key_from_jwt(tok_b)
    c.get_signing_key_from_jwt(tok_a)

    assert JWKHandler.request_count == 1
    assert len(c._kid_lru) == 1  # noqa: SLF001


def test_jwks_client_refreshes_jwks_when_kid_missing_after_rotation() -> None:
    secret_old = b"secret-old-32-bytes-long-ok!!!"
    secret_new = b"secret-new-32-bytes-long-ok!!!"
    jw_old = {
        "kty": "oct",
        "k": b64u(secret_old),
        "kid": "old-key",
    }
    jw_new = {
        "kty": "oct",
        "k": b64u(secret_new),
        "kid": "new-key",
    }
    uri = serve_rotating_jwks({"keys": [jw_old]}, {"keys": [jw_new]})
    c = PyJWKClient(uri, cache_jwk_set=True, timeout=5.0)

    tok_old = oxyjwt.encode(
        {"sub": "old", "exp": 9_999_999_999},
        secret_old,
        algorithm="HS256",
        headers={"kid": "old-key"},
    )
    c.get_signing_key_from_jwt(tok_old)
    assert RotatingJWKHandler.request_count == 1

    tok_new = oxyjwt.encode(
        {"sub": "new", "exp": 9_999_999_999},
        secret_new,
        algorithm="HS256",
        headers={"kid": "new-key"},
    )
    jwk = c.get_signing_key_from_jwt(tok_new)
    out = oxyjwt.decode(
        tok_new,
        jwk.key,
        algorithms=["HS256"],
        options={"verify_exp": False},
    )
    assert out["sub"] == "new"
    assert RotatingJWKHandler.request_count == 2


def test_jwks_client_refresh_on_miss_does_not_loop() -> None:
    jw = {
        "kty": "oct",
        "k": b64u(b"the-shared-secret-xy"),
        "kid": "alpha",
    }
    uri = serve_jwks_doc({"keys": [jw]})
    c = PyJWKClient(uri, cache_jwk_set=True, timeout=5.0)
    c.get_jwk_set()

    with pytest.raises(
        PyJWKClientError,
        match='Unable to find a signing key that matches: "missing-kid"',
    ):
        c.get_signing_key("missing-kid")

    assert JWKHandler.request_count == 2


def test_jwks_client_get_signing_key_rejects_empty_kid() -> None:
    c = PyJWKClient("https://example.invalid/jwks", timeout=5.0)
    with pytest.raises(PyJWKClientError, match="kid must be a non-empty string"):
        c.get_signing_key("")


def test_jwks_client_refresh_on_miss_when_cache_jwk_set_disabled() -> None:
    secret_old = b"secret-old-32-bytes-long-ok!!!"
    secret_new = b"secret-new-32-bytes-long-ok!!!"
    jw_old = {"kty": "oct", "k": b64u(secret_old), "kid": "old-key"}
    jw_new = {"kty": "oct", "k": b64u(secret_new), "kid": "new-key"}
    uri = serve_rotating_jwks({"keys": [jw_old]}, {"keys": [jw_new]})
    c = PyJWKClient(uri, cache_jwk_set=False, timeout=5.0)

    c.get_signing_key("old-key")
    assert RotatingJWKHandler.request_count == 1

    jwk = c.get_signing_key("new-key")
    assert jwk.key_id == "new-key"
    assert RotatingJWKHandler.request_count == 2


def test_jwks_client_refreshed_kid_hits_lru_without_extra_http() -> None:
    secret_old = b"secret-old-32-bytes-long-ok!!!"
    secret_new = b"secret-new-32-bytes-long-ok!!!"
    jw_old = {"kty": "oct", "k": b64u(secret_old), "kid": "old-key"}
    jw_new = {"kty": "oct", "k": b64u(secret_new), "kid": "new-key"}
    uri = serve_rotating_jwks({"keys": [jw_old]}, {"keys": [jw_new]})
    c = PyJWKClient(uri, cache_jwk_set=True, timeout=5.0)

    c.get_signing_key("old-key")
    c.get_signing_key("new-key")
    assert RotatingJWKHandler.request_count == 2

    again = c.get_signing_key("new-key")
    assert again.key_id == "new-key"
    assert RotatingJWKHandler.request_count == 2


def test_jwks_client_explicit_refresh_loads_rotated_keys() -> None:
    secret_old = b"secret-old-32-bytes-long-ok!!!"
    secret_new = b"secret-new-32-bytes-long-ok!!!"
    jw_old = {"kty": "oct", "k": b64u(secret_old), "kid": "old-key"}
    jw_new = {"kty": "oct", "k": b64u(secret_new), "kid": "new-key"}
    uri = serve_rotating_jwks({"keys": [jw_old]}, {"keys": [jw_new]})
    c = PyJWKClient(uri, cache_jwk_set=True, timeout=5.0)

    c.get_jwk_set()
    assert RotatingJWKHandler.request_count == 1

    jwks = c.get_jwk_set(refresh=True)
    assert "new-key" in {k.key_id for k in jwks.keys}
    assert RotatingJWKHandler.request_count == 2

    jwk = c.get_signing_key("new-key")
    assert jwk.key_id == "new-key"
    assert RotatingJWKHandler.request_count == 2


def test_jwks_client_rejects_oversized_jwks_response() -> None:
    uri = serve_large_jwks(b"x" * 2048)
    c = PyJWKClient(uri, max_bytes=1024, timeout=5.0)
    with pytest.raises(PyJWKClientError, match="max_bytes"):
        c.get_jwk_set()


def test_jwks_client_require_https_rejects_http_uri() -> None:
    uri = serve_jwks_doc(
        {
            "keys": [
                {
                    "kty": "oct",
                    "k": b64u(b"the-shared-secret-xy"),
                    "kid": "alpha",
                }
            ]
        }
    )
    with pytest.raises(PyJWKClientError, match="require_https"):
        PyJWKClient(uri, require_https=True, timeout=5.0)


def test_jwks_client_rejects_disallowed_alg_before_jwks_fetch() -> None:
    jw = {
        "kty": "oct",
        "k": b64u(b"the-shared-secret-xy"),
        "kid": "alpha",
    }
    uri = serve_jwks_doc({"keys": [jw]})
    c = PyJWKClient(uri, cache_jwk_set=False, timeout=5.0)
    tok = oxyjwt.encode(
        {"sub": "1", "exp": 9_999_999_999},
        b"the-shared-secret-xy",
        algorithm="HS256",
        headers={"kid": "alpha"},
    )
    with pytest.raises(oxyjwt.InvalidAlgorithmError, match="not allowed"):
        c.get_signing_key_from_jwt(tok, algorithms=["RS256"])
    assert JWKHandler.request_count == 0


def test_jwks_client_allowed_alg_still_fetches_key() -> None:
    jw = {
        "kty": "oct",
        "k": b64u(b"the-shared-secret-xy"),
        "kid": "alpha",
    }
    uri = serve_jwks_doc({"keys": [jw]})
    c = PyJWKClient(uri, cache_jwk_set=False, timeout=5.0)
    tok = oxyjwt.encode(
        {"sub": "1", "exp": 9_999_999_999},
        b"the-shared-secret-xy",
        algorithm="HS256",
        headers={"kid": "alpha"},
    )
    jwk = c.get_signing_key_from_jwt(tok, algorithms=["HS256"])
    assert jwk.key_id == "alpha"
    assert JWKHandler.request_count == 1


def test_jwks_client_empty_algorithms_allow_list_before_fetch() -> None:
    uri = serve_jwks_doc(
        {
            "keys": [
                {
                    "kty": "oct",
                    "k": b64u(b"the-shared-secret-xy"),
                    "kid": "alpha",
                }
            ]
        }
    )
    c = PyJWKClient(uri, timeout=5.0)
    tok = oxyjwt.encode(
        {"sub": "1", "exp": 9_999_999_999},
        b"the-shared-secret-xy",
        algorithm="HS256",
        headers={"kid": "alpha"},
    )
    with pytest.raises(oxyjwt.InvalidAlgorithmError, match="at least one"):
        c.get_signing_key_from_jwt(tok, algorithms=[])
    assert JWKHandler.request_count == 0


def test_jwks_client_get_signing_key_from_jwt_missing_kid_raises() -> None:
    uri = serve_jwks_doc(
        {
            "keys": [
                {
                    "kty": "oct",
                    "k": b64u(b"the-shared-secret-xy"),
                    "kid": "alpha",
                }
            ]
        }
    )
    c = PyJWKClient(uri, timeout=5.0)
    tok = oxyjwt.encode(
        {"sub": "1", "exp": 9_999_999_999},
        b"the-shared-secret-xy",
        algorithm="HS256",
    )
    with pytest.raises(PyJWKClientError, match="missing a key id"):
        c.get_signing_key_from_jwt(tok)


def test_jwks_client_sends_custom_headers() -> None:
    jw = {
        "kty": "oct",
        "k": b64u(b"the-shared-secret-xy"),
        "kid": "alpha",
    }
    uri = serve_jwks_doc({"keys": [jw]})
    seen: dict[str, str] = {}

    orig_request = urllib.request.Request

    def capture_request(
        url: str,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
        **kwargs: object,
    ) -> urllib.request.Request:
        del data, kwargs
        if headers:
            seen.update(headers)
        return orig_request(url, headers=headers)

    urllib.request.Request = capture_request  # type: ignore[misc, assignment]
    try:
        c = PyJWKClient(
            uri,
            cache_jwk_set=False,
            timeout=5.0,
            headers={"Authorization": "Bearer test-token", "X-Custom": "1"},
        )
        c.get_jwk_set()
    finally:
        urllib.request.Request = orig_request  # type: ignore[misc]

    assert seen.get("Authorization") == "Bearer test-token"
    assert seen.get("X-Custom") == "1"
    assert "application/json" in seen.get("Accept", "")
    assert JWKHandler.request_count == 1


def test_jwks_client_uses_provided_ssl_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    jw = {
        "kty": "oct",
        "k": b64u(b"the-shared-secret-xy"),
        "kid": "alpha",
    }
    uri = serve_jwks_doc({"keys": [jw]})
    ctx = ssl.create_default_context()
    seen: dict[str, ssl.SSLContext] = {}

    orig_urlopen = urllib.request.urlopen

    def capture_urlopen(
        req: object,
        timeout: float | None = None,
        context: ssl.SSLContext | None = None,
    ) -> object:
        if context is not None:
            seen["context"] = context
        return orig_urlopen(req, timeout=timeout, context=context)

    monkeypatch.setattr(urllib.request, "urlopen", capture_urlopen)
    c = PyJWKClient(uri, cache_jwk_set=False, timeout=5.0, ssl_context=ctx)
    c.get_jwk_set()
    assert seen["context"] is ctx


def test_jwks_client_rejects_invalid_ssl_context_type() -> None:
    with pytest.raises(TypeError, match="ssl.SSLContext"):
        PyJWKClient("https://example.invalid/jwks", ssl_context=object())  # type: ignore[arg-type]


def test_jwks_client_cache_keys_false_keeps_no_kid_lru() -> None:
    jw = {
        "kty": "oct",
        "k": b64u(b"the-shared-secret-xy"),
        "kid": "alpha",
    }
    uri = serve_jwks_doc({"keys": [jw]})
    c = PyJWKClient(uri, cache_jwk_set=True, cache_keys=False, timeout=5.0)
    c.get_signing_key("alpha")
    c.get_signing_key("alpha")
    assert len(c._kid_lru) == 0  # noqa: SLF001
    assert JWKHandler.request_count == 1


def test_jwks_client_cache_keys_true_uses_kid_lru() -> None:
    jw_a = {
        "kty": "oct",
        "k": b64u(b"secret-a-32-bytes-long-ok!!!!"),
        "kid": "a",
    }
    jw_b = {
        "kty": "oct",
        "k": b64u(b"secret-b-32-bytes-long-ok!!!!"),
        "kid": "b",
    }
    uri = serve_jwks_doc({"keys": [jw_a, jw_b]})
    c = PyJWKClient(
        uri, cache_jwk_set=True, cache_keys=True, max_cached_keys=2, timeout=5.0
    )
    c.get_signing_key("a")
    c.get_signing_key("b")
    assert len(c._kid_lru) == 2  # noqa: SLF001
    again = c.get_signing_key("a")
    assert again.key_id == "a"
    assert JWKHandler.request_count == 1


def test_jwks_client_rejects_non_positive_lifespan_when_caching() -> None:
    with pytest.raises(PyJWKClientError, match="lifespan must be greater than 0"):
        PyJWKClient("https://example.invalid/jwks", cache_jwk_set=True, lifespan=0)


def test_jwks_client_lifespan_refetches_after_expiry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import oxyjwt.jwks_client as jwks_client_mod

    jw = {
        "kty": "oct",
        "k": b64u(b"the-shared-secret-xy"),
        "kid": "alpha",
    }
    uri = serve_jwks_doc({"keys": [jw]})
    clock = [0.0]

    monkeypatch.setattr(
        jwks_client_mod.time,
        "monotonic",
        lambda: clock[0],
    )
    c = PyJWKClient(uri, cache_jwk_set=True, lifespan=300.0, timeout=5.0)
    c.get_jwk_set()
    assert JWKHandler.request_count == 1

    clock[0] = 301.0
    c.get_jwk_set()
    assert JWKHandler.request_count == 2


def test_jwks_client_expired_lifespan_refetches_rotated_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import oxyjwt.jwks_client as jwks_client_mod

    secret_old = b"secret-old-32-bytes-long-ok!!!"
    secret_new = b"secret-new-32-bytes-long-ok!!!"
    jw_old = {"kty": "oct", "k": b64u(secret_old), "kid": "old-key"}
    jw_new = {"kty": "oct", "k": b64u(secret_new), "kid": "new-key"}
    uri = serve_rotating_jwks({"keys": [jw_old]}, {"keys": [jw_new]})
    clock = [0.0]
    monkeypatch.setattr(
        jwks_client_mod.time,
        "monotonic",
        lambda: clock[0],
    )
    c = PyJWKClient(uri, cache_jwk_set=True, lifespan=60.0, timeout=5.0)
    c.get_signing_key("old-key")
    assert RotatingJWKHandler.request_count == 1

    clock[0] = 120.0
    jwk = c.get_signing_key("new-key")
    assert jwk.key_id == "new-key"
    assert RotatingJWKHandler.request_count == 2


def test_jwks_client_refresh_on_miss_within_lifespan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import oxyjwt.jwks_client as jwks_client_mod

    secret_old = b"secret-old-32-bytes-long-ok!!!"
    secret_new = b"secret-new-32-bytes-long-ok!!!"
    jw_old = {"kty": "oct", "k": b64u(secret_old), "kid": "old-key"}
    jw_new = {"kty": "oct", "k": b64u(secret_new), "kid": "new-key"}
    uri = serve_rotating_jwks({"keys": [jw_old]}, {"keys": [jw_new]})
    clock = [0.0]
    monkeypatch.setattr(
        jwks_client_mod.time,
        "monotonic",
        lambda: clock[0],
    )
    c = PyJWKClient(uri, cache_jwk_set=True, lifespan=300.0, timeout=5.0)
    c.get_signing_key("old-key")
    assert RotatingJWKHandler.request_count == 1

    jwk = c.get_signing_key("new-key")
    assert jwk.key_id == "new-key"
    assert RotatingJWKHandler.request_count == 2


def test_jwks_client_concurrent_get_signing_key() -> None:
    jw = {
        "kty": "oct",
        "k": b64u(b"the-shared-secret-xy"),
        "kid": "alpha",
    }
    uri = serve_jwks_doc({"keys": [jw]})
    c = PyJWKClient(uri, cache_jwk_set=True, cache_keys=True, timeout=5.0)
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            jwk = c.get_signing_key("alpha")
            assert jwk.key_id == "alpha"
        except BaseException as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=worker) for _ in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert JWKHandler.request_count <= 2


def test_jwks_client_refresh_cooldown_throttles_rapid_refreshes() -> None:
    jw = {
        "kty": "oct",
        "k": b64u(b"the-shared-secret-xy"),
        "kid": "alpha",
    }
    uri = serve_jwks_doc({"keys": [jw]})
    c = PyJWKClient(uri, cache_jwk_set=True, refresh_cooldown=1.0, timeout=5.0)
    c.get_jwk_set()
    assert JWKHandler.request_count == 1

    # Immediate lookups for non-existent keys within cooldown window shouldn't hammer the endpoint
    for _ in range(5):
        with pytest.raises(PyJWKClientError):
            c.get_signing_key("non-existent-kid")
    assert JWKHandler.request_count == 1


def test_jwks_client_http_uri_emits_insecure_warning() -> None:
    with pytest.warns(oxyjwt.InsecureJWKSUriWarning, match="unencrypted HTTP"):
        PyJWKClient("http://example.invalid/jwks.json")


def test_jwks_client_single_flight_coalescing() -> None:
    secret_old = b"secret-old-32-bytes-long-ok!!!"
    secret_new = b"secret-new-32-bytes-long-ok!!!"
    jw_old = {"kty": "oct", "k": b64u(secret_old), "kid": "old-key"}
    jw_new = {"kty": "oct", "k": b64u(secret_new), "kid": "new-key"}
    # The 0.3s handler delay widens the single-flight window: every thread's
    # refresh path overlaps the leader's fetch, so the coalescing assertion
    # below is deterministic instead of a timing race (a thread reaching
    # refresh=True after the leader's event cleared would otherwise become a
    # second leader and add a request).
    uri = serve_rotating_jwks(
        {"keys": [jw_old]}, {"keys": [jw_new]}, delay=0.3
    )
    c = PyJWKClient(uri, cache_jwk_set=True, cache_keys=True, timeout=5.0)

    # Initial fetch
    c.get_signing_key("old-key")
    initial_count = RotatingJWKHandler.request_count

    # 16 threads concurrently asking for the new rotated key
    results: list[PyJWK] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def worker() -> None:
        try:
            key = c.get_signing_key("new-key")
            with lock:
                results.append(key)
        except BaseException as e:  # noqa: BLE001
            with lock:
                errors.append(e)

    threads = [threading.Thread(target=worker) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    assert len(results) == 16
    assert all(r.key_id == "new-key" for r in results)
    # Exactly 1 additional network request was made across all 16 concurrent threads due to single-flight coalescing
    assert RotatingJWKHandler.request_count == initial_count + 1





def test_jwks_client_dribbling_response_respects_total_timeout() -> None:
    # urlopen's timeout is per blocking socket call, so a server dribbling
    # bytes would never trip it; the total budget must hold.
    jw = {"kty": "oct", "k": b64u(b"the-shared-secret-xy"), "kid": "alpha"}
    body = json.dumps({"keys": [jw]}).encode()
    uri = serve_jwks(DripHandler, body=body, delay=0.08)
    c = PyJWKClient(uri, timeout=0.3)
    with pytest.raises(PyJWKClientConnectionError, match="timeout budget"):
        c.get_jwk_set()
    # The same server with a generous budget completes: the deadline is a
    # total budget, not a per-read stall detector.
    c2 = PyJWKClient(uri, timeout=10.0)
    assert c2.get_jwk_set().keys[0].key_id == "alpha"


def test_jwks_client_lru_insert_skipped_after_concurrent_refresh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A refresh landing between kid resolution and the LRU insert must not
    # leave a stale-set key in the fresh cache.
    jw = {"kty": "oct", "k": b64u(b"the-shared-secret-xy"), "kid": "alpha"}
    uri = serve_jwks_doc({"keys": [jw]})
    c = PyJWKClient(uri, cache_keys=True, timeout=5.0)
    original_getitem = PyJWKSet.__getitem__
    refreshed = {"done": False}

    def racing_getitem(self: PyJWKSet, kid: str) -> PyJWK:
        if not refreshed["done"]:
            refreshed["done"] = True
            c.get_jwk_set(refresh=True)  # clears the LRU, bumps generation
        return original_getitem(self, kid)

    monkeypatch.setattr(PyJWKSet, "__getitem__", racing_getitem)
    jwk = c.get_signing_key("alpha")
    assert jwk.key_id == "alpha"
    # The stale-set key must not have been cached.
    assert "alpha" not in c._kid_lru
    # Once the race is over, normal caching resumes.
    jwk2 = c.get_signing_key("alpha")
    assert "alpha" in c._kid_lru
    assert c._kid_lru["alpha"] is jwk2


def test_jwks_client_user_agent_tracks_package_version() -> None:
    jw = {"kty": "oct", "k": b64u(b"the-shared-secret-xy"), "kid": "alpha"}
    uri = serve_jwks_doc({"keys": [jw]})
    PyJWKClient(uri, timeout=5.0).get_jwk_set()
    assert JWKHandler.user_agent.startswith(
        f"OxyJWT-PyJWKClient/{oxyjwt.__version__}"
    )


def test_jwks_client_missing_kid_parity_with_pyjwt() -> None:
    # PyJWT raises PyJWKClientError with its own message shape on a kid
    # miss; OxyJWT used to leak the raw KeyError from the set lookup.
    jw = {"kty": "oct", "k": b64u(b"the-shared-secret-xy"), "kid": "alpha"}
    uri = serve_jwks_doc({"keys": [jw]})
    o_client = oxyjwt.PyJWKClient(uri, timeout=5.0)
    p_client = jwt.PyJWKClient(uri, timeout=5.0)
    o_err: BaseException | None = None
    p_err: BaseException | None = None
    try:
        o_client.get_signing_key("missing-kid")
    except Exception as e:
        o_err = e
    try:
        p_client.get_signing_key("missing-kid")
    except Exception as e:
        p_err = e
    assert type(o_err).__name__ == "PyJWKClientError"
    assert str(o_err) == str(p_err) == (
        'Unable to find a signing key that matches: "missing-kid"'
    )


def test_jwks_client_chunked_transfer_encoding() -> None:
    # A raw-stream read would see the chunk-size lines; HTTPResponse.read1
    # de-chunks.
    jw = {"kty": "oct", "k": b64u(b"the-shared-secret-xy"), "kid": "alpha"}
    body = json.dumps({"keys": [jw]}).encode()
    uri = serve_jwks(ChunkedHandler, body=body)
    c = PyJWKClient(uri, timeout=5.0)
    assert c.get_jwk_set().keys[0].key_id == "alpha"


def test_jwks_client_http11_content_length_keep_alive() -> None:
    # Keep-alive never closes the stream; a raw read would block until the
    # socket timeout instead of stopping at Content-Length.
    jw = {"kty": "oct", "k": b64u(b"the-shared-secret-xy"), "kid": "alpha"}
    body = json.dumps({"keys": [jw]}).encode()
    uri = serve_jwks(KeepAliveHandler, body=body)
    c = PyJWKClient(uri, timeout=2.0)
    assert c.get_jwk_set().keys[0].key_id == "alpha"


def test_jwks_client_stale_insert_skipped_when_refresh_precedes_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The refresh lands between set resolution and the LRU guard — a
    # timestamp captured after resolution would already see the new
    # generation; the identity comparison does not miss the window.
    jw = {"kty": "oct", "k": b64u(b"the-shared-secret-xy"), "kid": "alpha"}
    uri = serve_jwks_doc({"keys": [jw]})
    c = PyJWKClient(uri, cache_keys=True, timeout=5.0)
    original_get_jwk_set = PyJWKClient.get_jwk_set
    fired = {"done": False}

    def racing_get_jwk_set(
        self: PyJWKClient, refresh: bool = False
    ) -> PyJWKSet:
        result = original_get_jwk_set(self, refresh)
        if not fired["done"] and not refresh:
            fired["done"] = True
            original_get_jwk_set(self, True)  # swap in a fresh set
        return result

    monkeypatch.setattr(PyJWKClient, "get_jwk_set", racing_get_jwk_set)
    jwk = c.get_signing_key("alpha")
    assert jwk.key_id == "alpha"
    # The resolved key belongs to the pre-refresh set: not cached.
    assert "alpha" not in c._kid_lru


def test_jwks_client_connection_error_on_closed_port() -> None:
    # Nothing listens on port 1: ConnectionRefusedError (an OSError) must
    # surface as PyJWKClientConnectionError, not a raw OSError.
    c = PyJWKClient("http://127.0.0.1:1/jwks.json", timeout=2.0)
    with pytest.raises(PyJWKClientConnectionError):
        c.get_jwk_set()


def test_jwks_client_invalid_json_raises() -> None:
    uri = serve_jwks(JWKHandler, body=b"not json", request_count=0)
    c = PyJWKClient(uri, timeout=5.0)
    with pytest.raises(PyJWKClientError, match="not valid JSON"):
        c.get_jwk_set()


def test_jwks_client_missing_keys_field_raises() -> None:
    uri = serve_jwks_doc({"data": []})
    c = PyJWKClient(uri, timeout=5.0)
    with pytest.raises(PyJWKClientError, match="'keys' field"):
        c.get_jwk_set()


def test_jwks_client_uri_validation() -> None:
    with pytest.raises(ValueError, match="non-empty"):
        PyJWKClient("")
    with pytest.raises(ValueError, match="non-empty"):
        PyJWKClient("   ")
    with pytest.raises(ValueError, match="http or https"):
        PyJWKClient("ftp://example.com/jwks.json")


def test_jwks_client_max_bytes_validation() -> None:
    with pytest.raises(ValueError, match="max_bytes"):
        PyJWKClient("https://example.invalid/jwks.json", max_bytes=0)


def test_jwks_client_follower_reraises_leader_error() -> None:
    # Single-flight coalescing: the follower thread waits on the leader's
    # event and re-raises the leader's error object, not a fresh one. The
    # handler delays so the follower is guaranteed to join mid-fetch.
    uri = serve_jwks(JWKHandler, body=b"not json", request_count=0, delay=0.5)
    c = PyJWKClient(uri, timeout=5.0)
    errors: list[BaseException] = []
    barrier = threading.Barrier(2)

    def worker() -> None:
        barrier.wait()
        try:
            c.get_jwk_set()
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(errors) == 2
    assert all("not valid JSON" in str(e) for e in errors)
    assert errors[0] is errors[1]
