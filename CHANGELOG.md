# Changelog

All notable changes to OxyJWT are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.9.0] — 2026-10-17

### Security

- **Strict rejection of unrecognized `crit` (Critical) header parameters.**
  Under RFC 7515 §4.1.11 and RFC 7797, any header parameter listed in the `crit`
  header array must be understood and processed. OxyJWT now strictly validates
  `crit` on both verified and unverified decode paths: unrecognized critical
  extensions, empty `crit` lists, malformed structures, or critical references
  to standard reserved headers immediately raise `DecodeError` (#132).

### Performance

- **Pre-encoded static base64 headers and native fast-path claim verification.**
  In `encode` and `encode_json`, tokens with standard default headers now use
  pre-encoded immutable base64 header slices, eliminating runtime `Header` JSON
  serialization and base64 allocation. In `decode`, standard claim validations
  (`iat`, unrequested `aud` rejection, and `sub` type checks) now execute entirely
  within the Rust core, allowing the fast-path decode to return the claims dictionary
  directly without redundant Python-side re-checks (#150).
- **Eliminate triple JSON round-trip in `DecodingKey.from_jwk`.**
  Materializing a decoding key from a JWK Python dictionary now bypasses intermediate
  `serde_json::Value` DOM allocations and re-serialization. The dictionary is
  serialized directly in C via `orjson.dumps`, and parsed into `jsonwebtoken::jwk::Jwk`
  in a single pass. `DecodingKey.from_jwk` also accepts `&str`, `&[u8]` (`bytes`),
  and `bytearray` natively with zero-copy deserialization. Benchmark speedup:
  10× faster for octet/HMAC keys (0.97 µs vs 9.66 µs) and 21× faster for RSA keys
  (1.21 µs vs 25.48 µs) (#140).
- **Avoid redundant payload copying in `encode_json` and trim `py.detach` overhead.**
  In `encode_json`, the JWS signing input is now built directly from the borrowed
  payload byte slice without an owned `payload_bytes.to_vec()` heap clone.
  Non-cryptographic sub-microsecond paths (`get_unverified_header` and
  `decode_unverified`) now run synchronously attached to the GIL, eliminating
  repeated `PyEval_SaveThread` / `PyEval_RestoreThread` cycles (#139).
- **Zero-copy header algorithm extraction & static header fast-path.**
  Decode paths avoid full JSON DOM parsing when only the algorithm is needed.
  Standard compact headers (`{"typ":"JWT","alg":"..."}`, `{"alg":"...","typ":"JWT"}`,
  `{"alg":"..."}`) are recognized in a single string match without base64 or JSON
  decoding. Non-standard headers extract `alg` via a streaming serde visitor
  without allocating a `serde_json::Map<String, Value>` (#138).
- **Streaming claims deserialization into `PyDict`.**
  Deserialization of claims in `decode_complete` directly streams serde JSON tokens
  into a `PyDict` without allocating an intermediate `serde_json::Value` tree (#137).
- **Fast-path native validation for `aud`, `iss`, and `sub`.**
  Extended the in-Rust fast-path decoder to validate audience, issuer, and subject
  claims directly in Rust, reducing Python fallback overhead (#136).

### Added

- **Top-level `encode_json` export with full typing and parity coverage.**
  `encode_json` is now exported in the public API root (`oxyjwt.encode_json`) and on
  `PyJWT.encode_json`, allowing callers who already serialize payloads to JSON
  (such as via orjson) to avoid redundant dictionary deserialization (#148).
- `DecodingKey.from_jwk`, `PyJWK`, and `PyJWKSet.from_json` now accept raw UTF-8
  `bytes` directly in addition to `str` and `Mapping[str, Any]`.

## [0.8.0] — 2026-09-28

### Performance

- **RSA/RSA-PSS `encode` no longer re-parses the private key on every call.**
  `EncodingKey.from_rsa_pem` now parses the DER-encoded key into an
  `aws_lc_rs::signature::RsaKeyPair` once, at construction time, and `encode`
  signs through that cached key directly. Previously `jsonwebtoken::crypto::sign`
  ran `RsaKeyPair::from_der` (including full RSA key validation) on every `encode`
  call, which dominated the cost of signing. Measured with a pre-built
  `EncodingKey` and a 2048-bit key: RS256 `encode` dropped from ~526 µs to
  ~201 µs per call (~2.6× faster), now within ~5% of `cryptography`'s raw RSA
  sign with an equivalent pre-parsed key. `decode`, and `encode`/`decode` for
  HMAC, EC and EdDSA, are unaffected — those paths were already close to their
  theoretical floor. Only active with the default `aws_lc_rs` crypto backend;
  the `rust_crypto` feature (used for the Linux aarch64 wheel) is unchanged.
  A malformed RSA private key is now rejected by `EncodingKey.from_rsa_pem`
  itself instead of by the first `encode` call. (#120)
- **`EncodingKey` / `DecodingKey` no longer cloned on every `encode`/`decode`
  call.** Both pyclasses are now `frozen`, and the native `encode`, `decode`
  and `decode_complete` entry points borrow the underlying key material
  straight out of the Python object instead of cloning it (an owned copy of
  the DER/secret bytes, cloned again by `jsonwebtoken`'s signer/verifier
  factory) on every call. HMAC secrets passed as raw `str`/`bytes` are
  unaffected — there is no persistent key object to borrow from in that case.
  No behavioural change. (#121)
- **Less Python-side work on the plain `decode`/`decode_complete` fast path.**
  The `_is_plain_decode` argument check and the RFC 7797 `detached_payload`
  pre-check are now inlined into `decode`/`decode_complete` instead of going
  through a 9-argument and a keyword-argument function call. `exp` is only
  re-checked in Python when it is not a plain `int`: Rust already enforces
  `exp > now` with an integer clock on this path, which is the exact same
  predicate for an integer `exp`, so re-running it only cost a `time.time()`
  call with no behavioural difference; a `float` `exp` still gets the Python
  recheck, since Rust rounds a fractional value to the nearest second where
  PyJWT (and this check, for parity) truncates it, and the two can disagree
  right at the boundary. Measured (HS256, prebuilt token, `int` `exp`):
  wrapper overhead over the native call dropped from ~0.85 microseconds to
  ~0.57 microseconds (~33% less); with no time claims at all, ~0.37
  microseconds (~57% less). No behavioural change. (#122)
- **Common claim/header names are interned instead of allocated per
  decode.** `json_to_bound` (used by every `decode` and `decode_complete`
  call) used to allocate a fresh `PyString` for every dict key, including
  the same standard names — `exp`, `iat`, `nbf`, `sub`, `aud`, `iss`, `jti`,
  `alg`, `typ`, `kid` — on every single call. Those ten keys now come from
  `pyo3::intern!`, a per-key cache that both skips the repeated allocation
  and interns the string in CPython's own intern table, so a later
  `payload.get("exp")` on the Python side can hit the identity-comparison
  fast path for dict lookups. Any other key still gets an ordinary,
  uninterned `PyString`, unchanged from before. Measured on an 8-claim
  payload: native `decode` dropped from ~2.05 µs to ~1.92 µs (~6% less). No
  behavioural change. (#123)
- **HMAC `encode`/`decode` no longer release the GIL.** `encode`,
  `encode_json`, `decode` and `decode_complete` used to call `py.detach`
  unconditionally, releasing and reacquiring the GIL around every native
  call. For HS256/384/512 the signing/verification itself takes roughly a
  microsecond, so under thread contention the release-and-reacquire cycle
  cost as much as the operation, or more: measured with 8 threads
  continuously decoding the same HS256 token, throughput went from ~410k to
  ~790k decodes/sec (~1.9× more) once the release was skipped, and
  single-threaded decode dropped from ~1.18 µs to ~1.15 µs. RSA, EC and
  EdDSA are unaffected — the check is on the resolved algorithm (`encode`)
  or on the caller's allow-list (`decode`, checked before the algorithm in
  the token header is known: an HMAC-only allow-list already guarantees the
  verified algorithm is HMAC too), and those algorithms still release the
  GIL, confirmed to keep scaling with threads (RS256 decode: ~67k/sec on 1
  thread, ~339k/sec on 8). No behavioural change; safe on free-threaded
  Python 3.13t/3.14t since the HMAC path never calls back into Python
  either way, so holding the GIL throughout is never a hazard, only a
  choice not to release it. (#124)
- **Removed several small redundant allocations and re-parses on secondary
  decode/encode paths.** None of these are on the main verified `decode`
  hot path (already addressed by earlier entries in this section); each is
  a modest, measured win on its own function:
  - `get_unverified_header` no longer copies the token into an owned
    `String` before `py.detach` (a borrowed `&str` is `Ungil` already; no
    `'static` bound requires the copy) and no longer runs its own
    `split_compact_segments` pre-check before `parse_compact_header_json`
    runs the exact same split internally. ~384 ns → ~352 ns.
  - `decode_unverified` used `jsonwebtoken::dangerous::insecure_decode`,
    which fully deserializes the header into `jsonwebtoken`'s typed
    `Header` struct even though only `.claims` was ever read, and
    re-implements its own lenient segment split (silently misparsing a
    token with extra `.`s instead of rejecting it, unlike our own
    `split_compact_segments`) -- on top of the same redundant pre-check as
    `get_unverified_header`. Replaced with a single-pass helper that
    reuses our own strict split and only parses the header far enough to
    confirm it is a JSON object (matching `get_unverified_header`'s own
    check) before discarding it. ~681 ns → ~595 ns.
  - `decode_complete`'s unverified path (`jws_parse_compact`) computed and
    returned a `header.payload` "signing input" byte string that its only
    Python caller immediately discarded; it no longer computes it at all.
    ~787 ns → ~666 ns for the `encode_json` counterpart exercised by the
    same benchmark payload (the byte-building change below); the
    `decode_complete(verify_signature=False)` path itself is dominated by
    Python-side claim validation, so the native saving there is smaller
    (~2580 ns → ~2500 ns end to end).
  - `decode_complete` (verified path) decoded the signature segment's
    base64 a second time via a separate `extract_signature_bytes` call,
    which re-split the *entire* token from scratch to reach it. It now
    decodes the signature once, inline, right where the token is already
    split for verification -- removing the redundant full re-split;
    `jsonwebtoken`'s `crypto::verify` still does its own internal base64
    decode of just the (small, bounded) signature segment, since it has
    no public entry point that accepts already-decoded signature bytes.
  - `encode_json` (and the RSA fast path shared with `encode`) built the
    `header.payload.signature` token through a chain of `Engine::encode`
    calls into throwaway `String`s and two `format!`s, each copying
    everything built so far into a new allocation. It now encodes header
    and payload directly into one pre-sized `String` and appends the
    signature to the same buffer, so the whole token is built with (at
    most) one buffer growth instead of several full copies. ~787 ns →
    ~666 ns.

  No behavioural change, other than `decode_unverified` becoming slightly
  *more* lenient in one narrow, untested edge case: a token whose header is
  valid JSON but not a recognized `alg` name (e.g. `{"alg": "made-up"}`)
  now decodes instead of raising, aligning it with `get_unverified_header`
  -- which already only required the header to be a JSON object -- rather
  than `jsonwebtoken`'s stricter typed deserialization, which no other
  method in this library performs for an *unverified* decode. (#125)

## [0.7.0] — 2026-08-26

Performance release. Verified `decode` is about **2.3× faster** and `encode` about
**1.2× faster** than 0.6.0 on the HS256 hot path, with no change to any successful
decode or encode result. Measured locally with CPython 3.14 on Linux/x86-64;
absolute numbers vary by machine. The API remains pre-1.0 (Beta). See
[`Versioning`](https://github.com/QueryaHub/OxyJWT/blob/main/docs-site/docs/versioning.md) and [`SECURITY.md`](https://github.com/QueryaHub/OxyJWT/blob/main/SECURITY.md).

### Upgrading from 0.6.0

```bash
pip install -U oxyjwt
```

- No intentional breaking changes to the public `__all__` surface.
- One edge-case behaviour change: a **present but unparseable** claim listed in
  `options["require"]` (for example `{"exp": "not-a-number"}`) now raises
  `DecodeError` instead of `MissingRequiredClaimError`, matching PyJWT.
- Absent and JSON `null` required claims still raise `MissingRequiredClaimError`.

| Operation | 0.6.0 | 0.7.0 | Change |
| --- | --- | --- | --- |
| `decode` | 6.08 µs | 2.64 µs | 2.30× faster |
| `decode_complete` | 5.90 µs | 2.98 µs | 1.98× faster |
| `decode` (large claims) | 15.18 µs | 9.60 µs | 1.58× faster |
| `decode` (`audience` + `issuer`) | 7.12 µs | 5.50 µs | 1.29× faster |
| `encode` | 1.68 µs | 1.44 µs | 1.17× faster |

### Changed

- **Single-pass verified decode.** The native decode path now parses the header
  once, parses the payload once and verifies the signature once. Previously
  `jsonwebtoken::decode` parsed both segments a second time for its internal
  validation struct, and the returned header had to be re-serialized before it
  could be handed to Python.
- **Fast path for plain `decode` / `decode_complete`.** When nothing but
  `algorithms` is supplied, the options dictionary is no longer built, copied or
  re-read on either side of the FFI boundary, and Python runs only the claim
  checks that Rust does not already cover. Calls that pass `options`,
  `audience`, `issuer`, `subject`, a non-zero `leeway`, `typ` or
  `detached_payload`, or that use a `PyJWT` instance with non-default options,
  behave exactly as before.
- **Release profile.** Wheels are now built with fat LTO, a single codegen unit
  and stripped symbols. `panic = "abort"` is deliberately not set, because PyO3
  relies on unwinding to convert Rust panics into Python exceptions.
- RFC 7797 detached-JWS decoding no longer selects its exception type by
  matching on error message text, so its failures are classified from typed
  errors like the standard path.
- Header parse failures now report the same message as
  `get_unverified_header` for the same token, instead of a `jsonwebtoken`
  wrapper string. The exception classes are unchanged.

### Fixed

- **`MissingRequiredClaimError` now names a deterministic claim.** When several
  claims listed in `options["require"]` were absent, the one reported depended on
  `HashSet` iteration order and therefore differed between processes.
- **`options["require"]` treats a JSON `null` as an absent claim** in native
  validation, matching both the Python layer and PyJWT. Previously
  `{"exp": null}` with `require=["exp"]` was rejected as a malformed claim rather
  than a missing one.
- `encode` no longer copies the payload when no `datetime` claim needs
  rewriting, and never mutates the caller's dictionary.

### Removed

- Unused direct Rust dependencies on `thiserror` and `serde`. Neither was
  referenced by any source file; `serde` is still pulled in transitively by
  `serde_json` and `jsonwebtoken`.

### Behaviour change

- A claim listed in `options["require"]` that is **present but unparseable**
  (for example `{"exp": "not-a-number"}` with `require=["exp"]`) now raises
  `DecodeError` instead of `MissingRequiredClaimError`. This matches PyJWT,
  which reports a malformed `exp` as a decode failure. Absent and `null` claims
  continue to raise `MissingRequiredClaimError`.

### Notes

- `sort_headers` on `encode` has never affected the emitted token: claim keys
  are serialized in sorted order either way. The flag is still accepted for
  PyJWT compatibility, and the redundant slow path it used to select is gone.

## [0.6.0] — 2026-08-26

Security, JWKS hardening, and performance release: RFC 8725 token-type validation, JWKS refresh throttling, stricter RFC 7797 `crit` handling, thread-safe JWK materialization, and encode/decode hot-path improvements. The API remains pre-1.0 (Beta). See [`Versioning`](https://github.com/QueryaHub/OxyJWT/blob/main/docs-site/docs/versioning.md) and [`SECURITY.md`](https://github.com/QueryaHub/OxyJWT/blob/main/SECURITY.md).

### Upgrading from 0.5.0

```bash
pip install -U oxyjwt
```

- No intentional breaking changes to the public `__all__` surface.
- New optional **`typ`** parameter on `decode` / `decode_complete` for explicit token type validation (RFC 8725 §3.11).
- New optional **`refresh_cooldown`** on `PyJWKClient` (default `0.0`; opt in to rate-limit JWKS refresh).
- **`InsecureJWKSUriWarning`** when a JWKS URI uses unencrypted HTTP (RFC 8725 §3.10).
- Stricter RFC 7797 validation: unsupported parameters in `crit` are rejected for detached JWS.
- `PyJWKSet` kid index no longer includes keys with `use: enc`.

### Added

- **`typ`** parameter on `decode` / `decode_complete` — validates the JWT header `typ` claim to prevent token type confusion (RFC 8725 §3.11).
- **`PyJWKClient.refresh_cooldown`** — cooldown window between JWKS refreshes to mitigate kid-flooding DoS.
- Single-flight coalescing and fine-grained locking in `PyJWKClient` for concurrent JWKS fetches.

### Fixed

- Thread-safe lazy key materialization in `PyJWK` and `PyJWKSet`.
- `PyJWKSet` kid index excludes `use: enc` encryption keys.
- `exp` expiration boundary synchronized between Rust and Python validation.
- Recursion depth / cycle limit in native `py_to_json` conversion during encode.

### Security

- `InsecureJWKSUriWarning` when JWKS URI uses unencrypted HTTP (RFC 8725 §3.10).
- JWKS refresh cooldown mitigates repeated refresh under kid-flooding attacks.
- RFC 7797: reject unsupported parameters listed in `crit` for detached JWS.

### Performance

- Avoid `serde_json::Value` DOM tree allocation in `encode_json`.
- Pre-allocate `PyList` during `json_to_bound` claim conversion.
- Eliminate intermediate string allocation in JWS signing input parsing.

## [0.5.0] — 2026-05-22

Performance and hardening release: faster encode/decode hot paths, JWKS concurrency fixes, stricter compact JWT validation, PyJWT-aligned issuer errors, and expanded security regression tests. The API remains pre-1.0 (Beta).

### Upgrading from 0.4.0

```bash
pip install -U oxyjwt
```

- No intentional breaking changes to the public `__all__` surface.
- Malformed compact JWTs (wrong segment count) are rejected consistently in Rust before decode.
- `detached_payload` is capped at **256 KiB** (RFC 7797).
- When `issuer=` is passed, a token **without** `iss` now raises **`InvalidIssuerError`** (PyJWT parity; previously could slip through on some paths).

### Fixed

- `issuer=` always runs issuer validation in Python; missing `iss` raises `InvalidIssuerError` instead of being skipped.
- `PyJWKClient` JWKS / signing-key cache is thread-safe under concurrent `get_signing_key` (lock around cache mutations).

### Security

- `detached_payload` size capped at 256 KiB before attach (RFC 7797).
- Compact JWT segment validation unified in Rust (reject extra/missing segments before `jwt` parse).
- Expanded `tests/test_security_regression.py` — oversized JWT, detached cap, `none` alg, concurrent JWKS client, issuer-without-iss.

### Performance

- Verified decode: skip `get_unverified_header` unless empty payload segment (RFC 7797 detached form).
- Unverified decode / `get_unverified_header`: single native parse path (no double segment split).
- `encode`: use Rust `encode` directly when no custom `json_encoder` (no `encode_json` round-trip).
- `decode_verified_complete`: hold decoding key by reference; combine detach + verify in one Rust path.
- Skip redundant Python `aud` / `iss` / `sub` validation when Rust already validated on verified decode.
- RFC 7797 verified path: `exp` / `nbf` / `iat` validated in Rust for detached tokens.
- `PyJWK` / `PyJWKSet`: lazy `DecodingKey` materialization; large JWKS sets avoid upfront parse of every key.

### CI & documentation

- Full CI runs on pushes to `dev` (same gates as PRs).
- PyPI Release workflow runs CI via `workflow_call` before publishing.
- HS256 smoke benchmark: 3 rounds, **median** ops/s vs PyJWT; gate remains ≥75%.
- Benchmark docs: smoke / extended / full tiers and PEM vs `cached` competitor key modes.

## [0.4.0] — 2026-05-22

Production hardening release: security fixes, performance improvements, expanded PyJWT/JWKS parity, public typing stubs, and stricter CI. The API remains pre-1.0 (Beta).

### Upgrading from 0.3.0

```bash
pip install -U oxyjwt
```

- No intentional breaking changes to the public `__all__` surface; behavior is stricter in several security-sensitive paths.
- New warnings: `InsecureDecodeWarning` when `verify_signature=False`; `PyJWKSetSkipWarning` when JWKS entries are skipped.
- `PyJWKClient.cache_keys` defaults to **`False`** (PyJWT parity); opt in for per-`kid` LRU caching.
- `decode` / `decode_complete` accept **`issuer`** as a string or iterable.
- **`strict_aud`**, **`detached_payload`** (RFC 7797 when `b64: false`), and custom string JWT header fields on `encode`.
- Public **`.pyi`** stubs and `py.typed` for IDE/mypy users.

### Added

- `tests/test_jwk_rsa_ec.py` — RSA and EC JWK/JWKS parity tests with real `n`/`e` and `crv`/`x`/`y` shapes.
- RFC 7797 detached payload decode via `detached_payload` when the protected header sets `b64` to `false`.
- `encode` accepts custom string JWT header parameters beyond `alg` / `typ` / `cty` / `kid`.
- Public `.pyi` stubs for `api_jwt`, `jwk`, `jwks_client`, `jwk_exc`, and `warnings`; `py.typed` marker for PEP 561.
- Mypy CI job and `tests/typing/` smoke checks for the public API surface.

### Fixed

- `PyJWKClient.get_signing_key` refetches JWKS once when `kid` is missing from the cached set (key rotation).
- `decode` / `decode_complete` accept `issuer` as a string or iterable (aligned with docs and Rust validation).

### Security

- HMAC secret buffers copied from Python are held in `Zeroizing<Vec<u8>>` and cleared after key construction.
- Compact JWT strings larger than 256 KiB are rejected with `DecodeError` before base64/JSON parsing.
- `InsecureDecodeWarning` when `verify_signature` is `False`.
- `verify_sub` option (PyJWT-aligned); Python-side `sub` validation on the unverified decode path when enabled.
- `PyJWKClient` `max_bytes` (default 256 KiB) and optional `require_https` for JWKS fetches.
- `PyJWKClient.get_signing_key_from_jwt` optional `algorithms` allow-list.
- `PyJWK` rejects JWKs with `use: enc` (encryption keys) for signature verification paths.
- `PyJWKSet` emits `PyJWKSetSkipWarning` when unusable JWK entries are skipped.
- Claim validation split documented: Rust validates `exp`/`nbf` on verified decode; Python validates `iat` and PyJWT-style audience/issuer/sub rules.
- Fractional `leeway` on verified decode: Python validates `exp`/`nbf` with float semantics.
- `PyJWKSet` O(1) lookup by `kid`; `PyJWK.key` parses `DecodingKey` lazily on first access.
- `decode_unverified`, `get_unverified_header`, and `jws_parse_compact` release the GIL during native parsing.
- `PyJWKClient` accepts optional `headers` and `ssl_context` (PyJWT 2.8 subset).
- `PyJWKClient` `lifespan` TTL (default 300s) for cached JWKS when `cache_jwk_set=True`.
- `strict_aud` decode option for exact string audience matching (PyJWT parity).
- `PyJWKClient` `cache_keys` parameter (default `False`, PyJWT parity).
- `tests/test_security_regression.py` — dedicated 0.4.0 security regression suite (always run in CI).
- Benchmark CI smoke: HS256 OxyJWT vs PyJWT ratio gates tightened to ≥75% (was 25%).

### Performance

- Encode path passes `orjson` output as bytes into Rust, removing an extra UTF-8 decode and `from_str` parse.
- Verified `decode_complete` uses `decode_verified_complete` in Rust (one parse) instead of two full decodes.
- Removed `orjson` dumps/loads round-trip when normalizing decode claims and headers.

## [0.3.0]

Documentation, PyJWT parity, and operational polish. PyPI classifiers mark the project as **Beta**; the API remains pre-1.0.

### Upgrading from 0.2.0

- `pip install -U oxyjwt` pulls the new runtime dependency **[orjson](https://github.com/ijl/orjson)** automatically.
- New optional `subject` argument on `decode` / `decode_complete` (PyJWT-compatible order: `audience`, `subject`, `issuer`).
- No further breaking API changes beyond the **0.2.0** exception hierarchy.

### Added

- `subject` parameter on `PyJWT.decode` / `decode_complete` (and module helpers), wired through to native verification.
- LRU cache for `PyJWKClient` signing keys keyed by `kid`, bounded by `max_cached_keys`.
- Expanded optional PyJWT parity tests (`tests/test_parity_pyjwt.py`).
- `pytest-cov` coverage report (XML + terminal) in CI.
- `SECURITY.md`, `CONTRIBUTING.md`, docs for versioning, benchmarks, and a FastAPI cookbook.
- Scheduled benchmark workflow producing a Markdown artifact.
- Runtime dependency on **orjson** for JSON in the Python API layer.
- Pytest benchmark smoke test reusing `scripts/compare_jwt_libraries.py` for HS256 throughput vs competitors.

### Changed

- API reference and decoding guides now match `verify_signature` / `options` behavior from 0.2.0.
- Exception hierarchy diagrams in docs corrected to match runtime.
- Pytest `pythonpath = ["python"]` so local runs resolve the mixed-layout package consistently.

## [0.2.0]

PyJWT compatibility release (API shape, JWK, JWKS client, and documentation). **Breaking change:** the exception class hierarchy is aligned with PyJWT (`InvalidTokenError` as the common base for most token and claim errors; `DecodeError` and `InvalidSignatureError` nest under it).

### Added

- Module-level `PyJWT`, `encode`, `decode`, and `decode_complete` matching common PyJWT usage.
- `PyJWK` and `PyJWKSet` built on `DecodingKey::from_jwk`, plus `PyJWKClient` (JWKS over HTTP via the standard library).
- `InvalidIssuedAtError` and claim validation for `iat` in the Python layer when enabled.
- `encode_json` and `jws_parse_compact` in the native module for the Python JWT layer.
- Parity and regression tests; optional comparison tests against the `jwt` package when installed.
- Python 3.14 Trove classifier and CI job.

### Changed

- `decode` with `options["verify_signature"] = False` skips JWS verification and no longer requires an `algorithms` list for that path.
- Native `leeway` is expressed in seconds as a float, consistent with PyJWT.
- Stubs (`_oxyjwt.pyi`) updated for the new symbols and exception layout.

## [0.1.0]

Initial alpha release.

### Added

- PyJWT-like `encode` and `decode` API.
- Explicit `algorithms` allow-list for decoding.
- HMAC, RSA, RSA-PSS, ECDSA, and EdDSA algorithm support.
- Typed `EncodingKey` and `DecodingKey` constructors.
- Unverified inspection helpers.
- OxyJWT exception hierarchy.
- Rust unit tests and Python pytest coverage.
- MkDocs documentation.

### Security defaults (0.1.0; see 0.2.0 for unverified decode)

- `alg="none"` is rejected.
- Raw `str` and `bytes` keys are accepted only for HMAC algorithms.
- Mixed algorithm families are rejected for one decode call.
- In 0.1.0, `verify_signature=False` was rejected in `decode` (0.2.0 allows an explicit unverified path).

[Unreleased]: https://github.com/QueryaHub/OxyJWT/compare/v0.9.0...HEAD
[0.9.0]: https://github.com/QueryaHub/OxyJWT/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/QueryaHub/OxyJWT/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/QueryaHub/OxyJWT/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/QueryaHub/OxyJWT/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/QueryaHub/OxyJWT/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/QueryaHub/OxyJWT/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/QueryaHub/OxyJWT/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/QueryaHub/OxyJWT/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/QueryaHub/OxyJWT/releases/tag/v0.1.0
