# Migrating from PyJWT

OxyJWT exposes a **PyJWT-shaped** module API: `encode`, `decode`, `decode_complete`, `PyJWT`, `PyJWK`, `PyJWKSet`, and `PyJWKClient` (see the package `__all__` for the current list). Wheels are **abi3** (stable ABI) and are intended to work on **CPython 3.10 through 3.14**; install the matching wheel or build the extension from source with a supported toolchain.

## Exception hierarchy (breaking change)

OxyJWT’s native errors are aligned with **PyJWT** for `try` / `except` patterns:

- `InvalidTokenError` is the base class for “bad token or claims” (under the library root `OxyJWTError`, similar to PyJWT’s `PyJWTError`).
- `DecodeError` inherits from `InvalidTokenError`.
- `InvalidSignatureError` inherits from `DecodeError`.

If you previously caught `OxyJWTError` for signature failures, you may need to catch `InvalidTokenError` or `InvalidSignatureError` instead, matching PyJWT.

## Differences to expect

- **Detached payloads** (RFC 7797, `b64: false` in the protected header): pass the raw payload bytes as `detached_payload` to `decode` / `decode_complete`, matching PyJWT.
- **Plugin / `register_algorithm` workflows** (full `PyJWS` plugin model) are not a goal of v1; use the supported algorithm set from the Rust `jsonwebtoken` stack.
- **`sort_headers`**: accepted for compatibility, but it does not change the token OxyJWT emits. Claims are always serialized with sorted keys (via **orjson**), and header fields always follow the Rust `encode` path's fixed order. Do not rely on this flag to reproduce a PyJWT token byte-for-byte; if you need identical bytes, compare the decoded claims instead.

## Serialization divergences (orjson vs json)

OxyJWT serializes claims with **orjson**; PyJWT uses `json` + `json_encoder`. Three
observable divergences, all deliberate (pinned by `test_serialization_divergence_matrix`):

- **`datetime` / `UUID` claims**: PyJWT's `json.dumps` raises `TypeError` for them;
  orjson serializes them natively — a `datetime` becomes an ISO-8601 string, a `UUID` a
  lowercase hyphenated string. A superset: code that never put a bare datetime in claims
  is unaffected; code that *depended on* the `TypeError` now gets a string.
- **`json_encoder.default` bypass**: orjson calls the `default` hook only for types it
  does not handle natively. An encoder whose `default` rewrites `datetime` (the canonical
  PyJWT recipe) is **bypassed** in OxyJWT — the native ISO string wins. `Decimal` and
  unknown classes still reach `default` in both libraries.
- **`Decimal` claims**: parity — neither library serializes `Decimal` without a
  `default` hook; both raise `TypeError`.

Compare decoded claims rather than bytes: claim keys always sort in OxyJWT, and the
`orjson>=3.0` floor reflects the APIs actually used (`OPT_NON_STR_KEYS`, the `default`
hook, `JSONDecodeError`).

## Payload fidelity (depth and big integers)

- **Integers beyond 64 bits**: PyJWT's `json` round-trips arbitrary ints exactly.
  orjson rejects `> 2**64` at encode time — OxyJWT wraps that `TypeError` in an
  `EncodeError` naming the 64-bit limit (encode snowflake-style IDs as strings);
  at decode time serde_json widens them to `float`. Pinned by
  `test_bigint_claim_parity_divergence`.
- **Nesting depth**: orjson caps encode depth (~255 levels); the Rust decoder caps
  claims nesting at 4096 levels (`DecodeError` beyond it). Everything OxyJWT
  encodes decodes back on both verified and unverified paths — serde_json's old
  implicit 128-level limit used to reject its own encoder's output.

For behavior questions, run the test suite or compare a specific call with `import jwt` and `import oxyjwt` on the same inputs (tests under `tests/` include parity-style checks when PyJWT is installed).
