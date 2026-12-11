# Migrating from python-jose

[python-jose](https://github.com/surmon-io/python-jose) is a benchmark competitor (see
[Benchmarks](../benchmarks.md)) and ships in OxyJWT's **dev extra** for parity runs. This page
maps jose's API surface onto OxyJWT's.

## Call mapping

| python-jose | OxyJWT |
|-------------|--------|
| `from jose import jwt` | `import oxyjwt` |
| `jwt.encode(payload, key, algorithm="HS256")` | `oxyjwt.encode(payload, key, algorithm="HS256")` |
| `jwt.decode(token, key, algorithms=[...])` | `oxyjwt.decode(token, key, algorithms=[...])` |
| `jwt.decode(token, key, algorithms, options=..., leeway=...)` | same kwargs, plus `audience=`, `issuer=`, `subject=`, `typ=` |
| `jwt.get_unverified_header(token)` | `oxyjwt.get_unverified_header(token)` |
| `jwt.get_unverified_claims(token)` | `oxyjwt.decode_unverified(token)` |
| `jwt.JWS().decode_complete(token, key, algorithms)` | `oxyjwt.decode_complete(token, key, algorithms)` |
| `jose.jwk.get_key(jwk)` / `jose.jwk.RSAKey.from_jwk(...)` | `oxyjwt.DecodingKey.from_jwk(jwk)` |
| `jose.jwk.construct(key)` | typed constructors: `DecodingKey.from_rsa_pem` / `from_ec_pem` / `from_ed_pem` / `from_secret` |
| `jose.jwk.JWKClient(uri)` | `oxyjwt.PyJWKClient(uri)` |
| `JWKClient.get_signing_key_from_jwt(token)` | `PyJWKClient.get_signing_key_from_jwt(token)` |

`algorithms` is mandatory on verified decode in both libraries. The `options` dict keys
(`verify_signature`, `verify_exp`, `verify_nbf`, `verify_aud`, `verify_iss`, `verify_sub`,
`verify_iat`, `verify_jti`, `require`, `strict_aud`) carry the same names in both.

## Typed keys instead of raw PEM

jose accepts raw PEM strings or key objects for any algorithm. OxyJWT separates the key
families (the "No Key Confusion" guard):

- Raw `str`/`bytes` keys are **HMAC-only** — `decode(token, pem_str, algorithms=["RS256"])`
  raises `InvalidKeyError`.
- RSA/EC/Ed keys go through typed constructors: `EncodingKey.from_rsa_pem(pem)`,
  `DecodingKey.from_rsa_pem(pem)`, `from_ec_pem`, `from_ed_pem`.
- JWKs: `DecodingKey.from_jwk(...)` for verification. A JWK does not sign directly — for
  `oct` keys, pull the secret out and use `EncodingKey.from_secret`.
- A typed key whose family disagrees with the allow-list raises `InvalidAlgorithmError`
  (an RSA `DecodingKey` with `algorithms=["HS256"]`, say).

## Behavior differences

- **`alg: "none"`**: jose accepts it when `"none"` is listed in `algorithms`; OxyJWT rejects
  it on encode *and* decode (`InvalidAlgorithmError`).
- **Unverified decode**: OxyJWT emits `InsecureDecodeWarning`; jose is silent. With
  `verify_signature=False` the time/audience checks default to off in OxyJWT — set them
  back in `options` when you need them.
- **HMAC key length**: OxyJWT warns (`InsecureKeyLengthWarning`) when an HMAC key is below
  32/48/64 bytes for HS256/384/512 (RFC 7518 §3.2); jose is silent.
- **Error classes**: jose's `JWTError` family vs OxyJWT's `InvalidTokenError` family
  (`DecodeError`, `InvalidSignatureError`, `ExpiredSignatureError`, …) — `except` shapes
  differ; see [Handling errors](errors.md).
- **Serialization**: OxyJWT serializes claims with orjson — claim keys come out sorted and
  non-string keys (`{1: ...}`) are accepted; jose uses `json.dumps` (insertion order,
  non-string keys coerced to strings). Compare decoded claims, not bytes.
- **Detached payloads (RFC 7797)**: both accept `detached_payload`; OxyJWT additionally
  requires `"b64"` to be listed in the header's `crit` when `b64: false` (strict RFC 7797).
- **JWKS client**: OxyJWT's `PyJWKClient` adds `timeout`, `max_bytes`, `require_https`,
  `ssl_context`, `lifespan`, and `refresh_cooldown`, with two-tier caching; jose's
  `JWKClient` is minimal.

## Where jose still wins

OxyJWT's Rust core targets a fixed algorithm set (HMAC, RSA/RSA-PSS, ECDSA, Ed25519) —
there is no plugin/`register_algorithm` model, and no encryption algorithms (JWE). If you
need JWE or custom algorithms, jose (or PyJWT's plugin stack) remains the choice.