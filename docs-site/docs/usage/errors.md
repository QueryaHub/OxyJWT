# Handling Errors

OxyJWT raises package-specific exceptions so application code can distinguish expired tokens, bad signatures, invalid keys, and malformed input.

## Basic Pattern

```python
try:
    claims = oxyjwt.decode(
        token,
        key,
        algorithms=["HS256"],
        audience="api",
        issuer="auth-service",
    )
except oxyjwt.ExpiredSignatureError:
    print("Token expired.")
except oxyjwt.InvalidTokenError:
    print("Token is invalid.")
```

## Exception Hierarchy

```text
OxyJWTError
├── EncodeError
├── InvalidKeyError
├── PyJWKError
├── PyJWKSetError
├── PyJWKClientError
│   └── PyJWKClientConnectionError
└── InvalidTokenError
    ├── DecodeError
    │   └── InvalidSignatureError
    ├── ExpiredSignatureError
    ├── ImmatureSignatureError
    ├── InvalidAudienceError
    ├── InvalidIssuerError
    ├── InvalidIssuedAtError
    ├── InvalidJTIError
    ├── InvalidSubjectError
    ├── InvalidAlgorithmError
    └── MissingRequiredClaimError
```

The `PyJWK*` family covers JWK/JWKS handling (`PyJWK`, `PyJWKSet`, `PyJWKClient`); `PyJWKClientConnectionError` is a `PyJWKClientError` subclass raised for HTTP/URL failures.

## Common Errors

| Exception | Typical cause |
| --- | --- |
| `ExpiredSignatureError` | `exp` is in the past. |
| `ImmatureSignatureError` | `nbf` is in the future. |
| `InvalidSignatureError` | Token signature does not match the key. |
| `InvalidAudienceError` | Token `aud` does not match `audience`. |
| `InvalidIssuerError` | Token `iss` does not match `issuer`. |
| `InvalidJTIError` | A `jti` claim is present but not a string (gated by `verify_jti`). |
| `InvalidAlgorithmError` | Unsupported algorithm, `none`, empty allow-list, or mismatched key family. |
| `MissingRequiredClaimError` | A claim listed in `require` is missing (carries `.claim` with the claim name). |
| `InvalidKeyError` | Key material cannot be parsed or is used with the wrong API. |
| `PyJWKClientError` | JWKS client: invalid config, malformed/oversized document, missing `kid` after one refresh, or `require_https` block. |
| `PyJWKClientConnectionError` | JWKS fetch failed (HTTP error, timeout, DNS). |
| `PyJWKSetError` | JWKS document malformed (not an object, no `keys`, oversized). |

## Authentication Failures

For login/session middleware, it is often enough to treat all invalid tokens the same:

```python
try:
    claims = oxyjwt.decode(token, key, algorithms=["RS256"], audience="api")
except oxyjwt.InvalidTokenError:
    return unauthorized()
```

Avoid returning detailed token validation errors to untrusted clients. Detailed errors are useful in logs and tests, but they can leak information about your validation setup.
