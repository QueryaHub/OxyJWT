"""PyJWT-compatible JWT API (encode / decode / decode_complete)."""
from __future__ import annotations

import math
import time
import warnings
from calendar import timegm
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta
from json import JSONEncoder
from typing import Any, Callable, cast

import orjson

from oxyjwt import _oxyjwt
from oxyjwt.exceptions import (
    DecodeError,
    ExpiredSignatureError,
    ImmatureSignatureError,
    InvalidAudienceError,
    InvalidIssuedAtError,
    InvalidIssuerError,
    InvalidJTIError,
    InvalidKeyError,
    InvalidSubjectError,
    InvalidTokenError,
    missing_required_claim,
)
from oxyjwt.warnings import (
    InsecureDecodeWarning,
    InsecureKeyLengthWarning,
    RemovedInPyJWT3Warning,
)

_DEFAULT_DECODE_OPTIONS: dict[str, Any] = {
    "verify_signature": True,
    "verify_exp": True,
    "verify_nbf": True,
    "verify_iat": True,
    "verify_aud": True,
    "verify_iss": True,
    "verify_sub": True,
    "verify_jti": True,
    "strict_aud": False,
    "require": [],
    # PyJWT sign-side option: raise instead of warn for short HMAC keys.
    "enforce_minimum_key_length": False,
}

_UNVERIFIED_DECODE_WARNING = (
    "Unverified JWT decoding is insecure. The token was parsed without "
    "signature verification; claims must not be used for authorization."
)

_DETACHED_PAYLOAD_REQUIRED = (
    'It is required that you pass in a value for the "detached_payload" '
    "argument to decode a message having the b64 header set to false."
)

# Distinguishes "claim absent" from "claim present but null", which must still
# be rejected as a malformed value.
_MISSING: Any = object()


def _sig_as_bytes(sig: object) -> bytes:
    if isinstance(sig, (bytes, bytearray, memoryview)):
        return bytes(sig)
    tob = getattr(sig, "tobytes", None)
    if callable(tob):
        return bytes(tob())
    return bytes(sig)  # type: ignore[call-overload]


def _leeway_seconds(leeway: float | timedelta) -> float:
    if isinstance(leeway, timedelta):
        return leeway.total_seconds()
    return float(leeway)


def _leeway_is_whole_seconds(leeway: float) -> bool:
    """True when leeway is an integer number of seconds (Rust jsonwebtoken path)."""
    rounded = round(leeway)
    return math.isclose(leeway, rounded, rel_tol=0.0, abs_tol=1e-9)


_HMAC_MIN_KEY_LENGTH: dict[str, tuple[str, int]] = {
    "HS256": ("SHA256", 32),
    "HS384": ("SHA384", 48),
    "HS512": ("SHA512", 64),
}


def _check_hmac_key_length(key: object, algorithm: str, enforce: bool) -> None:
    """PyJWT parity: warn (or raise) when an HMAC key is below the RFC 7518
    §3.2 minimum recommended length (the hash digest size). Only raw
    str/bytes keys and `EncodingKey.from_secret` keys are checked; PEM keys
    are long by construction. Non-HMAC algorithms return early."""
    spec = _HMAC_MIN_KEY_LENGTH.get(algorithm)
    if spec is None:
        return
    min_length, hash_name = spec[1], spec[0]
    if isinstance(key, str):
        length = len(key.encode("utf-8"))
    elif isinstance(key, (bytes, bytearray, memoryview)):
        length = len(key)
    elif isinstance(key, _oxyjwt.EncodingKey):
        secret_len = key.hmac_secret_len
        if secret_len is None:
            return
        length = secret_len
    else:
        return
    if length >= min_length:
        return
    message = (
        f"The HMAC key is {length} bytes long, which is below "
        f"the minimum recommended length of {min_length} bytes for "
        f"{hash_name}. See RFC 7518 Section 3.2."
    )
    if enforce:
        raise InvalidKeyError(message)
    warnings.warn(message, InsecureKeyLengthWarning, stacklevel=3)


def _as_plain_dict(obj: Any) -> dict[str, Any]:
    """Normalize claims/header to a plain dict without JSON round-trip."""
    if isinstance(obj, dict):
        return cast("dict[str, Any]", obj)
    if isinstance(obj, Mapping):
        return {str(k): v for k, v in obj.items()}
    raise TypeError("expected JSON object for JWT claims or header")


def _require_detached_payload_for_rfc7797(
    token: str,
    *,
    detached_payload: bytes | None,
    verify_signature: bool,
) -> None:
    """Raise when verified decode needs RFC 7797 detached_payload (b64: false)."""
    if detached_payload is not None or not verify_signature:
        return
    # The b64:false form has an empty payload segment, and base64url never
    # contains a dot, so ".." is the only way it can appear. Checking for it
    # first keeps ordinary tokens off the split/header-parse path.
    if ".." not in token:
        return
    segments = token.split(".", 2)
    if len(segments) < 3 or segments[1] != "":
        return
    header_peek = _as_plain_dict(_oxyjwt.get_unverified_header(token))
    if header_peek.get("b64") is False:
        raise DecodeError(_DETACHED_PAYLOAD_REQUIRED)


def _check_string_or_iterable(value: object, name: str) -> None:
    """Reject values that cannot name an audience or issuer.

    Bytes-like objects are iterable but would compare per-byte, so they are
    excluded even though they satisfy the ``Iterable`` check.
    """
    if isinstance(value, (bytes, bytearray, memoryview)) or not isinstance(
        value, (str, Iterable)
    ):
        raise TypeError(f"{name} must be a string, iterable or None")


def _json_default_from_encoder(encoder_cls: type[JSONEncoder]) -> Callable[[Any], Any]:
    enc = encoder_cls()

    def default(obj: Any) -> Any:
        return enc.default(obj)

    return default


class PyJWT:
    """Class-shaped mirror of the module-level JWT API.

    Instance ``options`` merge over the library defaults at construction
    and per-call ``options`` merge over the instance options — later,
    more specific wins (PyJWT semantics). Switching a check off in
    instance options disables the native fast decode path for that
    instance.
    """

    def __init__(self, options: dict[str, Any] | None = None) -> None:
        self._options: dict[str, Any] = {**_DEFAULT_DECODE_OPTIONS, **(options or {})}
        # Instance options can switch individual checks off, so the fast decode
        # path is only equivalent while every default is still in place.
        self._default_options: bool = self._options == _DEFAULT_DECODE_OPTIONS

    @staticmethod
    def _get_default_options() -> dict[str, Any]:
        return dict(_DEFAULT_DECODE_OPTIONS)

    def encode(
        self,
        payload: dict[str, Any],
        key: object,
        algorithm: str | None = "HS256",
        headers: dict[str, Any] | None = None,
        json_encoder: type[JSONEncoder] | None = None,
        sort_headers: bool = True,
    ) -> str:
        """Sign ``payload`` and return a compact JWT string.

        ``payload`` must be a dict (a list raises ``TypeError``);
        ``datetime`` values in ``exp``/``iat``/``nbf`` become Unix
        timestamps. ``json_encoder`` feeds orjson's ``default`` hook for
        custom (non-orjson-native) values. ``sort_headers`` is accepted
        for PyJWT compatibility and does not change the output (claim
        keys always sort).

        Raises ``EncodeError`` for invalid payloads or unsupported
        headers, ``InvalidAlgorithmError`` for unsupported algorithms or
        ``alg`` header overrides, ``InvalidKeyError`` for invalid key
        material, and emits ``InsecureKeyLengthWarning`` when an HMAC key
        is below the RFC 7518 §3.2 minimum (a ``PyJWT`` instance with
        ``options={"enforce_minimum_key_length": True}`` raises instead).
        """
        if not isinstance(payload, dict):
            raise TypeError(
                "Expecting a dict object, as JWT only supports JSON objects as payloads."
            )
        # Copy only when a datetime actually has to be rewritten, so the common
        # case of integer time claims does not pay for a dict copy.
        pl = payload
        for time_claim in ("exp", "iat", "nbf"):
            v = payload.get(time_claim)
            if isinstance(v, datetime):
                if pl is payload:
                    pl = dict(payload)
                pl[time_claim] = timegm(v.utctimetuple())
        alg = algorithm if algorithm is not None else "HS256"
        # `sort_headers` does not affect the output: claim keys come out sorted
        # either way, because the native `encode` entry point backs JSON objects
        # with serde_json's BTreeMap. Serializing once with orjson and handing
        # the bytes to Rust is the cheaper of the two equivalent routes.
        _ = sort_headers
        # OPT_NON_STR_KEYS: json.dumps (and PyJWT) coerce int/float/bool/None
        # claim keys to their JSON spellings ("1", "1.5", "true", "null");
        # orjson rejects non-str keys without the flag.
        _non_str = orjson.OPT_SORT_KEYS | orjson.OPT_NON_STR_KEYS
        if json_encoder is None:
            body_b = orjson.dumps(pl, option=_non_str)
        else:
            # orjson calls `default` only for types it does not handle
            # natively: an encoder hook rewriting datetime/UUID is bypassed
            # (the native ISO/hyphenated string wins), while Decimal and
            # unknown classes still reach it. Documented in
            # docs-site/docs/usage/migration-pyjwt.md.
            body_b = orjson.dumps(
                pl,
                option=_non_str,
                default=_json_default_from_encoder(json_encoder),
            )
        # PyJWT checks key length in _sign — after payload serialization,
        # before signing — so payload errors surface first.
        _check_hmac_key_length(
            key,
            alg,
            bool(self._options.get("enforce_minimum_key_length", False)),
        )
        return _oxyjwt.encode_json(body_b, key, alg, headers)

    def encode_json(
        self,
        payload_json: str | bytes,
        key: object,
        algorithm: str | None = "HS256",
        headers: dict[str, Any] | None = None,
    ) -> str:
        """High-performance signing variant taking an already-serialized
        JSON payload (``str``/``bytes``); the same parameters, warnings,
        and exceptions as :meth:`encode` minus the dict-serialization
        step."""
        alg = algorithm if algorithm is not None else "HS256"
        _check_hmac_key_length(
            key,
            alg,
            bool(self._options.get("enforce_minimum_key_length", False)),
        )
        return _oxyjwt.encode_json(payload_json, key, alg, headers)

    def decode(
        self,
        jwt: str | bytes,
        key: object = "",
        algorithms: list[str] | None = None,
        options: dict[str, Any] | None = None,
        verify: bool | None = None,
        detached_payload: bytes | None = None,
        audience: str | Iterable[str] | None = None,
        subject: str | None = None,
        issuer: str | Iterable[str] | None = None,
        leeway: float | timedelta = 0,
        typ: str | None = None,
        **kwargs: Any,
    ) -> Any:
        """Verify a JWT and return its claims (delegates to
        :meth:`decode_complete`).

        With ``options["verify_signature"]`` true (the default),
        ``algorithms`` is required and the JWS signature is verified in
        the Rust core. ``typ`` enables the protected-header check
        (RFC 7515 §4.1.6, case-insensitive). ``leeway`` accepts floats or
        ``timedelta``. Extra ``kwargs`` warn ``RemovedInPyJWT3Warning``
        (PyJWT 2.x compatibility surface). Unverified decode
        (``verify_signature=False``) emits ``InsecureDecodeWarning`` and
        defaults the time/issuer/audience/subject/jti checks to off.

        Raises ``InvalidSignatureError``, ``ExpiredSignatureError``,
        ``ImmatureSignatureError``, ``InvalidAudienceError``,
        ``InvalidIssuerError``, ``InvalidJTIError``, ``InvalidSubjectError``,
        ``InvalidAlgorithmError``, ``MissingRequiredClaimError``,
        ``InvalidTokenError``, ``DecodeError``, or ``InvalidKeyError``.
        """
        # Inlined instead of a shared `_is_plain_decode` helper: this condition
        # runs on every call, and a 9-argument function call costs more than
        # the comparisons themselves. True when no argument changes the
        # default verified-decode behaviour: with nothing but `algorithms`
        # supplied, Rust validates exp/nbf and has no audience/issuer/subject
        # to check, so the remaining claim rules live entirely in the Rust
        # validator (claims_validate::validate_claims_dict). A `timedelta`
        # leeway never compares equal to `0` and therefore takes the general
        # path, as do algorithm containers the native module cannot read
        # directly (a set or an iterator), which the general path
        # normalises with `list()`.
        if (
            self._default_options
            and not kwargs
            and options is None
            and typ is None
            and detached_payload is None
            and verify is None
            and leeway == 0
            and bool(algorithms)
            and isinstance(algorithms, (list, tuple))
            and (audience is None or isinstance(audience, (str, list, tuple)))
            and (issuer is None or isinstance(issuer, (str, list, tuple)))
            and (subject is None or isinstance(subject, str))
        ):
            token = jwt if isinstance(jwt, str) else jwt.decode("utf-8")
            # Inlined `_require_detached_payload_for_rfc7797` for the same
            # reason: detached_payload/verify_signature are always None/True
            # here, so its own early-return check is dead code on this path.
            # ".." can only appear via an empty (b64:false) payload segment,
            # since base64url never emits a dot; that keeps ordinary tokens
            # off the split/header-parse path below.
            if ".." in token:
                segments = token.split(".", 2)
                if len(segments) >= 3 and segments[1] == "":
                    header_peek = _as_plain_dict(_oxyjwt.get_unverified_header(token))
                    if header_peek.get("b64") is False:
                        raise DecodeError(_DETACHED_PAYLOAD_REQUIRED)
            return _oxyjwt.decode(
                token,
                key,
                algorithms,
                audience=audience,
                issuer=issuer,
                subject=subject,
            )
        if kwargs:
            warnings.warn(
                "passing additional kwargs to decode() is deprecated "
                "and will be removed in pyjwt version 3. "
                f"Unsupported kwargs: {tuple(kwargs.keys())}",
                RemovedInPyJWT3Warning,
                stacklevel=2,
            )
        return self.decode_complete(
            jwt,
            key,
            algorithms=algorithms,
            options=options,
            verify=verify,
            detached_payload=detached_payload,
            audience=audience,
            subject=subject,
            issuer=issuer,
            leeway=leeway,
            typ=typ,
        )["payload"]

    def decode_complete(
        self,
        jwt: str | bytes,
        key: object = "",
        algorithms: list[str] | None = None,
        options: dict[str, Any] | None = None,
        *,
        verify: bool | None = None,
        detached_payload: bytes | None = None,
        audience: str | Iterable[str] | None = None,
        issuer: str | Iterable[str] | None = None,
        subject: str | None = None,
        leeway: float | timedelta = 0,
        typ: str | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Same parameters and checks as :meth:`decode`, but returns a
        dict with ``payload``, ``header``, and ``signature`` (bytes),
        matching common PyJWT usage."""
        # See the matching block in `decode()` for why this is inlined rather
        # than calling a shared `_is_plain_decode` / rfc7797-peek helper.
        if (
            self._default_options
            and not kwargs
            and options is None
            and typ is None
            and detached_payload is None
            and verify is None
            and leeway == 0
            and bool(algorithms)
            and isinstance(algorithms, (list, tuple))
            and (audience is None or isinstance(audience, (str, list, tuple)))
            and (issuer is None or isinstance(issuer, (str, list, tuple)))
            and (subject is None or isinstance(subject, str))
        ):
            token = jwt if isinstance(jwt, str) else jwt.decode("utf-8")
            if ".." in token:
                segments = token.split(".", 2)
                if len(segments) >= 3 and segments[1] == "":
                    header_peek = _as_plain_dict(_oxyjwt.get_unverified_header(token))
                    if header_peek.get("b64") is False:
                        raise DecodeError(_DETACHED_PAYLOAD_REQUIRED)
            payload, header, signature = _oxyjwt.decode_verified_complete(
                token,
                key,
                algorithms,
                audience=audience,
                issuer=issuer,
                subject=subject,
            )
            return {"payload": payload, "header": header, "signature": signature}
        if kwargs:
            first = next(iter(kwargs))
            warnings.warn(
                f"passing {first!r} to decode() is deprecated and will be removed in PyJWT 3.0.0",
                RemovedInPyJWT3Warning,
                stacklevel=2,
            )
        token = jwt if isinstance(jwt, str) else jwt.decode("utf-8")
        if detached_payload is not None and not isinstance(
            detached_payload, (bytes, bytearray, memoryview)
        ):
            raise TypeError("detached_payload must be bytes")
        # Match PyJWT: JWS/algorithm gating uses call-only `options` + setdefault, then merge for claims
        co: dict[str, Any] = dict(options) if options else {}
        co.setdefault("verify_signature", True)
        verify_signature = bool(co["verify_signature"])
        if typ is not None:
            co["typ"] = typ
            co["verify_typ"] = True
        if verify is not None and verify != co["verify_signature"]:
            warnings.warn(
                "The `verify` argument to `decode` does nothing in PyJWT 2.0 and newer. "
                "The equivalent is setting `verify_signature` to False in the `options` dictionary. "
                "This invocation has a mismatch between the kwarg and the option entry.",
                DeprecationWarning,
                stacklevel=2,
            )
        if not verify_signature:
            warnings.warn(
                _UNVERIFIED_DECODE_WARNING,
                InsecureDecodeWarning,
                stacklevel=2,
            )
            co.setdefault("verify_exp", False)
            co.setdefault("verify_nbf", False)
            co.setdefault("verify_iat", False)
            co.setdefault("verify_aud", False)
            co.setdefault("verify_iss", False)
            co.setdefault("verify_sub", False)
            co.setdefault("verify_jti", False)
        if verify_signature and not algorithms:
            raise DecodeError(
                'It is required that you pass in a value for the "algorithms" argument when calling decode().'
            )
        _require_detached_payload_for_rfc7797(
            token,
            detached_payload=detached_payload,
            verify_signature=verify_signature,
        )
        if len(co) == 1 and verify_signature and self._default_options:
            # `co` holds nothing but the implied verify_signature=True, so the
            # merge would reproduce the instance options exactly. Nothing below
            # mutates `merged`, so it is safe to alias.
            merged = self._options
        else:
            merged = {**self._options, **co}
        if not verify_signature:
            if subject is not None and not merged.get("verify_sub", False):
                warnings.warn(
                    "The subject argument is ignored when verify_sub is False "
                    "(the default when verify_signature is False).",
                    InsecureDecodeWarning,
                    stacklevel=2,
                )
            elif subject is not None and merged.get("verify_sub", False):
                warnings.warn(
                    "Checking subject with verify_signature=False does not prove "
                    "the token was issued for that subject; use signature "
                    "verification in production.",
                    InsecureDecodeWarning,
                    stacklevel=2,
                )
            if merged.get("require"):
                warnings.warn(
                    "options['require'] only checks claim presence when "
                    "verify_signature is False, not authenticity.",
                    InsecureDecodeWarning,
                    stacklevel=2,
                )
        if audience is not None:
            _check_string_or_iterable(audience, "audience")
        if issuer is not None:
            _check_string_or_iterable(issuer, "issuer")

        lwf = _leeway_seconds(leeway)
        if not verify_signature:
            header_obj, pld_bytes, sigb = _oxyjwt.jws_parse_compact(token)
            header = _as_plain_dict(header_obj)
            if header.get("b64") is False:
                # PyJWT parity: even unverified decode treats b64:false as
                # detached — the empty payload segment is by design, so the
                # crit declaration and the external payload are required.
                crit = header.get("crit") or []
                if not isinstance(crit, list) or "b64" not in crit:
                    raise InvalidTokenError(
                        "The 'b64' header parameter requires 'b64' to be "
                        "listed in 'crit'."
                    )
                if detached_payload is None:
                    raise DecodeError(_DETACHED_PAYLOAD_REQUIRED)
                pld_bytes = bytes(detached_payload)
            pl_out = _as_plain_dict(
                orjson.loads(pld_bytes)
                if pld_bytes
                else {}
            )
            self._validate_headers(header, merged)
            self._validate_claims(
                pl_out,
                merged,
                audience,
                issuer,
                subject,
                lwf,
                rust_time_claims=False,
                rust_standard_claims=False,
            )
            return {
                "payload": pl_out,
                "header": header,
                "signature": _sig_as_bytes(sigb),
            }
        assert algorithms is not None
        req = merged.get("require", [])
        if req is not None and not isinstance(req, (list, tuple)):
            req = list(req)
        whole_leeway = _leeway_is_whole_seconds(lwf)
        if whole_leeway:
            rust_options: dict[str, Any] = merged
        else:
            # Fractional leeway cannot be expressed in jsonwebtoken's
            # whole-second validation, so Python takes over exp/nbf/iat.
            # Rust's leeway_as_u64 rounds 0.4 -> 0, so leaving verify_iat on
            # would reject slightly-future iat tokens that Python's float
            # leeway check (and PyJWT) accept.
            rust_options = {
                **merged,
                "verify_exp": False,
                "verify_nbf": False,
                "verify_iat": False,
            }
        dec, header_obj, sigb = _oxyjwt.decode_verified_complete(
            token,
            key,
            algorithms if isinstance(algorithms, (list, tuple)) else list(algorithms),
            audience=audience,
            issuer=issuer,
            subject=subject,
            leeway=lwf,
            options=rust_options,
            require=req,
            detached_payload=bytes(detached_payload)
            if detached_payload is not None
            else None,
        )
        header = _as_plain_dict(header_obj)
        pl_out = _as_plain_dict(dec)
        self._validate_headers(header, merged)
        self._validate_claims(
            pl_out,
            merged,
            audience,
            issuer,
            subject,
            lwf,
            rust_time_claims=whole_leeway,
            rust_standard_claims=whole_leeway and detached_payload is None,
        )
        return {
            "payload": pl_out,
            "header": header,
            "signature": _sig_as_bytes(sigb),
        }

    def _validate_claims(
        self,
        payload: dict[str, Any],
        options: dict[str, Any],
        audience: str | Iterable[str] | None = None,
        issuer: str | Iterable[str] | None = None,
        subject: str | None = None,
        leeway: float = 0,
        *,
        rust_time_claims: bool = False,
        rust_standard_claims: bool = False,
    ) -> None:
        """Validate claims after decode.

        Verified decode (`rust_time_claims=True`): ``exp`` and ``nbf`` are checked in
        Rust (jsonwebtoken); this layer handles ``iat`` plus audience/issuer/sub
        rules that depend on call-time parameters.

        When ``rust_standard_claims=True``, aud/iss/sub checks already run in Rust
        for call-time ``audience`` / ``issuer`` / ``subject``; Python still runs
        ``strict_aud`` and claim checks Rust does not cover.
        """
        self._validate_required(payload, options)
        now = time.time()
        if not rust_time_claims:
            if "iat" in payload and options.get("verify_iat", True):
                self._validate_iat_fields(payload, now, leeway)
            if "nbf" in payload and options.get("verify_nbf", True):
                self._validate_nbf_fields(payload, now, leeway)
            if "exp" in payload and options.get("verify_exp", True):
                self._validate_exp_fields(payload, now, leeway)
        strict_aud = bool(options.get("strict_aud", False))
        if options.get("verify_aud", True):
            if strict_aud or not rust_standard_claims:
                self._validate_aud_field(
                    payload,
                    audience,
                    strict=strict_aud,
                )
        if options.get("verify_iss", True) and not rust_standard_claims:
            self._validate_iss_field(payload, issuer)
        if options.get("verify_sub", True) and not rust_standard_claims:
            self._validate_sub_field(payload, subject)
        if options.get("verify_jti", True) and not rust_standard_claims:
            self._validate_jti_field(payload)

    @staticmethod
    def _validate_jti_field(payload: dict[str, Any]) -> None:
        jti = payload.get("jti", _MISSING)
        if jti is not _MISSING and not isinstance(jti, str):
            raise InvalidJTIError("JWT ID must be a string")

    @staticmethod
    def _validate_required(
        payload: dict[str, Any], options: dict[str, Any]
    ) -> None:
        for claim in options.get("require", []) or []:
            if payload.get(claim) is None:
                raise missing_required_claim(claim)

    @staticmethod
    def _validate_iat_fields(
        payload: dict[str, Any], now: float, leeway: float
    ) -> None:
        try:
            iat = int(payload["iat"])
        except (ValueError, TypeError) as e:
            raise InvalidIssuedAtError(
                "Issued At claim (iat) must be an integer."
            ) from e
        if iat > (now + leeway):
            raise ImmatureSignatureError("The token is not yet valid (iat)")

    @staticmethod
    def _validate_nbf_fields(
        payload: dict[str, Any], now: float, leeway: float
    ) -> None:
        try:
            nbf = int(payload["nbf"])
        except (ValueError, TypeError) as e:
            raise DecodeError("Not Before claim (nbf) must be an integer.") from e
        if nbf > (now + leeway):
            raise ImmatureSignatureError("The token is not yet valid (nbf)")

    @staticmethod
    def _validate_exp_fields(
        payload: dict[str, Any], now: float, leeway: float
    ) -> None:
        try:
            exp = int(payload["exp"])
        except (ValueError, TypeError) as e:
            raise DecodeError(
                "Expiration Time claim (exp) must be an integer."
            ) from e
        if exp <= (now - leeway):
            raise ExpiredSignatureError("Signature has expired")

    @staticmethod
    def _validate_sub_field(
        payload: dict[str, Any], subject: str | None
    ) -> None:
        if "sub" not in payload:
            return
        if not isinstance(payload["sub"], str):
            raise InvalidSubjectError("Subject must be a string")
        if subject is not None and payload.get("sub") != subject:
            raise InvalidSubjectError("Invalid subject")

    @staticmethod
    def _validate_iss_field(
        payload: dict[str, Any], issuer: str | Iterable[str] | None
    ) -> None:
        if issuer is None:
            return
        if "iss" not in payload:
            raise InvalidIssuerError("Invalid issuer")
        issuers = [issuer] if isinstance(issuer, str) else list(issuer)
        if payload["iss"] not in issuers:
            raise InvalidIssuerError("Invalid issuer")

    @staticmethod
    def _validate_aud_field(
        payload: dict[str, Any],
        audience: str | Iterable[str] | None,
        *,
        strict: bool = False,
    ) -> None:
        if audience is None:
            if "aud" not in payload or not payload["aud"]:
                return
            raise InvalidAudienceError("Invalid audience")
        if "aud" not in payload or not payload["aud"]:
            raise missing_required_claim("aud")
        audience_claims = payload["aud"]
        if strict:
            if not isinstance(audience, str):
                raise InvalidAudienceError("Invalid audience (strict)")
            if not isinstance(audience_claims, str):
                raise InvalidAudienceError(
                    "Invalid claim format in token (strict)"
                )
            if audience != audience_claims:
                raise InvalidAudienceError("Audience doesn't match (strict)")
            return
        if isinstance(audience_claims, str):
            audience_claims = [audience_claims]
        if not isinstance(audience_claims, list):
            raise InvalidAudienceError("Invalid claim format in token")
        if any(not isinstance(c, str) for c in audience_claims):
            raise InvalidAudienceError("Invalid claim format in token")
        auds = [audience] if isinstance(audience, str) else list(audience)
        if all(a not in audience_claims for a in auds):
            raise InvalidAudienceError("Audience doesn't match")

    @staticmethod
    def _validate_headers(
        header: dict[str, Any], options: dict[str, Any]
    ) -> None:
        if "crit" in header:
            crit = header["crit"]
            if not isinstance(crit, list) or len(crit) == 0:
                raise InvalidTokenError(
                    "The 'crit' header parameter must be an array of strings"
                )
            for param in crit:
                if not isinstance(param, str):
                    raise InvalidTokenError("Items in 'crit' header must be strings")
                if param == "b64" and header.get("b64") is False:
                    continue
                raise InvalidTokenError(
                    f"Unsupported critical header parameter in 'crit': '{param}'"
                )
        if options.get("verify_typ", False) or "typ" in options:
            expected_typ = options.get("typ")
            actual_typ = header.get("typ")
            if expected_typ is not None:
                if actual_typ is None or str(actual_typ).lower() != str(expected_typ).lower():
                    raise InvalidTokenError(
                        f"Invalid token type: expected {expected_typ!r}, got {actual_typ!r}"
                    )
            elif actual_typ is None:
                raise InvalidTokenError("Header is missing 'typ' parameter")


_jwt = PyJWT()
encode = _jwt.encode
encode_json = _jwt.encode_json
decode = _jwt.decode
decode_complete = _jwt.decode_complete
