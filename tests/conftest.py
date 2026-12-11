from __future__ import annotations

import base64
import json
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import ClassVar

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

import oxyjwt


@dataclass(frozen=True)
class KeyPair:
    encoding_key: object
    decoding_key: object


def _private_pem(key: object) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _public_pem(key: object) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


@pytest.fixture(scope="session")
def rsa_pair() -> KeyPair:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return KeyPair(
        oxyjwt.EncodingKey.from_rsa_pem(_private_pem(key)),
        oxyjwt.DecodingKey.from_rsa_pem(_public_pem(key)),
    )


@pytest.fixture(scope="session")
def ec256_pair() -> KeyPair:
    key = ec.generate_private_key(ec.SECP256R1())
    return KeyPair(
        oxyjwt.EncodingKey.from_ec_pem(_private_pem(key)),
        oxyjwt.DecodingKey.from_ec_pem(_public_pem(key)),
    )


@pytest.fixture(scope="session")
def ec384_pair() -> KeyPair:
    key = ec.generate_private_key(ec.SECP384R1())
    return KeyPair(
        oxyjwt.EncodingKey.from_ec_pem(_private_pem(key)),
        oxyjwt.DecodingKey.from_ec_pem(_public_pem(key)),
    )


@pytest.fixture(scope="session")
def ed_pair() -> KeyPair:
    key = ed25519.Ed25519PrivateKey.generate()
    return KeyPair(
        oxyjwt.EncodingKey.from_ed_pem(_private_pem(key)),
        oxyjwt.DecodingKey.from_ed_pem(_public_pem(key)),
    )


# --- JWKS HTTP harness (shared by test_jwks_client / test_security_regression) ---


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


class JWKHandler(BaseHTTPRequestHandler):
    """Serves a fixed JWKS body; counts requests, captures the UA, optional delay."""

    body: ClassVar[bytes] = b"{}"
    request_count: ClassVar[int] = 0
    user_agent: ClassVar[str] = ""
    delay: ClassVar[float] = 0.0

    def do_GET(self) -> None:  # noqa: N802
        cls = type(self)
        cls.request_count += 1
        cls.user_agent = self.headers.get("User-Agent", "")
        if cls.delay:
            time.sleep(cls.delay)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(cls.body)

    def log_message(self, *args: object) -> None:  # noqa: D102
        return


class RotatingJWKHandler(BaseHTTPRequestHandler):
    """Serves `jwks_first` on the first request, `jwks_second` afterwards."""

    jwks_first: ClassVar[bytes] = b"{}"
    jwks_second: ClassVar[bytes] = b"{}"
    request_count: ClassVar[int] = 0
    # Optional pre-response delay: lets a test widen the single-flight
    # window so concurrent followers reliably coalesce onto one fetch.
    delay: ClassVar[float] = 0.0

    def do_GET(self) -> None:  # noqa: N802
        type(self).request_count += 1
        if type(self).delay:
            time.sleep(type(self).delay)
        body = (
            type(self).jwks_first
            if type(self).request_count == 1
            else type(self).jwks_second
        )
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:  # noqa: D102
        return


class LargeJWKHandler(BaseHTTPRequestHandler):
    body: ClassVar[bytes] = b"x" * 4096

    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(type(self).body)

    def log_message(self, *args: object) -> None:  # noqa: D102
        return


class DripHandler(BaseHTTPRequestHandler):
    """Sends the body one byte at a time with a pause between bytes."""

    body: ClassVar[bytes] = b"{}"
    delay: ClassVar[float] = 0.08

    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        for byte in type(self).body:
            self.wfile.write(bytes([byte]))
            self.wfile.flush()
            time.sleep(type(self).delay)

    def log_message(self, *args: object) -> None:  # noqa: D102
        return


class ChunkedHandler(BaseHTTPRequestHandler):
    """HTTP/1.1 with Transfer-Encoding: chunked (manual chunk framing)."""

    protocol_version = "HTTP/1.1"
    body: ClassVar[bytes] = b"{}"

    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        half = len(type(self).body) // 2
        for piece in (type(self).body[:half], type(self).body[half:]):
            self.wfile.write(f"{len(piece):x}\r\n".encode() + piece + b"\r\n")
        self.wfile.write(b"0\r\n\r\n")

    def log_message(self, *args: object) -> None:  # noqa: D102
        return


class KeepAliveHandler(BaseHTTPRequestHandler):
    """HTTP/1.1 with Content-Length; the connection stays open after the body."""

    protocol_version = "HTTP/1.1"
    body: ClassVar[bytes] = b"{}"

    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(type(self).body)))
        self.end_headers()
        self.wfile.write(type(self).body)

    def log_message(self, *args: object) -> None:  # noqa: D102
        return


_open_servers: list[ThreadingHTTPServer] = []


def serve_jwks(handler_cls: type[BaseHTTPRequestHandler], **attrs: object) -> str:
    """Serve `handler_cls` on an ephemeral port with ClassVar overrides.

    The server is registered for the `_close_jwks_servers` autouse fixture,
    which shuts it down (and closes the socket) when the test finishes.
    """
    for key, value in attrs.items():
        setattr(handler_cls, key, value)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    _open_servers.append(httpd)
    host, port = httpd.server_address
    return f"http://{host}:{port}/jwks.json"


def serve_jwks_doc(jw: dict) -> str:
    return serve_jwks(
        JWKHandler,
        body=json.dumps(jw).encode("utf-8"),
        request_count=0,
        user_agent="",
        delay=0.0,
    )


def serve_rotating_jwks(first: dict, second: dict, delay: float = 0.0) -> str:
    return serve_jwks(
        RotatingJWKHandler,
        jwks_first=json.dumps(first).encode("utf-8"),
        jwks_second=json.dumps(second).encode("utf-8"),
        request_count=0,
        delay=delay,
    )


def serve_large_jwks(body: bytes) -> str:
    return serve_jwks(LargeJWKHandler, body=body)


@pytest.fixture(autouse=True)
def _close_jwks_servers():
    yield
    while _open_servers:
        server = _open_servers.pop()
        server.shutdown()
        server.server_close()
