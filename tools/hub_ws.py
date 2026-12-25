"""WebSocket client for opi-hub: pinned TLS, bearer token, JSON-RPC calls

Minimal RFC 6455 client the hub tools share. It reads the hub's access key
record, trusts only the certificate in it and sends read-only methods unless
the caller allows others
"""
from __future__ import annotations

import base64
import json
import secrets
import socket
import ssl
import struct
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

# Wait after terminate (opi-hub stop bound plus a margin)
HUB_STOP_WAIT_S = 60
# Happy-path wait, a call past it is a fault, not a recovery waited for
CALL_TIMEOUT_S = 20
NOTIFICATION_TIMEOUT_S = 5
# opi-hub access record in its run folder, or the data dir when named
ACCESS_KEY_FILE = "access.key"
CLIENT_API_VERSION = "0.3.0"

# Methods a client sends unless the caller allows others
# Writes, flash, resets, probe config forbidden (refused pre-encoding)
ALLOWED_METHODS = frozenset({
    "hub.negotiate", "probe.list", "target.resolve", "session.attach",
    "session.subscribe", "session.list", "session.acquire_control",
    "session.release_control", "session.force_control", "session.detach",
    "debug.halt", "debug.read_memory", "debug.read_register", "debug.stack_trace",
    "probe.vtref", "probe.temperature", "session.capabilities", "session.status",
})
FORBIDDEN_METHODS = frozenset({
    "flash.program", "flash.erase", "debug.reset", "debug.reset_halt",
    "debug.write_memory", "debug.write_register", "debug.run", "debug.step",
    "debug.set_breakpoint", "debug.clear_breakpoint", "debug.set_watchpoint",
    "debug.clear_watchpoint",
})


class WsHilFailure(RuntimeError):
    pass


def require_method(method: str, allowed: frozenset[str] | None = None) -> None:
    """Refuse a method outside allowed, by default the read-only set"""
    if allowed is not None:
        if method not in allowed:
            raise WsHilFailure(f"refusing to send {method}: not in the caller's allowed set")
    elif method in FORBIDDEN_METHODS or method not in ALLOWED_METHODS:
        raise WsHilFailure(f"refusing to send {method}: not in the read-only allowed set")


# Minimal RFC 6455 client

def encode_frame(opcode: int, payload: bytes, mask: bytes) -> bytes:
    """Masked client frame, FIN set"""
    if len(mask) != 4:
        raise ValueError("mask must be 4 bytes")
    header = bytearray([0x80 | opcode])
    length = len(payload)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header += struct.pack(">H", length)
    else:
        header.append(0x80 | 127)
        header += struct.pack(">Q", length)
    masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    return bytes(header) + mask + masked


def encode_text_frame(payload: bytes, mask: bytes) -> bytes:
    return encode_frame(0x1, payload, mask)


def decode_frame(read_exact) -> tuple[int, bytes]:
    """(opcode, payload) of one server frame, server frames are unmasked"""
    first, second = read_exact(2)
    if not first & 0x80:
        raise WsHilFailure("fragmented frames are not expected from the Hub")
    opcode = first & 0x0F
    length = second & 0x7F
    if second & 0x80:
        raise WsHilFailure("server frames must not be masked")
    if length == 126:
        (length,) = struct.unpack(">H", read_exact(2))
    elif length == 127:
        (length,) = struct.unpack(">Q", read_exact(8))
    return opcode, read_exact(length) if length else b""


def read_access_key(path: Path) -> tuple[str, str]:
    """Token and certificate PEM of a hub access.key, other files fail"""
    try:
        record = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise WsHilFailure(f"access key {path}: {error}") from error
    token = record.get("token") if isinstance(record, dict) else None
    cert = record.get("cert") if isinstance(record, dict) else None
    if not isinstance(token, str) or not token or not isinstance(cert, str) or not cert:
        raise WsHilFailure(f"access key {path}: no token and cert")
    return token, cert


def pinned_context(cert: str) -> ssl.SSLContext:
    """TLS 1.3 client whose one trust anchor is the pinned hub certificate

    Another certificate fails the handshake before any byte is sent
    The hub certificate names no host, so no name check
    Python ssl docs, Certificate handling: docs.python.org/3/library/ssl.html"""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.check_hostname = False
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cadata=cert)
    return context


class WebSocketClient:
    def __init__(self, url: str, key_file: Path, timeout: float = CALL_TIMEOUT_S) -> None:
        parsed = urlparse(url)
        if parsed.scheme != "wss" or parsed.hostname is None or parsed.port is None:
            raise WsHilFailure(f"unsupported endpoint {url}")
        token, cert = read_access_key(key_file)
        # Kept for the further connections a client opens to the same hub
        self.key_file = key_file
        # Before connecting: the hub gives a new connection 2 s for TLS
        context = pinned_context(cert)
        raw = socket.create_connection((parsed.hostname, parsed.port), timeout=timeout)
        try:
            self.sock = context.wrap_socket(raw, server_hostname=parsed.hostname)
        except OSError as error:
            raw.close()
            raise WsHilFailure(f"TLS to {url}: {error}") from error
        self.sock.settimeout(timeout)
        self.next_id = 1
        # Notifications read while waiting for a reply (arrival order)
        self.pending: list[dict[str, Any]] = []
        key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        request = (
            f"GET {parsed.path or '/'} HTTP/1.1\r\nHost: {parsed.hostname}:{parsed.port}\r\n"
            "Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Authorization: Bearer {token}\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(request.encode("ascii"))
        response = b""
        while b"\r\n\r\n" not in response:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise WsHilFailure("handshake: connection closed")
            response += chunk
        status = response.split(b"\r\n", 1)[0]
        if b" 101 " not in status:
            raise WsHilFailure(f"handshake refused: {status.decode('ascii', 'replace')}")

    def _read_exact(self, count: int) -> bytes:
        data = b""
        while len(data) < count:
            chunk = self.sock.recv(count - len(data))
            if not chunk:
                raise WsHilFailure("connection closed by the Hub")
            data += chunk
        return data

    def send_text(self, text: str) -> None:
        self.sock.sendall(encode_text_frame(text.encode("utf-8"), secrets.token_bytes(4)))

    def next_text(self, timeout: float, deadline: float | None = None) -> dict[str, Any]:
        """Next text frame as JSON, pings answered, a close fails

        With a deadline (time.monotonic()), the hub's pings cannot stretch the wait past it"""
        self.sock.settimeout(timeout)
        while True:
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise WsHilFailure("no text frame before the deadline")
                self.sock.settimeout(remaining)
            frame = self.next_frame()
            if frame is not None:
                return frame

    def next_frame(self) -> dict[str, Any] | None:
        """One frame: a text frame as JSON, None after an answered ping or a pong

        A close fails"""
        opcode, payload = decode_frame(self._read_exact)
        if opcode == 0x1:
            frame = json.loads(payload.decode("utf-8"))
            if not isinstance(frame, dict):
                raise ValueError(f"text frame is not a JSON object but {type(frame).__name__}")
            return frame
        if opcode == 0x9:
            self.sock.sendall(encode_frame(0xA, payload, secrets.token_bytes(4)))
        elif opcode == 0x8:
            raise WsHilFailure("the Hub closed the connection")
        return None

    def call(self, method: str, params: Any = None, deadline: float | None = None,
             allowed: frozenset[str] | None = None) -> dict[str, Any]:
        """One request, notifications arriving first kept for next_notification

        With a deadline (time.monotonic()), the hub's pings cannot stretch the wait past it
        With allowed, only those methods are sent, in place of the read-only set"""
        require_method(method, allowed)
        return self._request(method, params, deadline=deadline)

    def _request(self, method: str, params: Any, frame_timeout: float = CALL_TIMEOUT_S,
                 deadline: float | None = None) -> dict[str, Any]:
        request_id = self.next_id
        self.next_id += 1
        request: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            request["params"] = params
        self.send_text(json.dumps(request, separators=(",", ":")))
        while True:
            frame = self.next_text(frame_timeout, deadline)
            if frame.get("id") == request_id:
                return frame
            if "id" not in frame:
                self.pending.append(frame)
            else:
                raise WsHilFailure(f"{method}: reply for another request: {frame}")

    def next_notification(self, timeout: float = NOTIFICATION_TIMEOUT_S,
                          deadline: float | None = None) -> dict[str, Any]:
        if self.pending:
            return self.pending.pop(0)
        frame = self.next_text(timeout, deadline)
        if "id" in frame:
            raise WsHilFailure(f"expected a notification, got a reply: {frame}")
        return frame

    def close_frame(self, timeout: float) -> tuple[int | None, str]:
        """(code, reason) of the hub's Close, past the pings queued before it

        Those pings are not answered"""
        self.sock.settimeout(timeout)
        while True:
            opcode, payload = decode_frame(self._read_exact)
            if opcode == 0x8:
                code = struct.unpack(">H", payload[:2])[0] if len(payload) >= 2 else None
                return code, payload[2:].decode("utf-8")
            if opcode == 0x1:
                raise WsHilFailure(f"a client that sent nothing got a text frame: {payload!r}")

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def connect(endpoint: str, key_file: Path) -> WebSocketClient:
    client = WebSocketClient(endpoint, key_file)
    reply = client.call("hub.negotiate", {"client_api_version": CLIENT_API_VERSION})
    if not isinstance(reply.get("result"), dict) or reply["result"].get("accepted") is not True:
        raise WsHilFailure(f"negotiation refused: {reply}")
    return client
