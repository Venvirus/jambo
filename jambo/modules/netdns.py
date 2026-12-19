"""A tiny, dependency-free DNS client for read-only record lookups."""

from __future__ import annotations

import random
import socket
import struct
from typing import Iterable

TYPES = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "TXT": 16,
    "MX": 15,
    "AAAA": 28,
    "DS": 43,
    "DNSKEY": 48,
}
TYPE_NAMES = {value: key for key, value in TYPES.items()}


class DNSError(RuntimeError):
    pass


def _encode_name(name: str) -> bytes:
    labels = name.strip(".").split(".")
    return b"".join(
        struct.pack("B", len(label)) + label.encode("idna")
        for label in labels if label
    ) + b"\x00"


def _decode_name(message: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    cursor = offset
    jumped = False
    end = offset
    for _ in range(128):
        if cursor >= len(message):
            raise DNSError("Truncated DNS name.")
        length = message[cursor]
        if length == 0:
            cursor += 1
            if not jumped:
                end = cursor
            break
        if length & 0xC0 == 0xC0:
            if cursor + 1 >= len(message):
                raise DNSError("Truncated DNS pointer.")
            pointer = ((length & 0x3F) << 8) | message[cursor + 1]
            if not jumped:
                end = cursor + 2
            jumped = True
            cursor = pointer
            continue
        cursor += 1
        labels.append(message[cursor:cursor + length].decode("utf-8", "replace"))
        cursor += length
    return ".".join(labels), end


def _name_at(message: bytes, rdata_offset: int, inner: int = 0) -> str:
    try:
        name, _ = _decode_name(message, rdata_offset + inner)
        return name
    except DNSError:
        return ""


def _decode_rdata(
    rtype: int, payload: bytes, message: bytes, rdata_offset: int
) -> str:
    if rtype == 1 and len(payload) == 4:
        return socket.inet_ntoa(payload)
    if rtype == 28 and len(payload) == 16:
        return socket.inet_ntop(socket.AF_INET6, payload)
    if rtype in (2, 5):
        return _name_at(message, rdata_offset)
    if rtype == 6:
        primary = _name_at(message, rdata_offset)
        return f"primary NS {primary}" if primary else payload.hex()
    if rtype == 15 and len(payload) >= 3:
        name = _name_at(message, rdata_offset, 2)
        return f"{struct.unpack('!H', payload[:2])[0]} {name or '.'}"
    if rtype == 16:
        chunks: list[str] = []
        cursor = 0
        while cursor < len(payload):
            size = payload[cursor]
            cursor += 1
            chunks.append(payload[cursor:cursor + size].decode("utf-8", "replace"))
            cursor += size
        return " ".join(chunks)
    if rtype in (43, 48):
        return f"{TYPE_NAMES.get(rtype, str(rtype))} present ({len(payload)} bytes)"
    return payload.hex()


def query(
    name: str,
    rtype: str,
    resolver: str = "1.1.1.1",
    timeout: float = 3.0,
) -> list[str]:
    """Return textual answers for one RR type. No caching, no state."""
    code = TYPES.get(rtype.upper())
    if code is None:
        raise DNSError(f"Unsupported record type: {rtype}")
    transaction = random.randint(0, 65535)
    packet = struct.pack("!HHHHHH", transaction, 0x0100, 1, 0, 0, 0)
    packet += _encode_name(name) + struct.pack("!HH", code, 1)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (resolver, 53))
        message, _ = sock.recvfrom(4096)
    finally:
        sock.close()
    if len(message) < 12:
        raise DNSError("Short DNS response.")
    header = struct.unpack("!HHHHHH", message[:12])
    if header[0] != transaction:
        raise DNSError("DNS response transaction mismatch.")
    if header[3] == 0:
        return []
    cursor = 12
    for _ in range(header[2]):
        _, cursor = _decode_name(message, cursor)
        cursor += 4
    answers: list[str] = []
    for _ in range(header[3]):
        _owner, cursor = _decode_name(message, cursor)
        if cursor + 10 > len(message):
            raise DNSError("Truncated DNS answer.")
        answer_type, _answer_class, _ttl, length = struct.unpack(
            "!HHIH", message[cursor:cursor + 10]
        )
        cursor += 10
        rdata_offset = cursor
        payload = message[rdata_offset:rdata_offset + length]
        cursor += length
        decoded = _decode_rdata(answer_type, payload, message, rdata_offset)
        if decoded:
            answers.append(decoded)
    return answers


def sweep(
    name: str, types: Iterable[str], resolver: str, timeout: float
) -> dict[str, list[str]]:
    output: dict[str, list[str]] = {}
    for rtype in types:
        try:
            output[rtype] = query(name, rtype, resolver, timeout)
        except (DNSError, OSError, socket.timeout) as exc:
            output[rtype] = [f"lookup failed: {exc}"]
    return output
