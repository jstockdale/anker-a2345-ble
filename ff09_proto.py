"""Anker FF09 binary wire-protocol framing, TLV codec, and BLE crypto helpers.

Implements the FF09 framing shared across Anker Prime / Solix MQTT and BLE
transports, including verified A2345 opcodes (e.g. 0x0207 port_toggle and
0x0200 request_config) and ECDH P-256 / AES-128-CBC session primitives.
"""

from __future__ import annotations

import base64
import struct
import time
from dataclasses import dataclass
from typing import Iterable

from cryptography.hazmat.primitives import hashes, padding as sym_padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# Known Anker BLE UUIDs
ANKER_DISCOVERY_UUID_16 = "ff09"
ANKER_DISCOVERY_UUID = "0000ff09-0000-1000-8000-00805f9b34fb"

ANKER_8C85_SERVICE_UUID = "8c850001-0302-41c5-b46e-cf057c562025"
ANKER_8C85_WRITE_UUID = "8c850002-0302-41c5-b46e-cf057c562025"
ANKER_8C85_NOTIFY_UUID = "8c850003-0302-41c5-b46e-cf057c562025"

# Legacy / alternate Anker service UUID markers seen across Solix/Prime hardware
ANKER_KNOWN_SERVICE_HINTS = (
    "ff09",
    "8c850001",
    "1780",
    "2215",
    "fff0",
)

# Verified A2345 port index map (from anker-solix-api mqtt_charger.py)
A2345_PORT_MAP: dict[str, int] = {
    "C1": 0,
    "C2": 1,
    "C3": 2,
    "C4": 3,
    "A1/A2": 4,
    "A1A2": 4,
}

# Known opcodes (req -> resp generally flips bit 3 of high byte: 00xx->08xx, 02xx->0axx)
KNOWN_OPCODES: dict[int, str] = {
    0x0001: "startConnect (req)",
    0x0801: "startConnect (resp)",
    0x0002: "disconnectBle (req)",
    0x0802: "disconnectBle (resp)",
    0x0003: "capabilitiesNegotiation (req)",
    0x0803: "capabilitiesNegotiation (resp)",
    0x0005: "setCapability (req)",
    0x0805: "setCapability (resp)",
    0x0021: "getPublicKey (req)",
    0x0821: "getPublicKey (resp)",
    0x0022: "getAESKey (req)",
    0x0822: "getAESKey (resp)",
    0x0023: "bindUserId (req)",
    0x0823: "bindUserId (resp)",
    0x0200: "request_config (req)",
    0x0A00: "request_config (resp)",
    0x0207: "port_toggle (req)",
    0x0A07: "port_toggle (resp)",
    0x0303: "realtime_telemetry",
}


@dataclass(frozen=True)
class TlvField:
    tag: int
    value: bytes

    def encode(self) -> bytes:
        if not (0 <= self.tag <= 0xFF):
            raise ValueError(f"TLV tag out of range: {self.tag:#x}")
        if len(self.value) > 0xFF:
            raise ValueError(f"TLV value too long ({len(self.value)} bytes)")
        return bytes([self.tag, len(self.value)]) + self.value

    def describe(self) -> str:
        hex_val = self.value.hex(" ")
        extra = ""
        if self.tag == 0xFE and len(self.value) == 5 and self.value[0] == 0x03:
            ts = struct.unpack("<I", self.value[1:5])[0]
            extra = f" (timestamp={ts})"
        elif len(self.value) == 2 and self.value[0] == 0x01:
            extra = f" (u8={self.value[1]})"
        elif len(self.value) == 3 and self.value[0] == 0x02:
            v16 = struct.unpack("<H", self.value[1:3])[0]
            extra = f" (u16_le={v16})"
        elif len(self.value) == 5 and self.value[0] == 0x03:
            v32 = struct.unpack("<I", self.value[1:5])[0]
            extra = f" (u32_le={v32})"
        else:
            # Show printable ASCII preview if applicable
            if self.value and all(0x20 <= b <= 0x7E for b in self.value):
                extra = f' (ascii="{self.value.decode("ascii")}")'
        return f"0x{self.tag:02x} [{len(self.value)}]: {hex_val}{extra}"


@dataclass(frozen=True)
class FF09Frame:
    header3: bytes  # 3-byte direction/pattern header, e.g. b"\x03\x00\x0f"
    opcode: int     # 2-byte big-endian opcode, e.g. 0x0207
    payload: bytes  # raw TLV payload bytes (or ciphertext if encrypted)
    raw: bytes
    length_field: int
    checksum: int
    checksum_ok: bool

    @property
    def opcode_name(self) -> str:
        return KNOWN_OPCODES.get(self.opcode, "unknown")

    def parse_tlvs(self) -> tuple[list[TlvField], bytes]:
        return decode_tlvs(self.payload)


def xor_checksum(data: bytes) -> int:
    acc = 0
    for b in data:
        acc ^= b
    return acc


def encode_tlvs(fields: Iterable[TlvField]) -> bytes:
    return b"".join(f.encode() for f in fields)


def decode_tlvs(data: bytes) -> tuple[list[TlvField], bytes]:
    """Decode sequential [tag:1][len:1][val:len] entries; returns (fields, trailing_bytes)."""
    fields: list[TlvField] = []
    idx = 0
    n = len(data)
    while idx + 2 <= n:
        tag = data[idx]
        length = data[idx + 1]
        if idx + 2 + length > n:
            return fields, data[idx:]
        val = data[idx + 2 : idx + 2 + length]
        fields.append(TlvField(tag=tag, value=val))
        idx += 2 + length
    return fields, data[idx:]


def build_ff09_frame(
    opcode: int,
    payload: bytes = b"",
    header3: bytes = b"\x03\x00\x0f",
) -> bytes:
    """Build a complete FF09 binary frame with LE total length and XOR checksum."""
    if len(header3) != 3:
        raise ValueError("header3 must be exactly 3 bytes")
    if not (0 <= opcode <= 0xFFFF):
        raise ValueError(f"opcode out of range: {opcode:#x}")
    # Layout: ff 09 (2) + total_len_le (2) + header3 (3) + opcode_be (2) + payload (N) + xor (1)
    total_len = 2 + 2 + 3 + 2 + len(payload) + 1
    body = (
        b"\xff\x09"
        + struct.pack("<H", total_len)
        + header3
        + struct.pack(">H", opcode)
        + payload
    )
    return body + bytes([xor_checksum(body)])


def parse_ff09_frame(raw: bytes) -> FF09Frame | None:
    """Parse an FF09 frame if valid magic and minimum length; returns None otherwise."""
    if len(raw) < 10 or raw[0:2] != b"\xff\x09":
        return None
    length_field = struct.unpack("<H", raw[2:4])[0]
    header3 = raw[4:7]
    opcode = struct.unpack(">H", raw[7:9])[0]
    payload = raw[9:-1]
    checksum = raw[-1]
    expected = xor_checksum(raw[:-1])
    return FF09Frame(
        header3=header3,
        opcode=opcode,
        payload=payload,
        raw=raw,
        length_field=length_field,
        checksum=checksum,
        checksum_ok=(checksum == expected and length_field == len(raw)),
    )


def build_a2345_port_toggle(
    port: str,
    state: bool,
    timestamp: int | None = None,
    header3: bytes = b"\x03\x00\x0f",
) -> bytes:
    """Build the verified A2345 0x0207 port_toggle FF09 frame."""
    key = port.upper()
    if key not in A2345_PORT_MAP:
        raise ValueError(f"Invalid port {port!r}. Valid: {sorted(A2345_PORT_MAP.keys())}")
    port_num = A2345_PORT_MAP[key]
    ts = int(time.time()) if timestamp is None else int(timestamp)
    tlvs = [
        TlvField(0xA1, b"\x22"),
        TlvField(0xA2, bytes([0x01, port_num])),
        TlvField(0xA3, bytes([0x01, 1 if state else 0])),
        TlvField(0xFE, b"\x03" + struct.pack("<I", ts)),
    ]
    return build_ff09_frame(opcode=0x0207, payload=encode_tlvs(tlvs), header3=header3)


def build_a2345_request_config(
    timestamp: int | None = None,
    header3: bytes = b"\x03\x00\x0f",
) -> bytes:
    """Build an A2345 0x0200 request_config FF09 frame."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    tlvs = [
        TlvField(0xA1, b"\x22"),
        TlvField(0xFE, b"\x03" + struct.pack("<I", ts)),
    ]
    return build_ff09_frame(opcode=0x0200, payload=encode_tlvs(tlvs), header3=header3)


def format_frame_report(raw: bytes) -> str:
    """Return a detailed multi-line dissection of a raw byte payload."""
    lines = [f"RAW ({len(raw)} B): {raw.hex(' ')}"]
    lines.append(f"B64: {base64.b64encode(raw).decode('ascii')}")
    frame = parse_ff09_frame(raw)
    if frame is None:
        ascii_preview = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in raw)
        lines.append(f"NOT FF09 | ASCII: {ascii_preview}")
        return "\n".join(lines)

    status = "OK" if frame.checksum_ok else (
        f"MISMATCH (len_field={frame.length_field}, actual={len(raw)}, "
        f"xor=0x{frame.checksum:02x}, expected=0x{xor_checksum(raw[:-1]):02x})"
    )
    lines.append(
        f"FF09 | header3={frame.header3.hex(':')} | "
        f"opcode=0x{frame.opcode:04x} ({frame.opcode_name}) | check={status}"
    )
    tlvs, trailing = frame.parse_tlvs()
    for tlv in tlvs:
        lines.append(f"  TLV {tlv.describe()}")
    if trailing:
        lines.append(f"  TRAILING/ENCRYPTED ({len(trailing)} B): {trailing.hex(' ')}")
    return "\n".join(lines)


class EcdhP256Session:
    """ECDH P-256 + AES-128-CBC helper matching Anker's BLE FF09 crypto scheme."""

    def __init__(self) -> None:
        self._priv = ec.generate_private_key(ec.SECP256R1())
        self.shared_secret: bytes | None = None
        self.aes_key: bytes | None = None
        self.aes_iv: bytes | None = None

    @property
    def public_key_uncompressed(self) -> bytes:
        """65-byte SEC1 uncompressed public key (0x04 || X || Y)."""
        return self._priv.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )

    @property
    def public_key_xy(self) -> bytes:
        """64-byte raw X || Y coordinates (without 0x04 prefix)."""
        return self.public_key_uncompressed[1:]

    def derive_from_peer_pubkey(self, peer_pub: bytes) -> tuple[bytes, bytes]:
        """Accept either 64-byte (X||Y) or 65-byte (0x04||X||Y) peer public key."""
        if len(peer_pub) == 64:
            peer_pub = b"\x04" + peer_pub
        elif len(peer_pub) != 65 or peer_pub[0] != 0x04:
            raise ValueError(f"Expected 64- or 65-byte P-256 public key, got {len(peer_pub)} bytes")
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), peer_pub)
        secret = self._priv.exchange(ec.ECDH(), pub)
        self.shared_secret = secret
        # Anker BLE scheme: key = secret[0:16], iv = secret[16:32]
        self.aes_key = secret[:16]
        self.aes_iv = secret[16:32]
        return self.aes_key, self.aes_iv

    @staticmethod
    def aes_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
        padder = sym_padding.PKCS7(128).padder()
        padded = padder.update(plaintext) + padder.finalize()
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        enc = cipher.encryptor()
        return enc.update(padded) + enc.finalize()

    @staticmethod
    def aes_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        dec = cipher.decryptor()
        padded = dec.update(ciphertext) + dec.finalize()
        unpadder = sym_padding.PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
