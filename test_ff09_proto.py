"""Unit tests for ff09_proto against captured real A2345 wire frames."""

import base64

from ff09_proto import (
    EcdhP256Session,
    build_a2345_port_toggle,
    build_a2345_request_config,
    parse_ff09_frame,
)


def test_real_captured_a2345_port_toggle_roundtrip() -> None:
    # Real captured A2345 MQTT/FF09 port_toggle frame (C1=ON, ts=1770936469)
    captured_b64 = "/wkcAAMADwIHoQEiogIBAKMCAQH+BQOVWI5psw=="
    captured_raw = base64.b64decode(captured_b64)

    built = build_a2345_port_toggle(port="C1", state=True, timestamp=1770936469)
    assert built == captured_raw, f"Mismatch:\n built={built.hex(':')}\n real ={captured_raw.hex(':')}"

    parsed = parse_ff09_frame(captured_raw)
    assert parsed is not None
    assert parsed.checksum_ok is True
    assert parsed.header3 == b"\x03\x00\x0f"
    assert parsed.opcode == 0x0207
    tlvs, trailing = parsed.parse_tlvs()
    assert trailing == b""
    assert [(t.tag, t.value) for t in tlvs] == [
        (0xA1, b"\x22"),
        (0xA2, b"\x01\x00"),
        (0xA3, b"\x01\x01"),
        (0xFE, bytes.fromhex("0395588e69")),
    ]


def test_c1_to_c4_off_frames() -> None:
    for idx, name in enumerate(["C1", "C2", "C3", "C4"]):
        raw = build_a2345_port_toggle(port=name, state=False, timestamp=1700000000)
        parsed = parse_ff09_frame(raw)
        assert parsed is not None and parsed.checksum_ok
        tlvs, trailing = parsed.parse_tlvs()
        assert trailing == b""
        assert tlvs[1].tag == 0xA2 and tlvs[1].value == bytes([0x01, idx])
        assert tlvs[2].tag == 0xA3 and tlvs[2].value == b"\x01\x00"


def test_request_config_frame() -> None:
    raw = build_a2345_request_config(timestamp=1700000000)
    parsed = parse_ff09_frame(raw)
    assert parsed is not None and parsed.checksum_ok
    assert parsed.opcode == 0x0200


def test_ecdh_aes_roundtrip() -> None:
    alice = EcdhP256Session()
    bob = EcdhP256Session()
    k1, iv1 = alice.derive_from_peer_pubkey(bob.public_key_xy)
    k2, iv2 = bob.derive_from_peer_pubkey(alice.public_key_uncompressed)
    assert k1 == k2 and iv1 == iv2 and len(k1) == 16 and len(iv1) == 16

    pt = build_a2345_port_toggle("C2", False, timestamp=1700000001)
    ct = EcdhP256Session.aes_cbc_encrypt(pt, k1, iv1)
    assert EcdhP256Session.aes_cbc_decrypt(ct, k2, iv2) == pt


if __name__ == "__main__":
    test_real_captured_a2345_port_toggle_roundtrip()
    test_c1_to_c4_off_frames()
    test_request_config_frame()
    test_ecdh_aes_roundtrip()
    print("ALL FF09 PROTOCOL TESTS PASSED")
