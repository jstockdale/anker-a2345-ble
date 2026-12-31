"""Unit and HTTP integration tests for a2345_device, a2345_config, and a2345d."""

from __future__ import annotations

import asyncio
import tempfile
from dataclasses import dataclass
from pathlib import Path

from aiohttp.test_utils import TestClient, TestServer

from a2345_config import (
    AppConfig,
    RuntimeStateStore,
    ServerConfig,
    UnitConfig,
    is_loopback_host,
)
from a2345_device import (
    is_ca00_config_frame,
    parse_4303_parameters,
    parse_ca00_parameters,
)
from a2345d import ChargerController, build_web_app


@dataclass
class _FakeParam:
    value_legacy: bytes


def _decode_raw_tlvs(payload_hex: str) -> dict[str, _FakeParam]:
    raw = bytes.fromhex(payload_hex)
    idx = 1  # skip status byte 0x00
    out: dict[str, _FakeParam] = {}
    while idx < len(raw):
        tag = raw[idx]
        ln = raw[idx + 1]
        val = raw[idx + 2 : idx + 2 + ln]
        out[f"{tag:02x}"] = _FakeParam(val)
        idx += 2 + ln
    return out


def test_real_ca00_decode() -> None:
    # Real decrypted ca00 (0a00) payload captured from an A2345
    ca00_hex = (
        "00a10131a203024408a303020000"
        "a4080401c04c9603e406a5080401102387005900"
        "a6080401981320016400a7080400000014000000"
        "a80804018013d8006200a9080400000000000000"
        "aa140401ff0c0000ff0c000000580200000000000002"
        "ab140401000c0000000c000000580200000000000002"
        "ac140401ff0c0000ff0c000000580200000000000001"
        "ad140401ff0c0000ff0c000000580200000000000001"
        "ae140401ff0c0000ff0c000000580200000000000000"
        "af0604c5bda50000b0020102b1020102b203040000"
        "b3020164b4020100b5020101b6020101b70302ff02"
        "b80804010046412d2d18fe050305c4356b"
    )
    params = _decode_raw_tlvs(ca00_hex)
    assert is_ca00_config_frame(params) is True

    ports, cfg = parse_ca00_parameters(params)
    assert ports["C1"].output_active is True
    assert ports["C1"].voltage_v == 19.648
    assert ports["C1"].current_a == 0.918
    assert ports["C1"].power_w == 17.64
    assert ports["C2"].voltage_v == 8.976
    assert ports["C4"].output_active is False
    assert ports["A1"].voltage_v == 4.992

    for ch in ("C1", "C2", "C3", "C4", "A1A2"):
        assert cfg.channels[ch].enabled is True
        assert cfg.channels[ch].timer_duration_s == 600
    assert cfg.brightness_pct == 100
    assert cfg.charging_mode == "AI Power Mode"
    assert cfg.custom_caps_w == {"C1": 70, "C2": 65, "C3": 45, "C4": 45, "A1A2": 24}
    assert cfg.sw_version_hex == "4408"

    # Flip C4 switch byte (ad[1]) to 0x00 and verify DISABLED detection
    params["ad"] = _FakeParam(bytes.fromhex("0400ff0c0000ff0c000000580200000000000001"))
    _, cfg2 = parse_ca00_parameters(params)
    assert cfg2.channels["C4"].enabled is False
    assert cfg2.channels["C3"].enabled is True


def test_4303_decode_not_confused_with_ca00() -> None:
    params = {
        "a2": _FakeParam(bytes.fromhex("0401c04c9603e406")),
        "a3": _FakeParam(bytes.fromhex("0401102387005900")),
        "a4": _FakeParam(bytes.fromhex("0400000000000000")),
        "a5": _FakeParam(bytes.fromhex("0400000000000000")),
        "a6": _FakeParam(bytes.fromhex("04018013d8006200")),
        "a7": _FakeParam(bytes.fromhex("0400000000000000")),
    }
    assert is_ca00_config_frame(params) is False
    ports = parse_4303_parameters(params)
    assert ports["C1"].power_w == 17.64
    assert ports["C2"].power_w == 0.89
    assert ports["C3"].output_active is False
    assert ports["A1"].power_w == 0.98


def test_state_store_labels_protection_and_cycles() -> None:
    with tempfile.TemporaryDirectory() as td:
        store = RuntimeStateStore(Path(td) / "state.json")
        # Default bare port names
        assert store.get_port_meta("u1", "C3").label == ""
        assert store.resolve_port_or_label("u1", "c3", for_switching=True) == "C3"
        assert store.resolve_port_or_label("u1", "a1", for_switching=True) == "A1A2"

        # Assign custom device label and resolve by label
        store.update_port_meta("u1", "C3", label="Test iPhone", protected=True)
        assert store.resolve_port_or_label("u1", "test iphone", for_switching=True) == "C3"
        assert store.get_port_meta("u1", "C3").protected is True

        # Clear label back to bare port name
        store.update_port_meta("u1", "C3", label="")
        assert store.get_port_meta("u1", "C3").label == ""

        # Pending cycle persistence across reload
        store.set_pending_cycle("u1", "C2", 1800000000.0)
        store2 = RuntimeStateStore(Path(td) / "state.json")
        assert store2.get_pending_cycles("u1") == {"C2": 1800000000.0}
        store2.clear_pending_cycle("u1", "C2")
        assert store2.get_pending_cycles("u1") == {}

        assert is_loopback_host("127.0.0.1") is True
        assert is_loopback_host("::1") is True
        assert is_loopback_host("0.0.0.0") is False


async def _test_http_api() -> None:
    with tempfile.TemporaryDirectory() as td:
        state = RuntimeStateStore(Path(td) / "state.json")
        unit = UnitConfig(id="bench1", name="Bench A2345", mac="AA:BB:CC:DD:EE:FF")
        ctrl = ChargerController(unit, state)
        cfg = AppConfig(
            server=ServerConfig(host="127.0.0.1", port=0, auth_token="secret-tok"),
            units=[unit],
            state_file=Path(td) / "state.json",
        )
        app = build_web_app(cfg, {"bench1": ctrl})
        async with TestClient(TestServer(app)) as client:
            # Static dashboard loads without token so browser can prompt
            r = await client.get("/")
            assert r.status == 200
            body = await r.text()
            assert "Anker Prime 250W" in body

            # API blocked without bearer token
            r = await client.get("/api/status")
            assert r.status == 401

            hdrs = {"Authorization": "Bearer secret-tok"}
            r = await client.get("/api/status", headers=hdrs)
            assert r.status == 200
            snap = await r.json()
            assert snap["id"] == "bench1"
            assert set(snap["ports"].keys()) == {"C1", "C2", "C3", "C4", "A1", "A2"}

            # Inline label & protect via PATCH
            r = await client.patch("/api/ports/c1", json={"label": "Router", "protected": True}, headers=hdrs)
            assert r.status == 200
            snap = await r.json()
            assert snap["ports"]["C1"]["label"] == "Router"
            assert snap["ports"]["C1"]["protected"] is True

            # Protected port refuses OFF with HTTP 423 Locked (even by label!)
            r = await client.post("/api/ports/Router/off", json={}, headers=hdrs)
            assert r.status == 423

            # Prometheus metrics endpoint
            r = await client.get("/metrics", headers=hdrs)
            assert r.status == 200
            mtxt = await r.text()
            assert 'a2345_port_power_watts{unit="bench1"' in mtxt


if __name__ == "__main__":
    test_real_ca00_decode()
    test_4303_decode_not_confused_with_ca00()
    test_state_store_labels_protection_and_cycles()
    asyncio.run(_test_http_api())
    print("ALL V0.2 DAEMON & PROTOCOL TESTS PASSED")
