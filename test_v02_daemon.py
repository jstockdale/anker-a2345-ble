"""Unit and HTTP integration tests for a2345_device, a2345_config, and a2345d."""

from __future__ import annotations

import asyncio
import os
import stat
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from aiohttp.test_utils import TestClient, TestServer

from a2345_config import (
    AppConfig,
    RuntimeStateStore,
    ServerConfig,
    UnitConfig,
    is_loopback_host,
    load_or_create_token,
)
from a2345_ctl import (
    _probe_daemon,
    _restore_port_on_with_retry,
    build_parser,
    detect_neighbor_changes,
    format_cycle_tick_line,
    is_snapshot_stale,
    verify_cycle_outcome,
)
from a2345_device import (
    ALL_PORTS,
    is_ca00_config_frame,
    parse_4303_parameters,
    parse_ca00_parameters,
)
from a2345d import ChargerController, _pack_history_row, build_web_app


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
    assert cfg.charging_mode_id == 2
    assert cfg.charging_mode == "Port Priority Mode"
    assert cfg.custom_caps_w == {"C1": 70, "C2": 65, "C3": 45, "C4": 45, "A1A2": 24}
    assert cfg.sw_version_hex == "4408"

    # Flip b1 usage_mode to 1 (AI Power) and verify decoding
    params["b1"] = _FakeParam(bytes.fromhex("0101"))
    _, cfg_ai = parse_ca00_parameters(params)
    assert cfg_ai.charging_mode == "AI Power Mode"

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

        # Pending cycle persistence across reload + strict 0600 permissions
        store.set_pending_cycle("u1", "C2", 1800000000.0)
        state_path = Path(td) / "state.json"
        assert stat.S_IMODE(os.stat(state_path).st_mode) == 0o600
        tok_path = Path(td) / ".api_token"
        tok = load_or_create_token(tok_path, nbytes=24)
        assert len(tok) == 48
        assert stat.S_IMODE(os.stat(tok_path).st_mode) == 0o600

        store2 = RuntimeStateStore(state_path)
        assert store2.get_pending_cycles("u1") == {"C2": 1800000000.0}
        store2.clear_pending_cycle("u1", "C2")
        assert store2.get_pending_cycles("u1") == {}
        assert stat.S_IMODE(os.stat(state_path).st_mode) == 0o600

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

            # Query-string ?token= is rejected (must use Authorization: Bearer header)
            r = await client.get("/api/status?token=secret-tok")
            assert r.status == 401

            # CSRF defense: foreign Origin rejected with 403
            r = await client.post(
                "/api/ports/c1/off",
                data='{"force":true}',
                headers={
                    "Authorization": "Bearer secret-tok",
                    "Content-Type": "application/json",
                    "Origin": "https://evil.example",
                },
            )
            assert r.status == 403

            # CSRF defense: Origin: null rejected with 403
            r = await client.get("/api/status", headers={"Authorization": "Bearer secret-tok", "Origin": "null"})
            assert r.status == 403

            # CSRF defense: Sec-Fetch-Site: cross-site rejected on POST with 403
            r = await client.post(
                "/api/ports/c1/off",
                data="{}",
                headers={
                    "Authorization": "Bearer secret-tok",
                    "Content-Type": "application/json",
                    "Sec-Fetch-Site": "cross-site",
                },
            )
            assert r.status == 403

            # CSRF defense: non-JSON Content-Type rejected on POST with 415
            r = await client.post(
                "/api/ports/c1/off",
                data='{"force":true}',
                headers={"Authorization": "Bearer secret-tok", "Content-Type": "text/plain"},
            )
            assert r.status == 415

            # CLI _probe_daemon reports 'unauthorized' on bad token (no silent direct-BLE fallback)
            base_url = f"http://127.0.0.1:{client.port}"
            assert await _probe_daemon(base_url, None, "wrong-token") == "unauthorized"
            assert await _probe_daemon(base_url, None, "secret-tok") == "ok"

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

            # 24h history API with downsampling metadata
            r = await client.get("/api/history?minutes=1440&max_points=600", headers=hdrs)
            assert r.status == 200
            hdata = await r.json()
            assert hdata["minutes"] == 1440.0
            assert hdata["max_history_seconds"] == 86400
            assert hdata["bucket_s"] >= 1
            assert isinstance(hdata["samples"], list)

            # Open SSE stream must terminate cleanly and immediately on shutdown_ev
            async with client.get("/api/stream", headers=hdrs) as sse_resp:
                assert sse_resp.status == 200
                first_chunk = await asyncio.wait_for(sse_resp.content.readline(), timeout=2.0)
                assert b"event: status" in first_chunk
                app["shutdown_ev"].set()
                rest = await asyncio.wait_for(sse_resp.content.read(), timeout=2.0)
                assert isinstance(rest, bytes)


def _make_fake_snap(
    port_states: dict[str, str],
    *,
    age_s: float | None = 0.4,
    total_w: float = 25.0,
) -> dict:
    ports = {}
    for p in ALL_PORTS:
        st = port_states.get(p, "IDLE")
        ports[p] = {
            "port": p,
            "state": st,
            "enabled": st != "DISABLED",
            "voltage_v": 20.0 if st == "OUTPUT" else 0.0,
            "current_a": 1.0 if st == "OUTPUT" else 0.0,
            "power_w": 20.0 if st == "OUTPUT" else 0.0,
        }
    return {
        "total_power_w": total_w,
        "ble": {"telemetry_age_s": age_s},
        "ports": ports,
    }


def test_cycle_verification_stale_and_neighbor_detection() -> None:
    # Stale telemetry detection
    assert is_snapshot_stale(_make_fake_snap({}, age_s=0.5), 2.0) == (False, 0.5)
    assert is_snapshot_stale(_make_fake_snap({}, age_s=2.5), 2.0) == (True, 2.5)
    assert is_snapshot_stale(_make_fake_snap({}, age_s=None), 2.0) == (True, None)

    before_states = {p: "IDLE" for p in ALL_PORTS}
    before_states["C1"] = "OUTPUT"
    before_states["C2"] = "OUTPUT"
    before_states["A1"] = "OUTPUT"
    before_enabled = {p: True for p in ALL_PORTS}

    # Target C1 drops during OFF; neighbors stay stable -> no neighbor changes
    snap_clean = _make_fake_snap({"C1": "DISABLED", "C2": "OUTPUT", "A1": "OUTPUT"}, age_s=0.3)
    nc_clean = detect_neighbor_changes(
        before_states, snap_clean, {"C1"}, phase="OFF", utc_ts="2026-12-30T20:00:00.123Z", before_enabled=before_enabled
    )
    assert nc_clean == []

    # Neighbor A1 transitions OUTPUT -> IDLE while switch remains ON: informational NOTE (no false alarm!)
    snap_note = _make_fake_snap({"C1": "DISABLED", "C2": "OUTPUT", "A1": "IDLE"}, age_s=0.4)
    nc_note = detect_neighbor_changes(
        before_states, snap_note, {"C1"}, phase="OFF", utc_ts="2026-12-30T20:00:01.000Z", before_enabled=before_enabled
    )
    assert len(nc_note) == 1
    assert nc_note[0]["severity"] == "note"
    note_line = format_cycle_tick_line(
        snap_note,
        utc_ts="2026-12-30T20:00:01.000Z",
        elapsed_s=1.0,
        phase="OFF",
        stale_after_s=2.0,
        tick_neighbor_changes=nc_note,
    )
    assert "[NOTE NEIGHBOR: A1 OUTPUT->IDLE]" in note_line
    assert "[ALERT NEIGHBOR" not in note_line
    # Informational OUTPUT->IDLE note does NOT fail verification when target returns to OUTPUT
    snap_ok = _make_fake_snap({"C1": "OUTPUT", "C2": "OUTPUT", "A1": "IDLE"}, age_s=0.2)
    assert verify_cycle_outcome(snap_ok, {"C1"}, nc_note, stale_after_s=2.0, allow_idle=False) == []

    # Neighbor A1 drops to DISABLED (switch turned off) -> CRITICAL alert & verification failure!
    snap_drop = _make_fake_snap({"C1": "DISABLED", "C2": "OUTPUT", "A1": "DISABLED"}, age_s=3.2)
    nc_drop = detect_neighbor_changes(
        before_states, snap_drop, {"C1"}, phase="OFF", utc_ts="2026-12-30T20:00:01.456Z", before_enabled=before_enabled
    )
    assert len(nc_drop) == 1
    assert nc_drop[0]["severity"] == "critical"
    assert nc_drop[0]["port"] == "A1"
    assert nc_drop[0]["before"] == "OUTPUT"
    assert nc_drop[0]["current"] == "DISABLED"

    line = format_cycle_tick_line(
        snap_drop,
        utc_ts="2026-12-30T20:00:01.456Z",
        elapsed_s=1.5,
        phase="OFF",
        stale_after_s=2.0,
        tick_neighbor_changes=nc_drop,
    )
    assert line.startswith("2026-12-30T20:00:01.456Z [+  1.5s] OFF")
    for p in ALL_PORTS:
        assert f"{p}:" in line
    assert "[STALE 3.2s]" in line
    assert "[ALERT NEIGHBOR: A1 OUTPUT->DISABLED]" in line

    # Verification outcomes
    snap_idle = _make_fake_snap({"C4": "IDLE"}, age_s=0.2)
    errs_idle = verify_cycle_outcome(snap_idle, {"C4"}, [], stale_after_s=2.0, allow_idle=False)
    assert len(errs_idle) == 1 and "OUTPUT" in errs_idle[0]
    assert verify_cycle_outcome(snap_idle, {"C4"}, [], stale_after_s=2.0, allow_idle=True) == []

    errs_bad = verify_cycle_outcome(
        _make_fake_snap({"C1": "DISABLED"}, age_s=5.0),
        {"C1"},
        nc_drop,
        stale_after_s=2.0,
        allow_idle=False,
    )
    assert len(errs_bad) == 3  # stale + not OUTPUT + critical neighbor changed


def test_cli_parser_telemetry_and_cycle_defaults() -> None:
    parser = build_parser()
    args_tel = parser.parse_args(["telemetry", "--plain", "--duration", "5"])
    assert args_tel.command == "telemetry"
    assert args_tel.plain is True
    assert args_tel.duration == 5.0
    assert args_tel.stale_after == 2.0

    args_cyc = parser.parse_args(["cycle", "c1", "--json", "--allow-idle"])
    assert args_cyc.command == "cycle"
    assert args_cyc.off_seconds == 3.0
    assert args_cyc.settle == 3.0
    assert args_cyc.json is True
    assert args_cyc.allow_idle is True


async def _test_restore_on_with_retry_and_daemon_shutdown_restore() -> None:
    import a2345_ctl

    class _DroppingCharger:
        connected = True

        async def set_port(self, ch: str, on: bool) -> None:
            raise RuntimeError("BLE link lost")

        async def disconnect(self) -> None:
            self.connected = False

    from a2345_device import ChargerConfigState, PortMetrics

    class _RecoveredCharger:
        connected = True
        negotiated = True
        has_telemetry = True
        total_power_w = 0.0
        last_telemetry_mono = 0.0
        telemetry_frames = 1
        config_frames = 1
        last_telemetry_utc = None
        config_state = ChargerConfigState()
        ports = {p: PortMetrics(port=p) for p in ALL_PORTS}
        calls: list[tuple[str, bool]] = []

        def port_enabled(self, port: str) -> bool:
            return True

        def port_timer_info(self, port: str) -> dict:
            return {"active": False, "duration_s": 0, "remaining_s": 0}

        async def set_port(self, ch: str, on: bool) -> None:
            self.calls.append((ch, on))

        async def request_config(self) -> None:
            pass

        async def disconnect(self) -> None:
            self.connected = False

    recovered = _RecoveredCharger()
    orig_connect = a2345_ctl._connect_direct

    async def _fake_connect(*args, **kwargs):
        return recovered, -55, "A2345_TEST"

    a2345_ctl._connect_direct = _fake_connect  # type: ignore[assignment]
    try:
        ch_out, ok = await _restore_port_on_with_retry(
            _DroppingCharger(),  # type: ignore[arg-type]
            "C1",
            mac="AA:BB:CC:DD:EE:FF",
            token="deadbeef",
            scan_timeout=1.0,
            telemetry_wait=1.0,
            adapter=None,
        )
        assert ok is True
        assert ch_out is recovered
        assert recovered.calls == [("C1", True)]
    finally:
        a2345_ctl._connect_direct = orig_connect

    # Verify daemon ChargerController.stop() restores ON immediately if stopped mid-cycle
    with tempfile.TemporaryDirectory() as td:
        state = RuntimeStateStore(Path(td) / "state.json")
        unit = UnitConfig(id="bench1", name="Bench A2345", mac="AA:BB:CC:DD:EE:FF")
        ctrl = ChargerController(unit, state)
        fake = _RecoveredCharger()
        fake.calls = []
        ctrl._charger = fake  # type: ignore[assignment]
        await ctrl.start_cycle("C1", off_seconds=30.0, wait=False, source="test")
        assert fake.calls == [("C1", False)]
        assert "C1" in ctrl.active_cycles
        await ctrl.stop()
        assert fake.calls == [("C1", False), ("C1", True)]
        assert state.get_pending_cycles("bench1") == {}

    # Verify _recover_pending_cycles keeps pending record on BLE failure, and clears once ON succeeds
    with tempfile.TemporaryDirectory() as td:
        state = RuntimeStateStore(Path(td) / "state.json")
        state.set_pending_cycle("bench1", "C2", 1.0)
        unit = UnitConfig(id="bench1", name="Bench A2345", mac="AA:BB:CC:DD:EE:FF")
        ctrl = ChargerController(unit, state)
        # Charger disconnected -> recovery ON fails; patch sleep to 0 so 20 retries complete fast
        orig_sleep = asyncio.sleep

        async def _fast_sleep(_s: float) -> None:
            await orig_sleep(0)

        import a2345d

        a2345d.asyncio.sleep = _fast_sleep  # type: ignore[assignment]
        try:
            await ctrl._recover_pending_cycles()
            assert "C2" in ctrl.active_cycles
            await ctrl.active_cycles["C2"].task
            # Pending cycle MUST still be retained in state.json because ON never succeeded!
            assert "C2" in state.get_pending_cycles("bench1")

            # Now attach working charger and run recovery again -> ON succeeds and clears state.json
            fake2 = _RecoveredCharger()
            fake2.calls = []
            ctrl._charger = fake2  # type: ignore[assignment]
            await ctrl._recover_pending_cycles()
            await ctrl.active_cycles["C2"].task
            assert fake2.calls == [("C2", True)]
            assert state.get_pending_cycles("bench1") == {}
        finally:
            a2345d.asyncio.sleep = orig_sleep

    # Verify per-channel lock prevents concurrent double-cycling of the same port
    with tempfile.TemporaryDirectory() as td:
        state = RuntimeStateStore(Path(td) / "state.json")
        unit = UnitConfig(id="bench1", name="Bench A2345", mac="AA:BB:CC:DD:EE:FF")
        ctrl = ChargerController(unit, state)

        class _SlowCharger(_RecoveredCharger):
            async def set_port(self, ch: str, on: bool) -> None:
                await asyncio.sleep(0.05)
                self.calls.append((ch, on))

        slow = _SlowCharger()
        slow.calls = []
        ctrl._charger = slow  # type: ignore[assignment]
        r1, r2 = await asyncio.gather(
            ctrl.start_cycle("C1", off_seconds=5.0, wait=False, source="t1"),
            ctrl.start_cycle("C1", off_seconds=5.0, wait=False, source="t2"),
            return_exceptions=True,
        )
        errs = [r for r in (r1, r2) if isinstance(r, Exception)]
        assert len(errs) == 1 and "already mid-cycle" in str(errs[0])
        await ctrl.stop()

    # Verify BlueZ self-heal escalation on scan misses and `[org.bluez.Error.Failed] Not connected`
    with tempfile.TemporaryDirectory() as td:
        import a2345d

        state = RuntimeStateStore(Path(td) / "state.json")
        unit = UnitConfig(id="bench1", name="Bench A2345", mac="AA:BB:CC:DD:EE:FF", token_file=Path(td) / ".client_token")
        ctrl = ChargerController(unit, state)
        cleanup_calls: list[tuple[str, bool]] = []

        orig_cleanup = a2345d._bluez_cleanup_device
        orig_sleep = a2345d.asyncio.sleep

        async def _fake_cleanup(mac: str, adapter=None, *, remove: bool = False, timeout: float = 5.0):
            cleanup_calls.append((mac, remove))
            return {"disconnected": True, "removed": remove}

        async def _fast_sleep(_s: float) -> None:
            await orig_sleep(0)

        scan_calls = 0

        async def _fake_discover(timeout: float = 10.0):
            nonlocal scan_calls
            scan_calls += 1
            if scan_calls <= 2:
                return None  # 1st miss -> Disconnect; 2nd miss -> Disconnect + RemoveDevice
            if scan_calls == 3:
                raise RuntimeError("[org.bluez.Error.Failed] Not connected")
            ctrl._stop.set()
            return None

        async def _fast_wait(_s: float) -> None:
            await orig_sleep(0)

        a2345d._bluez_cleanup_device = _fake_cleanup  # type: ignore[assignment]
        a2345d.asyncio.sleep = _fast_sleep  # type: ignore[assignment]
        ctrl._discover = _fake_discover  # type: ignore[method-assign]
        ctrl._wait_or_reconnect = _fast_wait  # type: ignore[method-assign]
        try:
            await ctrl._ble_supervisor()
            # 1st scan miss -> remove=False; 2nd scan miss -> remove=True; 3rd Not connected -> remove=True
            assert cleanup_calls[:3] == [
                ("AA:BB:CC:DD:EE:FF", False),
                ("AA:BB:CC:DD:EE:FF", True),
                ("AA:BB:CC:DD:EE:FF", True),
            ]
            assert any(ev["kind"] == "ble_bluez_cleanup" for ev in ctrl.events)
        finally:
            a2345d._bluez_cleanup_device = orig_cleanup
            a2345d.asyncio.sleep = orig_sleep


def test_24h_history_downsampling_and_checkpoint_persistence() -> None:
    with tempfile.TemporaryDirectory() as td:
        state = RuntimeStateStore(Path(td) / "state.json")
        hist_path = Path(td) / "history.json"
        unit = UnitConfig(id="bench1", name="Bench A2345", mac="AA:BB:CC:DD:EE:FF")
        ctrl = ChargerController(unit, state, history_seconds=86400, history_file=hist_path)
        assert ctrl.history_seconds == 86400

        now = int(time.time())
        # Populate 24h of synthetic points every 20s up to 2 min ago + 1 expired point older than 24h
        old_ports = {p: {"w": 1.0, "v": 5.0, "a": 0.2} for p in ALL_PORTS}
        ctrl.history.append(_pack_history_row(now - 90000, 6.0, old_ports))
        for offset in range(86380, 120, -20):
            ts = now - offset
            c1_w = 20.0 if (offset % 120) < 60 else 40.0
            ports = {p: {"w": 0.0, "v": 0.0, "a": 0.0} for p in ALL_PORTS}
            ports["C1"] = {"w": c1_w, "v": 20.0, "a": round(c1_w / 20.0, 3)}
            ctrl.history.append(_pack_history_row(ts, c1_w, ports))
        # Append 120 dense 1 Hz points in the most recent 2 minutes (must stay 1s raw across restart)
        for offset in range(119, -1, -1):
            ts = now - offset
            w = 10.0 if (offset % 2 == 0) else 30.0
            ports = {p: {"w": 0.0, "v": 0.0, "a": 0.0} for p in ALL_PORTS}
            ports["C1"] = {"w": w, "v": 20.0, "a": round(w / 20.0, 3)}
            ctrl.history.append(_pack_history_row(ts, w, ports))

        # 24h downsampled query stays bounded <= 720 points with bucket_s == 120
        samples_24h, bucket_24h, raw_24h = ctrl.get_history(1440, max_points=720)
        assert raw_24h == 4433
        assert bucket_24h == 120
        assert 600 <= len(samples_24h) <= 725
        # Each 120s bucket averages half 20W and half 40W -> ~30W
        mid = samples_24h[len(samples_24h) // 2]
        assert 28.0 <= mid["total_w"] <= 32.0
        assert 28.0 <= mid["ports"]["C1"]["w"] <= 32.0

        # 5m raw query returns unbucketed points (bucket_s == 1)
        samples_5m, bucket_5m, raw_5m = ctrl.get_history(5, max_points=720)
        assert bucket_5m == 1
        assert len(samples_5m) == raw_5m

        # Raw export (max_points=0) returns all points
        samples_raw, bucket_raw, _ = ctrl.get_history(60, max_points=0)
        assert bucket_raw == 1
        assert len(samples_raw) >= 280

        # Also add 20 dense 1 Hz points at ~2h ago to verify >60m data rolls up into 5s buckets on checkpoint
        old_dense_start = ((now - 7200) // 5) * 5
        for i in range(20):
            ts = old_dense_start + i
            ports = {p: {"w": 0.0, "v": 0.0, "a": 0.0} for p in ALL_PORTS}
            ports["C1"] = {"w": 25.0, "v": 20.0, "a": 1.25}
            ctrl.history.append(_pack_history_row(ts, 25.0, ports))
        # Keep chronological order
        ctrl.history = type(ctrl.history)(sorted(ctrl.history, key=lambda r: int(r[0])), maxlen=ctrl.history_seconds)

        # Checkpoint save writes atomic 0600 file: recent 60m stays exact 1 Hz raw, older 1h..24h rolls up to 5s
        ctrl._save_history()
        assert hist_path.exists()
        assert stat.S_IMODE(os.stat(hist_path).st_mode) == 0o600

        ctrl2 = ChargerController(unit, state, history_seconds=86400, history_file=hist_path)
        assert len(ctrl2.history) > 4000
        assert int(ctrl2.history[0][0]) >= now - 86400
        assert ctrl2.buffered_span_seconds() >= 86000
        # Verify the last 120 1-second points survived restart with exact 1s resolution (no smoothing!)
        tail_1s = [r for r in ctrl2.history if int(r[0]) > now - 120]
        assert len(tail_1s) == 120
        assert {float(r[1]) for r in tail_1s[-4:]} == {10.0, 30.0}
        # Verify the 20 dense 1s points from 2h ago rolled up into 4 five-second buckets!
        old_dense_reloaded = [r for r in ctrl2.history if old_dense_start <= int(r[0]) < old_dense_start + 20]
        assert len(old_dense_reloaded) == 4


if __name__ == "__main__":
    test_real_ca00_decode()
    test_4303_decode_not_confused_with_ca00()
    test_state_store_labels_protection_and_cycles()
    test_24h_history_downsampling_and_checkpoint_persistence()
    test_cycle_verification_stale_and_neighbor_detection()
    test_cli_parser_telemetry_and_cycle_defaults()
    asyncio.run(_test_http_api())
    asyncio.run(_test_restore_on_with_retry_and_daemon_shutdown_restore())
    print("ALL V0.2.5 BLUEZ SELF-HEAL, SSE SHUTDOWN, 24H HISTORY, SECURITY & PROTOCOL TESTS PASSED")
