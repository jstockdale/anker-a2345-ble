#!/usr/bin/env python3
"""Offline BLE controller CLI for Anker Prime 250W (A2345).

Daemon-first thin client with automatic direct-BLE fallback:
- If `a2345d` is running locally (default http://127.0.0.1:8234), commands execute
  in milliseconds over HTTP/SSE with zero BLE contention.
- If `a2345d` is not running (or `--direct` is passed), talks directly to the
  charger over BlueZ using ECDH P-256 + AES-GCM (zero cloud, zero Wi-Fi).

Usage:
  ./a2345 status
  ./a2345 watch
  ./a2345 off c3
  ./a2345 on c3
  ./a2345 cycle c3 7
  ./a2345 label c3 "iPhone"
  ./a2345 label c3 --clear
  ./a2345 protect c1 on
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any

import aiohttp
from bleak import BleakScanner
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData

from a2345_config import (
    BASE_DIR,
    DEFAULT_MAC_PATH,
    DEFAULT_STATE_PATH,
    DEFAULT_TOKEN_PATH,
    RuntimeStateStore,
    load_config,
    load_or_create_token,
)
from a2345_device import (
    A2345Charger,
    ALL_PORTS,
    PORT_MAX_WATTS,
    PORT_TO_SWITCH_CHANNEL,
    infer_pd_tier,
)

DEFAULT_DAEMON_URL = os.environ.get("A2345_DAEMON_URL", "http://127.0.0.1:8234")


def load_default_mac() -> str | None:
    if DEFAULT_MAC_PATH.exists():
        mac = DEFAULT_MAC_PATH.read_text(encoding="utf-8").strip()
        if mac:
            return mac
    cfg = load_config()
    if cfg.units:
        return cfg.units[0].mac
    return None


def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"} if token else {}


def _unit_prefix(unit: str | None) -> str:
    return f"/api/units/{unit}" if unit else "/api"


def _daemon_session(daemon_url: str, unix_socket: str | None) -> tuple[aiohttp.ClientSession, str]:
    if unix_socket:
        conn = aiohttp.UnixConnector(path=unix_socket)
        return aiohttp.ClientSession(connector=conn), "http://localhost"
    return aiohttp.ClientSession(), daemon_url.rstrip("/")


async def _try_daemon_reachable(daemon_url: str, unix_socket: str | None, token: str) -> bool:
    try:
        sess, base = _daemon_session(daemon_url, unix_socket)
        async with sess:
            async with sess.get(
                f"{base}/api/auth-check",
                headers=_auth_headers(token),
                timeout=aiohttp.ClientTimeout(total=1.2),
            ) as resp:
                return resp.status in (200, 401)
    except Exception:  # noqa: BLE001
        return False


def format_snapshot_table(snap: dict[str, Any], title: str | None = None) -> str:
    hdr = title or f"A2345 ({snap.get('address', '?')}) — {snap.get('name', 'Anker Prime 250W')}"
    ble = snap.get("ble", {})
    dev = snap.get("device", {})
    total_w = snap.get("total_power_w", 0.0)
    meta_bits: list[str] = [f"Total: {total_w:.2f} / 250 W"]
    if ble.get("rssi") is not None:
        meta_bits.append(f"RSSI: {ble['rssi']} dBm")
    if dev.get("charging_mode"):
        meta_bits.append(dev["charging_mode"])
    if dev.get("brightness_pct") is not None:
        meta_bits.append(f"LCD: {dev['brightness_pct']}%")
    if ble.get("telemetry_age_s") is not None:
        meta_bits.append(f"Age: {ble['telemetry_age_s']:.1f}s")

    lines = [
        f"=== {hdr} ===",
        "  ".join(meta_bits),
        f"{'Port':<16} {'State':<12} {'Switch':<8} {'PD':<9} {'Voltage':>9} {'Current':>9} {'Power':>9}",
        "-" * 78,
    ]
    for port in ALL_PORTS:
        info = snap["ports"][port]
        disp = info.get("display_name") or (f"{port} · {info['label']}" if info.get("label") else port)
        if info.get("protected"):
            disp = f"{disp} [L]"
        state = info.get("state", "?")
        if state == "CYCLING" and info.get("cycle", {}).get("active"):
            state = f"CYC {info['cycle']['remaining_s']:.0f}s"
        en = info.get("enabled")
        sw = "ON" if en is True else ("OFF" if en is False else "--")
        pd = info.get("pd_tier") or "--"
        lines.append(
            f"{disp:<16} {state:<12} {sw:<8} {pd:<9} "
            f"{info['voltage_v']:>7.3f} V {info['current_a']:>7.3f} A {info['power_w']:>7.2f} W"
        )
    return "\n".join(lines)


def _append_log(path: Path | None, obj: dict[str, Any]) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(obj) + "\n")


# ---------------------------------------------------------------------------
# Daemon HTTP / SSE client path
# ---------------------------------------------------------------------------
async def run_via_daemon(args: argparse.Namespace, token: str) -> int:
    sess, base = _daemon_session(args.daemon, args.unix_socket)
    headers = _auth_headers(token)
    pfx = _unit_prefix(args.unit)

    async def req(method: str, path: str, body: dict[str, Any] | None = None, timeout: float = 30.0) -> dict[str, Any]:
        async with sess.request(
            method,
            f"{base}{path}",
            json=body,
            headers=headers,
            timeout=aiohttp.ClientTimeout(total=timeout),
        ) as resp:
            data = await resp.json(content_type=None)
            if resp.status >= 400:
                msg = data.get("error", f"HTTP {resp.status}") if isinstance(data, dict) else str(data)
                raise RuntimeError(msg)
            return data

    async with sess:
        if args.command == "status":
            snap = await req("GET", f"{pfx}/status")
            if args.json:
                print(json.dumps(snap, indent=2))
            else:
                print(format_snapshot_table(snap))
            return 0

        if args.command == "events":
            data = await req("GET", f"{pfx}/events?limit={args.limit}")
            for ev in data.get("events", []):
                print(f"{ev.get('utc', '')}  {ev.get('kind', ''):<20}  [{ev.get('source', '')}] {ev.get('message', '')}")
            return 0

        if args.command == "label":
            new_label = "" if args.clear else (args.name or "")
            snap = await req("PATCH", f"{pfx}/ports/{args.port}", {"label": new_label, "source": "cli"})
            print(format_snapshot_table(snap, title=f"Updated label on {args.port.upper()}"))
            return 0

        if args.command == "protect":
            prot = args.state.lower() in ("on", "1", "true", "lock")
            snap = await req("PATCH", f"{pfx}/ports/{args.port}", {"protected": prot, "source": "cli"})
            print(format_snapshot_table(snap, title=f"Protection {'LOCKED' if prot else 'UNLOCKED'} on {args.port}"))
            return 0

        if args.command == "timer":
            snap = await req(
                "POST",
                f"{pfx}/ports/{args.port}/timer",
                {"seconds": args.seconds, "force": args.force, "source": "cli"},
            )
            print(format_snapshot_table(snap, title=f"Timer set on {args.port} -> {args.seconds}s"))
            return 0

        if args.command in ("on", "off", "set"):
            on = True if args.command == "on" else (False if args.command == "off" else args.state.lower() in ("on", "1", "true"))
            snap = await req(
                "POST",
                f"{pfx}/ports/{args.port}/{'on' if on else 'off'}",
                {"force": args.force, "source": "cli"},
            )
            if args.settle > 0:
                await asyncio.sleep(args.settle)
                snap = await req("GET", f"{pfx}/status")
            print(format_snapshot_table(snap, title=f"After {args.port} -> {'ON' if on else 'OFF'}"))
            return 0

        if args.command == "cycle":
            off_secs = args.seconds if args.seconds is not None else args.off_seconds
            before = await req("GET", f"{pfx}/status")
            print(format_snapshot_table(before, title="Before Cycle"))
            await req(
                "POST",
                f"{pfx}/ports/{args.port}/cycle",
                {"off_seconds": off_secs, "force": args.force, "wait": False, "source": "cli"},
            )
            if args.no_wait:
                print(f"\n[a2345] Cycle started on {args.port} (OFF for {off_secs:.1f}s); returning immediately (--no-wait).")
                return 0
            total_wait = off_secs + args.settle
            t0 = time.monotonic()
            print(f"\n[a2345] Cycling {args.port} OFF for {off_secs:.1f}s (settle {args.settle:.1f}s)...", flush=True)
            while True:
                await asyncio.sleep(1.0)
                dt = time.monotonic() - t0
                snap = await req("GET", f"{pfx}/status")
                # Resolve matched port key for compact 1Hz log
                p_match = next(
                    (
                        k for k, v in snap["ports"].items()
                        if k.lower() == args.port.lower() or v["label"].lower() == args.port.lower()
                    ),
                    args.port.upper(),
                )
                pinfo = snap["ports"].get(p_match)
                if pinfo:
                    print(
                        f"[t+{dt:5.1f}s] {pinfo['display_name']:<14} {pinfo['state']:<8} "
                        f"{pinfo['voltage_v']:6.3f}V {pinfo['current_a']:5.3f}A {pinfo['power_w']:5.2f}W "
                        f"| Total {snap['total_power_w']:6.2f}W",
                        flush=True,
                    )
                if dt >= total_wait:
                    print("\n" + format_snapshot_table(snap, title="After Cycle ON"))
                    break
            return 0

        if args.command == "watch":
            log_path = Path(args.log) if args.log else None
            t_start = time.monotonic()
            last_draw = 0.0
            q_tok = f"?token={token}" if token else ""
            url = f"{base}{pfx}/stream{q_tok}"
            async with sess.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=None)) as resp:
                if resp.status >= 400:
                    raise RuntimeError(f"SSE stream failed: HTTP {resp.status}")
                cur_event = ""
                async for raw_line in resp.content:
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if line.startswith("event:"):
                        cur_event = line[6:].strip()
                    elif line.startswith("data:") and cur_event == "status":
                        now = time.monotonic()
                        if now - last_draw < args.interval:
                            continue
                        last_draw = now
                        msg = json.loads(line[5:].strip())
                        snap = msg["data"]
                        _append_log(log_path, snap)
                        _render_watch_tick(snap, args, now - t_start)
                        if args.duration > 0 and (now - t_start) >= args.duration:
                            break
            return 0

    return 0


def _render_watch_tick(snap: dict[str, Any], args: argparse.Namespace, elapsed: float) -> None:
    if args.jsonl:
        print(json.dumps(snap), flush=True)
        return
    if args.plain:
        parts = " | ".join(
            f"{p}:{snap['ports'][p]['power_w']:5.2f}W({snap['ports'][p]['voltage_v']:5.2f}V)"
            for p in ALL_PORTS
            if snap["ports"][p]["power_w"] > 0 or snap["ports"][p]["state"] in ("OUTPUT", "DISABLED", "CYCLING")
        )
        print(
            f"[{snap.get('timestamp_utc', '')}] +{elapsed:6.1f}s  Total={snap['total_power_w']:6.2f}W  {parts}",
            flush=True,
        )
        return
    # Full-screen ANSI redraw in interactive terminal
    if sys.stdout.isatty():
        sys.stdout.write("\033[2J\033[H")
    print(format_snapshot_table(snap, title=f"A2345 Live Watch (+{elapsed:.0f}s) — Ctrl+C to exit"))
    sys.stdout.flush()


# ---------------------------------------------------------------------------
# Direct BLE fallback path (works completely standalone without a2345d)
# ---------------------------------------------------------------------------
async def _discover_direct(mac: str, timeout: float, adapter: str | None) -> tuple[BLEDevice, AdvertisementData] | None:
    target = mac.upper()
    found: dict[str, tuple[BLEDevice, AdvertisementData]] = {}
    ev = asyncio.Event()

    def on_detect(dev: BLEDevice, adv: AdvertisementData) -> None:
        if dev.address.upper() == target:
            found["hit"] = (dev, adv)
            ev.set()

    kwargs: dict[str, Any] = {"detection_callback": on_detect}
    if adapter:
        kwargs["adapter"] = adapter

    async with BleakScanner(**kwargs):
        try:
            await asyncio.wait_for(ev.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            return None
    return found.get("hit")


def _build_direct_snapshot(
    charger: A2345Charger,
    rssi: int | None,
    ble_name: str,
    state_store: RuntimeStateStore,
    unit_id: str = "default",
) -> dict[str, Any]:
    ports_out: dict[str, dict[str, Any]] = {}
    for port in ALL_PORTS:
        sw_ch = PORT_TO_SWITCH_CHANNEL[port]
        meta = state_store.get_port_meta(unit_id, port)
        m = charger.ports[port]
        en = charger.port_enabled(port)
        if en is False:
            dstate = "DISABLED"
        elif m.output_active:
            dstate = "OUTPUT"
        else:
            dstate = "IDLE"
        ports_out[port] = {
            "port": port,
            "switch_channel": sw_ch,
            "label": meta.label,
            "display_name": f"{port} · {meta.label}" if meta.label else port,
            "protected": meta.protected,
            "enabled": en,
            "output_active": m.output_active,
            "state": dstate,
            "status": "PortStatus.OUTPUT" if m.output_active else "PortStatus.NOT_CONNECTED",
            "voltage_v": m.voltage_v,
            "current_a": m.current_a,
            "power_w": m.power_w,
            "max_w": PORT_MAX_WATTS[port],
            "pd_tier": infer_pd_tier(m.voltage_v, m.output_active),
            "timer": charger.port_timer_info(port),
            "cycle": {"active": False, "off_seconds": 0.0, "remaining_s": 0.0},
        }
    cfg = charger.config_state
    return {
        "id": unit_id,
        "name": ble_name,
        "ble_name": ble_name,
        "address": charger.address,
        "available": charger.has_telemetry,
        "total_power_w": charger.total_power_w,
        "max_power_w": 250.0,
        "ble": {
            "connected": charger.connected,
            "negotiated": charger.negotiated,
            "has_telemetry": charger.has_telemetry,
            "rssi": rssi,
            "telemetry_frames": charger.telemetry_frames,
            "config_frames": charger.config_frames,
        },
        "device": {
            "brightness_pct": cfg.brightness_pct,
            "charging_mode": cfg.charging_mode,
            "charging_mode_id": cfg.charging_mode_id,
            "custom_caps_w": cfg.custom_caps_w,
            "sw_version_hex": cfg.sw_version_hex,
        },
        "ports": ports_out,
        "timestamp_utc": charger.last_telemetry_utc,
    }


async def run_direct_ble(args: argparse.Namespace) -> int:
    state_store = RuntimeStateStore(DEFAULT_STATE_PATH)
    unit_id = args.unit or "default"

    # Local metadata commands don't even require BLE
    if args.command == "label":
        port = state_store.resolve_port_or_label(unit_id, args.port, for_switching=False)
        new_label = "" if args.clear else (args.name or "")
        meta = state_store.update_port_meta(unit_id, port, label=new_label)
        print(f"[a2345] {port} label -> {meta.label!r} (saved to {state_store.path})")
        return 0
    if args.command == "protect":
        port = state_store.resolve_port_or_label(unit_id, args.port, for_switching=False)
        prot = args.state.lower() in ("on", "1", "true", "lock")
        meta = state_store.update_port_meta(unit_id, port, protected=prot)
        print(f"[a2345] {port} protected -> {meta.protected} (saved to {state_store.path})")
        return 0
    if args.command == "events":
        print("[a2345] Event log requires a2345d daemon to be running.", file=sys.stderr)
        return 1

    mac = args.mac or load_default_mac()
    if not mac:
        raise RuntimeError(f"No MAC address given and {DEFAULT_MAC_PATH} not found. Pass --mac XX:XX:XX:XX:XX:XX.")

    token = load_or_create_token(Path(args.token_file))
    if not getattr(args, "json", False) and not getattr(args, "jsonl", False):
        print(f"[a2345] Direct BLE scanning for {mac}...", file=sys.stderr)
    hit = await _discover_direct(mac, timeout=args.scan_timeout, adapter=args.adapter)
    if hit is None:
        raise RuntimeError(f"Device {mac} not found during BLE scan.")

    ble_dev, adv = hit
    ble_name = adv.local_name or ble_dev.name or "A2345"
    charger = A2345Charger(ble_dev, advertisement=adv, client_token=token)
    ready_ev = asyncio.Event()

    def on_update() -> None:
        if charger.telemetry_frames > 0:
            ready_ev.set()

    def on_pairing() -> None:
        print(
            "[a2345] PAIRING CONFIRMATION REQUIRED: Press the physical dial on the A2345 to approve this client!",
            file=sys.stderr,
            flush=True,
        )

    charger.add_callback(on_update)
    charger.add_pairing_callback(on_pairing)

    ok = await charger.connect(max_attempts=3)
    if not ok:
        raise RuntimeError(f"BLE connection/negotiation failed (pairing_required={charger.pairing_required}).")

    try:
        if charger.telemetry_frames == 0:
            try:
                await asyncio.wait_for(ready_ev.wait(), timeout=args.telemetry_wait)
            except asyncio.TimeoutError:
                pass

        if args.command == "status":
            snap = _build_direct_snapshot(charger, adv.rssi, ble_name, state_store, unit_id)
            if args.json:
                print(json.dumps(snap, indent=2))
            else:
                print(format_snapshot_table(snap))
            return 0

        if args.command == "watch":
            log_path = Path(args.log) if args.log else None
            t0 = time.monotonic()
            while True:
                snap = _build_direct_snapshot(charger, adv.rssi, ble_name, state_store, unit_id)
                _append_log(log_path, snap)
                elapsed = time.monotonic() - t0
                _render_watch_tick(snap, args, elapsed)
                if args.duration > 0 and elapsed >= args.duration:
                    break
                await asyncio.sleep(args.interval)
            return 0

        # Resolve port or user label
        channel = state_store.resolve_port_or_label(unit_id, args.port, for_switching=True)
        meta = state_store.get_port_meta(unit_id, channel)

        if args.command == "timer":
            if args.seconds > 0 and meta.protected and not args.force:
                raise RuntimeError(f"Port {channel} is protected. Pass --force to override.")
            await charger.set_timer(channel, args.seconds)
            await asyncio.sleep(0.5)
            await charger.request_config()
            await asyncio.sleep(0.5)
            print(format_snapshot_table(_build_direct_snapshot(charger, adv.rssi, ble_name, state_store, unit_id)))
            return 0

        if args.command in ("on", "off", "set"):
            on = True if args.command == "on" else (False if args.command == "off" else args.state.lower() in ("on", "1", "true"))
            if not on and meta.protected and not args.force:
                raise RuntimeError(f"Port {channel} is protected. Pass --force or run `./a2345 protect {channel} off`.")
            print(format_snapshot_table(_build_direct_snapshot(charger, adv.rssi, ble_name, state_store, unit_id), title="Before"))
            await charger.set_port(channel, on)
            await asyncio.sleep(0.2)
            await charger.request_config()
            await asyncio.sleep(args.settle)
            print("\n" + format_snapshot_table(_build_direct_snapshot(charger, adv.rssi, ble_name, state_store, unit_id), title=f"After {channel} -> {'ON' if on else 'OFF'}"))
            return 0

        if args.command == "cycle":
            if meta.protected and not args.force:
                raise RuntimeError(f"Port {channel} is protected. Pass --force or run `./a2345 protect {channel} off`.")
            off_secs = args.seconds if args.seconds is not None else args.off_seconds
            print(format_snapshot_table(_build_direct_snapshot(charger, adv.rssi, ble_name, state_store, unit_id), title="Before Cycle"))
            t0 = time.monotonic()
            print(f"\n[a2345] Turning {channel} OFF for {off_secs:.1f}s...", flush=True)
            await charger.set_port(channel, False)
            await charger.request_config()
            end_off = time.monotonic() + off_secs
            while time.monotonic() < end_off:
                await asyncio.sleep(min(1.0, max(0.0, end_off - time.monotonic())))
                snap = _build_direct_snapshot(charger, adv.rssi, ble_name, state_store, unit_id)
                pinfo = snap["ports"].get(channel if channel in snap["ports"] else "A1")
                print(
                    f"[t+{time.monotonic() - t0:5.1f}s] OFF  {pinfo['display_name']:<14} "
                    f"{pinfo['voltage_v']:6.3f}V {pinfo['current_a']:5.3f}A {pinfo['power_w']:5.2f}W "
                    f"| Total {snap['total_power_w']:6.2f}W",
                    flush=True,
                )
            print(f"\n[a2345] Turning {channel} ON...", flush=True)
            await charger.set_port(channel, True)
            await charger.request_config()
            end_on = time.monotonic() + args.settle
            while time.monotonic() < end_on:
                await asyncio.sleep(min(1.0, max(0.0, end_on - time.monotonic())))
                snap = _build_direct_snapshot(charger, adv.rssi, ble_name, state_store, unit_id)
                pinfo = snap["ports"].get(channel if channel in snap["ports"] else "A1")
                print(
                    f"[t+{time.monotonic() - t0:5.1f}s] ON   {pinfo['display_name']:<14} "
                    f"{pinfo['voltage_v']:6.3f}V {pinfo['current_a']:5.3f}A {pinfo['power_w']:5.2f}W "
                    f"| Total {snap['total_power_w']:6.2f}W",
                    flush=True,
                )
            print("\n" + format_snapshot_table(_build_direct_snapshot(charger, adv.rssi, ble_name, state_store, unit_id), title="After Cycle ON"))
            return 0
    finally:
        await charger.disconnect()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="./a2345",
        description="Offline BLE controller for Anker Prime 250W (A2345) — uses a2345d daemon if running, else direct BLE",
    )
    p.add_argument("--daemon", default=DEFAULT_DAEMON_URL, help=f"Daemon URL (default: {DEFAULT_DAEMON_URL})")
    p.add_argument("--unix-socket", default=None, help="Connect to daemon over Unix socket path")
    p.add_argument("--auth-token", default=os.environ.get("A2345_AUTH_TOKEN", ""), help="Bearer token for daemon API")
    p.add_argument("--unit", default=None, help="Target unit ID when daemon manages multiple chargers")
    p.add_argument("--direct", action="store_true", help="Bypass daemon and connect directly over BLE")
    p.add_argument("--mac", default=None, help="Target BLE MAC for direct mode (defaults to .default_mac)")
    p.add_argument("--token-file", default=str(DEFAULT_TOKEN_PATH))
    p.add_argument("--scan-timeout", type=float, default=10.0)
    p.add_argument("--telemetry-wait", type=float, default=8.0)
    p.add_argument("--adapter", type=str, default=None)
    p.add_argument("--debug", action="store_true")

    sub = p.add_subparsers(dest="command", required=True)

    s_st = sub.add_parser("status", help="Read live per-port status, switch state, and V/A/W telemetry")
    s_st.add_argument("--json", action="store_true")

    s_w = sub.add_parser("watch", help="Continuously monitor live hub telemetry (Ctrl+C to stop)")
    s_w.add_argument("--interval", type=float, default=1.0, help="Refresh interval in seconds (default 1.0)")
    s_w.add_argument("--duration", type=float, default=0.0, help="Stop after N seconds (0 = run forever)")
    s_w.add_argument("--plain", action="store_true", help="Scrolling single-line log instead of full-screen redraw")
    s_w.add_argument("--jsonl", action="store_true", help="Emit one JSON snapshot per line")
    s_w.add_argument("--log", type=str, default=None, help="Append every JSON snapshot to a file")

    s_on = sub.add_parser("on", help="Turn a port ON (by port ID c1..c4/a1a2 or device label)")
    s_on.add_argument("port")
    s_on.add_argument("--settle", type=float, default=1.5)
    s_on.add_argument("--force", action="store_true")

    s_off = sub.add_parser("off", help="Turn a port OFF (by port ID c1..c4/a1a2 or device label)")
    s_off.add_argument("port")
    s_off.add_argument("--settle", type=float, default=1.5)
    s_off.add_argument("--force", action="store_true", help="Override protected port lockout")

    s_set = sub.add_parser("set", help="Turn a port ON or OFF")
    s_set.add_argument("port")
    s_set.add_argument("state", choices=("on", "off", "1", "0"))
    s_set.add_argument("--settle", type=float, default=1.5)
    s_set.add_argument("--force", action="store_true")

    s_cyc = sub.add_parser("cycle", help="Power-cycle a port (OFF -> wait -> ON)")
    s_cyc.add_argument("port")
    s_cyc.add_argument("seconds", nargs="?", type=float, default=None, help="Seconds to stay OFF (default 3)")
    s_cyc.add_argument("--off-seconds", type=float, default=3.0)
    s_cyc.add_argument("--settle", type=float, default=3.0)
    s_cyc.add_argument("--force", action="store_true", help="Override protected port lockout")
    s_cyc.add_argument("--no-wait", action="store_true", help="Return immediately when using daemon")

    s_lbl = sub.add_parser("label", help="Assign or clear a friendly device name on a port")
    s_lbl.add_argument("port", help="Port ID (c1..c4, a1, a2) or current label")
    s_lbl.add_argument("name", nargs="?", default="", help="New label (omit with --clear to revert to port ID)")
    s_lbl.add_argument("--clear", action="store_true", help="Clear label back to bare port name")

    s_prot = sub.add_parser("protect", help="Lock or unlock a port against accidental OFF/cycle")
    s_prot.add_argument("port")
    s_prot.add_argument("state", choices=("on", "off", "lock", "unlock", "1", "0"))

    s_tmr = sub.add_parser("timer", help="Set hardware auto-off timer on a port (0 to cancel)")
    s_tmr.add_argument("port")
    s_tmr.add_argument("seconds", type=int)
    s_tmr.add_argument("--force", action="store_true")

    s_ev = sub.add_parser("events", help="Show recent daemon audit/event log")
    s_ev.add_argument("--limit", type=int, default=30)

    return p


async def _dispatch(args: argparse.Namespace) -> int:
    token = args.auth_token
    if not token:
        cfg = load_config()
        token = cfg.server.auth_token
    if not args.direct and not args.mac:
        if await _try_daemon_reachable(args.daemon, args.unix_socket, token):
            return await run_via_daemon(args, token)
    return await run_direct_ble(args)


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO if args.debug else logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    logging.getLogger("tzlocal").setLevel(logging.ERROR)
    if args.debug:
        logging.getLogger("SolixBLE").setLevel(logging.DEBUG)
        logging.getLogger("bleak").setLevel(logging.WARNING)
    try:
        return asyncio.run(_dispatch(args))
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001
        print(f"[a2345] ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
