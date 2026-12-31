#!/usr/bin/env python3
"""Offline BLE controller CLI for Anker Prime 250W (A2345).

Daemon-first thin client with automatic direct-BLE fallback:
- If `a2345d` is running locally (default http://127.0.0.1:8234), commands execute
  in milliseconds over HTTP/SSE with zero BLE contention.
- If `a2345d` is not running (or `--direct` is passed), talks directly to the
  charger over BlueZ using ECDH P-256 + AES-GCM (zero cloud, zero Wi-Fi).

Usage:
  ./a2345 status
  ./a2345 telemetry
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
import signal
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiohttp
from bleak import BleakScanner
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData

from a2345_config import (
    DEFAULT_API_TOKEN_PATH,
    DEFAULT_MAC_PATH,
    DEFAULT_STATE_PATH,
    DEFAULT_TOKEN_PATH,
    RuntimeStateStore,
    load_api_token_if_present,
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
DEFAULT_STALE_AFTER_S = 2.0


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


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


async def _probe_daemon(daemon_url: str, unix_socket: str | None, token: str) -> str:
    """Return 'ok' if daemon reachable & authorized, 'unauthorized' if 401/rejected, else 'unreachable'."""
    try:
        sess, base = _daemon_session(daemon_url, unix_socket)
        async with sess:
            async with sess.get(
                f"{base}/api/auth-check",
                headers=_auth_headers(token),
                timeout=aiohttp.ClientTimeout(total=1.2),
            ) as resp:
                if resp.status == 401:
                    return "unauthorized"
                if resp.status == 200:
                    data = await resp.json(content_type=None)
                    if isinstance(data, dict) and data.get("auth_required") and not data.get("authenticated"):
                        return "unauthorized"
                    return "ok"
                return "unreachable"
    except Exception:  # noqa: BLE001
        return "unreachable"


def is_snapshot_stale(snap: dict[str, Any], stale_after_s: float) -> tuple[bool, float | None]:
    age = snap.get("ble", {}).get("telemetry_age_s")
    if age is None:
        return True, None
    return (float(age) > stale_after_s), float(age)


def target_ports_for_channel(channel: str) -> set[str]:
    ch = channel.upper().replace("/", "")
    if ch == "A1A2":
        return {"A1", "A2"}
    return {ch}


def detect_neighbor_changes(
    before_states: dict[str, str],
    snap: dict[str, Any],
    target_ports: set[str],
    *,
    phase: str,
    utc_ts: str,
    before_enabled: dict[str, bool | None] | None = None,
) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    for port in ALL_PORTS:
        if port in target_ports:
            continue
        pinfo = snap["ports"][port]
        cur = pinfo["state"]
        prev = before_states[port]
        cur_en = pinfo.get("enabled")
        prev_en = before_enabled.get(port) if before_enabled is not None else None
        switch_changed = (prev_en is not None and cur_en is not None and cur_en != prev_en)
        if cur != prev or switch_changed:
            # Only DISABLED/CYCLING or an actual switch-state change fails cycle verification;
            # natural OUTPUT <-> IDLE load transitions (e.g. a phone finishing charging) are informational notes.
            severity = "critical" if (cur in ("DISABLED", "CYCLING") or switch_changed) else "note"
            changes.append(
                {
                    "utc": utc_ts,
                    "phase": phase,
                    "port": port,
                    "severity": severity,
                    "before": prev,
                    "current": cur,
                    "before_enabled": prev_en,
                    "current_enabled": cur_en,
                    "voltage_v": pinfo["voltage_v"],
                    "power_w": pinfo["power_w"],
                }
            )
    return changes


def format_cycle_tick_line(
    snap: dict[str, Any],
    *,
    utc_ts: str,
    elapsed_s: float,
    phase: str,
    stale_after_s: float,
    tick_neighbor_changes: list[dict[str, Any]],
) -> str:
    stale, age = is_snapshot_stale(snap, stale_after_s)
    age_str = f"STALE {age:.1f}s" if (stale and age is not None) else ("STALE" if stale else f"age={age:.1f}s")
    ports_str = " | ".join(
        f"{p}:{snap['ports'][p]['state'][:3]} {snap['ports'][p]['voltage_v']:5.2f}V/{snap['ports'][p]['power_w']:5.2f}W"
        for p in ALL_PORTS
    )
    tags = ""
    crits = [c for c in tick_neighbor_changes if c.get("severity", "critical") == "critical"]
    notes = [c for c in tick_neighbor_changes if c.get("severity") == "note"]
    if crits:
        desc = ", ".join(f"{c['port']} {c['before']}->{c['current']}" for c in crits)
        tags += f"  [ALERT NEIGHBOR: {desc}]"
    if notes:
        desc = ", ".join(f"{c['port']} {c['before']}->{c['current']}" for c in notes)
        tags += f"  [NOTE NEIGHBOR: {desc}]"
    stale_tag = f" [{age_str}]" if stale else f" ({age_str})"
    return f"{utc_ts} [+{elapsed_s:5.1f}s] {phase:<7} | {ports_str} | Tot={snap['total_power_w']:5.2f}W{stale_tag}{tags}"


def verify_cycle_outcome(
    after_snap: dict[str, Any],
    target_ports: set[str],
    all_neighbor_changes: list[dict[str, Any]],
    *,
    stale_after_s: float,
    allow_idle: bool,
) -> list[str]:
    """Return list of failure reasons; empty list means cycle verified clean."""
    errors: list[str] = []
    stale, age = is_snapshot_stale(after_snap, stale_after_s)
    if stale:
        errors.append(
            f"Final telemetry is stale (age={age:.2f}s > {stale_after_s:.1f}s)"
            if age is not None
            else "No live telemetry received before final verification"
        )

    target_states = {p: after_snap["ports"][p]["state"] for p in sorted(target_ports)}
    if allow_idle:
        ok_states = {"OUTPUT", "IDLE"}
        if not any(st in ok_states for st in target_states.values()):
            errors.append(f"Target port(s) {target_states} not in OUTPUT/IDLE after settle")
    else:
        if not any(st == "OUTPUT" for st in target_states.values()):
            errors.append(
                f"Target port(s) {target_states} did not return to OUTPUT after settle "
                "(pass --allow-idle if testing an unplugged port)"
            )

    critical_neighbors = [c for c in all_neighbor_changes if c.get("severity", "critical") == "critical"]
    if critical_neighbors:
        seen = sorted({f"{c['port']} ({c['before']}->{c['current']})" for c in critical_neighbors})
        errors.append(f"Non-target port switch/disabled state changed during cycle: {', '.join(seen)}")

    return errors


def format_snapshot_table(
    snap: dict[str, Any],
    title: str | None = None,
    *,
    stale_after_s: float = DEFAULT_STALE_AFTER_S,
) -> str:
    hdr = title or f"A2345 ({snap.get('address', '?')}) — {snap.get('name', 'Anker Prime 250W')}"
    ble = snap.get("ble", {})
    dev = snap.get("device", {})
    total_w = snap.get("total_power_w", 0.0)
    stale, age = is_snapshot_stale(snap, stale_after_s)
    meta_bits: list[str] = [f"UTC: {utc_now_iso()}", f"Total: {total_w:.2f} / 250 W"]
    if ble.get("rssi") is not None:
        meta_bits.append(f"RSSI: {ble['rssi']} dBm")
    if dev.get("charging_mode"):
        meta_bits.append(dev["charging_mode"])
    if dev.get("brightness_pct") is not None:
        meta_bits.append(f"LCD: {dev['brightness_pct']}%")
    if age is not None:
        meta_bits.append(f"STALE ({age:.1f}s)" if stale else f"Age: {age:.1f}s")
    else:
        meta_bits.append("STALE (no frame)")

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


def _compact_sample(
    snap: dict[str, Any],
    *,
    utc_ts: str,
    elapsed_s: float,
    phase: str,
    stale_after_s: float,
    neighbor_changes: list[dict[str, Any]],
) -> dict[str, Any]:
    stale, age = is_snapshot_stale(snap, stale_after_s)
    return {
        "utc": utc_ts,
        "elapsed_s": round(elapsed_s, 3),
        "phase": phase,
        "telemetry_age_s": round(age, 3) if age is not None else None,
        "stale": stale,
        "total_power_w": snap["total_power_w"],
        "neighbor_changes": neighbor_changes,
        "ports": {
            p: {
                "state": snap["ports"][p]["state"],
                "enabled": snap["ports"][p]["enabled"],
                "voltage_v": snap["ports"][p]["voltage_v"],
                "current_a": snap["ports"][p]["current_a"],
                "power_w": snap["ports"][p]["power_w"],
            }
            for p in ALL_PORTS
        },
    }


def _render_watch_tick(
    snap: dict[str, Any],
    args: argparse.Namespace,
    elapsed: float,
    stale_after_s: float,
) -> None:
    utc_ts = utc_now_iso()
    stale, age = is_snapshot_stale(snap, stale_after_s)
    if args.jsonl:
        out = dict(snap)
        out["observed_utc"] = utc_ts
        out["elapsed_s"] = round(elapsed, 3)
        out["stale"] = stale
        print(json.dumps(out), flush=True)
        return
    if args.plain:
        age_tag = f" [STALE {age:.1f}s]" if (stale and age is not None) else (
            " [STALE]" if stale else f" (age={age:.1f}s)"
        )
        parts = " | ".join(
            f"{p}:{snap['ports'][p]['state'][:3]} {snap['ports'][p]['voltage_v']:5.2f}V/{snap['ports'][p]['power_w']:5.2f}W"
            for p in ALL_PORTS
        )
        print(f"{utc_ts} [+{elapsed:6.1f}s] {parts} | Tot={snap['total_power_w']:5.2f}W{age_tag}", flush=True)
        return
    if sys.stdout.isatty():
        sys.stdout.write("\033[2J\033[H")
    print(
        format_snapshot_table(
            snap,
            title=f"A2345 Live Telemetry (+{elapsed:.0f}s) — Ctrl+C to exit",
            stale_after_s=stale_after_s,
        ),
        flush=True,
    )


# ---------------------------------------------------------------------------
# Daemon HTTP / SSE client path
# ---------------------------------------------------------------------------
async def run_via_daemon(args: argparse.Namespace, token: str) -> int:
    sess, base = _daemon_session(args.daemon, args.unix_socket)
    headers = _auth_headers(token)
    pfx = _unit_prefix(args.unit)
    stale_after = float(getattr(args, "stale_after", DEFAULT_STALE_AFTER_S))

    async def req(method: str, path: str, body: dict[str, Any] | None = None, timeout: float = 30.0) -> dict[str, Any]:
        payload = body if body is not None else ({} if method.upper() in ("POST", "PATCH", "PUT") else None)
        async with sess.request(
            method,
            f"{base}{path}",
            json=payload,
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
            stale, _ = is_snapshot_stale(snap, stale_after)
            snap["ble"]["stale"] = stale
            if args.json:
                print(json.dumps(snap, indent=2), flush=True)
            else:
                print(format_snapshot_table(snap, stale_after_s=stale_after), flush=True)
            return 0

        if args.command == "events":
            data = await req("GET", f"{pfx}/events?limit={args.limit}")
            for ev in data.get("events", []):
                print(
                    f"{ev.get('utc', '')}  {ev.get('kind', ''):<20}  [{ev.get('source', '')}] {ev.get('message', '')}",
                    flush=True,
                )
            return 0

        if args.command == "label":
            new_label = "" if args.clear else (args.name or "")
            snap = await req("PATCH", f"{pfx}/ports/{args.port}", {"label": new_label, "source": "cli"})
            print(format_snapshot_table(snap, title=f"Updated label on {args.port.upper()}", stale_after_s=stale_after), flush=True)
            return 0

        if args.command == "protect":
            prot = args.state.lower() in ("on", "1", "true", "lock")
            snap = await req("PATCH", f"{pfx}/ports/{args.port}", {"protected": prot, "source": "cli"})
            print(format_snapshot_table(snap, title=f"Protection {'LOCKED' if prot else 'UNLOCKED'} on {args.port}", stale_after_s=stale_after), flush=True)
            return 0

        if args.command == "timer":
            snap = await req(
                "POST",
                f"{pfx}/ports/{args.port}/timer",
                {"seconds": args.seconds, "force": args.force, "source": "cli"},
            )
            print(format_snapshot_table(snap, title=f"Timer set on {args.port} -> {args.seconds}s", stale_after_s=stale_after), flush=True)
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
            print(format_snapshot_table(snap, title=f"After {args.port} -> {'ON' if on else 'OFF'}", stale_after_s=stale_after), flush=True)
            return 0

        if args.command == "cycle":
            off_secs = args.seconds if args.seconds is not None else args.off_seconds
            utc_start = utc_now_iso()
            before = await req("GET", f"{pfx}/status")
            # Determine matched switch channel and target port set
            matched_port = next(
                (
                    k for k, v in before["ports"].items()
                    if k.lower() == args.port.lower() or v["label"].lower() == args.port.lower()
                ),
                args.port.upper().replace("/", ""),
            )
            channel = PORT_TO_SWITCH_CHANNEL.get(matched_port, matched_port)
            target_ports = target_ports_for_channel(channel)
            before_states = {p: before["ports"][p]["state"] for p in ALL_PORTS}
            before_enabled = {p: before["ports"][p].get("enabled") for p in ALL_PORTS}

            if not args.json:
                print(format_snapshot_table(before, title="Before Cycle", stale_after_s=stale_after), flush=True)

            await req(
                "POST",
                f"{pfx}/ports/{args.port}/cycle",
                {"off_seconds": off_secs, "force": args.force, "wait": False, "source": "cli"},
            )
            if args.no_wait:
                if args.json:
                    print(json.dumps({"utc_start": utc_start, "port": channel, "off_seconds": off_secs, "started": True}, indent=2), flush=True)
                else:
                    print(f"\n{utc_now_iso()} [a2345] Cycle started on {channel} (OFF {off_secs:.1f}s); returning (--no-wait).", flush=True)
                return 0

            # Note: daemon itself owns the crash-safe ON restore timer even if this client is killed
            total_wait = off_secs + args.settle
            t0 = time.monotonic()
            samples: list[dict[str, Any]] = []
            all_neighbor_changes: list[dict[str, Any]] = []
            if not args.json:
                print(
                    f"\n{utc_now_iso()} [a2345] Cycling {channel} OFF for {off_secs:.1f}s (settle {args.settle:.1f}s)...",
                    flush=True,
                )

            cancel_ev = asyncio.Event()
            received_sig: list[int] = []
            loop = asyncio.get_running_loop()

            def _on_sig(signum: int) -> None:
                received_sig.append(signum)
                cancel_ev.set()

            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    loop.add_signal_handler(sig, _on_sig, int(sig))
                except NotImplementedError:
                    pass

            after = before
            while not cancel_ev.is_set():
                try:
                    await asyncio.wait_for(cancel_ev.wait(), timeout=1.0)
                except asyncio.TimeoutError:
                    pass
                if cancel_ev.is_set():
                    break
                dt = time.monotonic() - t0
                utc_ts = utc_now_iso()
                snap = await req("GET", f"{pfx}/status")
                phase = "OFF" if dt < off_secs else "ON"
                nc = detect_neighbor_changes(
                    before_states,
                    snap,
                    target_ports,
                    phase=phase,
                    utc_ts=utc_ts,
                    before_enabled=before_enabled,
                )
                all_neighbor_changes.extend(nc)
                samples.append(_compact_sample(snap, utc_ts=utc_ts, elapsed_s=dt, phase=phase, stale_after_s=stale_after, neighbor_changes=nc))
                if not args.json:
                    print(
                        format_cycle_tick_line(
                            snap,
                            utc_ts=utc_ts,
                            elapsed_s=dt,
                            phase=phase,
                            stale_after_s=stale_after,
                            tick_neighbor_changes=nc,
                        ),
                        flush=True,
                    )
                after = snap
                if dt >= total_wait:
                    break

            if received_sig:
                sig_num = received_sig[-1]
                print(
                    f"\n{utc_now_iso()} [a2345] Client received signal {sig_num}; exiting wait loop "
                    f"(a2345d still owns crash-safe ON restore for {channel}).",
                    file=sys.stderr,
                    flush=True,
                )
                return 128 + sig_num

            errors = (
                []
                if args.no_verify
                else verify_cycle_outcome(
                    after,
                    target_ports,
                    all_neighbor_changes,
                    stale_after_s=stale_after,
                    allow_idle=args.allow_idle,
                )
            )
            verified = len(errors) == 0

            if args.json:
                crit_changes = [c for c in all_neighbor_changes if c.get("severity", "critical") == "critical"]
                note_changes = [c for c in all_neighbor_changes if c.get("severity") == "note"]
                report = {
                    "utc_start": utc_start,
                    "utc_end": utc_now_iso(),
                    "port": channel,
                    "off_seconds": off_secs,
                    "settle_seconds": args.settle,
                    "restored_on": True,
                    "aborted": False,
                    "verified": verified,
                    "errors": errors,
                    "neighbor_changes": crit_changes,
                    "neighbor_notes": note_changes,
                    "before": before,
                    "samples": samples,
                    "after": after,
                }
                print(json.dumps(report, indent=2), flush=True)
            else:
                print("\n" + format_snapshot_table(after, title="After Cycle ON", stale_after_s=stale_after), flush=True)
                if errors:
                    for err in errors:
                        print(f"[a2345] VERIFY FAILED: {err}", file=sys.stderr, flush=True)

            return 0 if verified else 1

        if args.command in ("watch", "telemetry"):
            log_path = Path(args.log) if args.log else None
            t_start = time.monotonic()
            last_draw = 0.0
            url = f"{base}{pfx}/stream"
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
                        if last_draw > 0 and (now - last_draw) < args.interval:
                            continue
                        last_draw = now
                        msg = json.loads(line[5:].strip())
                        snap = msg["data"]
                        _append_log(log_path, snap)
                        _render_watch_tick(snap, args, now - t_start, stale_after)
                        if args.duration > 0 and (now - t_start) >= args.duration:
                            break
            return 0

    return 0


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


async def _connect_direct(
    mac: str,
    token: str,
    *,
    scan_timeout: float,
    telemetry_wait: float,
    adapter: str | None,
    quiet: bool = False,
) -> tuple[A2345Charger, int | None, str]:
    if not quiet:
        print(f"{utc_now_iso()} [a2345] Direct BLE scanning for {mac}...", file=sys.stderr, flush=True)
    hit = await _discover_direct(mac, timeout=scan_timeout, adapter=adapter)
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
            f"{utc_now_iso()} [a2345] PAIRING CONFIRMATION REQUIRED: "
            "Press the physical dial on the A2345 to approve this client!",
            file=sys.stderr,
            flush=True,
        )

    charger.add_callback(on_update)
    charger.add_pairing_callback(on_pairing)

    ok = await charger.connect(max_attempts=3)
    if not ok:
        await charger.disconnect()
        raise RuntimeError(f"BLE connection/negotiation failed (pairing_required={charger.pairing_required}).")

    if charger.telemetry_frames == 0:
        try:
            await asyncio.wait_for(ready_ev.wait(), timeout=telemetry_wait)
        except asyncio.TimeoutError:
            pass
    return charger, adv.rssi, ble_name


def _build_direct_snapshot(
    charger: A2345Charger,
    rssi: int | None,
    ble_name: str,
    state_store: RuntimeStateStore,
    unit_id: str = "default",
    *,
    stale_after_s: float = DEFAULT_STALE_AFTER_S,
) -> dict[str, Any]:
    age = (
        max(0.0, time.monotonic() - charger.last_telemetry_mono)
        if charger.last_telemetry_mono > 0
        else None
    )
    stale = age is None or age > stale_after_s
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
        "available": charger.has_telemetry and not stale,
        "total_power_w": charger.total_power_w,
        "max_power_w": 250.0,
        "ble": {
            "connected": charger.connected,
            "negotiated": charger.negotiated,
            "has_telemetry": charger.has_telemetry,
            "rssi": rssi,
            "stale": stale,
            "telemetry_age_s": round(age, 3) if age is not None else None,
            "telemetry_frames": charger.telemetry_frames,
            "config_frames": charger.config_frames,
            "last_telemetry_utc": charger.last_telemetry_utc,
        },
        "device": {
            "brightness_pct": cfg.brightness_pct,
            "charging_mode": cfg.charging_mode,
            "charging_mode_id": cfg.charging_mode_id,
            "custom_caps_w": cfg.custom_caps_w,
            "sw_version_hex": cfg.sw_version_hex,
        },
        "ports": ports_out,
        "timestamp_utc": utc_now_iso(),
    }


async def _restore_port_on_with_retry(
    charger: A2345Charger,
    channel: str,
    *,
    mac: str,
    token: str,
    scan_timeout: float,
    telemetry_wait: float,
    adapter: str | None,
) -> tuple[A2345Charger, bool]:
    """Ensure channel is turned back ON, reconnecting over BLE if the link dropped."""
    # Attempt 0: existing BLE connection
    try:
        if charger.connected:
            await charger.set_port(channel, True)
            try:
                await charger.request_config()
            except Exception:  # noqa: BLE001
                pass
            return charger, True
    except Exception as exc:  # noqa: BLE001
        print(
            f"{utc_now_iso()} [a2345] WARN: Direct ON failed on existing BLE link ({exc}); reconnecting...",
            file=sys.stderr,
            flush=True,
        )

    # Fallback: reconnect up to 3 times to restore power
    for attempt in range(1, 4):
        try:
            await charger.disconnect()
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(1.5 * attempt)
        try:
            print(
                f"{utc_now_iso()} [a2345] Reconnect attempt {attempt}/3 to restore {channel} ON...",
                file=sys.stderr,
                flush=True,
            )
            charger, _, _ = await _connect_direct(
                mac,
                token,
                scan_timeout=scan_timeout,
                telemetry_wait=telemetry_wait,
                adapter=adapter,
                quiet=True,
            )
            await charger.set_port(channel, True)
            try:
                await charger.request_config()
            except Exception:  # noqa: BLE001
                pass
            return charger, True
        except Exception as exc:  # noqa: BLE001
            print(
                f"{utc_now_iso()} [a2345] Reconnect restore attempt {attempt}/3 failed: {exc}",
                file=sys.stderr,
                flush=True,
            )
    return charger, False


async def run_direct_ble(args: argparse.Namespace) -> int:
    state_store = RuntimeStateStore(DEFAULT_STATE_PATH)
    unit_id = args.unit or "default"
    stale_after = float(getattr(args, "stale_after", DEFAULT_STALE_AFTER_S))

    # Local metadata commands don't require BLE
    if args.command == "label":
        port = state_store.resolve_port_or_label(unit_id, args.port, for_switching=False)
        new_label = "" if args.clear else (args.name or "")
        meta = state_store.update_port_meta(unit_id, port, label=new_label)
        print(f"[a2345] {port} label -> {meta.label!r} (saved to {state_store.path})", flush=True)
        return 0
    if args.command == "protect":
        port = state_store.resolve_port_or_label(unit_id, args.port, for_switching=False)
        prot = args.state.lower() in ("on", "1", "true", "lock")
        meta = state_store.update_port_meta(unit_id, port, protected=prot)
        print(f"[a2345] {port} protected -> {meta.protected} (saved to {state_store.path})", flush=True)
        return 0
    if args.command == "events":
        print("[a2345] Event log requires a2345d daemon to be running.", file=sys.stderr, flush=True)
        return 1

    mac = args.mac or load_default_mac()
    if not mac:
        raise RuntimeError(f"No MAC address given and {DEFAULT_MAC_PATH} not found. Pass --mac XX:XX:XX:XX:XX:XX.")

    token = load_or_create_token(Path(args.token_file))
    quiet = bool(getattr(args, "json", False) or getattr(args, "jsonl", False))
    charger, rssi, ble_name = await _connect_direct(
        mac,
        token,
        scan_timeout=args.scan_timeout,
        telemetry_wait=args.telemetry_wait,
        adapter=args.adapter,
        quiet=quiet,
    )

    try:
        if args.command == "status":
            snap = _build_direct_snapshot(charger, rssi, ble_name, state_store, unit_id, stale_after_s=stale_after)
            if args.json:
                print(json.dumps(snap, indent=2), flush=True)
            else:
                print(format_snapshot_table(snap, stale_after_s=stale_after), flush=True)
            return 0

        if args.command in ("watch", "telemetry"):
            log_path = Path(args.log) if args.log else None
            t0 = time.monotonic()
            stop_ev = asyncio.Event()
            loop = asyncio.get_running_loop()
            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    loop.add_signal_handler(sig, stop_ev.set)
                except NotImplementedError:
                    pass
            while not stop_ev.is_set():
                snap = _build_direct_snapshot(charger, rssi, ble_name, state_store, unit_id, stale_after_s=stale_after)
                _append_log(log_path, snap)
                elapsed = time.monotonic() - t0
                _render_watch_tick(snap, args, elapsed, stale_after)
                if args.duration > 0 and elapsed >= args.duration:
                    break
                try:
                    await asyncio.wait_for(stop_ev.wait(), timeout=args.interval)
                except asyncio.TimeoutError:
                    pass
            return 0

        channel = state_store.resolve_port_or_label(unit_id, args.port, for_switching=True)
        meta = state_store.get_port_meta(unit_id, channel)

        if args.command == "timer":
            if args.seconds > 0 and meta.protected and not args.force:
                raise RuntimeError(f"Port {channel} is protected. Pass --force to override.")
            await charger.set_timer(channel, args.seconds)
            await asyncio.sleep(0.5)
            await charger.request_config()
            await asyncio.sleep(0.5)
            print(
                format_snapshot_table(
                    _build_direct_snapshot(charger, rssi, ble_name, state_store, unit_id, stale_after_s=stale_after),
                    stale_after_s=stale_after,
                ),
                flush=True,
            )
            return 0

        if args.command in ("on", "off", "set"):
            on = True if args.command == "on" else (False if args.command == "off" else args.state.lower() in ("on", "1", "true"))
            if not on and meta.protected and not args.force:
                raise RuntimeError(f"Port {channel} is protected. Pass --force or run `./a2345 protect {channel} off`.")
            print(
                format_snapshot_table(
                    _build_direct_snapshot(charger, rssi, ble_name, state_store, unit_id, stale_after_s=stale_after),
                    title="Before",
                    stale_after_s=stale_after,
                ),
                flush=True,
            )
            await charger.set_port(channel, on)
            await asyncio.sleep(0.2)
            await charger.request_config()
            await asyncio.sleep(args.settle)
            print(
                "\n"
                + format_snapshot_table(
                    _build_direct_snapshot(charger, rssi, ble_name, state_store, unit_id, stale_after_s=stale_after),
                    title=f"After {channel} -> {'ON' if on else 'OFF'}",
                    stale_after_s=stale_after,
                ),
                flush=True,
            )
            return 0

        if args.command == "cycle":
            if meta.protected and not args.force:
                raise RuntimeError(f"Port {channel} is protected. Pass --force or run `./a2345 protect {channel} off`.")
            off_secs = args.seconds if args.seconds is not None else args.off_seconds
            target_ports = target_ports_for_channel(channel)
            utc_start = utc_now_iso()
            before = _build_direct_snapshot(charger, rssi, ble_name, state_store, unit_id, stale_after_s=stale_after)
            before_states = {p: before["ports"][p]["state"] for p in ALL_PORTS}
            before_enabled = {p: before["ports"][p].get("enabled") for p in ALL_PORTS}
            samples: list[dict[str, Any]] = []
            all_neighbor_changes: list[dict[str, Any]] = []

            if not args.json:
                print(format_snapshot_table(before, title="Before Cycle", stale_after_s=stale_after), flush=True)

            # Intercept SIGINT / SIGTERM so the OFF window always executes finally -> restore ON
            cancel_ev = asyncio.Event()
            received_sig: list[int] = []
            loop = asyncio.get_running_loop()

            def _on_sig(signum: int) -> None:
                received_sig.append(signum)
                cancel_ev.set()

            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    loop.add_signal_handler(sig, _on_sig, int(sig))
                except NotImplementedError:
                    pass

            turned_off = False
            restored_on = False
            t0 = time.monotonic()

            try:
                if not args.json:
                    print(
                        f"\n{utc_now_iso()} [a2345] Turning {channel} OFF for {off_secs:.1f}s (settle {args.settle:.1f}s)...",
                        flush=True,
                    )
                # Mark turned_off BEFORE awaiting BLE write so even a mid-write timeout triggers finally -> ON
                turned_off = True
                await charger.set_port(channel, False)
                try:
                    await charger.request_config()
                except Exception:  # noqa: BLE001
                    pass

                end_off = time.monotonic() + off_secs
                while time.monotonic() < end_off and not cancel_ev.is_set():
                    step = min(1.0, max(0.0, end_off - time.monotonic()))
                    try:
                        await asyncio.wait_for(cancel_ev.wait(), timeout=step)
                    except asyncio.TimeoutError:
                        pass
                    dt = time.monotonic() - t0
                    utc_ts = utc_now_iso()
                    snap = _build_direct_snapshot(charger, rssi, ble_name, state_store, unit_id, stale_after_s=stale_after)
                    nc = detect_neighbor_changes(
                        before_states,
                        snap,
                        target_ports,
                        phase="OFF",
                        utc_ts=utc_ts,
                        before_enabled=before_enabled,
                    )
                    all_neighbor_changes.extend(nc)
                    samples.append(_compact_sample(snap, utc_ts=utc_ts, elapsed_s=dt, phase="OFF", stale_after_s=stale_after, neighbor_changes=nc))
                    if not args.json:
                        print(
                            format_cycle_tick_line(
                                snap,
                                utc_ts=utc_ts,
                                elapsed_s=dt,
                                phase="OFF",
                                stale_after_s=stale_after,
                                tick_neighbor_changes=nc,
                            ),
                            flush=True,
                        )
            finally:
                if turned_off and not restored_on:
                    if received_sig:
                        print(
                            f"\n{utc_now_iso()} [a2345] Signal {received_sig[-1]} received during OFF window; "
                            f"restoring {channel} ON before exiting...",
                            file=sys.stderr,
                            flush=True,
                        )
                    elif not args.json:
                        print(f"\n{utc_now_iso()} [a2345] Turning {channel} ON...", flush=True)
                    charger, restored_on = await _restore_port_on_with_retry(
                        charger,
                        channel,
                        mac=mac,
                        token=token,
                        scan_timeout=args.scan_timeout,
                        telemetry_wait=args.telemetry_wait,
                        adapter=args.adapter,
                    )
                    if not restored_on:
                        print(
                            f"{utc_now_iso()} [a2345] CRITICAL: Failed to restore {channel} ON after 3 reconnect attempts!",
                            file=sys.stderr,
                            flush=True,
                        )

            # If interrupted by signal, exit immediately now that ON has been attempted
            if received_sig:
                sig_num = received_sig[-1]
                after = _build_direct_snapshot(charger, rssi, ble_name, state_store, unit_id, stale_after_s=stale_after)
                if args.json:
                    print(
                        json.dumps(
                            {
                                "utc_start": utc_start,
                                "utc_end": utc_now_iso(),
                                "port": channel,
                                "off_seconds": off_secs,
                                "settle_seconds": args.settle,
                                "aborted": True,
                                "signal": sig_num,
                                "restored_on": restored_on,
                                "verified": False,
                                "errors": [f"Aborted by signal {sig_num}; restored_on={restored_on}"],
                                "neighbor_changes": all_neighbor_changes,
                                "before": before,
                                "samples": samples,
                                "after": after,
                            },
                            indent=2,
                        ),
                        flush=True,
                    )
                return 128 + sig_num

            # Wait settle window and sample ON recovery at 1 Hz
            end_on = time.monotonic() + args.settle
            while time.monotonic() < end_on and not cancel_ev.is_set():
                step = min(1.0, max(0.0, end_on - time.monotonic()))
                try:
                    await asyncio.wait_for(cancel_ev.wait(), timeout=step)
                except asyncio.TimeoutError:
                    pass
                dt = time.monotonic() - t0
                utc_ts = utc_now_iso()
                snap = _build_direct_snapshot(charger, rssi, ble_name, state_store, unit_id, stale_after_s=stale_after)
                nc = detect_neighbor_changes(
                    before_states,
                    snap,
                    target_ports,
                    phase="ON",
                    utc_ts=utc_ts,
                    before_enabled=before_enabled,
                )
                all_neighbor_changes.extend(nc)
                samples.append(_compact_sample(snap, utc_ts=utc_ts, elapsed_s=dt, phase="ON", stale_after_s=stale_after, neighbor_changes=nc))
                if not args.json:
                    print(
                        format_cycle_tick_line(
                            snap,
                            utc_ts=utc_ts,
                            elapsed_s=dt,
                            phase="ON",
                            stale_after_s=stale_after,
                            tick_neighbor_changes=nc,
                        ),
                        flush=True,
                    )

            if received_sig:
                sig_num = received_sig[-1]
                after = _build_direct_snapshot(charger, rssi, ble_name, state_store, unit_id, stale_after_s=stale_after)
                if args.json:
                    print(
                        json.dumps(
                            {
                                "utc_start": utc_start,
                                "utc_end": utc_now_iso(),
                                "port": channel,
                                "off_seconds": off_secs,
                                "settle_seconds": args.settle,
                                "aborted": True,
                                "signal": sig_num,
                                "restored_on": restored_on,
                                "verified": False,
                                "errors": [f"Aborted during settle by signal {sig_num}; restored_on={restored_on}"],
                                "neighbor_changes": all_neighbor_changes,
                                "before": before,
                                "samples": samples,
                                "after": after,
                            },
                            indent=2,
                        ),
                        flush=True,
                    )
                return 128 + sig_num

            after = _build_direct_snapshot(charger, rssi, ble_name, state_store, unit_id, stale_after_s=stale_after)
            errors: list[str] = []
            if not restored_on:
                errors.append(f"Failed to restore {channel} ON")
            if not args.no_verify:
                errors.extend(
                    verify_cycle_outcome(
                        after,
                        target_ports,
                        all_neighbor_changes,
                        stale_after_s=stale_after,
                        allow_idle=args.allow_idle,
                    )
                )
            verified = len(errors) == 0

            if args.json:
                crit_changes = [c for c in all_neighbor_changes if c.get("severity", "critical") == "critical"]
                note_changes = [c for c in all_neighbor_changes if c.get("severity") == "note"]
                print(
                    json.dumps(
                        {
                            "utc_start": utc_start,
                            "utc_end": utc_now_iso(),
                            "port": channel,
                            "off_seconds": off_secs,
                            "settle_seconds": args.settle,
                            "aborted": False,
                            "restored_on": restored_on,
                            "verified": verified,
                            "errors": errors,
                            "neighbor_changes": crit_changes,
                            "neighbor_notes": note_changes,
                            "before": before,
                            "samples": samples,
                            "after": after,
                        },
                        indent=2,
                    ),
                    flush=True,
                )
            else:
                print("\n" + format_snapshot_table(after, title="After Cycle ON", stale_after_s=stale_after), flush=True)
                if errors:
                    for err in errors:
                        print(f"[a2345] VERIFY FAILED: {err}", file=sys.stderr, flush=True)

            return 0 if verified else 1
    finally:
        try:
            await charger.disconnect()
        except Exception:  # noqa: BLE001
            pass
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
    p.add_argument("--token-file", default=str(DEFAULT_TOKEN_PATH), help="Client auth token file (default: .client_token)")
    p.add_argument("--scan-timeout", type=float, default=10.0, help="BLE scan timeout in seconds (default: 10.0)")
    p.add_argument("--telemetry-wait", type=float, default=8.0, help="Seconds to wait for first 4303 telemetry (default: 8.0)")
    p.add_argument("--stale-after", type=float, default=DEFAULT_STALE_AFTER_S, help=f"Mark telemetry stale beyond N seconds (default: {DEFAULT_STALE_AFTER_S})")
    p.add_argument("--adapter", type=str, default=None, help="BlueZ HCI adapter, e.g. hci0")
    p.add_argument("--debug", action="store_true", help="Enable verbose SolixBLE debug logging")

    sub = p.add_subparsers(dest="command", required=True)

    s_st = sub.add_parser("status", help="Read live per-port status, switch state, and V/A/W telemetry")
    s_st.add_argument("--json", action="store_true", help="Output JSON snapshot")

    for name, desc in (
        ("telemetry", "Continuously stream live hub telemetry (alias of watch; Ctrl+C to stop)"),
        ("watch", "Continuously monitor live hub telemetry (Ctrl+C to stop)"),
    ):
        sw = sub.add_parser(name, help=desc)
        sw.add_argument("--interval", type=float, default=1.0, help="Refresh interval in seconds (default: 1.0)")
        sw.add_argument("--duration", type=float, default=0.0, help="Stop after N seconds (default: 0 = run until Ctrl+C)")
        sw.add_argument("--plain", action="store_true", help="Scrolling single-line UTC log instead of full-screen redraw")
        sw.add_argument("--jsonl", action="store_true", help="Emit one JSON snapshot per line")
        sw.add_argument("--log", type=str, default=None, help="Append every JSON snapshot to a file")

    s_on = sub.add_parser("on", help="Turn a port ON (by port ID c1..c4/a1a2 or device label)")
    s_on.add_argument("port")
    s_on.add_argument("--settle", type=float, default=1.5, help="Settle wait in seconds (default: 1.5)")
    s_on.add_argument("--force", action="store_true")

    s_off = sub.add_parser("off", help="Turn a port OFF (by port ID c1..c4/a1a2 or device label)")
    s_off.add_argument("port")
    s_off.add_argument("--settle", type=float, default=1.5, help="Settle wait in seconds (default: 1.5)")
    s_off.add_argument("--force", action="store_true", help="Override protected port lockout")

    s_set = sub.add_parser("set", help="Turn a port ON or OFF")
    s_set.add_argument("port")
    s_set.add_argument("state", choices=("on", "off", "1", "0"))
    s_set.add_argument("--settle", type=float, default=1.5, help="Settle wait in seconds (default: 1.5)")
    s_set.add_argument("--force", action="store_true")

    s_cyc = sub.add_parser(
        "cycle",
        help="Power-cycle a port (defaults: 3.0s off, 3.0s settle; verifies OUTPUT and unchanged neighbors)",
    )
    s_cyc.add_argument("port", help="Port ID (c1..c4, a1a2) or assigned device label")
    s_cyc.add_argument("seconds", nargs="?", type=float, default=None, help="Seconds to stay OFF (default: 3.0)")
    s_cyc.add_argument("--off-seconds", type=float, default=3.0, help="Seconds to stay OFF if positional omitted (default: 3.0)")
    s_cyc.add_argument("--settle", type=float, default=3.0, help="Seconds to wait after ON before verifying (default: 3.0)")
    s_cyc.add_argument("--force", action="store_true", help="Override protected port lockout")
    s_cyc.add_argument("--no-wait", action="store_true", help="Return immediately when using daemon")
    s_cyc.add_argument("--allow-idle", action="store_true", help="Accept IDLE after settle (for cycling unplugged ports)")
    s_cyc.add_argument("--no-verify", action="store_true", help="Skip post-settle OUTPUT and neighbor verification")
    s_cyc.add_argument("--json", action="store_true", help="Emit full JSON cycle record with per-second samples")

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
    s_ev.add_argument("--limit", type=int, default=30, help="Number of recent events (default: 30)")

    return p


async def _dispatch(args: argparse.Namespace) -> int:
    token = args.auth_token
    if not token:
        cfg = load_config()
        token = cfg.server.auth_token
    if not token:
        token = load_api_token_if_present(DEFAULT_API_TOKEN_PATH)
    if not args.direct and not args.mac:
        probe = await _probe_daemon(args.daemon, args.unix_socket, token)
        if probe == "ok":
            return await run_via_daemon(args, token)
        if probe == "unauthorized":
            target = args.unix_socket or args.daemon
            raise RuntimeError(
                f"Daemon at {target} rejected authentication (HTTP 401). "
                f"Check {DEFAULT_API_TOKEN_PATH}, config.toml server.auth_token, or --auth-token / A2345_AUTH_TOKEN "
                "(not falling back to direct BLE while a2345d holds the link)."
            )
    return await run_direct_ble(args)


def main() -> int:
    # Ensure piped stdout/stderr arrives line-by-line immediately in chronological order
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(line_buffering=True)
            except Exception:  # noqa: BLE001
                pass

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
        print(f"{utc_now_iso()} [a2345] ERROR: {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
