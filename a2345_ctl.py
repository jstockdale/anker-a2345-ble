#!/usr/bin/env python3
"""Offline local BLE controller for Anker Prime 250W (A2345) using SolixBLE.

Zero cloud, zero Wi-Fi, zero Anker account required.

Usage:
  ./a2345 status
  ./a2345 off c1
  ./a2345 on c1
  ./a2345 cycle c1 7
  ./a2345 --mac AA:BB:CC:DD:EE:FF status --json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import secrets
import sys
from pathlib import Path
from typing import Any

from bleak import BleakScanner
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData
from SolixBLE import PrimeCharger250w


class FixedPrimeCharger250w(PrimeCharger250w):
    """Ignore ca00 (0a00 config) in telemetry slot so it doesn't shift 4303 port tags by 2."""

    _TELEMETRY_COMMANDS = ("4303",)

DEFAULT_TOKEN_FILE = Path(__file__).resolve().parent / ".client_token"
DEFAULT_MAC_FILE = Path(__file__).resolve().parent / ".default_mac"
VALID_PORTS = ("C1", "C2", "C3", "C4", "A1A2")


def load_default_mac() -> str | None:
    if DEFAULT_MAC_FILE.exists():
        mac = DEFAULT_MAC_FILE.read_text(encoding="utf-8").strip()
        if mac:
            return mac
    return None


def parse_port(value: str) -> str:
    norm = value.strip().upper().replace("/", "")
    if norm not in VALID_PORTS:
        raise argparse.ArgumentTypeError(f"Invalid port {value!r}; choose from: c1, c2, c3, c4, a1a2")
    return norm


def load_or_create_token(path: Path) -> str:
    if path.exists():
        tok = path.read_text(encoding="utf-8").strip()
        if tok:
            return tok
    tok = secrets.token_hex(16)
    path.write_text(tok + "\n", encoding="utf-8")
    path.chmod(0o600)
    return tok


async def discover_target(
    mac: str,
    timeout: float,
    adapter: str | None,
) -> tuple[BLEDevice, AdvertisementData] | None:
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


def snapshot_ports(dev: PrimeCharger250w) -> dict[str, dict[str, Any]]:
    return {
        "C1": {
            "status": str(dev.usb_port_c1),
            "voltage_v": dev.usb_c1_voltage,
            "current_a": dev.usb_c1_current,
            "power_w": dev.usb_c1_power,
        },
        "C2": {
            "status": str(dev.usb_port_c2),
            "voltage_v": dev.usb_c2_voltage,
            "current_a": dev.usb_c2_current,
            "power_w": dev.usb_c2_power,
        },
        "C3": {
            "status": str(dev.usb_port_c3),
            "voltage_v": dev.usb_c3_voltage,
            "current_a": dev.usb_c3_current,
            "power_w": dev.usb_c3_power,
        },
        "C4": {
            "status": str(dev.usb_port_c4),
            "voltage_v": dev.usb_c4_voltage,
            "current_a": dev.usb_c4_current,
            "power_w": dev.usb_c4_power,
        },
        "A1": {
            "status": str(dev.usb_port_a1),
            "voltage_v": dev.usb_a1_voltage,
            "current_a": dev.usb_a1_current,
            "power_w": dev.usb_a1_power,
        },
        "A2": {
            "status": str(dev.usb_port_a2),
            "voltage_v": dev.usb_a2_voltage,
            "current_a": dev.usb_a2_current,
            "power_w": dev.usb_a2_power,
        },
    }


def print_snapshot(snap: dict[str, dict[str, Any]], title: str = "Ports") -> None:
    print(f"\n=== {title} ===")
    print(f"{'Port':<5} {'Status':<20} {'Voltage':>9} {'Current':>9} {'Power':>9}")
    print("-" * 58)
    for port, info in snap.items():
        print(
            f"{port:<5} {info['status']:<20} "
            f"{info['voltage_v']:>7.3f} V {info['current_a']:>7.3f} A {info['power_w']:>7.2f} W"
        )


async def connect_device(
    mac: str,
    token_file: Path,
    scan_timeout: float,
    telemetry_wait: float,
    adapter: str | None,
) -> PrimeCharger250w:
    token = load_or_create_token(token_file)
    print(f"[a2345] Scanning for {mac} (timeout={scan_timeout:.1f}s)...")
    hit = await discover_target(mac, timeout=scan_timeout, adapter=adapter)
    if hit is None:
        raise RuntimeError(f"Device {mac} not found during BLE scan.")

    ble_dev, adv = hit
    print(f"[a2345] Found {ble_dev.address} ({adv.local_name or ble_dev.name!r}, RSSI={adv.rssi})")

    charger = FixedPrimeCharger250w(ble_dev, advertisement=adv, client_token=token)
    telemetry_ready = asyncio.Event()

    def on_update() -> None:
        if charger.available:
            telemetry_ready.set()

    def on_pairing() -> None:
        print(
            "[a2345] PAIRING CONFIRMATION REQUIRED: Press the physical dial/button on the A2345 to approve this client!",
            flush=True,
        )

    charger.add_callback(on_update)
    charger.add_pairing_callback(on_pairing)

    print("[a2345] Connecting & running ECDH/AES handshake...")
    ok = await charger.connect(max_attempts=3)
    print(
        f"[a2345] connect() -> {ok} | connected={charger.connected} "
        f"| negotiated={charger.negotiated} | pairing_required={charger.pairing_required}"
    )
    if not ok:
        raise RuntimeError(
            f"Connection/negotiation did not complete (pairing_required={charger.pairing_required})."
        )

    if not charger.available:
        print(f"[a2345] Waiting up to {telemetry_wait:.1f}s for live telemetry...")
        try:
            await asyncio.wait_for(telemetry_ready.wait(), timeout=telemetry_wait)
        except asyncio.TimeoutError:
            print("[a2345] Warning: timed out waiting for first telemetry frame.")

    return charger


async def toggle_port(charger: PrimeCharger250w, port: str, on: bool) -> None:
    p = port.upper()
    dispatch = {
        ("C1", True): charger.turn_usb_c1_on,
        ("C1", False): charger.turn_usb_c1_off,
        ("C2", True): charger.turn_usb_c2_on,
        ("C2", False): charger.turn_usb_c2_off,
        ("C3", True): charger.turn_usb_c3_on,
        ("C3", False): charger.turn_usb_c3_off,
        ("C4", True): charger.turn_usb_c4_on,
        ("C4", False): charger.turn_usb_c4_off,
        ("A1A2", True): charger.turn_usb_a1_a2_on,
        ("A1A2", False): charger.turn_usb_a1_a2_off,
    }
    fn = dispatch[(p, on)]
    await fn()


async def run_cli(args: argparse.Namespace) -> int:
    mac = args.mac or load_default_mac()
    if not mac:
        raise RuntimeError(f"No MAC address given and {DEFAULT_MAC_FILE} not found. Pass --mac XX:XX:XX:XX:XX:XX.")
    charger = await connect_device(
        mac=mac,
        token_file=Path(args.token_file),
        scan_timeout=args.scan_timeout,
        telemetry_wait=args.telemetry_wait,
        adapter=args.adapter,
    )
    try:
        if args.command == "status":
            snap = snapshot_ports(charger)
            if args.json:
                print(json.dumps({"address": charger.address, "available": charger.available, "ports": snap}, indent=2))
            else:
                print_snapshot(snap, title=f"A2345 ({charger.address}) Live Telemetry")
        elif args.command in ("on", "off", "set"):
            on = True if args.command == "on" else (False if args.command == "off" else args.state.lower() in ("on", "1", "true"))
            print_snapshot(snapshot_ports(charger), title="Before")
            print(f"\n[a2345] Setting {args.port} -> {'ON' if on else 'OFF'}...")
            await toggle_port(charger, args.port, on)
            await asyncio.sleep(args.settle)
            print_snapshot(snapshot_ports(charger), title=f"After ({args.port}={'ON' if on else 'OFF'})")
        elif args.command == "cycle":
            off_secs = args.seconds if args.seconds is not None else args.off_seconds
            print_snapshot(snapshot_ports(charger), title="Before Cycle")
            t0 = asyncio.get_running_loop().time()

            def log_line(phase: str) -> None:
                dt = asyncio.get_running_loop().time() - t0
                s = snapshot_ports(charger)
                p = args.port
                others = " | ".join(
                    f"{k}: {s[k]['voltage_v']:5.2f}V {s[k]['power_w']:5.2f}W"
                    for k in ("C1", "C2", "C3", "C4")
                    if k != p and s[k]["power_w"] > 0
                )
                print(
                    f"[t+{dt:5.1f}s] {phase:<7} | "
                    f"{p}: {s[p]['voltage_v']:6.3f}V {s[p]['current_a']:5.3f}A {s[p]['power_w']:5.2f}W ({s[p]['status']})"
                    + (f" | {others}" if others else ""),
                    flush=True,
                )

            print(f"\n[a2345] Turning {args.port} OFF for {off_secs:.1f}s...", flush=True)
            await toggle_port(charger, args.port, False)
            log_line("OFF_CMD")
            off_end = asyncio.get_running_loop().time() + off_secs
            while asyncio.get_running_loop().time() < off_end:
                await asyncio.sleep(min(1.0, max(0.0, off_end - asyncio.get_running_loop().time())))
                log_line("OFF")
            print_snapshot(snapshot_ports(charger), title=f"End of OFF ({off_secs:.1f}s)")

            print(f"\n[a2345] Turning {args.port} ON...", flush=True)
            await toggle_port(charger, args.port, True)
            log_line("ON_CMD")
            on_end = asyncio.get_running_loop().time() + args.settle
            while asyncio.get_running_loop().time() < on_end:
                await asyncio.sleep(min(1.0, max(0.0, on_end - asyncio.get_running_loop().time())))
                log_line("ON")
            print_snapshot(snapshot_ports(charger), title="After Cycle ON")
    finally:
        await charger.disconnect()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="./a2345",
        description="Offline BLE controller for Anker Prime 250W (A2345)",
    )
    p.add_argument("--mac", default=None, help="Target BLE MAC (defaults to .default_mac)")
    p.add_argument("--token-file", default=str(DEFAULT_TOKEN_FILE))
    p.add_argument("--scan-timeout", type=float, default=10.0)
    p.add_argument("--telemetry-wait", type=float, default=8.0)
    p.add_argument("--adapter", type=str, default=None)
    p.add_argument("--debug", action="store_true")

    sub = p.add_subparsers(dest="command", required=True)

    s_st = sub.add_parser("status", help="Read live per-port status and V/A/W telemetry")
    s_st.add_argument("--json", action="store_true")

    s_on = sub.add_parser("on", help="Turn a port ON (c1..c4)")
    s_on.add_argument("port", type=parse_port)
    s_on.add_argument("--settle", type=float, default=2.0)

    s_off = sub.add_parser("off", help="Turn a port OFF (c1..c4)")
    s_off.add_argument("port", type=parse_port)
    s_off.add_argument("--settle", type=float, default=2.0)

    s_set = sub.add_parser("set", help="Turn a port ON or OFF")
    s_set.add_argument("port", type=parse_port)
    s_set.add_argument("state", choices=("on", "off", "1", "0"))
    s_set.add_argument("--settle", type=float, default=2.0)

    s_cyc = sub.add_parser("cycle", help="Power-cycle a port (OFF -> wait -> ON)")
    s_cyc.add_argument("port", type=parse_port)
    s_cyc.add_argument("seconds", nargs="?", type=float, default=None, help="Seconds to stay OFF (default 3)")
    s_cyc.add_argument("--off-seconds", type=float, default=3.0)
    s_cyc.add_argument("--settle", type=float, default=3.0)

    return p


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
        return asyncio.run(run_cli(args))
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001
        print(f"[a2345] ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
