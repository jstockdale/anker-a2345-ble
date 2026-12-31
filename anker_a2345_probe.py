#!/usr/bin/env python3
"""Anker Prime 250W (A2345) BLE discovery, GATT enumeration, and FF09 probe CLI.

Usage examples:
  # 1. Scan for nearby BLE devices (highlights Anker / A2345 / FF09 / 0xFFFF ads)
  ./.venv/bin/python anker_a2345_probe.py scan --timeout 10 --out captures/scan.json

  # 2. Full GATT service/characteristic/descriptor dump (reads all readable chars)
  ./.venv/bin/python anker_a2345_probe.py gatt AA:BB:CC:DD:EE:FF --out captures/gatt.json

  # 3. Passive notification sniffer on Anker notify characteristic
  ./.venv/bin/python anker_a2345_probe.py listen AA:BB:CC:DD:EE:FF --duration 20

  # 4. Non-destructive FF09 handshake / config probe
  ./.venv/bin/python anker_a2345_probe.py probe AA:BB:CC:DD:EE:FF --mode handshake

  # 5. Build / test 0x0207 port_toggle for C1..C4 (use --dry-run first)
  ./.venv/bin/python anker_a2345_probe.py toggle AA:BB:CC:DD:EE:FF C1 off --dry-run
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from bleak import BleakClient, BleakScanner
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData

from ff09_proto import (
    A2345_PORT_MAP,
    ANKER_8C85_NOTIFY_UUID,
    ANKER_8C85_SERVICE_UUID,
    ANKER_8C85_WRITE_UUID,
    ANKER_KNOWN_SERVICE_HINTS,
    EcdhP256Session,
    build_a2345_port_toggle,
    build_a2345_request_config,
    build_ff09_frame,
    format_frame_report,
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def ascii_preview(data: bytes) -> str:
    return "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in data)


def classify_anker_candidate(device: BLEDevice, adv: AdvertisementData) -> list[str]:
    reasons: list[str] = []
    name = (adv.local_name or device.name or "").lower()
    for kw in ("anker", "a2345", "prime", "solix"):
        if kw in name:
            reasons.append(f"name:{kw}")

    for uuid in adv.service_uuids or []:
        u_low = uuid.lower()
        for hint in ANKER_KNOWN_SERVICE_HINTS:
            if hint in u_low:
                reasons.append(f"svc_uuid:{hint}")

    for uuid in (adv.service_data or {}).keys():
        u_low = uuid.lower()
        for hint in ANKER_KNOWN_SERVICE_HINTS:
            if hint in u_low:
                reasons.append(f"svc_data:{hint}")

    for cid, payload in (adv.manufacturer_data or {}).items():
        if cid == 0xFFFF:
            reasons.append("mfg_id:0xffff")
        low_ascii = ascii_preview(payload).lower()
        for kw in ("anker", "a2345", "prime", "solix"):
            if kw in low_ascii:
                reasons.append(f"mfg_ascii:{kw}")

    return sorted(set(reasons))


def format_adv_record(device: BLEDevice, adv: AdvertisementData) -> dict[str, Any]:
    reasons = classify_anker_candidate(device, adv)
    return {
        "address": device.address,
        "name": adv.local_name or device.name or "",
        "rssi": adv.rssi,
        "anker_match": bool(reasons),
        "match_reasons": reasons,
        "service_uuids": list(adv.service_uuids or []),
        "service_data": {
            k: {"hex": v.hex(" "), "ascii": ascii_preview(v)}
            for k, v in (adv.service_data or {}).items()
        },
        "manufacturer_data": {
            f"0x{cid:04x}": {"hex": v.hex(" "), "ascii": ascii_preview(v)}
            for cid, v in (adv.manufacturer_data or {}).items()
        },
        "tx_power": adv.tx_power,
        "seen_utc": utc_now_iso(),
    }


async def cmd_scan(args: argparse.Namespace) -> int:
    seen: dict[str, dict[str, Any]] = {}

    def on_detect(device: BLEDevice, adv: AdvertisementData) -> None:
        rec = format_adv_record(device, adv)
        prev = seen.get(device.address)
        # Keep the richest advertisement info if multiple scan responses arrive
        if prev is not None:
            merged_uuids = sorted(set(prev["service_uuids"]) | set(rec["service_uuids"]))
            merged_sdata = {**prev["service_data"], **rec["service_data"]}
            merged_mdata = {**prev["manufacturer_data"], **rec["manufacturer_data"]}
            merged_reasons = sorted(set(prev["match_reasons"]) | set(rec["match_reasons"]))
            rec["service_uuids"] = merged_uuids
            rec["service_data"] = merged_sdata
            rec["manufacturer_data"] = merged_mdata
            rec["match_reasons"] = merged_reasons
            rec["anker_match"] = bool(merged_reasons)
            if not rec["name"] and prev["name"]:
                rec["name"] = prev["name"]
        seen[device.address] = rec

    scanner_kwargs: dict[str, Any] = {"detection_callback": on_detect}
    if args.adapter:
        scanner_kwargs["adapter"] = args.adapter

    print(f"[scan] Scanning BLE for {args.timeout:.1f}s (adapter={args.adapter or 'default'})...")
    async with BleakScanner(**scanner_kwargs):
        await asyncio.sleep(args.timeout)

    records = sorted(
        seen.values(),
        key=lambda r: (not r["anker_match"], -(r["rssi"] if r["rssi"] is not None else -999)),
    )

    if args.diff:
        baseline_addrs = {
            item["address"].upper()
            for item in json.loads(Path(args.diff).read_text(encoding="utf-8"))
        }
        new_records = [r for r in records if r["address"].upper() not in baseline_addrs]
        print(
            f"[scan] Found {len(records)} BLE devices total; "
            f"{len(new_records)} NEW compared to {args.diff}.\n"
        )
        records_to_consider = new_records
    else:
        records_to_consider = records

    anker_hits = [r for r in records_to_consider if r["anker_match"]]
    if not args.diff:
        print(f"[scan] Found {len(records)} BLE devices total ({len(anker_hits)} likely Anker candidate(s)).\n")

    if args.diff:
        to_print = records_to_consider
    else:
        to_print = records_to_consider if args.all else (anker_hits if anker_hits else records_to_consider)
        if not args.all and not anker_hits:
            print("[scan] No explicit Anker signature matched; showing all nearby devices:\n")

    for rec in to_print:
        tag = "[ANKER MATCH]" if rec["anker_match"] else "[device]     "
        print(
            f"{tag} {rec['address']}  RSSI={rec['rssi']}  Name={rec['name']!r}"
            + (f"  Reasons={rec['match_reasons']}" if rec["match_reasons"] else "")
        )
        if rec["service_uuids"]:
            print(f"              Service UUIDs: {', '.join(rec['service_uuids'])}")
        for u, info in rec["service_data"].items():
            print(f"              Service Data [{u}]: {info['hex']}  |{info['ascii']}|")
        for cid, info in rec["manufacturer_data"].items():
            print(f"              Mfg Data [{cid}]: {info['hex']}  |{info['ascii']}|")

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(records, indent=2) + "\n", encoding="utf-8")
        print(f"\n[scan] Saved full scan snapshot to {out_path}")

    return 0


def _resolve_rw_uuids(
    client: BleakClient,
    write_uuid: str | None,
    notify_uuid: str | None,
) -> tuple[str | None, str | None]:
    all_chars = [c for s in client.services for c in s.characteristics]
    by_uuid = {c.uuid.lower(): c for c in all_chars}

    resolved_write = write_uuid
    resolved_notify = notify_uuid

    if not resolved_write and ANKER_8C85_WRITE_UUID in by_uuid:
        resolved_write = ANKER_8C85_WRITE_UUID
    if not resolved_notify and ANKER_8C85_NOTIFY_UUID in by_uuid:
        resolved_notify = ANKER_8C85_NOTIFY_UUID

    # Fallback: pick first vendor (non-0000xxxx-0000-1000-8000-00805f9b34fb) write/notify pair
    def is_standard_bt(uuid: str) -> bool:
        return uuid.lower().endswith("-0000-1000-8000-00805f9b34fb")

    if not resolved_write:
        for c in all_chars:
            if not is_standard_bt(c.uuid) and (
                "write" in c.properties or "write-without-response" in c.properties
            ):
                resolved_write = c.uuid
                break
    if not resolved_notify:
        for c in all_chars:
            if not is_standard_bt(c.uuid) and (
                "notify" in c.properties or "indicate" in c.properties
            ):
                resolved_notify = c.uuid
                break

    return resolved_write, resolved_notify


async def cmd_gatt(args: argparse.Namespace) -> int:
    client_kwargs: dict[str, Any] = {"timeout": args.timeout}
    if args.adapter:
        client_kwargs["adapter"] = args.adapter

    print(f"[gatt] Connecting to {args.mac} (timeout={args.timeout:.1f}s)...")
    async with BleakClient(args.mac, **client_kwargs) as client:
        mtu = getattr(client, "mtu_size", None)
        print(f"[gatt] Connected={client.is_connected}  MTU={mtu}\n")

        dump: dict[str, Any] = {
            "address": args.mac,
            "captured_utc": utc_now_iso(),
            "mtu": mtu,
            "services": [],
        }

        has_8c85 = False
        for svc in client.services:
            if svc.uuid.lower() == ANKER_8C85_SERVICE_UUID:
                has_8c85 = True
            print(f"Service [handle=0x{svc.handle:04x}] {svc.uuid} ({svc.description})")
            svc_rec: dict[str, Any] = {
                "handle": svc.handle,
                "uuid": svc.uuid,
                "description": svc.description,
                "characteristics": [],
            }
            for char in svc.characteristics:
                props = list(char.properties)
                print(f"  Char  [handle=0x{char.handle:04x}] {char.uuid}  props={props} ({char.description})")
                char_rec: dict[str, Any] = {
                    "handle": char.handle,
                    "uuid": char.uuid,
                    "description": char.description,
                    "properties": props,
                    "value_hex": None,
                    "value_ascii": None,
                    "read_error": None,
                    "descriptors": [],
                }
                if "read" in props and not args.no_read:
                    try:
                        val = bytes(await client.read_gatt_char(char))
                        char_rec["value_hex"] = val.hex(" ")
                        char_rec["value_ascii"] = ascii_preview(val)
                        print(f"        READ ({len(val)} B): {val.hex(' ')}  |{ascii_preview(val)}|")
                    except Exception as exc:  # noqa: BLE001
                        char_rec["read_error"] = str(exc)
                        print(f"        READ ERROR: {exc}")

                for desc in char.descriptors:
                    d_rec: dict[str, Any] = {
                        "handle": desc.handle,
                        "uuid": desc.uuid,
                        "description": desc.description,
                        "value_hex": None,
                    }
                    if not args.no_read:
                        try:
                            dval = bytes(await client.read_gatt_descriptor(desc.handle))
                            d_rec["value_hex"] = dval.hex(" ")
                            print(f"        Desc [handle=0x{desc.handle:04x}] {desc.uuid}: {dval.hex(' ')}")
                        except Exception as exc:  # noqa: BLE001
                            d_rec["read_error"] = str(exc)
                            print(f"        Desc [handle=0x{desc.handle:04x}] {desc.uuid}: READ ERROR ({exc})")
                    char_rec["descriptors"].append(d_rec)

                svc_rec["characteristics"].append(char_rec)
            dump["services"].append(svc_rec)
            print()

        w_uuid, n_uuid = _resolve_rw_uuids(client, None, None)
        print(f"[gatt] Summary: Anker 8C85 service present = {has_8c85}")
        print(f"[gatt] Auto-selected Write UUID  = {w_uuid}")
        print(f"[gatt] Auto-selected Notify UUID = {n_uuid}")

        if args.out:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(dump, indent=2) + "\n", encoding="utf-8")
            print(f"[gatt] Saved GATT dump to {out_path}")

    return 0


def _append_jsonl(path: Path | None, record: dict[str, Any]) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


async def cmd_listen(args: argparse.Namespace) -> int:
    log_path = Path(args.log) if args.log else None
    client_kwargs: dict[str, Any] = {"timeout": args.timeout}
    if args.adapter:
        client_kwargs["adapter"] = args.adapter

    rx_count = 0

    def on_notify(_sender: Any, data: bytearray) -> None:
        nonlocal rx_count
        rx_count += 1
        raw = bytes(data)
        ts = utc_now_iso()
        print(f"\n--- RX #{rx_count} @ {ts} ---")
        print(format_frame_report(raw))
        _append_jsonl(log_path, {"utc": ts, "dir": "rx", "hex": raw.hex(), "len": len(raw)})

    print(f"[listen] Connecting to {args.mac}...")
    async with BleakClient(args.mac, **client_kwargs) as client:
        _, n_uuid = _resolve_rw_uuids(client, None, args.notify_uuid)
        if not n_uuid:
            print("[listen] ERROR: Could not find a Notify characteristic. Pass --notify-uuid.", file=sys.stderr)
            return 2
        print(f"[listen] Subscribing to {n_uuid} for {args.duration:.1f}s...")
        await client.start_notify(n_uuid, on_notify)
        try:
            await asyncio.sleep(args.duration)
        finally:
            await client.stop_notify(n_uuid)

    print(f"\n[listen] Done. Received {rx_count} notification(s).")
    return 0


async def cmd_probe(args: argparse.Namespace) -> int:
    log_path = Path(args.log) if args.log else None
    client_kwargs: dict[str, Any] = {"timeout": args.timeout}
    if args.adapter:
        client_kwargs["adapter"] = args.adapter

    frames_to_send: list[tuple[str, bytes]] = []
    if args.raw_hex:
        frames_to_send.append(("raw", bytes.fromhex(args.raw_hex.replace(":", "").replace(" ", ""))))
    elif args.mode == "handshake":
        hdr = bytes.fromhex(args.header3.replace(":", ""))
        frames_to_send.extend([
            ("0x0001 startConnect", build_ff09_frame(0x0001, b"", header3=hdr)),
            ("0x0003 capabilitiesNegotiation", build_ff09_frame(0x0003, b"", header3=hdr)),
            ("0x0021 getPublicKey", build_ff09_frame(0x0021, b"", header3=hdr)),
        ])
    elif args.mode == "config":
        hdr = bytes.fromhex(args.header3.replace(":", ""))
        frames_to_send.append(("0x0200 request_config", build_a2345_request_config(header3=hdr)))
    elif args.mode == "opcode":
        if args.opcode is None:
            print("[probe] ERROR: --opcode required with --mode opcode", file=sys.stderr)
            return 2
        op = int(args.opcode, 16)
        hdr = bytes.fromhex(args.header3.replace(":", ""))
        pl = bytes.fromhex(args.payload_hex.replace(":", "").replace(" ", "")) if args.payload_hex else b""
        frames_to_send.append((f"0x{op:04x}", build_ff09_frame(op, pl, header3=hdr)))

    if args.dry_run:
        for label, frame in frames_to_send:
            print(f"\n=== DRY-RUN TX [{label}] ===")
            print(format_frame_report(frame))
        return 0

    rx_events: list[bytes] = []

    def on_notify(_sender: Any, data: bytearray) -> None:
        raw = bytes(data)
        rx_events.append(raw)
        ts = utc_now_iso()
        print(f"\n<<< RX #{len(rx_events)} @ {ts}")
        print(format_frame_report(raw))
        _append_jsonl(log_path, {"utc": ts, "dir": "rx", "hex": raw.hex(), "len": len(raw)})

    print(f"[probe] Connecting to {args.mac}...")
    async with BleakClient(args.mac, **client_kwargs) as client:
        w_uuid, n_uuid = _resolve_rw_uuids(client, args.write_uuid, args.notify_uuid)
        if not w_uuid or not n_uuid:
            print(
                f"[probe] ERROR: Missing characteristics (write={w_uuid}, notify={n_uuid}). "
                "Run `gatt` first and pass --write-uuid / --notify-uuid.",
                file=sys.stderr,
            )
            return 2

        print(f"[probe] Write={w_uuid}  Notify={n_uuid}  response={args.with_response}")
        await client.start_notify(n_uuid, on_notify)
        try:
            for label, frame in frames_to_send:
                ts = utc_now_iso()
                print(f"\n>>> TX [{label}] @ {ts}")
                print(format_frame_report(frame))
                _append_jsonl(log_path, {"utc": ts, "dir": "tx", "label": label, "hex": frame.hex(), "len": len(frame)})
                await client.write_gatt_char(w_uuid, frame, response=args.with_response)
                await asyncio.sleep(args.wait)
        finally:
            await client.stop_notify(n_uuid)

    print(f"\n[probe] Complete. Total RX notifications: {len(rx_events)}")
    return 0


async def cmd_toggle(args: argparse.Namespace) -> int:
    state = args.state.lower() in ("on", "1", "true")
    ts_val = args.timestamp if args.timestamp is not None else int(time.time())
    hdr = bytes.fromhex(args.header3.replace(":", ""))
    frame = build_a2345_port_toggle(port=args.port, state=state, timestamp=ts_val, header3=hdr)

    print(f"=== A2345 Port Toggle: {args.port.upper()} -> {'ON' if state else 'OFF'} ===")
    print(format_frame_report(frame))

    wire_payload = frame
    if args.key_hex or args.iv_hex:
        if not (args.key_hex and args.iv_hex):
            print("[toggle] ERROR: Both --key-hex and --iv-hex must be provided together.", file=sys.stderr)
            return 2
        key = bytes.fromhex(args.key_hex)
        iv = bytes.fromhex(args.iv_hex)
        wire_payload = EcdhP256Session.aes_cbc_encrypt(frame, key, iv)
        print(f"ENCRYPTED ({len(wire_payload)} B): {wire_payload.hex(' ')}")

    if args.dry_run:
        print("\n[toggle] --dry-run enabled; nothing transmitted.")
        return 0

    client_kwargs: dict[str, Any] = {"timeout": args.timeout}
    if args.adapter:
        client_kwargs["adapter"] = args.adapter

    rx_events: list[bytes] = []

    def on_notify(_sender: Any, data: bytearray) -> None:
        raw = bytes(data)
        rx_events.append(raw)
        print(f"\n<<< RX #{len(rx_events)} @ {utc_now_iso()}")
        print(format_frame_report(raw))

    print(f"\n[toggle] Connecting to {args.mac}...")
    async with BleakClient(args.mac, **client_kwargs) as client:
        w_uuid, n_uuid = _resolve_rw_uuids(client, args.write_uuid, args.notify_uuid)
        if not w_uuid or not n_uuid:
            print(f"[toggle] ERROR: Missing write/notify UUIDs (write={w_uuid}, notify={n_uuid}).", file=sys.stderr)
            return 2
        await client.start_notify(n_uuid, on_notify)
        try:
            await client.write_gatt_char(w_uuid, wire_payload, response=args.with_response)
            await asyncio.sleep(args.wait)
        finally:
            await client.stop_notify(n_uuid)

    print(f"\n[toggle] Done. Received {len(rx_events)} notification(s).")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Anker Prime 250W (A2345) BLE GATT & FF09 Probe")
    sub = p.add_subparsers(dest="command", required=True)

    s_scan = sub.add_parser("scan", help="Scan for nearby BLE devices and flag Anker candidates")
    s_scan.add_argument("--timeout", type=float, default=10.0, help="Scan duration in seconds")
    s_scan.add_argument("--all", action="store_true", help="Print all devices, not just Anker matches")
    s_scan.add_argument("--adapter", type=str, default=None, help="BlueZ adapter name, e.g. hci0")
    s_scan.add_argument("--diff", type=str, default=None, help="Only show devices not present in baseline JSON")
    s_scan.add_argument("--out", type=str, default=None, help="Save scan results as JSON")
    s_scan.set_defaults(func=cmd_scan)

    s_gatt = sub.add_parser("gatt", help="Connect and enumerate full GATT table + read readable chars")
    s_gatt.add_argument("mac", help="Target BLE MAC address")
    s_gatt.add_argument("--timeout", type=float, default=15.0)
    s_gatt.add_argument("--adapter", type=str, default=None)
    s_gatt.add_argument("--no-read", action="store_true", help="Skip reading readable characteristics")
    s_gatt.add_argument("--out", type=str, default=None, help="Save GATT dump as JSON")
    s_gatt.set_defaults(func=cmd_gatt)

    s_listen = sub.add_parser("listen", help="Passively subscribe to Notify characteristic and decode FF09")
    s_listen.add_argument("mac", help="Target BLE MAC address")
    s_listen.add_argument("--notify-uuid", type=str, default=None)
    s_listen.add_argument("--duration", type=float, default=20.0)
    s_listen.add_argument("--timeout", type=float, default=15.0)
    s_listen.add_argument("--adapter", type=str, default=None)
    s_listen.add_argument("--log", type=str, default=None, help="Append RX frames to JSONL log")
    s_listen.set_defaults(func=cmd_listen)

    s_probe = sub.add_parser("probe", help="Send non-destructive FF09 handshake/config/custom probes")
    s_probe.add_argument("mac", help="Target BLE MAC address")
    s_probe.add_argument("--mode", choices=("handshake", "config", "opcode"), default="handshake")
    s_probe.add_argument("--opcode", type=str, default=None, help="Hex opcode for --mode opcode, e.g. 0200")
    s_probe.add_argument("--payload-hex", type=str, default="", help="Hex payload bytes for --mode opcode")
    s_probe.add_argument("--header3", type=str, default="03000f", help="3-byte FF09 header (default 03000f)")
    s_probe.add_argument("--raw-hex", type=str, default=None, help="Send exact raw hex bytes instead of building FF09")
    s_probe.add_argument("--write-uuid", type=str, default=None)
    s_probe.add_argument("--notify-uuid", type=str, default=None)
    s_probe.add_argument("--with-response", action="store_true", help="Use GATT Write With Response")
    s_probe.add_argument("--wait", type=float, default=2.5, help="Seconds to wait after each TX")
    s_probe.add_argument("--timeout", type=float, default=15.0)
    s_probe.add_argument("--adapter", type=str, default=None)
    s_probe.add_argument("--log", type=str, default=None, help="Append TX/RX frames to JSONL log")
    s_probe.add_argument("--dry-run", action="store_true")
    s_probe.set_defaults(func=cmd_probe)

    s_tog = sub.add_parser("toggle", help="Build/send verified A2345 0x0207 port_toggle for C1..C4")
    s_tog.add_argument("mac", help="Target BLE MAC address (use 00:00:00:00:00:00 with --dry-run)")
    s_tog.add_argument("port", choices=sorted(A2345_PORT_MAP.keys()))
    s_tog.add_argument("state", choices=("on", "off", "1", "0"))
    s_tog.add_argument("--header3", type=str, default="03000f")
    s_tog.add_argument("--timestamp", type=int, default=None, help="Override Unix epoch timestamp")
    s_tog.add_argument("--key-hex", type=str, default=None, help="Optional 16-byte AES-128-CBC key hex")
    s_tog.add_argument("--iv-hex", type=str, default=None, help="Optional 16-byte AES-128-CBC IV hex")
    s_tog.add_argument("--write-uuid", type=str, default=None)
    s_tog.add_argument("--notify-uuid", type=str, default=None)
    s_tog.add_argument("--with-response", action="store_true")
    s_tog.add_argument("--wait", type=float, default=2.5)
    s_tog.add_argument("--timeout", type=float, default=15.0)
    s_tog.add_argument("--adapter", type=str, default=None)
    s_tog.add_argument("--dry-run", action="store_true")
    s_tog.set_defaults(func=cmd_toggle)

    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return asyncio.run(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
