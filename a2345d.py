#!/usr/bin/env python3
"""Persistent offline BLE daemon + HTTP/SSE/Prometheus/MQTT server for Anker Prime 250W (A2345).

Owns the single BlueZ GATT link per charger, keeps it alive with 10s keep-alives,
watches for stalled telemetry streams, serves an embedded live telemetry webpage,
and exposes a fast local HTTP/JSON/SSE API (+ optional local MQTT bridge).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import math
import os
import secrets
import signal
import sys
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from aiohttp import web
from bleak import BleakScanner
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData

from a2345_config import (
    BASE_DIR,
    DEFAULT_API_TOKEN_PATH,
    AppConfig,
    RuntimeStateStore,
    UnitConfig,
    _write_text_0600,
    is_loopback_host,
    load_config,
    load_or_create_token,
)
from a2345_device import (
    A2345Charger,
    ALL_PORTS,
    PORT_MAX_WATTS,
    PORT_TO_SWITCH_CHANNEL,
    SWITCH_CHANNELS,
    infer_pd_tier,
)
from a2345_mqtt import MqttBridge

_LOGGER = logging.getLogger("a2345d")
WEB_UI_PATH = BASE_DIR / "web_ui.html"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class ProtectedPortError(Exception):
    """Raised when a caller attempts to turn off or cycle a protected port without force."""


class NotConnectedError(Exception):
    """Raised when a command is issued while the BLE link is unavailable."""


@dataclass
class ActiveCycle:
    channel: str
    started_epoch: float
    resume_epoch: float
    off_seconds: float
    task: asyncio.Task[None]


# Compact 20-element tuple row layout for low-RAM 24h (86,400 @ 1 Hz) history:
# (t_epoch_s, total_w, c1_w, c1_v, c1_a, c2_w, c2_v, c2_a, c3_w, c3_v, c3_a,
#  c4_w, c4_v, c4_a, a1_w, a1_v, a1_a, a2_w, a2_v, a2_a)
HistoryRow = tuple[Any, ...]
HISTORY_CHECKPOINT_RAW_S = 3600       # Keep full 1 Hz resolution for the most recent 60 minutes across restarts
HISTORY_CHECKPOINT_BUCKET_S = 5       # 5-second rollups for older history (1h..24h) across restarts
HISTORY_CHECKPOINT_INTERVAL_S = 60.0


async def _bluez_cleanup_device(
    mac: str,
    adapter: str | None = None,
    *,
    remove: bool = False,
    timeout: float = 5.0,
) -> dict[str, bool]:
    """Clear a wedged BlueZ device entry via system D-Bus (Disconnect + optional RemoveDevice).

    Prevents permanent reconnect loops when BlueZ retains a stale LE.Connected=yes or
    wedged GATT cache after an unexpected link drop (e.g. `[org.bluez.Error.Failed] Not connected`).
    """
    result = {"disconnected": False, "removed": False}
    try:
        from dbus_fast import BusType, Message, MessageType
        from dbus_fast.aio import MessageBus
    except Exception:  # noqa: BLE001
        return result

    adapter_name = (adapter or "hci0").strip() or "hci0"
    adapter_path = f"/org/bluez/{adapter_name}"
    dev_path = f"{adapter_path}/dev_{mac.upper().replace(':', '_')}"

    bus = None
    try:
        bus = await asyncio.wait_for(MessageBus(bus_type=BusType.SYSTEM).connect(), timeout=timeout)
        disc_msg = Message(
            destination="org.bluez",
            path=dev_path,
            interface="org.bluez.Device1",
            member="Disconnect",
        )
        reply = await asyncio.wait_for(bus.call(disc_msg), timeout=timeout)
        if reply.message_type == MessageType.METHOD_RETURN:
            result["disconnected"] = True

        if remove:
            rm_msg = Message(
                destination="org.bluez",
                path=adapter_path,
                interface="org.bluez.Adapter1",
                member="RemoveDevice",
                signature="o",
                body=[dev_path],
            )
            rm_reply = await asyncio.wait_for(bus.call(rm_msg), timeout=timeout)
            if rm_reply.message_type == MessageType.METHOD_RETURN:
                result["removed"] = True
    except Exception as exc:  # noqa: BLE001
        _LOGGER.debug("BlueZ D-Bus cleanup for %s (%s) ignored error: %s", mac, dev_path, exc)
    finally:
        if bus is not None:
            try:
                bus.disconnect()
            except Exception:  # noqa: BLE001
                pass
    return result


def _pack_history_row(ts: int, total_w: float, ports: dict[str, dict[str, Any]]) -> HistoryRow:
    vals: list[Any] = [int(ts), round(float(total_w), 2)]
    for p in ALL_PORTS:
        info = ports.get(p, {})
        vals.append(round(float(info.get("power_w", info.get("w", 0.0))), 2))
        vals.append(round(float(info.get("voltage_v", info.get("v", 0.0))), 3))
        vals.append(round(float(info.get("current_a", info.get("a", 0.0))), 3))
    return tuple(vals)


def _unpack_history_row(row: HistoryRow) -> dict[str, Any]:
    ports: dict[str, dict[str, float]] = {}
    for idx, p in enumerate(ALL_PORTS):
        base = 2 + idx * 3
        ports[p] = {
            "w": round(float(row[base]), 2),
            "v": round(float(row[base + 1]), 3),
            "a": round(float(row[base + 2]), 3),
        }
    return {
        "t": int(row[0]),
        "total_w": round(float(row[1]), 2),
        "ports": ports,
    }


def _downsample_history_rows(rows: list[HistoryRow], bucket_s: int) -> list[HistoryRow]:
    """Aggregate compact history rows into fixed-width time buckets using arithmetic mean."""
    if bucket_s <= 1 or not rows:
        return rows
    out: list[HistoryRow] = []
    cur_bucket: int | None = None
    count = 0
    last_t = 0
    sums = [0.0] * 19  # total_w + 6 * (w, v, a)

    def _flush() -> None:
        if count <= 0:
            return
        inv = 1.0 / count
        vals: list[Any] = [last_t, round(sums[0] * inv, 2)]
        for i in range(6):
            b = 1 + i * 3
            vals.append(round(sums[b] * inv, 2))
            vals.append(round(sums[b + 1] * inv, 3))
            vals.append(round(sums[b + 2] * inv, 3))
        out.append(tuple(vals))

    for row in rows:
        t = int(row[0])
        bkey = (t // bucket_s) * bucket_s
        if cur_bucket is not None and bkey != cur_bucket:
            _flush()
            count = 0
            sums = [0.0] * 19
        cur_bucket = bkey
        last_t = t
        count += 1
        for k in range(19):
            sums[k] += float(row[k + 1])
    _flush()
    return out


class ChargerController:
    """Manages one A2345 charger's persistent BLE link, history ring buffer, and commands."""

    def __init__(
        self,
        unit: UnitConfig,
        state: RuntimeStateStore,
        *,
        history_seconds: int = 86400,
        history_file: Path | None = None,
        stale_after_seconds: float = 20.0,
        event_log_path: str = "",
    ) -> None:
        self.unit = unit
        self.state = state
        self.history_seconds = max(60, history_seconds)
        self.history_file = history_file
        self.stale_after_seconds = max(5.0, stale_after_seconds)
        self.event_log_path = Path(event_log_path) if event_log_path else None

        self._charger: A2345Charger | None = None
        self._ble_lock = asyncio.Lock()
        self._channel_locks: dict[str, asyncio.Lock] = {}
        self._stop = asyncio.Event()
        self._reconnect_now = asyncio.Event()
        self._force_bluez_cleanup: bool = False
        self._worker_task: asyncio.Task[None] | None = None
        self._sampler_task: asyncio.Task[None] | None = None

        self.started_mono = time.monotonic()
        self.connected_since_mono: float | None = None
        self.rssi: int | None = None
        self.ble_name: str = unit.name or unit.id
        self.last_error: str | None = None
        self.pairing_required: bool = False
        self.reconnect_count: int = 0

        self.history: deque[HistoryRow] = deque(maxlen=self.history_seconds)
        self._last_history_save_mono: float = time.monotonic()
        self._load_history()
        self.events: deque[dict[str, Any]] = deque(maxlen=300)
        self.active_cycles: dict[str, ActiveCycle] = {}
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()

    def _load_history(self) -> None:
        if self.history_file is None or not self.history_file.exists():
            return
        try:
            os.chmod(self.history_file, 0o600)
        except OSError:
            pass
        try:
            raw = json.loads(self.history_file.read_text(encoding="utf-8"))
            rows = raw.get("rows", []) if isinstance(raw, dict) else []
            cutoff = int(time.time()) - self.history_seconds
            valid: list[HistoryRow] = []
            for r in rows:
                if isinstance(r, list) and len(r) == 20 and int(r[0]) >= cutoff:
                    valid.append(tuple(r))
            valid.sort(key=lambda r: int(r[0]))
            for r in valid[-self.history_seconds :]:
                self.history.append(r)
            if valid:
                _LOGGER.info("[%s] Restored %d persisted history points from %s", self.unit.id, len(valid), self.history_file)
        except Exception as exc:  # noqa: BLE001
            _LOGGER.warning("[%s] Could not load history checkpoint %s: %s", self.unit.id, self.history_file, exc)

    def _save_history(self) -> None:
        if self.history_file is None or not self.history:
            return
        try:
            now_s = int(time.time())
            cutoff = now_s - self.history_seconds
            raw_cutoff = now_s - HISTORY_CHECKPOINT_RAW_S
            older = [r for r in self.history if cutoff <= int(r[0]) < raw_cutoff]
            recent = [r for r in self.history if int(r[0]) >= raw_cutoff]
            compact = _downsample_history_rows(older, HISTORY_CHECKPOINT_BUCKET_S) + recent
            payload = {
                "unit": self.unit.id,
                "raw_recent_s": HISTORY_CHECKPOINT_RAW_S,
                "bucket_s": HISTORY_CHECKPOINT_BUCKET_S,
                "saved_utc": utc_now_iso(),
                "rows": [list(r) for r in compact],
            }
            _write_text_0600(self.history_file, json.dumps(payload, separators=(",", ":")))
            self._last_history_save_mono = time.monotonic()
        except Exception as exc:  # noqa: BLE001
            _LOGGER.warning("[%s] Failed saving history checkpoint %s: %s", self.unit.id, self.history_file, exc)

    def start(self) -> None:
        self._worker_task = asyncio.create_task(self._ble_supervisor(), name=f"ble-{self.unit.id}")
        self._sampler_task = asyncio.create_task(self._sample_loop(), name=f"sample-{self.unit.id}")

    async def stop(self) -> None:
        self._stop.set()
        self._reconnect_now.set()
        # Emergency restore any ports currently held OFF by an active power cycle
        if self.active_cycles:
            for ch, cyc in list(self.active_cycles.items()):
                cyc.task.cancel()
                try:
                    await cyc.task
                except asyncio.CancelledError:
                    pass
                if self._charger is not None and self._charger.connected:
                    try:
                        _LOGGER.warning("[%s] Shutdown during active cycle on %s; restoring ON", self.unit.id, ch)
                        async with self._ble_lock:
                            await self._charger.set_port(ch, True)
                        self.state.clear_pending_cycle(self.unit.id, ch)
                    except Exception as exc:  # noqa: BLE001
                        _LOGGER.error("[%s] Failed emergency ON for %s on shutdown: %s", self.unit.id, ch, exc)
            self.active_cycles.clear()
        for t in (self._sampler_task, self._worker_task):
            if t is not None:
                t.cancel()
                try:
                    await t
                except asyncio.CancelledError:
                    pass
        self._save_history()
        await self._disconnect_charger()

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=32)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(q)

    def _broadcast(self, event_type: str, payload: dict[str, Any]) -> None:
        msg = {"type": event_type, "unit": self.unit.id, "data": payload}
        for q in list(self._subscribers):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                pass

    def record_event(self, kind: str, message: str, *, source: str = "daemon", **extra: Any) -> dict[str, Any]:
        ev = {
            "utc": utc_now_iso(),
            "unit": self.unit.id,
            "kind": kind,
            "source": source,
            "message": message,
            **extra,
        }
        self.events.append(ev)
        if self.event_log_path is not None:
            try:
                self.event_log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.event_log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(ev) + "\n")
            except Exception as exc:  # noqa: BLE001
                _LOGGER.warning("Failed writing event log %s: %s", self.event_log_path, exc)
        self._broadcast("event", ev)
        return ev

    async def _discover(self, timeout: float = 10.0) -> tuple[BLEDevice, AdvertisementData] | None:
        target = self.unit.mac.upper()
        found: dict[str, tuple[BLEDevice, AdvertisementData]] = {}
        ev = asyncio.Event()

        def on_detect(dev: BLEDevice, adv: AdvertisementData) -> None:
            if dev.address.upper() == target:
                found["hit"] = (dev, adv)
                ev.set()

        kwargs: dict[str, Any] = {"detection_callback": on_detect}
        if self.unit.adapter:
            kwargs["adapter"] = self.unit.adapter

        async with BleakScanner(**kwargs):
            try:
                await asyncio.wait_for(ev.wait(), timeout=timeout)
            except asyncio.TimeoutError:
                return None
        return found.get("hit")

    async def _disconnect_charger(self) -> None:
        ch = self._charger
        self._charger = None
        self.connected_since_mono = None
        if ch is not None:
            try:
                await asyncio.wait_for(ch.disconnect(), timeout=6.0)
            except Exception as exc:  # noqa: BLE001
                _LOGGER.warning("[%s] Bleak disconnect error/timeout (%s); forcing BlueZ D-Bus disconnect", self.unit.id, exc)
                await self._cleanup_bluez(remove=False, reason="disconnect_timeout")

    async def _cleanup_bluez(self, *, remove: bool, reason: str) -> dict[str, bool]:
        res = await _bluez_cleanup_device(self.unit.mac, self.unit.adapter, remove=remove)
        if res["disconnected"] or res["removed"]:
            actions = "+".join(k for k, v in (("Disconnect", res["disconnected"]), ("RemoveDevice", res["removed"])) if v)
            _LOGGER.info("[%s] BlueZ self-heal (%s) for %s: %s", self.unit.id, reason, self.unit.mac, actions)
            self.record_event(
                "ble_bluez_cleanup",
                f"Cleared stale BlueZ device state ({actions}) after {reason}",
                reason=reason,
                **res,
            )
            # Brief settle so BlueZ finishes tearing down the HCI link before next scan
            await asyncio.sleep(0.5)
        return res

    async def _recover_pending_cycles(self) -> None:
        """If daemon restarted mid-cycle, turn stranded ports back ON once BLE is up."""
        pending = self.state.get_pending_cycles(self.unit.id)
        if not pending:
            return
        now = time.time()
        for channel, resume_epoch in pending.items():
            if channel in self.active_cycles:
                continue
            delay = max(0.0, resume_epoch - now)
            self.record_event(
                "cycle_recover",
                f"Recovering interrupted power cycle on {channel} (restoring ON in {delay:.1f}s)",
                port=channel,
            )

            async def _restore(ch: str = channel, wait_s: float = delay) -> None:
                restored = False
                try:
                    if wait_s > 0:
                        await asyncio.sleep(wait_s)
                    for attempt in range(1, 21):
                        if self._stop.is_set():
                            break
                        try:
                            await self.set_port(ch, True, force=True, source="recovery")
                            restored = True
                            self.record_event(
                                "cycle_recover_complete",
                                f"Recovered interrupted power cycle on {ch} (restored ON)",
                                source="recovery",
                                port=ch,
                            )
                            break
                        except Exception as exc:  # noqa: BLE001
                            _LOGGER.warning("Recovery ON attempt %d for %s failed: %s", attempt, ch, exc)
                            self.record_event(
                                "cycle_recover_retry",
                                f"Recovery ON attempt {attempt} for {ch} failed ({exc}); retrying in 2s",
                                source="recovery",
                                port=ch,
                            )
                            await asyncio.sleep(2.0)
                except asyncio.CancelledError:
                    raise
                finally:
                    # Only clear pending record once ON actually succeeded; otherwise keep it for next reconnect
                    if restored:
                        self.state.clear_pending_cycle(self.unit.id, ch)
                    self.active_cycles.pop(ch, None)
                    self._broadcast("status", self.snapshot())

            t = asyncio.create_task(_restore(), name=f"recover-{self.unit.id}-{channel}")
            self.active_cycles[channel] = ActiveCycle(
                channel=channel,
                started_epoch=now,
                resume_epoch=resume_epoch,
                off_seconds=delay,
                task=t,
            )

    async def _ble_supervisor(self) -> None:
        backoff = 2.0
        consecutive_failures = 0
        while not self._stop.is_set():
            self._reconnect_now.clear()
            need_cleanup_remove = False
            cleanup_reason = ""
            try:
                if self._force_bluez_cleanup:
                    self._force_bluez_cleanup = False
                    await self._cleanup_bluez(remove=True, reason="manual_reconnect")
                token = load_or_create_token(self.unit.token_file)
                _LOGGER.info("[%s] Scanning BLE for %s...", self.unit.id, self.unit.mac)
                hit = await self._discover(timeout=10.0)
                if hit is None:
                    consecutive_failures += 1
                    self.last_error = f"Device {self.unit.mac} not found during BLE scan"
                    _LOGGER.warning("[%s] %s; retrying in %.0fs", self.unit.id, self.last_error, backoff)
                    # A wedged BlueZ LE.Connected=yes link hides advertisements; clear it automatically
                    await self._cleanup_bluez(remove=(consecutive_failures >= 2), reason="scan_miss")
                    await self._wait_or_reconnect(backoff)
                    backoff = min(30.0, backoff * 1.8)
                    continue

                ble_dev, adv = hit
                self.rssi = adv.rssi
                self.ble_name = adv.local_name or ble_dev.name or self.ble_name
                charger = A2345Charger(ble_dev, advertisement=adv, client_token=token)

                def on_pairing() -> None:
                    self.pairing_required = True
                    self.record_event(
                        "pairing_required",
                        "Press the physical dial on the A2345 to approve this client token",
                    )

                def on_update() -> None:
                    self._broadcast("status", self.snapshot())

                charger.add_pairing_callback(on_pairing)
                charger.add_callback(on_update)

                ok = await charger.connect(max_attempts=3)
                if not ok:
                    consecutive_failures += 1
                    self.pairing_required = charger.pairing_required
                    self.last_error = f"BLE connect/negotiation failed (pairing_required={charger.pairing_required})"
                    try:
                        await asyncio.wait_for(charger.disconnect(), timeout=5.0)
                    except Exception:  # noqa: BLE001
                        pass
                    self.record_event("ble_error", self.last_error)
                    if not charger.pairing_required:
                        await self._cleanup_bluez(remove=(consecutive_failures >= 2), reason="connect_failed")
                    await self._wait_or_reconnect(backoff)
                    backoff = min(30.0, backoff * 1.8)
                    continue

                self._charger = charger
                self.connected_since_mono = time.monotonic()
                self.pairing_required = False
                self.last_error = None
                backoff = 2.0
                consecutive_failures = 0
                self.reconnect_count += 1
                self.record_event(
                    "ble_connected",
                    f"Connected to {self.ble_name} ({self.unit.mac}, RSSI={self.rssi} dBm)",
                    rssi=self.rssi,
                )
                self._broadcast("status", self.snapshot())

                await self._recover_pending_cycles()

                # Watchdog loop while connected
                while not self._stop.is_set() and not self._reconnect_now.is_set():
                    await asyncio.sleep(2.0)
                    if not charger.connected or not charger.negotiated:
                        self.last_error = "BLE connection dropped"
                        self.record_event("ble_disconnected", self.last_error)
                        cleanup_reason = "ble_disconnected"
                        break
                    age = self.telemetry_age_seconds()
                    if age is not None and age > self.stale_after_seconds:
                        self.last_error = f"Telemetry stalled ({age:.1f}s > {self.stale_after_seconds:.0f}s); forcing reconnect"
                        self.record_event("ble_stalled", self.last_error)
                        cleanup_reason = "ble_stalled"
                        need_cleanup_remove = True
                        break
                    if (
                        charger.telemetry_frames == 0
                        and self.connected_since_mono is not None
                        and (time.monotonic() - self.connected_since_mono) > self.stale_after_seconds
                    ):
                        self.last_error = "No telemetry received after connect; forcing reconnect"
                        self.record_event("ble_stalled", self.last_error)
                        cleanup_reason = "no_telemetry"
                        need_cleanup_remove = True
                        break

            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                consecutive_failures += 1
                self.last_error = str(exc)
                _LOGGER.warning("[%s] BLE supervisor exception: %s", self.unit.id, exc)
                self.record_event("ble_error", self.last_error)
                cleanup_reason = "ble_exception"
                # BlueZ `[org.bluez.Error.Failed] Not connected` means the cached device object is wedged
                need_cleanup_remove = (consecutive_failures >= 2) or ("not connected" in str(exc).lower())
            finally:
                await self._disconnect_charger()
                if cleanup_reason and not self._stop.is_set():
                    await self._cleanup_bluez(remove=need_cleanup_remove, reason=cleanup_reason)
                self._broadcast("status", self.snapshot())

            if not self._stop.is_set():
                await self._wait_or_reconnect(backoff)
                backoff = min(30.0, backoff * 1.8)

    async def _wait_or_reconnect(self, seconds: float) -> None:
        done, pending = await asyncio.wait(
            [
                asyncio.create_task(self._stop.wait()),
                asyncio.create_task(self._reconnect_now.wait()),
            ],
            timeout=seconds,
            return_when=asyncio.FIRST_COMPLETED,
        )
        for p in pending:
            p.cancel()
        for d in done:
            try:
                d.result()
            except Exception:  # noqa: BLE001
                pass

    async def _sample_loop(self) -> None:
        """Record a 1 Hz rolling telemetry sample and push periodic SSE updates."""
        while not self._stop.is_set():
            await asyncio.sleep(1.0)
            snap = self.snapshot()
            if snap["ble"]["connected"] and snap["ble"]["has_telemetry"]:
                row = _pack_history_row(int(time.time()), snap["total_power_w"], snap["ports"])
                self.history.append(row)
                if (time.monotonic() - self._last_history_save_mono) >= HISTORY_CHECKPOINT_INTERVAL_S:
                    self._save_history()
            self._broadcast("status", snap)

    def telemetry_age_seconds(self) -> float | None:
        ch = self._charger
        if ch is None or ch.last_telemetry_mono <= 0:
            return None
        return max(0.0, time.monotonic() - ch.last_telemetry_mono)

    def resolve_port(self, port_or_label: str, *, for_switching: bool = False) -> str:
        return self.state.resolve_port_or_label(
            self.unit.id,
            port_or_label,
            for_switching=for_switching,
            defaults=self.unit.default_ports,
        )

    def _is_channel_protected(self, channel: str) -> bool:
        if channel == "A1A2":
            return any(
                self.state.get_port_meta(self.unit.id, p, defaults=self.unit.default_ports).protected
                for p in ("A1", "A2", "A1A2")
            )
        return self.state.get_port_meta(self.unit.id, channel, defaults=self.unit.default_ports).protected

    def _require_connected(self) -> A2345Charger:
        ch = self._charger
        if ch is None or not ch.connected or not ch.negotiated:
            raise NotConnectedError(
                f"Charger {self.unit.id} ({self.unit.mac}) is not connected over BLE"
                + (f": {self.last_error}" if self.last_error else "")
            )
        return ch

    async def refresh_config(self, *, source: str = "api") -> None:
        charger = self._require_connected()
        async with self._ble_lock:
            await charger.request_config()
        self.record_event("config_refresh", "Requested ca00 full config refresh", source=source)

    def trigger_reconnect(self, *, source: str = "api") -> None:
        self.record_event("ble_reconnect_requested", "Manual BLE reconnect triggered", source=source)
        self._force_bluez_cleanup = True
        self._reconnect_now.set()

    async def set_port(
        self,
        port_or_label: str,
        on: bool,
        *,
        force: bool = False,
        source: str = "api",
    ) -> dict[str, Any]:
        channel = self.resolve_port(port_or_label, for_switching=True)
        if not on and self._is_channel_protected(channel) and not force:
            raise ProtectedPortError(
                f"Port {channel} is marked protected. Pass force=true / --force or unlock it first."
            )
        charger = self._require_connected()
        async with self._ble_lock:
            await charger.set_port(channel, on)
            await asyncio.sleep(0.15)
            try:
                await charger.request_config()
            except Exception as exc:  # noqa: BLE001
                _LOGGER.debug("Post-toggle config refresh failed: %s", exc)
        self.record_event(
            "port_set",
            f"Set {channel} -> {'ON' if on else 'OFF'}" + (" (forced)" if force else ""),
            source=source,
            port=channel,
            state="ON" if on else "OFF",
        )
        snap = self.snapshot()
        self._broadcast("status", snap)
        return snap

    async def set_timer(
        self,
        port_or_label: str,
        seconds: int,
        *,
        force: bool = False,
        source: str = "api",
    ) -> dict[str, Any]:
        channel = self.resolve_port(port_or_label, for_switching=True)
        if seconds > 0 and self._is_channel_protected(channel) and not force:
            raise ProtectedPortError(
                f"Port {channel} is protected; refusing to set auto-off timer without force=true."
            )
        charger = self._require_connected()
        async with self._ble_lock:
            await charger.set_timer(channel, seconds)
            await asyncio.sleep(0.15)
            try:
                await charger.request_config()
            except Exception:  # noqa: BLE001
                pass
        self.record_event(
            "port_timer",
            f"Set hardware timer on {channel} to {seconds}s",
            source=source,
            port=channel,
            seconds=seconds,
        )
        snap = self.snapshot()
        self._broadcast("status", snap)
        return snap

    async def start_cycle(
        self,
        port_or_label: str,
        *,
        off_seconds: float = 3.0,
        force: bool = False,
        source: str = "api",
        wait: bool = False,
    ) -> dict[str, Any]:
        if off_seconds <= 0 or off_seconds > 3600:
            raise ValueError("off_seconds must be between 0.1 and 3600")
        channel = self.resolve_port(port_or_label, for_switching=True)
        if self._is_channel_protected(channel) and not force:
            raise ProtectedPortError(
                f"Port {channel} is marked protected. Pass force=true / --force or unlock it first."
            )

        ch_lock = self._channel_locks.setdefault(channel, asyncio.Lock())
        async with ch_lock:
            if channel in self.active_cycles:
                raise ValueError(f"Port {channel} is already mid-cycle")

            self._require_connected()
            now = time.time()
            resume_epoch = now + off_seconds
            self.state.set_pending_cycle(self.unit.id, channel, resume_epoch)

            await self.set_port(channel, False, force=True, source=source)
            self.record_event(
                "cycle_start",
                f"Power-cycling {channel} (OFF for {off_seconds:.1f}s)",
                source=source,
                port=channel,
                off_seconds=off_seconds,
            )

            async def _finish_cycle() -> None:
                restored = False
                try:
                    await asyncio.sleep(off_seconds)
                except asyncio.CancelledError:
                    raise
                finally:
                    # Retry restoring ON even if BLE transiently dropped during the off window
                    for attempt in range(1, 21):
                        if self._stop.is_set():
                            break
                        try:
                            await self.set_port(channel, True, force=True, source=source)
                            restored = True
                            self.record_event(
                                "cycle_complete",
                                f"Completed power cycle on {channel} (restored ON)",
                                source=source,
                                port=channel,
                            )
                            break
                        except Exception as exc:  # noqa: BLE001
                            self.record_event(
                                "cycle_restore_retry",
                                f"Restore ON attempt {attempt} for {channel} failed ({exc}); retrying in 2s",
                                source=source,
                                port=channel,
                            )
                            await asyncio.sleep(2.0)
                    if restored:
                        self.state.clear_pending_cycle(self.unit.id, channel)
                    self.active_cycles.pop(channel, None)
                    self._broadcast("status", self.snapshot())

            task = asyncio.create_task(_finish_cycle(), name=f"cycle-{self.unit.id}-{channel}")
            self.active_cycles[channel] = ActiveCycle(
                channel=channel,
                started_epoch=now,
                resume_epoch=resume_epoch,
                off_seconds=off_seconds,
                task=task,
            )
            self._broadcast("status", self.snapshot())
        if wait:
            await task
        return self.snapshot()

    def update_port_meta(
        self,
        port_or_label: str,
        *,
        label: str | None = None,
        protected: bool | None = None,
        source: str = "api",
    ) -> dict[str, Any]:
        port = self.resolve_port(port_or_label, for_switching=False)
        meta = self.state.update_port_meta(
            self.unit.id,
            port,
            label=label,
            protected=protected,
            defaults=self.unit.default_ports,
        )
        self.record_event(
            "port_meta",
            f"Updated {port}: label={meta.label!r}, protected={meta.protected}",
            source=source,
            port=port,
            label=meta.label,
            protected=meta.protected,
        )
        snap = self.snapshot()
        self._broadcast("status", snap)
        return snap

    def snapshot(self) -> dict[str, Any]:
        ch = self._charger
        connected = bool(ch is not None and ch.connected and ch.negotiated)
        age = self.telemetry_age_seconds()
        stale = bool(connected and age is not None and age > self.stale_after_seconds)
        now = time.time()

        ports_out: dict[str, dict[str, Any]] = {}
        for port in ALL_PORTS:
            switch_ch = PORT_TO_SWITCH_CHANNEL[port]
            meta = self.state.get_port_meta(self.unit.id, port, defaults=self.unit.default_ports)
            cyc = self.active_cycles.get(switch_ch)
            metrics = ch.ports[port] if ch is not None else None
            enabled = ch.port_enabled(port) if ch is not None else None
            timer_info = ch.port_timer_info(port) if ch is not None else {"active": False, "duration_s": 0, "remaining_s": 0}

            output_active = bool(metrics.output_active) if metrics is not None else False
            voltage_v = metrics.voltage_v if metrics is not None else 0.0
            current_a = metrics.current_a if metrics is not None else 0.0
            power_w = metrics.power_w if metrics is not None else 0.0

            if cyc is not None:
                derived_state = "CYCLING"
            elif enabled is False:
                derived_state = "DISABLED"
            elif output_active:
                derived_state = "OUTPUT"
            else:
                derived_state = "IDLE"

            display_name = f"{port} · {meta.label}" if meta.label else port
            ports_out[port] = {
                "port": port,
                "switch_channel": switch_ch,
                "label": meta.label,
                "display_name": display_name,
                "protected": meta.protected or (switch_ch == "A1A2" and self._is_channel_protected("A1A2")),
                "enabled": enabled,
                "output_active": output_active,
                "state": derived_state,
                "status": "PortStatus.OUTPUT" if output_active else "PortStatus.NOT_CONNECTED",
                "voltage_v": voltage_v,
                "current_a": current_a,
                "power_w": power_w,
                "max_w": PORT_MAX_WATTS[port],
                "pd_tier": infer_pd_tier(voltage_v, output_active),
                "timer": timer_info,
                "cycle": (
                    {
                        "active": True,
                        "off_seconds": cyc.off_seconds,
                        "remaining_s": round(max(0.0, cyc.resume_epoch - now), 1),
                    }
                    if cyc is not None
                    else {"active": False, "off_seconds": 0.0, "remaining_s": 0.0}
                ),
            }

        cfg = ch.config_state if ch is not None else None
        return {
            "id": self.unit.id,
            "name": self.unit.name or self.ble_name,
            "ble_name": self.ble_name,
            "address": self.unit.mac,
            "available": bool(connected and ch is not None and ch.has_telemetry and not stale),
            "total_power_w": ch.total_power_w if ch is not None else 0.0,
            "max_power_w": 250.0,
            "ble": {
                "connected": connected,
                "negotiated": bool(ch is not None and ch.negotiated),
                "has_telemetry": bool(ch is not None and ch.has_telemetry),
                "pairing_required": self.pairing_required,
                "rssi": self.rssi,
                "stale": stale,
                "telemetry_age_s": round(age, 2) if age is not None else None,
                "telemetry_frames": ch.telemetry_frames if ch is not None else 0,
                "config_frames": ch.config_frames if ch is not None else 0,
                "last_telemetry_utc": ch.last_telemetry_utc if ch is not None else None,
                "connected_uptime_s": (
                    round(time.monotonic() - self.connected_since_mono, 1)
                    if self.connected_since_mono is not None and connected
                    else 0.0
                ),
                "daemon_uptime_s": round(time.monotonic() - self.started_mono, 1),
                "reconnect_count": self.reconnect_count,
                "last_error": self.last_error,
            },
            "device": {
                "brightness_pct": cfg.brightness_pct if cfg is not None else None,
                "charging_mode": cfg.charging_mode if cfg is not None else None,
                "charging_mode_id": cfg.charging_mode_id if cfg is not None else None,
                "custom_caps_w": cfg.custom_caps_w if cfg is not None else {},
                "sw_version_hex": cfg.sw_version_hex if cfg is not None else None,
                "config_updated_utc": cfg.updated_utc if cfg is not None else None,
            },
            "ports": ports_out,
            "timestamp_utc": utc_now_iso(),
        }

    def get_history(self, minutes: float = 10.0, *, max_points: int = 720) -> tuple[list[dict[str, Any]], int, int]:
        """Return (samples, bucket_s, raw_count) for the requested trailing window."""
        max_min = max(1.0, self.history_seconds / 60.0)
        clamped_min = max(1.0, min(max_min, float(minutes)))
        window_s = clamped_min * 60.0
        cutoff = int(time.time() - window_s)
        selected = [r for r in self.history if int(r[0]) >= cutoff]
        raw_count = len(selected)
        if not selected:
            bucket_s = max(1, math.ceil(window_s / max_points)) if max_points > 0 else 1
            return [], bucket_s, 0
        if max_points > 0 and raw_count > max_points:
            bucket_s = max(1, math.ceil(window_s / max_points))
            selected = _downsample_history_rows(selected, bucket_s)
        else:
            bucket_s = 1
        return [_unpack_history_row(r) for r in selected], bucket_s, raw_count

    def buffered_span_seconds(self) -> int:
        if len(self.history) < 2:
            return len(self.history)
        return max(0, int(self.history[-1][0]) - int(self.history[0][0]))


def _is_same_origin(origin: str, host: str) -> bool:
    """Return True only when an HTTP Origin header matches the request Host."""
    raw = origin.strip()
    if not raw or raw.lower() == "null":
        return False
    parsed = urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False
    return parsed.netloc.lower() == host.strip().lower()


def _extract_bearer_token(request: web.Request) -> str:
    header = request.headers.get("Authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return ""


def build_web_app(
    config: AppConfig,
    controllers: dict[str, ChargerController],
    mqtt_bridge: MqttBridge | None = None,
) -> web.Application:
    auth_token = config.server.auth_token.strip()

    @web.middleware
    async def security_middleware(request: web.Request, handler: Any) -> web.StreamResponse:
        # 1. CSRF / cross-origin defense: reject foreign Origin or cross-site state changes
        origin = request.headers.get("Origin")
        if origin is not None and not _is_same_origin(origin, request.host):
            return web.json_response({"error": "Forbidden: cross-origin request rejected"}, status=403)
        fetch_site = request.headers.get("Sec-Fetch-Site", "").strip().lower()
        if fetch_site == "cross-site" and request.method in ("POST", "PATCH", "PUT", "DELETE"):
            return web.json_response({"error": "Forbidden: cross-site state-changing request rejected"}, status=403)

        # 2. Require application/json on POST/PATCH/PUT (blocks form and simple-fetch CSRF)
        if request.method in ("POST", "PATCH", "PUT"):
            if request.content_type.lower() != "application/json":
                return web.json_response(
                    {"error": "Unsupported Media Type: Content-Type must be application/json"},
                    status=415,
                )

        # 3. Bearer token auth (Authorization header only; ?token= query form is rejected)
        if auth_token and request.path not in ("/", "/api/auth-check"):
            provided = _extract_bearer_token(request)
            if not provided or not secrets.compare_digest(provided, auth_token):
                return web.json_response({"error": "Unauthorized", "auth_required": True}, status=401)

        return await handler(request)

    app = web.Application(middlewares=[security_middleware])
    app["controllers"] = controllers
    app["config"] = config
    app["mqtt_bridge"] = mqtt_bridge
    shutdown_ev = asyncio.Event()
    app["shutdown_ev"] = shutdown_ev

    async def _signal_sse_shutdown(_app: web.Application) -> None:
        shutdown_ev.set()

    app.on_shutdown.append(_signal_sse_shutdown)

    def pick_controller(request: web.Request) -> ChargerController:
        uid = request.match_info.get("unit") or request.query.get("unit")
        if uid:
            if uid not in controllers:
                raise web.HTTPNotFound(text=json.dumps({"error": f"Unknown unit {uid!r}"}), content_type="application/json")
            return controllers[uid]
        if not controllers:
            raise web.HTTPServiceUnavailable(
                text=json.dumps({"error": "No A2345 units configured (.default_mac or config.toml)"}),
                content_type="application/json",
            )
        return next(iter(controllers.values()))

    async def handle_index(_request: web.Request) -> web.StreamResponse:
        if not WEB_UI_PATH.exists():
            return web.Response(text="web_ui.html not found", status=500)
        return web.FileResponse(WEB_UI_PATH)

    async def handle_auth_check(request: web.Request) -> web.Response:
        if not auth_token:
            return web.json_response({"auth_required": False, "authenticated": True})
        provided = _extract_bearer_token(request)
        ok = bool(provided) and secrets.compare_digest(provided, auth_token)
        return web.json_response({"auth_required": True, "authenticated": ok})

    async def handle_units(_request: web.Request) -> web.Response:
        return web.json_response(
            {
                "units": [
                    {
                        "id": uid,
                        "name": ctrl.unit.name,
                        "mac": ctrl.unit.mac,
                        "connected": ctrl.snapshot()["ble"]["connected"],
                    }
                    for uid, ctrl in controllers.items()
                ]
            }
        )

    async def handle_health(request: web.Request) -> web.Response:
        ctrl = pick_controller(request)
        snap = ctrl.snapshot()
        return web.json_response(
            {
                "ok": snap["available"],
                "unit": snap["id"],
                "address": snap["address"],
                "ble": snap["ble"],
            },
            status=200 if snap["available"] else 503,
        )

    async def handle_status(request: web.Request) -> web.Response:
        ctrl = pick_controller(request)
        return web.json_response(ctrl.snapshot())

    async def handle_history(request: web.Request) -> web.Response:
        ctrl = pick_controller(request)
        max_min = max(1.0, ctrl.history_seconds / 60.0)
        try:
            minutes = max(1.0, min(max_min, float(request.query.get("minutes", "10"))))
        except ValueError:
            minutes = 10.0
        try:
            raw_mp = int(request.query.get("max_points", "720"))
            max_points = 0 if raw_mp <= 0 else min(5000, raw_mp)
        except ValueError:
            max_points = 720
        samples, bucket_s, raw_count = ctrl.get_history(minutes, max_points=max_points)
        return web.json_response(
            {
                "unit": ctrl.unit.id,
                "minutes": minutes,
                "bucket_s": bucket_s,
                "raw_count": raw_count,
                "buffered_seconds": ctrl.buffered_span_seconds(),
                "max_history_seconds": ctrl.history_seconds,
                "samples": samples,
            }
        )

    async def handle_events(request: web.Request) -> web.Response:
        ctrl = pick_controller(request)
        limit = max(1, min(300, int(request.query.get("limit", "50"))))
        return web.json_response({"unit": ctrl.unit.id, "events": list(ctrl.events)[-limit:]})

    async def _read_json(request: web.Request) -> dict[str, Any]:
        if not request.can_read_body:
            return {}
        text = (await request.text()).strip()
        if not text:
            return {}
        try:
            obj = json.loads(text)
            return obj if isinstance(obj, dict) else {}
        except json.JSONDecodeError as exc:
            raise web.HTTPBadRequest(
                text=json.dumps({"error": f"Invalid JSON body: {exc}"}),
                content_type="application/json",
            ) from exc

    async def handle_port_power(request: web.Request, on: bool) -> web.Response:
        ctrl = pick_controller(request)
        port_ref = request.match_info["port"]
        body = await _read_json(request)
        force = bool(body.get("force", False))
        source = str(body.get("source", "http"))
        try:
            snap = await ctrl.set_port(port_ref, on, force=force, source=source)
            return web.json_response(snap)
        except ProtectedPortError as exc:
            return web.json_response({"error": str(exc), "protected": True}, status=423)
        except NotConnectedError as exc:
            return web.json_response({"error": str(exc)}, status=503)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)

    async def handle_port_on(request: web.Request) -> web.Response:
        return await handle_port_power(request, True)

    async def handle_port_off(request: web.Request) -> web.Response:
        return await handle_port_power(request, False)

    async def handle_port_cycle(request: web.Request) -> web.Response:
        ctrl = pick_controller(request)
        port_ref = request.match_info["port"]
        body = await _read_json(request)
        off_seconds = float(body.get("off_seconds", body.get("seconds", 3.0)))
        force = bool(body.get("force", False))
        wait = bool(body.get("wait", False))
        source = str(body.get("source", "http"))
        try:
            snap = await ctrl.start_cycle(
                port_ref,
                off_seconds=off_seconds,
                force=force,
                source=source,
                wait=wait,
            )
            return web.json_response(snap, status=200 if wait else 202)
        except ProtectedPortError as exc:
            return web.json_response({"error": str(exc), "protected": True}, status=423)
        except NotConnectedError as exc:
            return web.json_response({"error": str(exc)}, status=503)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)

    async def handle_port_timer(request: web.Request) -> web.Response:
        ctrl = pick_controller(request)
        port_ref = request.match_info["port"]
        body = await _read_json(request)
        if "seconds" not in body:
            return web.json_response({"error": "Missing required field 'seconds'"}, status=400)
        seconds = int(body["seconds"])
        force = bool(body.get("force", False))
        source = str(body.get("source", "http"))
        try:
            snap = await ctrl.set_timer(port_ref, seconds, force=force, source=source)
            return web.json_response(snap)
        except ProtectedPortError as exc:
            return web.json_response({"error": str(exc), "protected": True}, status=423)
        except NotConnectedError as exc:
            return web.json_response({"error": str(exc)}, status=503)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)

    async def handle_port_patch(request: web.Request) -> web.Response:
        ctrl = pick_controller(request)
        port_ref = request.match_info["port"]
        body = await _read_json(request)
        label = body["label"] if "label" in body else None
        protected = body["protected"] if "protected" in body else None
        source = str(body.get("source", "http"))
        try:
            snap = ctrl.update_port_meta(port_ref, label=label, protected=protected, source=source)
            return web.json_response(snap)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)

    async def handle_reconnect(request: web.Request) -> web.Response:
        ctrl = pick_controller(request)
        ctrl.trigger_reconnect(source="http")
        return web.json_response({"ok": True, "message": "Reconnect scheduled"})

    async def handle_refresh_config(request: web.Request) -> web.Response:
        ctrl = pick_controller(request)
        try:
            await ctrl.refresh_config(source="http")
            return web.json_response({"ok": True})
        except NotConnectedError as exc:
            return web.json_response({"error": str(exc)}, status=503)

    async def handle_stream(request: web.Request) -> web.StreamResponse:
        ctrl = pick_controller(request)
        resp = web.StreamResponse(
            status=200,
            headers={
                "Content-Type": "text/event-stream",
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )
        await resp.prepare(request)
        q = ctrl.subscribe()
        stop_task = asyncio.create_task(shutdown_ev.wait())
        try:
            # Send initial status immediately on connect
            init_payload = json.dumps({"type": "status", "unit": ctrl.unit.id, "data": ctrl.snapshot()})
            await resp.write(f"event: status\ndata: {init_payload}\n\n".encode("utf-8"))
            while not shutdown_ev.is_set():
                get_task = asyncio.create_task(q.get())
                done, pending = await asyncio.wait(
                    [get_task, stop_task],
                    timeout=15.0,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if get_task in pending:
                    get_task.cancel()
                    try:
                        await get_task
                    except asyncio.CancelledError:
                        pass
                if stop_task in done or shutdown_ev.is_set():
                    break
                if get_task in done:
                    msg = get_task.result()
                    ev_name = msg.get("type", "status")
                    await resp.write(f"event: {ev_name}\ndata: {json.dumps(msg)}\n\n".encode("utf-8"))
                else:
                    await resp.write(b": keepalive\n\n")
            try:
                await resp.write_eof()
            except Exception:  # noqa: BLE001
                pass
        except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError):
            pass
        finally:
            stop_task.cancel()
            try:
                await stop_task
            except asyncio.CancelledError:
                pass
            ctrl.unsubscribe(q)
        return resp

    async def handle_metrics(_request: web.Request) -> web.Response:
        lines: list[str] = [
            "# HELP a2345_ble_connected 1 if BLE session is connected and negotiated",
            "# TYPE a2345_ble_connected gauge",
            "# HELP a2345_ble_rssi_dbm Last observed BLE RSSI in dBm",
            "# TYPE a2345_ble_rssi_dbm gauge",
            "# HELP a2345_total_power_watts Total charger output power in watts",
            "# TYPE a2345_total_power_watts gauge",
            "# HELP a2345_port_power_watts Per-port output power in watts",
            "# TYPE a2345_port_power_watts gauge",
            "# HELP a2345_port_voltage_volts Per-port output voltage in volts",
            "# TYPE a2345_port_voltage_volts gauge",
            "# HELP a2345_port_current_amps Per-port output current in amps",
            "# TYPE a2345_port_current_amps gauge",
            "# HELP a2345_port_enabled 1 if port switch is enabled, 0 if disabled, -1 if unknown",
            "# TYPE a2345_port_enabled gauge",
        ]
        for uid, ctrl in controllers.items():
            snap = ctrl.snapshot()
            mac = snap["address"]
            lines.append(f'a2345_ble_connected{{unit="{uid}",mac="{mac}"}} {1 if snap["ble"]["connected"] else 0}')
            if snap["ble"]["rssi"] is not None:
                lines.append(f'a2345_ble_rssi_dbm{{unit="{uid}",mac="{mac}"}} {snap["ble"]["rssi"]}')
            lines.append(f'a2345_total_power_watts{{unit="{uid}",mac="{mac}"}} {snap["total_power_w"]}')
            for port_id, pinfo in snap["ports"].items():
                lbl = pinfo["label"].replace("\\", "\\\\").replace('"', '\\"')
                tags = f'unit="{uid}",mac="{mac}",port="{port_id}",label="{lbl}"'
                lines.append(f"a2345_port_power_watts{{{tags}}} {pinfo['power_w']}")
                lines.append(f"a2345_port_voltage_volts{{{tags}}} {pinfo['voltage_v']}")
                lines.append(f"a2345_port_current_amps{{{tags}}} {pinfo['current_a']}")
                en_val = 1 if pinfo["enabled"] is True else (0 if pinfo["enabled"] is False else -1)
                lines.append(f"a2345_port_enabled{{{tags}}} {en_val}")
        return web.Response(text="\n".join(lines) + "\n", content_type="text/plain; version=0.0.4")

    # Routes (default-unit shortcuts + explicit /api/units/{unit}/... forms)
    app.router.add_get("/", handle_index)
    app.router.add_get("/metrics", handle_metrics)
    app.router.add_get("/api/auth-check", handle_auth_check)
    app.router.add_get("/api/units", handle_units)

    for prefix in ("/api", "/api/units/{unit}"):
        app.router.add_get(f"{prefix}/health", handle_health)
        app.router.add_get(f"{prefix}/status", handle_status)
        app.router.add_get(f"{prefix}/history", handle_history)
        app.router.add_get(f"{prefix}/events", handle_events)
        app.router.add_get(f"{prefix}/stream", handle_stream)
        app.router.add_post(f"{prefix}/reconnect", handle_reconnect)
        app.router.add_post(f"{prefix}/refresh", handle_refresh_config)
        app.router.add_post(f"{prefix}/ports/{{port}}/on", handle_port_on)
        app.router.add_post(f"{prefix}/ports/{{port}}/off", handle_port_off)
        app.router.add_post(f"{prefix}/ports/{{port}}/cycle", handle_port_cycle)
        app.router.add_post(f"{prefix}/ports/{{port}}/timer", handle_port_timer)
        app.router.add_patch(f"{prefix}/ports/{{port}}", handle_port_patch)

    return app


async def run_daemon(args: argparse.Namespace) -> int:
    cfg_path = Path(args.config) if args.config else None
    config = load_config(cfg_path)

    if args.host is not None:
        config.server.host = args.host
    if args.port is not None:
        config.server.port = args.port
    if args.unix_socket is not None:
        config.server.unix_socket = args.unix_socket
    if args.auth_token is not None:
        config.server.auth_token = args.auth_token
    if args.allow_insecure_lan:
        config.server.allow_insecure_lan = True
    if args.no_auth:
        config.server.auth_token = ""
    elif not config.server.auth_token:
        # Auto-generate/load a 0600 local API bearer token by default (even on loopback)
        config.server.auth_token = load_or_create_token(DEFAULT_API_TOKEN_PATH, nbytes=24)
        _LOGGER.info("Using auto-generated API bearer token from %s (mode 0600)", DEFAULT_API_TOKEN_PATH)
    if args.mac:
        config.units = [
            UnitConfig(
                id="default",
                mac=args.mac,
                name="Anker Prime 250W",
                token_file=Path(args.token_file) if args.token_file else BASE_DIR / ".client_token",
                adapter=args.adapter,
            )
        ]

    if not config.units:
        _LOGGER.error(
            "No A2345 units configured. Create .default_mac, pass --mac, or add [[units]] to config.toml."
        )
        return 2

    if (
        config.server.host
        and not is_loopback_host(config.server.host)
        and not config.server.auth_token
        and not config.server.allow_insecure_lan
    ):
        _LOGGER.error(
            "Refusing to bind non-loopback host %r without auth_token! "
            "Set server.auth_token in config.toml (or A2345_AUTH_TOKEN / --auth-token), "
            "bind 127.0.0.1, or pass --allow-insecure-lan if behind an authenticated reverse proxy.",
            config.server.host,
        )
        return 2

    def _unit_history_path(uid: str) -> Path | None:
        if config.history_file is None:
            return None
        if len(config.units) == 1 and uid == "default":
            return config.history_file
        return config.history_file.with_name(f"{config.history_file.stem}-{uid}{config.history_file.suffix}")

    state = RuntimeStateStore(config.state_file)
    controllers = {
        u.id: ChargerController(
            u,
            state,
            history_seconds=config.server.history_seconds,
            history_file=_unit_history_path(u.id),
            stale_after_seconds=config.server.stale_after_seconds,
            event_log_path=config.server.event_log_path,
        )
        for u in config.units
    }
    for ctrl in controllers.values():
        ctrl.start()

    mqtt_bridge = MqttBridge(config.mqtt, controllers)
    mqtt_bridge.start()

    app = build_web_app(config, controllers, mqtt_bridge=mqtt_bridge)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()

    sites: list[web.BaseSite] = []
    if config.server.port > 0:
        tcp_site = web.TCPSite(runner, host=config.server.host, port=config.server.port)
        await tcp_site.start()
        sites.append(tcp_site)
        _LOGGER.info(
            "a2345d listening on http://%s:%d/ (auth=%s)",
            config.server.host,
            config.server.port,
            "enabled" if config.server.auth_token else "off",
        )

    sock_path: Path | None = None
    if config.server.unix_socket:
        sock_path = Path(config.server.unix_socket)
        sock_path.parent.mkdir(parents=True, exist_ok=True)
        if sock_path.exists():
            sock_path.unlink()
        unix_site = web.UnixSite(runner, path=str(sock_path))
        await unix_site.start()
        os.chmod(sock_path, 0o600)
        sites.append(unix_site)
        _LOGGER.info("a2345d listening on unix:%s", sock_path)

    stop_ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_ev.set)
        except NotImplementedError:
            pass

    await stop_ev.wait()
    _LOGGER.info("Shutting down a2345d...")
    app["shutdown_ev"].set()
    await mqtt_bridge.stop()
    for ctrl in controllers.values():
        await ctrl.stop()
    try:
        await asyncio.wait_for(runner.cleanup(), timeout=8.0)
    except asyncio.TimeoutError:
        _LOGGER.warning("HTTP runner cleanup timed out after 8s; exiting cleanly")
    if sock_path is not None and sock_path.exists():
        sock_path.unlink(missing_ok=True)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="./a2345d", description="Persistent offline BLE daemon for Anker Prime 250W (A2345)")
    p.add_argument("--config", default=None, help="Path to config.toml (default: ./config.toml if present)")
    p.add_argument("--mac", default=None, help="Override single charger BLE MAC")
    p.add_argument("--token-file", default=None, help="Override client token file")
    p.add_argument("--adapter", default=None, help="BlueZ adapter, e.g. hci0")
    p.add_argument("--host", default=None, help="HTTP bind host (default: 127.0.0.1)")
    p.add_argument("--port", type=int, default=None, help="HTTP bind port (default: 8234)")
    p.add_argument("--unix-socket", default=None, help="Optional Unix domain socket path")
    p.add_argument("--auth-token", default=None, help="Bearer token for API/Web UI auth (default: auto-generated .api_token)")
    p.add_argument("--no-auth", action="store_true", help="Disable bearer token auth on loopback (Origin & Content-Type CSRF guards still apply)")
    p.add_argument("--allow-insecure-lan", action="store_true", help="Allow non-loopback bind without auth_token")
    p.add_argument("--debug", action="store_true", help="Enable verbose logging")
    return p


def main() -> int:
    args = build_parser().parse_args()
    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    logging.getLogger("tzlocal").setLevel(logging.ERROR)
    logging.getLogger("bleak").setLevel(logging.WARNING)
    if not args.debug:
        logging.getLogger("SolixBLE").setLevel(logging.WARNING)
    return asyncio.run(run_daemon(args))


if __name__ == "__main__":
    raise SystemExit(main())
