"""Optional local MQTT bridge for a2345d (lazy-imports aiomqtt only when enabled).

Publishes retained per-unit JSON status and per-port telemetry topics, and
listens for local ON/OFF/CYCLE commands on your own MQTT broker (e.g. Mosquitto).

Topics (default prefix = "a2345"):
  Publish:
    a2345/<unit>/availability                 -> "online" | "offline" (LWT)
    a2345/<unit>/status                       -> full JSON snapshot
    a2345/<unit>/ports/<c1..a2>/state         -> OUTPUT | IDLE | DISABLED | CYCLING
    a2345/<unit>/ports/<c1..a2>/power         -> watts (float)
    a2345/<unit>/ports/<c1..a2>/voltage       -> volts (float)
    a2345/<unit>/ports/<c1..a2>/current       -> amps (float)
    a2345/<unit>/ports/<c1..a2>/enabled       -> ON | OFF | UNKNOWN
    a2345/<unit>/ports/<c1..a2>/label         -> user label (or empty)
  Subscribe:
    a2345/<unit>/ports/<port_or_label>/set    -> "ON" | "OFF" | "1" | "0"
    a2345/<unit>/ports/<port_or_label>/cycle  -> seconds (e.g. "7", default "3")
"""

from __future__ import annotations

import asyncio
import json
import logging
import ssl
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from a2345_config import MqttConfig

_LOGGER = logging.getLogger("a2345d.mqtt")


class MqttBridge:
    def __init__(self, cfg: MqttConfig, controllers: dict[str, Any]) -> None:
        self.cfg = cfg
        self.controllers = controllers
        self._stop = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    def start(self) -> None:
        if not self.cfg.enabled:
            return
        self._task = asyncio.create_task(self._run_loop(), name="a2345d-mqtt")

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

    async def _run_loop(self) -> None:
        try:
            import aiomqtt  # type: ignore[import-not-found]
        except ImportError:
            _LOGGER.error(
                "MQTT bridge enabled in config, but `aiomqtt` is not installed. "
                "Install it with: ./.venv/bin/pip install aiomqtt"
            )
            return

        prefix = self.cfg.topic_prefix
        backoff = 2.0

        while not self._stop.is_set():
            try:
                tls_ctx = ssl.create_default_context() if self.cfg.tls else None
                first_unit = next(iter(self.controllers.keys()), "default")
                will = aiomqtt.Will(
                    topic=f"{prefix}/{first_unit}/availability",
                    payload="offline",
                    qos=1,
                    retain=True,
                )
                async with aiomqtt.Client(
                    hostname=self.cfg.host,
                    port=self.cfg.port,
                    username=self.cfg.username or None,
                    password=self.cfg.password or None,
                    tls_context=tls_ctx,
                    will=will,
                ) as client:
                    backoff = 2.0
                    _LOGGER.info("Connected to local MQTT broker %s:%d", self.cfg.host, self.cfg.port)
                    for uid in self.controllers:
                        await client.publish(f"{prefix}/{uid}/availability", "online", qos=1, retain=True)
                        await client.subscribe(f"{prefix}/{uid}/ports/+/set")
                        await client.subscribe(f"{prefix}/{uid}/ports/+/cycle")

                    pub_task = asyncio.create_task(self._publish_loop(client), name="a2345d-mqtt-pub")
                    try:
                        async for msg in client.messages:
                            await self._handle_message(str(msg.topic), msg.payload)
                    finally:
                        pub_task.cancel()
                        try:
                            await pub_task
                        except asyncio.CancelledError:
                            pass
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                _LOGGER.warning("MQTT connection error (%s); retrying in %.0fs", exc, backoff)
                try:
                    await asyncio.wait_for(self._stop.wait(), timeout=backoff)
                except asyncio.TimeoutError:
                    pass
                backoff = min(30.0, backoff * 2.0)

    async def _publish_loop(self, client: Any) -> None:
        prefix = self.cfg.topic_prefix
        interval = max(0.5, float(self.cfg.publish_interval_s))
        while not self._stop.is_set():
            for uid, ctrl in self.controllers.items():
                snap = ctrl.snapshot()
                await client.publish(
                    f"{prefix}/{uid}/availability",
                    "online" if snap["ble"]["connected"] else "offline",
                    retain=True,
                )
                await client.publish(
                    f"{prefix}/{uid}/status",
                    json.dumps(snap),
                    retain=True,
                )
                for port_id, pinfo in snap["ports"].items():
                    base = f"{prefix}/{uid}/ports/{port_id.lower()}"
                    await client.publish(f"{base}/state", pinfo["state"], retain=True)
                    await client.publish(f"{base}/power", f"{pinfo['power_w']:.2f}", retain=True)
                    await client.publish(f"{base}/voltage", f"{pinfo['voltage_v']:.3f}", retain=True)
                    await client.publish(f"{base}/current", f"{pinfo['current_a']:.3f}", retain=True)
                    en_str = "ON" if pinfo["enabled"] is True else ("OFF" if pinfo["enabled"] is False else "UNKNOWN")
                    await client.publish(f"{base}/enabled", en_str, retain=True)
                    await client.publish(f"{base}/label", pinfo["label"], retain=True)
            await asyncio.sleep(interval)

    async def _handle_message(self, topic: str, payload: Any) -> None:
        prefix = self.cfg.topic_prefix
        parts = topic.split("/")
        prefix_parts = prefix.split("/")
        if parts[: len(prefix_parts)] != prefix_parts:
            return
        rest = parts[len(prefix_parts) :]
        # Expected: [<unit>, "ports", <port_or_label>, "set"|"cycle"]
        if len(rest) != 4 or rest[1] != "ports":
            return
        uid, _, port_ref, action = rest
        ctrl = self.controllers.get(uid)
        if ctrl is None:
            return
        text = payload.decode("utf-8", errors="replace").strip() if isinstance(payload, (bytes, bytearray)) else str(payload).strip()
        try:
            if action == "set":
                low = text.lower()
                if low in ("on", "1", "true"):
                    await ctrl.set_port(port_ref, True, source="mqtt")
                elif low in ("off", "0", "false"):
                    await ctrl.set_port(port_ref, False, source="mqtt")
            elif action == "cycle":
                secs = float(text) if text else 3.0
                await ctrl.start_cycle(port_ref, off_seconds=secs, source="mqtt")
        except Exception as exc:  # noqa: BLE001
            _LOGGER.warning("MQTT command failed (%s -> %r): %s", topic, text, exc)
