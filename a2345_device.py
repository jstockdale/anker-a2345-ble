"""A2345 (Anker Prime Charger 250W) BLE device wrapper with dual 4303 + ca00 decoding.

Fixes the upstream SolixBLE 4.0.0b5 bug where ca00 (0a00 full config responses)
were fed into the 4303 telemetry slot (shifting ports by +2 tags), while cleanly
extracting true per-channel port switch states (aa..ae), countdown timers,
screen brightness, and charging mode from ca00.
"""

from __future__ import annotations

import logging
import struct
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from SolixBLE import PrimeCharger250w

_LOGGER = logging.getLogger(__name__)

# Switchable channel order in A2345 firmware (0..4)
SWITCH_CHANNELS = ("C1", "C2", "C3", "C4", "A1A2")
ALL_PORTS = ("C1", "C2", "C3", "C4", "A1", "A2")

# Physical port -> switchable channel
PORT_TO_SWITCH_CHANNEL: dict[str, str] = {
    "C1": "C1",
    "C2": "C2",
    "C3": "C3",
    "C4": "C4",
    "A1": "A1A2",
    "A2": "A1A2",
    "A1A2": "A1A2",
}

PORT_MAX_WATTS: dict[str, float] = {
    "C1": 140.0,
    "C2": 100.0,
    "C3": 100.0,
    "C4": 100.0,
    "A1": 22.5,
    "A2": 22.5,
}

# Tags for the 6 port telemetry blocks in 4303 vs ca00
_TAGS_4303: tuple[tuple[str, str], ...] = (
    ("C1", "a2"),
    ("C2", "a3"),
    ("C3", "a4"),
    ("C4", "a5"),
    ("A1", "a6"),
    ("A2", "a7"),
)
_TAGS_CA00_PORTS: tuple[tuple[str, str], ...] = (
    ("C1", "a4"),
    ("C2", "a5"),
    ("C3", "a6"),
    ("C4", "a7"),
    ("A1", "a8"),
    ("A2", "a9"),
)
_TAGS_CA00_SWITCHES: tuple[tuple[str, str], ...] = (
    ("C1", "aa"),
    ("C2", "ab"),
    ("C3", "ac"),
    ("C4", "ad"),
    ("A1A2", "ae"),
)

CHARGING_MODES: dict[int, str] = {
    1: "AI Power Mode",
    2: "Port Priority Mode",
    3: "Dual-Laptop Mode",
    4: "Low-Current Mode",
    5: "Custom Mode",
}


def infer_pd_tier(voltage_v: float, active: bool) -> str | None:
    if not active or voltage_v < 2.0:
        return None
    if voltage_v >= 24.0:
        return "28V PD3.1"
    if voltage_v >= 17.5:
        return "20V PD"
    if voltage_v >= 13.5:
        return "15V PD"
    if voltage_v >= 11.0:
        return "12V"
    if voltage_v >= 7.5:
        return "9V PD"
    return "5V"


@dataclass
class PortMetrics:
    port: str
    output_active: bool = False
    raw_status: int = 0
    voltage_v: float = 0.0
    current_a: float = 0.0
    power_w: float = 0.0


@dataclass
class ChannelConfig:
    channel: str
    enabled: bool | None = None
    timer_active: bool = False
    timer_duration_s: int = 0
    timer_remaining_s: int = 0


@dataclass
class ChargerConfigState:
    channels: dict[str, ChannelConfig] = field(
        default_factory=lambda: {ch: ChannelConfig(channel=ch) for ch in SWITCH_CHANNELS}
    )
    brightness_pct: int | None = None
    charging_mode_id: int | None = None
    charging_mode: str | None = None
    custom_caps_w: dict[str, int] = field(default_factory=dict)
    sw_version_hex: str | None = None
    updated_utc: str | None = None
    updated_mono: float = 0.0


def _param_raw_bytes(param: Any) -> bytes:
    """Extract raw bytes (including leading type byte) from a SolixBLE Parameter."""
    val = getattr(param, "value_legacy", None)
    if isinstance(val, (bytes, bytearray)):
        return bytes(val)
    if isinstance(param, (bytes, bytearray)):
        return bytes(param)
    return b""


def parse_port_block(port: str, raw: bytes) -> PortMetrics | None:
    """Parse an 8-byte A2345 port block: [type=04][status][V_mV:u16le][I_mA:u16le][P_cW:u16le]."""
    if len(raw) < 8:
        return None
    status = raw[1]
    voltage_mv, current_ma, power_cw = struct.unpack_from("<HHH", raw, 2)
    return PortMetrics(
        port=port,
        output_active=(status == 1),
        raw_status=status,
        voltage_v=round(voltage_mv / 1000.0, 3),
        current_a=round(current_ma / 1000.0, 3),
        power_w=round(power_cw / 100.0, 2),
    )


def parse_switch_block(channel: str, raw: bytes) -> ChannelConfig | None:
    """Parse a 20-byte A2345 ca00 port switch/timer block (tags aa..ae)."""
    if len(raw) < 2:
        return None
    enabled = bool(raw[1] != 0)
    timer_active = False
    timer_duration_s = 0
    timer_remaining_s = 0
    if len(raw) >= 19:
        timer_active = bool(raw[10] != 0)
        timer_duration_s = struct.unpack_from("<I", raw, 11)[0]
        timer_remaining_s = struct.unpack_from("<I", raw, 15)[0]
    return ChannelConfig(
        channel=channel,
        enabled=enabled,
        timer_active=timer_active,
        timer_duration_s=timer_duration_s,
        timer_remaining_s=timer_remaining_s,
    )


def is_ca00_config_frame(parameters: Any) -> bool:
    """Return True if a SolixBLE ParameterDict is a ca00 (0a00) full config frame."""
    try:
        has_switches = all(k in parameters for k in ("aa", "ab", "ac", "ad", "ae"))
        if has_switches:
            return True
        if "a2" in parameters and len(_param_raw_bytes(parameters["a2"])) == 3:
            return True
    except Exception:  # noqa: BLE001
        return False
    return False


def parse_ca00_parameters(parameters: Any) -> tuple[dict[str, PortMetrics], ChargerConfigState]:
    """Decode ports (a4..a9), switch states (aa..ae), brightness (b3), mode (b8) from ca00."""
    ports: dict[str, PortMetrics] = {}
    for port_name, tag in _TAGS_CA00_PORTS:
        if tag in parameters:
            m = parse_port_block(port_name, _param_raw_bytes(parameters[tag]))
            if m is not None:
                ports[port_name] = m

    cfg = ChargerConfigState(
        updated_utc=datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        updated_mono=time.monotonic(),
    )
    for ch_name, tag in _TAGS_CA00_SWITCHES:
        if tag in parameters:
            ch = parse_switch_block(ch_name, _param_raw_bytes(parameters[tag]))
            if ch is not None:
                cfg.channels[ch_name] = ch

    if "a2" in parameters:
        raw_ver = _param_raw_bytes(parameters["a2"])
        if len(raw_ver) >= 3:
            cfg.sw_version_hex = raw_ver[1:].hex()

    if "b1" in parameters:
        raw_b1 = _param_raw_bytes(parameters["b1"])
        if len(raw_b1) >= 2:
            mode_id = int(raw_b1[1])
            cfg.charging_mode_id = mode_id
            cfg.charging_mode = CHARGING_MODES.get(mode_id, f"Mode {mode_id}")

    if "b3" in parameters:
        raw_b3 = _param_raw_bytes(parameters["b3"])
        if len(raw_b3) >= 2:
            cfg.brightness_pct = int(raw_b3[1])

    if "b8" in parameters:
        raw_b8 = _param_raw_bytes(parameters["b8"])
        # b8 carries custom profile number (b8[1]), auto-exit switch (b8[2]), and 5 per-port custom caps
        if len(raw_b8) >= 8:
            cfg.custom_caps_w = {
                "C1": int(raw_b8[3]),
                "C2": int(raw_b8[4]),
                "C3": int(raw_b8[5]),
                "C4": int(raw_b8[6]),
                "A1A2": int(raw_b8[7]),
            }

    return ports, cfg


def parse_4303_parameters(parameters: Any) -> dict[str, PortMetrics]:
    """Decode live 1Hz 4303 port blocks (a2..a7 -> C1..C4, A1, A2)."""
    ports: dict[str, PortMetrics] = {}
    for port_name, tag in _TAGS_4303:
        if tag in parameters:
            m = parse_port_block(port_name, _param_raw_bytes(parameters[tag]))
            if m is not None:
                ports[port_name] = m
    return ports


class A2345Charger(PrimeCharger250w):
    """Enhanced PrimeCharger250w separating ca00 config frames from 4303 live telemetry."""

    _TELEMETRY_COMMANDS = ("4303", "ca00")

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.ports: dict[str, PortMetrics] = {p: PortMetrics(port=p) for p in ALL_PORTS}
        self.config_state: ChargerConfigState = ChargerConfigState()
        self.last_telemetry_mono: float = 0.0
        self.last_telemetry_utc: str | None = None
        self.telemetry_frames: int = 0
        self.config_frames: int = 0

    async def _process_telemetry(self, parameters: Any) -> None:
        now_mono = time.monotonic()
        now_utc = datetime.now(timezone.utc).isoformat(timespec="milliseconds")

        if is_ca00_config_frame(parameters):
            ca_ports, cfg = parse_ca00_parameters(parameters)
            self.config_state = cfg
            self.config_frames += 1
            # Populate initial port metrics from ca00 only if no 4303 has arrived yet
            if self.telemetry_frames == 0 and ca_ports:
                for p, m in ca_ports.items():
                    self.ports[p] = m
                self.last_telemetry_mono = now_mono
                self.last_telemetry_utc = now_utc
            # Never overwrite self._data with ca00 (avoids SolixBLE's +2 port-shift bug)
            self._last_data_timestamp = datetime.now()
            self._run_state_changed_callbacks()
            return

        live_ports = parse_4303_parameters(parameters)
        if live_ports:
            for p, m in live_ports.items():
                self.ports[p] = m
            self.last_telemetry_mono = now_mono
            self.last_telemetry_utc = now_utc
            self.telemetry_frames += 1
            await super()._process_telemetry(parameters)
        else:
            _LOGGER.debug("Ignoring unrecognized telemetry frame keys=%s", list(parameters.keys()))

    @property
    def has_telemetry(self) -> bool:
        return self.telemetry_frames > 0 or self.config_frames > 0

    @property
    def total_power_w(self) -> float:
        return round(sum(m.power_w for m in self.ports.values()), 2)

    async def request_config(self) -> None:
        """Send 0x4200 (getMiniChargeAllDeviceInfoReq) to refresh ca00 switch/config state."""
        await self._send_command(
            "4200",
            {
                "a1": {
                    "key": bytes.fromhex("a1"),
                    "type": None,
                    "value": bytes.fromhex("21"),
                },
            },
        )

    async def set_port(self, port: str, on: bool) -> None:
        ch = PORT_TO_SWITCH_CHANNEL[port.upper().replace("/", "")]
        dispatch = {
            ("C1", True): self.turn_usb_c1_on,
            ("C1", False): self.turn_usb_c1_off,
            ("C2", True): self.turn_usb_c2_on,
            ("C2", False): self.turn_usb_c2_off,
            ("C3", True): self.turn_usb_c3_on,
            ("C3", False): self.turn_usb_c3_off,
            ("C4", True): self.turn_usb_c4_on,
            ("C4", False): self.turn_usb_c4_off,
            ("A1A2", True): self.turn_usb_a1_a2_on,
            ("A1A2", False): self.turn_usb_a1_a2_off,
        }
        await dispatch[(ch, on)]()
        # Optimistically update local config cache, then request authoritative ca00
        if ch in self.config_state.channels:
            self.config_state.channels[ch].enabled = on

    async def set_timer(self, port: str, seconds: int) -> None:
        ch = PORT_TO_SWITCH_CHANNEL[port.upper().replace("/", "")]
        dispatch = {
            "C1": self.set_timer_usb_c1,
            "C2": self.set_timer_usb_c2,
            "C3": self.set_timer_usb_c3,
            "C4": self.set_timer_usb_c4,
            "A1A2": self.set_timer_usb_a1_a2,
        }
        await dispatch[ch](max(0, int(seconds)))

    def port_enabled(self, port: str) -> bool | None:
        ch = PORT_TO_SWITCH_CHANNEL[port.upper().replace("/", "")]
        cfg = self.config_state.channels.get(ch)
        return cfg.enabled if cfg is not None else None

    def port_timer_info(self, port: str) -> dict[str, Any]:
        ch = PORT_TO_SWITCH_CHANNEL[port.upper().replace("/", "")]
        cfg = self.config_state.channels.get(ch)
        if cfg is None:
            return {"active": False, "duration_s": 0, "remaining_s": 0}
        return {
            "active": cfg.timer_active,
            "duration_s": cfg.timer_duration_s,
            "remaining_s": cfg.timer_remaining_s,
        }
