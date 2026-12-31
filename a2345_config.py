"""Configuration (config.toml) and mutable runtime state (state.json) for a2345d / a2345.

Supports:
- Zero-config startup using .default_mac + .client_token
- Multi-unit configuration via config.toml
- Dynamic per-port device labels (easy to rename or clear back to bare port names C1..C4/A1/A2)
- Per-port safety lockouts (protected=true)
- Crash-safe pending power-cycle recovery timestamps
"""

from __future__ import annotations

import ipaddress
import json
import os
import secrets
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from a2345_device import ALL_PORTS, PORT_TO_SWITCH_CHANNEL, SWITCH_CHANNELS

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = BASE_DIR / "config.toml"
DEFAULT_STATE_PATH = BASE_DIR / "state.json"
DEFAULT_HISTORY_PATH = BASE_DIR / "history.json"
DEFAULT_MAC_PATH = BASE_DIR / ".default_mac"
DEFAULT_TOKEN_PATH = BASE_DIR / ".client_token"
DEFAULT_API_TOKEN_PATH = BASE_DIR / ".api_token"


def is_loopback_host(host: str) -> bool:
    h = host.strip().lower()
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _write_text_0600(path: Path, content: str) -> None:
    """Atomically write text file with strict 0600 permissions from creation."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.chmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    tmp.replace(path)


def load_or_create_token(path: Path, *, nbytes: int = 16) -> str:
    if path.exists():
        tok = path.read_text(encoding="utf-8").strip()
        if tok:
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            return tok
    tok = secrets.token_hex(nbytes)
    _write_text_0600(path, tok + "\n")
    return tok


def load_api_token_if_present(path: Path = DEFAULT_API_TOKEN_PATH) -> str:
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    return ""


@dataclass
class PortMeta:
    label: str = ""
    protected: bool = False


@dataclass
class UnitConfig:
    id: str
    mac: str
    name: str = ""
    token_file: Path = DEFAULT_TOKEN_PATH
    adapter: str | None = None
    default_ports: dict[str, PortMeta] = field(default_factory=dict)


@dataclass
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 8234
    unix_socket: str = ""
    auth_token: str = ""
    allow_insecure_lan: bool = False
    history_seconds: int = 86400  # 24 hours @ 1 Hz
    stale_after_seconds: float = 20.0
    event_log_path: str = ""


@dataclass
class MqttConfig:
    enabled: bool = False
    host: str = "127.0.0.1"
    port: int = 1883
    username: str = ""
    password: str = ""
    tls: bool = False
    topic_prefix: str = "a2345"
    publish_interval_s: float = 1.0


@dataclass
class AppConfig:
    server: ServerConfig = field(default_factory=ServerConfig)
    mqtt: MqttConfig = field(default_factory=MqttConfig)
    units: list[UnitConfig] = field(default_factory=list)
    state_file: Path = DEFAULT_STATE_PATH
    history_file: Path | None = DEFAULT_HISTORY_PATH


def _resolve_path(raw: str, base_dir: Path) -> Path:
    p = Path(raw)
    return p if p.is_absolute() else (base_dir / p)


def load_config(config_path: Path | None = None) -> AppConfig:
    """Load config.toml if present; otherwise construct sensible zero-config defaults."""
    cfg_path = config_path or DEFAULT_CONFIG_PATH
    base_dir = cfg_path.resolve().parent if cfg_path.exists() else BASE_DIR
    raw: dict[str, Any] = {}
    if cfg_path.exists():
        raw = tomllib.loads(cfg_path.read_text(encoding="utf-8"))

    srv_raw = raw.get("server", {})
    server = ServerConfig(
        host=str(srv_raw.get("host", "127.0.0.1")),
        port=int(srv_raw.get("port", 8234)),
        unix_socket=str(srv_raw.get("unix_socket", "")),
        auth_token=str(srv_raw.get("auth_token", os.environ.get("A2345_AUTH_TOKEN", ""))),
        allow_insecure_lan=bool(srv_raw.get("allow_insecure_lan", False)),
        history_seconds=int(srv_raw.get("history_seconds", 86400)),
        stale_after_seconds=float(srv_raw.get("stale_after_seconds", 20.0)),
        event_log_path=str(srv_raw.get("event_log_path", "")),
    )

    mqtt_raw = raw.get("mqtt", {})
    mqtt = MqttConfig(
        enabled=bool(mqtt_raw.get("enabled", False)),
        host=str(mqtt_raw.get("host", "127.0.0.1")),
        port=int(mqtt_raw.get("port", 1883)),
        username=str(mqtt_raw.get("username", "")),
        password=str(mqtt_raw.get("password", os.environ.get("A2345_MQTT_PASSWORD", ""))),
        tls=bool(mqtt_raw.get("tls", False)),
        topic_prefix=str(mqtt_raw.get("topic_prefix", "a2345")).strip("/") or "a2345",
        publish_interval_s=float(mqtt_raw.get("publish_interval_s", 1.0)),
    )

    state_file = _resolve_path(str(raw.get("state_file", DEFAULT_STATE_PATH.name)), base_dir)
    raw_hist_file = raw.get("history_file", DEFAULT_HISTORY_PATH.name)
    history_file = _resolve_path(str(raw_hist_file), base_dir) if str(raw_hist_file).strip() else None

    units: list[UnitConfig] = []
    units_raw = raw.get("units", [])
    if isinstance(units_raw, dict):
        items = [{"id": k, **v} for k, v in units_raw.items()]
    elif isinstance(units_raw, list):
        items = units_raw
    else:
        items = []

    for idx, item in enumerate(items):
        mac = str(item.get("mac", "")).strip()
        if not mac:
            continue
        uid = str(item.get("id", f"unit{idx + 1}")).strip()
        name = str(item.get("name", uid)).strip()
        tok_file = _resolve_path(str(item.get("token_file", ".client_token")), base_dir)
        adapter = item.get("adapter") or None
        default_ports: dict[str, PortMeta] = {}
        for pkey, pval in (item.get("ports") or {}).items():
            norm = pkey.strip().upper().replace("/", "")
            if norm in ALL_PORTS or norm == "A1A2":
                if isinstance(pval, str):
                    default_ports[norm] = PortMeta(label=pval.strip(), protected=False)
                elif isinstance(pval, dict):
                    default_ports[norm] = PortMeta(
                        label=str(pval.get("label", "")).strip(),
                        protected=bool(pval.get("protected", False)),
                    )
        units.append(
            UnitConfig(
                id=uid,
                mac=mac,
                name=name,
                token_file=tok_file,
                adapter=adapter,
                default_ports=default_ports,
            )
        )

    if not units and DEFAULT_MAC_PATH.exists():
        mac = DEFAULT_MAC_PATH.read_text(encoding="utf-8").strip()
        if mac:
            units.append(
                UnitConfig(
                    id="default",
                    mac=mac,
                    name="Anker Prime 250W",
                    token_file=DEFAULT_TOKEN_PATH,
                )
            )

    return AppConfig(server=server, mqtt=mqtt, units=units, state_file=state_file, history_file=history_file)


class RuntimeStateStore:
    """Thread/async-safe JSON persistence for dynamic port labels, lockouts, and pending cycles."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._data: dict[str, Any] = {"units": {}}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        try:
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                self._data = loaded
                self._data.setdefault("units", {})
        except Exception:  # noqa: BLE001
            self._data = {"units": {}}

    def _save(self) -> None:
        _write_text_0600(self.path, json.dumps(self._data, indent=2, sort_keys=True) + "\n")

    def _unit_bucket(self, unit_id: str) -> dict[str, Any]:
        units = self._data.setdefault("units", {})
        bucket = units.setdefault(unit_id, {})
        bucket.setdefault("ports", {})
        bucket.setdefault("pending_cycles", {})
        return bucket

    def get_port_meta(
        self,
        unit_id: str,
        port: str,
        defaults: dict[str, PortMeta] | None = None,
    ) -> PortMeta:
        p = port.upper().replace("/", "")
        bucket = self._unit_bucket(unit_id)["ports"]
        if p in bucket:
            entry = bucket[p]
            return PortMeta(
                label=str(entry.get("label", "")),
                protected=bool(entry.get("protected", False)),
            )
        if defaults and p in defaults:
            return PortMeta(label=defaults[p].label, protected=defaults[p].protected)
        return PortMeta()

    def update_port_meta(
        self,
        unit_id: str,
        port: str,
        *,
        label: str | None = None,
        protected: bool | None = None,
        defaults: dict[str, PortMeta] | None = None,
    ) -> PortMeta:
        p = port.upper().replace("/", "")
        if p not in ALL_PORTS and p != "A1A2":
            raise ValueError(f"Unknown port: {port!r}")
        cur = self.get_port_meta(unit_id, p, defaults=defaults)
        new_label = cur.label if label is None else label.strip()
        new_prot = cur.protected if protected is None else bool(protected)
        self._unit_bucket(unit_id)["ports"][p] = {
            "label": new_label,
            "protected": new_prot,
        }
        self._save()
        return PortMeta(label=new_label, protected=new_prot)

    def resolve_port_or_label(
        self,
        unit_id: str,
        query: str,
        *,
        for_switching: bool = False,
        defaults: dict[str, PortMeta] | None = None,
    ) -> str:
        """Resolve either a port ID (c1..c4, a1, a2, a1a2) OR an assigned device label."""
        raw = query.strip()
        norm = raw.upper().replace("/", "")
        if norm in ALL_PORTS:
            return PORT_TO_SWITCH_CHANNEL[norm] if for_switching else norm
        if norm == "A1A2":
            return "A1A2"

        target = raw.lower()
        matches: list[str] = []
        for port in ALL_PORTS:
            meta = self.get_port_meta(unit_id, port, defaults=defaults)
            if meta.label and meta.label.lower() == target:
                matches.append(port)
        if len(matches) == 1:
            p = matches[0]
            return PORT_TO_SWITCH_CHANNEL[p] if for_switching else p
        if len(matches) > 1:
            raise ValueError(f"Ambiguous label {query!r} matches ports {matches}; use the port ID instead")

        valid = ", ".join(SWITCH_CHANNELS if for_switching else ALL_PORTS)
        raise ValueError(f"Unknown port or label {query!r} (valid port IDs: {valid})")

    def set_pending_cycle(self, unit_id: str, channel: str, resume_epoch: float) -> None:
        self._unit_bucket(unit_id)["pending_cycles"][channel] = float(resume_epoch)
        self._save()

    def clear_pending_cycle(self, unit_id: str, channel: str) -> None:
        pc = self._unit_bucket(unit_id)["pending_cycles"]
        if channel in pc:
            del pc[channel]
            self._save()

    def get_pending_cycles(self, unit_id: str) -> dict[str, float]:
        return dict(self._unit_bucket(unit_id)["pending_cycles"])
