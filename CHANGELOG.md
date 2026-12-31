# Changelog

## v0.2.1 (2026-12-30)

Field-hardened unattended power cycling, explicit `telemetry` CLI command, stale-frame detection, UTC millisecond logging, and exit-code verification (incorporating real-bench feedback).

### Added
- **`./a2345 telemetry` CLI command:** First-class alias of `watch` for continuous live telemetry monitoring (`--plain`, `--jsonl`, `--interval`, `--duration`, `--log`).
- **`./a2345 cycle --json`:** Emits a complete machine-readable cycle report including `before`, `after`, per-second `samples` across all 6 ports, `neighbor_changes`, `restored_on`, `verified`, and `errors`.
- **Post-`--settle` verification & exit codes:** `cycle` now checks that the target port returned to `OUTPUT` (use `--allow-idle` for unplugged ports or `--no-verify` to bypass), that no non-target port changed state during the cycle, and that the final telemetry frame is fresh — exiting `0` on clean recovery and `1` otherwise.
- **All-6-port 1 Hz monitoring & neighbor-change alerts:** Every per-second line during `cycle` (and `telemetry --plain`) now prints all 6 ports (`C1`–`C4`, `A1`, `A2`) regardless of wattage and explicitly flags any non-target port whose state changes vs. the `before` snapshot (`[ALERT NEIGHBOR: ...]`).
- **Stale telemetry detection (`--stale-after`, default `2.0s`):** Tracks exact `4303` frame arrival age on every line and table (`age=0.3s` or `[STALE 4.2s]`), preventing cached frames from looking live if BLE stalls.
- **Absolute UTC timestamps with milliseconds & line-buffered output:** Every per-second line and table header includes ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SS.mmmZ`) alongside relative `[+t.ts]`, and stdout/stderr are line-buffered (`reconfigure(line_buffering=True)`) with `flush=True` everywhere.

### Fixed & Hardened
- **Restore-ON guarantee during `cycle`:**
  - Direct-BLE `cycle` now wraps the OFF window in `try/finally`, traps `SIGINT` and `SIGTERM`, and runs `_restore_port_on_with_retry()` (up to 3 full BLE scan + reconnect attempts) so a link drop or signal cannot leave a port stuck OFF.
  - `a2345d` `_finish_cycle()` now retries ON up to 20 times (every 2 s) on transient BLE disconnects, only clearing `pending_cycles` from `state.json` after ON succeeds, and `ChargerController.stop()` attempts immediate emergency ON restore on shutdown mid-cycle.
- **Clearer `--help`:** Explicitly states `cycle` defaults (`3.0s` off, `3.0s` settle) and new verification/JSON flags.
- **Permissions guidance:** Documented recommended `chmod 755` / `go-w` permissions for the checkout and `.venv`, keeping `.client_token` and `state.json` at `600`.

## v0.2.0 (2026-12-30)

Persistent offline BLE service, live telemetry web dashboard, true `ca00` switch-state decoding, and continuous `watch` mode.

### Added
- **Persistent BLE Daemon (`a2345d` / `a2345d.py`):**
  - Owns the single BLE link per charger with automatic keep-alive, stall-detecting telemetry watchdog, exponential-backoff reconnect, and multi-unit support (`config.toml`).
  - Local HTTP/JSON/SSE API (`127.0.0.1:8234` by default, optional Unix socket, optional bearer token auth with automatic non-loopback LAN safety guard).
  - Crash-safe `cycle` state machine (persists pending resume timestamps to `state.json` so interrupted cycles always restore ON).
  - 30-minute 1 Hz rolling telemetry history buffer, command/BLE audit log, Prometheus `/metrics` endpoint, and optional local MQTT bridge (`a2345_mqtt.py`).
  - `systemd` system and user unit files in `deploy/`.
- **Embedded Live Telemetry Web UI (`web_ui.html`):**
  - Air-gapped, zero-dependency dark-mode dashboard served at `/` over 1 Hz SSE.
  - 250W segmented load bar, 5m/15m/30m multi-port live Canvas power chart, per-port sparklines, PD voltage tier badges, inline click-to-edit port labels (or clear back to bare `C1`–`C4`), port lockouts, guarded `ON`/`OFF`/`Cycle` controls, and live audit log.
- **Dual `ca00` + `4303` Decoder (`a2345_device.py`):**
  - Decodes `ca00` (`0a00` config responses) without overwriting `4303` telemetry, exposing true per-channel switch states (`OUTPUT` / `IDLE` / `DISABLED` / `CYCLING`), hardware timers, display brightness, charging mode, and firmware version.
- **Upgraded `./a2345` Thin-Client (`a2345_ctl.py`):**
  - Auto-connects to `a2345d` for ~60 ms responses with transparent direct-BLE fallback (`--direct`).
  - Added `./a2345 watch` (`--interval`, `--duration`, `--plain`, `--jsonl`, `--log`) for extended terminal monitoring.
  - Added `./a2345 label <port> <name|--clear>`, `./a2345 protect <port> <on|off>`, `./a2345 timer`, and `./a2345 events`.
- **Tests:** Added `test_v02_daemon.py` covering real `ca00`/`4303` decoding, runtime label/protection/cycle state persistence, and `aiohttp` API + auth + `423 Locked` integration tests.

## v0.1.0 (2026-12-30)

Initial open-source release.

### Added
- `./a2345` offline Linux BLE CLI (`a2345_ctl.py`) for the Anker Prime Charger 250W (`A2345`).
- `anker_a2345_probe.py`, `ff09_proto.py`, and `test_ff09_proto.py` low-level BLE/FF09 toolkit.
