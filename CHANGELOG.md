# Changelog

## v0.2.5 (2027-01-01)

Hardened BlueZ stale-link self-healing and instant clean shutdown with active SSE clients.

### Hardened & Fixed
- **Automatic BlueZ stale-device self-healing (`a2345d.py`):** Added native system D-Bus `_bluez_cleanup_device()` (`org.bluez.Device1.Disconnect` + escalating `org.bluez.Adapter1.RemoveDevice`) using `dbus-fast` (zero subprocesses, works inside `NoNewPrivileges=yes`). Automatically clears wedged BlueZ `LE.Connected=yes` / GATT cache states on BLE scan misses, disconnect timeouts, telemetry stalls, manual reconnects, and `[org.bluez.Error.Failed] Not connected` errors, recording `ble_bluez_cleanup` audit events.
- **Instant clean shutdown with open SSE tabs (`a2345d.py`, `deploy/`):** Added `app["shutdown_ev"]` wakeup in `handle_stream()` + bounded timeouts on Bleak disconnect (`6s`) and HTTP runner cleanup (`8s`), plus `TimeoutStopSec=15` in `deploy/a2345d*.service`, so `systemctl --user restart a2345d` finishes cleanly in `< 1s` even with live browser tabs open (no more 90 s `stop-sigterm` timeout / `SIGKILL`).
- **Tests:** Added regression tests in `test_v02_daemon.py` covering BlueZ cleanup escalation (`Disconnect` → `RemoveDevice` on repeated misses & `Not connected`) and immediate SSE EOF on shutdown.

## v0.2.4 (2026-12-31)

Hybrid restart history checkpoints: full 1 Hz fidelity for the last 60 minutes + 5-second rollups across 24 hours.

### Improved
- **Hybrid `history.json` checkpoints (`a2345d.py`):** Preserves **full 1-second raw resolution for the most recent 60 minutes** (`HISTORY_CHECKPOINT_RAW_S = 3600`) and uses **5-second rollups** (`HISTORY_CHECKPOINT_BUCKET_S = 5`, upgraded from `15s`) for older history up to 24 hours — so `5m`, `15m`, `30m`, and `1h` stay completely sharp even across daemon restarts, while `3h`–`24h` retain full sub-bucket detail (~1.9 MB max on disk, mode `0600`).

## v0.2.3 (2026-12-31)

24-hour telemetry history (`5m` to `24h`), server-side bucketed downsampling, restart-persistent `0600` checkpoints, and upgraded interactive Web UI charts.

### Added
- **24-hour compact history ring buffer (`a2345d.py`, `a2345_config.py`):**
  - Increased default `server.history_seconds` from `1800` (30 min) to **`86400` (24 hours @ 1 Hz)** using compact 20-element tuple rows for low memory footprint.
  - Added periodic 15-second atomic `0600` history checkpoints (`history.json`, saved every 60 s and on clean shutdown) so 24-hour charts survive daemon restarts and reboots.
- **On-demand server-side downsampling (`GET /api/history`):**
  - Supports `?minutes=` up to `1440` (24 h) and `?max_points=` (default `720`; `0` for raw 1 Hz export), returning `bucket_s`, `raw_count`, `buffered_seconds`, and `max_history_seconds` alongside `samples`.
- **Upgraded Web UI telemetry chart (`web_ui.html`):**
  - Expanded time windows to **`5m` · `15m` · `30m` · `1h` · `3h` · `6h` · `12h` · `24h`** (selection remembered in `localStorage`).
  - Added local X-axis timestamp ticks (`HH:MM:SS` / `HH:MM`), vertical gridlines, resolution & buffered-span indicator, gap-aware line rendering for offline periods, interactive hover crosshair + tooltip, and live incremental SSE bucketing for long windows.
- **Tests:** Added 24-hour downsampling, raw export, and `0600` checkpoint restart-recovery tests in `test_v02_daemon.py`.

## v0.2.2 (2026-12-30)

Security hardening (localhost CSRF defense + default bearer auth), pending-cycle recovery fix, per-channel cycle locking, `b1` charging mode fix, and smarter neighbor verification (addressing full `v0.2.1` code review).

### Security & Auth
- **Default bearer auth even on loopback:** `a2345d` now automatically generates and loads a `0600` `.api_token` on first run when `server.auth_token` is unset (opt out on loopback only with `--no-auth`). `./a2345` automatically reads `.api_token` / `config.toml` / `A2345_AUTH_TOKEN`.
- **CSRF defense on HTTP API:** Rejects requests with a foreign `Origin` (or `Origin: null`) and `Sec-Fetch-Site: cross-site` state changes with `403 Forbidden`, and requires `Content-Type: application/json` on all `POST`/`PATCH`/`PUT` routes (`415 Unsupported Media Type` otherwise), blocking simple-fetch/form browser CSRF even if auth is disabled.
- **Dropped `?token=` query parameter:** Bearer auth is now header-only (`Authorization: Bearer ...` with constant-time `secrets.compare_digest`). Upgraded `web_ui.html` SSE client from `EventSource` to an authenticated `fetch()` stream reader so tokens never appear in URLs, logs, or browser history.
- **Atomic `0600` state & token files:** `RuntimeStateStore._save()` (`state.json`) and `load_or_create_token()` (`.client_token`, `.api_token`) now open temp files directly with mode `0600` before atomic rename.
- **Clear CLI auth errors:** `./a2345` now detects HTTP `401` / auth rejection on a running daemon and fails immediately with an actionable message instead of silently falling back to direct BLE while `a2345d` holds the link.

### Fixed
- **Pending-cycle recovery no longer forgets stranded ports:** `ChargerController._recover_pending_cycles()` now retries ON up to 20× on transient BLE errors and only clears the pending record from `state.json` after ON succeeds (preserving it for the next reconnect if BLE drops again).
- **Per-channel cycle lock:** Added per-channel `asyncio.Lock` in `ChargerController.start_cycle()` closing the concurrent double-cycle race condition.
- **Neighbor check false-alarm fix:** `cycle` now distinguishes actual switch/disabled changes (`DISABLED`, `CYCLING`, or `enabled` flip → `[ALERT NEIGHBOR: ...]`, fails exit `1`) from natural load changes (`OUTPUT <-> IDLE` with switch still enabled → informational `[NOTE NEIGHBOR: ...]`, passes exit `0`).
- **Accurate `ca00` charging mode decoding (`b1`):** Decodes active charging mode (`usage_mode`: AI Power / Port Priority / Dual-Laptop / Low-Current / Custom) from tag `b1` instead of `b8[1]` (`custom_profile_number`).
- **Hardened `systemd` unit files & README hero banner:** Added `NoNewPrivileges=yes`, `UMask=0077`, explicit `--host 127.0.0.1 --port 8234`, and `ProtectSystem=strict` (system unit) in `deploy/`, documented `protected=true` as a mistake guard and MQTT broker ACL guidance, and updated `docs/assets/hero.jpg` to depict the real `A2345` alongside live telemetry & per-port toggle graphics.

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
