# anker-a2345-ble

<p align="center">
  <img src="docs/assets/hero.jpg" alt="Anker Prime 250W (A2345) offline Linux BLE controller and live telemetry illustration" width="100%">
</p>

Offline, unattended Linux Bluetooth LE (BlueZ) daemon, live telemetry web dashboard, CLI, and `FF09`/GATT toolkit for the **Anker Prime Charger (250W, 6 Ports, GaNPrime — Model `A2345`)**.

Provides affordable, deterministic, per-port hardware USB-C power cycling (**`C1`–`C4`**, up to 140W/100W PD), real-time voltage/current/wattage telemetry, and a local web/HTTP/SSE/MQTT/Prometheus interface on Linux—with **zero cloud, zero Wi-Fi, zero Anker account, and zero hardware modification**.

---

## Key Capabilities
- **Independent USB-C switching (`c1`–`c4`):** Cut VBUS cleanly to `0.000 V` and restore power on demand or on a timed cycle (`./a2345 cycle c3 7`), verified with **zero cross-port disturbance** on the other active ports.
- **Persistent BLE daemon (`a2345d`) + live telemetry webpage:** Holds a single auto-reconnecting BLE session with a stall-detecting watchdog and automatic BlueZ D-Bus stale-link self-healing (`Disconnect` + `RemoveDevice` on wedged GATT states), serves a zero-dependency dark-mode dashboard at `http://127.0.0.1:8234/` with **5m / 15m / 30m / 1h / 3h / 6h / 12h / 24h** rolling power charts & sparklines (hybrid 1s/5s persisted across restarts), and reduces CLI command latency from ~2–3 s to **~60 ms**.
- **True port switch-state decoding (`ca00` + `4303`):** Separates `ca00` (`0a00` config) from `4303` live 1 Hz telemetry so the CLI, API, and webpage cleanly distinguish **`OUTPUT`**, **`IDLE`** (enabled, unplugged), **`DISABLED`** (switched off in firmware), and **`CYCLING`**.
- **Flexible port naming & safety lockouts:** Leave ports as bare `C1`–`C4` / `A1` / `A2`, or assign/clear friendly device names anytime—live via CLI (`./a2345 label c3 "iPhone"` / `--clear`) or inline in the Web UI—and lock critical ports (`protected=true`) so neither agents nor humans accidentally cut power to them.
- **Continuous terminal monitoring (`./a2345 telemetry` / `./a2345 watch`):** Stream live 1 Hz hub telemetry in your terminal (full-screen redraw, scrolling `--plain` with UTC ms timestamps & frame age, or `--jsonl` + `--log file.jsonl`)—works via daemon SSE or standalone direct BLE.
- **Hardened unattended power cycling:** `cycle` traps `SIGINT`/`SIGTERM`, wraps the OFF window in `try/finally` with automatic BLE reconnect retries to restore ON, logs all 6 ports (`C1`–`C4`, `A1`, `A2`) with UTC millisecond timestamps and stale-frame detection, verifies `OUTPUT` recovery + unchanged neighbor ports before exiting `0`, and supports `--json`.
- **Local integrations included:** HTTP + JSON + SSE API, optional bearer token auth, Unix domain socket support, optional local **MQTT bridge** (e.g., Mosquitto), Prometheus `/metrics`, and `systemd` unit files.

> **Important hardware prerequisite:** The `A2345` stops advertising BLE while bound to Wi-Fi / the Anker mobile app. To use local offline BLE control, the charger must be unbound from the Anker app / Wi-Fi (remove it in the app, or factory-reset via the dial).

---

## Architecture

```mermaid
flowchart LR
    subgraph Clients["Local Clients & Automation"]
        WEB["Live Telemetry Web UI<br/>(HTTP + 1 Hz SSE, air-gapped)"]
        CLI["./a2345 CLI & watch<br/>(daemon-first, direct BLE fallback)"]
        MQTT["Local MQTT Broker<br/>(optional bridge)"]
        PROM["Prometheus /metrics"]
    end

    subgraph Daemon["a2345d Persistent Service (Linux / Ubuntu)"]
        API["aiohttp HTTP/SSE API<br/>(127.0.0.1 / Unix socket / Bearer auth)"]
        MGR["ChargerController<br/>(BLE lock, 24h ring buffer, watchdog,<br/>crash-safe cycles, state.json labels)"]
        DEV["A2345Charger (SolixBLE)<br/>(4303 telemetry + ca00 config/switches)"]
        BLUEZ["BlueZ / D-Bus (hci0)"]
        API <--> MGR <--> DEV <--> BLUEZ
    end

    subgraph Charger["Anker Prime 250W (A2345)"]
        ESP["ESP32-C3 BLE<br/>GATT 8c850001-..."]
        MCU["Synwit SWM34SRET6-50<br/>System & Power Controller"]
        PORTS["4x Independent USB-C PD (C1–C4)<br/>+ Paired USB-A (A1/A2)"]
        ESP <--> MCU <--> PORTS
    end

    WEB <--> API
    CLI <--> API
    MQTT <--> MGR
    PROM --> API
    BLUEZ <-- "Encrypted FF09 TLV (ECDH P-256 / AES-GCM)<br/>4207 toggle · 420b keep-alive · 4303 telemetry · ca00 config" --> ESP
```

---

## Installation (Ubuntu / Linux)

Requires Python 3.11+ and BlueZ (`bluetoothctl show` should show `Powered: yes`).

```bash
git clone https://github.com/jstockdale/anker-a2345-ble.git
cd anker-a2345-ble

python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt

# Optional: install aiomqtt only if you enable the local [mqtt] bridge
# ./.venv/bin/pip install aiomqtt
```

### Security & File Permissions
- **Default API authentication & CSRF defense:** `a2345d` automatically generates a `0600` bearer token at `.api_token` on first start (even on `127.0.0.1`), accepts tokens **only** via the `Authorization: Bearer <token>` header (never `?token=` query strings), rejects cross-origin `Origin` / `Sec-Fetch-Site: cross-site` requests (`403`), and requires `Content-Type: application/json` on all `POST`/`PATCH` calls (`415`). `./a2345` reads `.api_token` automatically; when opening the Web UI (`http://127.0.0.1:8234/`) for the first time, paste the output of `cat .api_token` into the unlock prompt.
- **Port protection (`protected=true`) is a mistake guard, not access control:** Locking a port prevents accidental clicks, scripts, or MQTT commands from turning it off, while any authenticated HTTP/CLI caller can still override it with `--force` / `{"force": true}`. Treat API bearer tokens (and MQTT broker ACLs) as the access-control boundary.
- **MQTT broker hardening:** The optional `[mqtt]` bridge is off by default. When enabled, its `set` and `cycle` command topics can switch ports (they honor `protected=true` and cannot pass `force`); always run Mosquitto/your broker with authentication and topic ACLs.
- **File permissions:** Because this code controls physical USB power, keep the checkout directory, scripts, and `.venv` non-writable by other local users (`755` / `go-w`). `state.json`, `.client_token`, and `.api_token` are created atomically with mode `0600`:

```bash
chmod 755 .
chmod -R go-w .
chmod 600 .client_token .api_token state.json 2>/dev/null || true
```

---

## First-Time Pairing (One-Time Dial Approval)

1. Ensure the `A2345` is unbound from Wi-Fi / the Anker app so it advertises BLE (`A2345_XXXX` with service `0000ff09-0000-1000-8000-00805f9b34fb`).
2. Scan to find your charger's BLE MAC address:
   ```bash
   ./.venv/bin/python anker_a2345_probe.py scan --timeout 10
   ```
3. Save the MAC as your default (gitignored):
   ```bash
   echo "AA:BB:CC:DD:EE:FF" > .default_mac
   ```
4. Run `status` once — the charger will display a pairing confirmation prompt (~35 s window):
   ```bash
   ./a2345 status
   ```
5. **Press the physical dial on the `A2345` once** to approve the generated `.client_token` (`chmod 600`). Every subsequent command or daemon reconnect is completely unattended.

*(Back up `.client_token` if migrating to another host, or repeat step 4 to authorize a new token.)*

---

## Running the Persistent Service & Live Web Dashboard

Start the daemon manually (binds `127.0.0.1:8234` by default using `.default_mac` + `.client_token` and an auto-generated `0600` `.api_token`):

```bash
./a2345d
```

Then open **http://127.0.0.1:8234/** in your browser (enter the token from `cat .api_token` once to unlock) for live per-port `V / A / W` readouts, PD voltage-tier badges, 5m–24h interactive power charts & sparklines, inline port naming & lockout toggles, guarded `ON` / `OFF` / `Cycle` buttons, and a live event audit log.

### Exposing on LAN Safely
`a2345d` **refuses to bind a non-loopback address without an `auth_token`** (unless `--allow-insecure-lan` is explicitly passed behind an authenticated reverse proxy). To serve on your LAN:

```bash
cp config.example.toml config.toml
# Edit config.toml: set server.host = "0.0.0.0" and server.auth_token = "your-long-random-token"
./a2345d
```

### Installing as a `systemd` Service
Templates are included in [`deploy/a2345d.service`](deploy/a2345d.service) (system service) and [`deploy/a2345d-user.service`](deploy/a2345d-user.service) (user service):

```bash
# User service example (adjust WorkingDirectory/ExecStart paths to match your checkout)
mkdir -p ~/.config/systemd/user
cp deploy/a2345d-user.service ~/.config/systemd/user/a2345d.service
systemctl --user daemon-reload
systemctl --user enable --now a2345d
systemctl --user status a2345d
```

---

## CLI Usage (`./a2345`)

`./a2345` automatically talks to the running `a2345d` daemon for ~60 ms responses, and transparently falls back to direct BLE when the daemon isn't running (or when `--direct` is passed).

```bash
# Live snapshot (human table or JSON)
./a2345 status
./a2345 status --json

# Continuous live telemetry monitor (Ctrl+C to stop; `watch` is an identical alias)
./a2345 telemetry                          # full-screen live updating table
./a2345 telemetry --plain                  # scrolling 1-line UTC ms log (all 6 ports + frame age)
./a2345 telemetry --jsonl --log power.jsonl # stream JSONL & save to disk
./a2345 telemetry --duration 60            # monitor for 60 seconds and exit

# Hardware power-cycling & switching (accepts port ID OR device label!)
./a2345 cycle c3 7                         # turn C3 off for 7s (default 3s), settle 3s, verify OUTPUT
./a2345 cycle c3 10 --settle 5 --json      # emit full JSON cycle report with per-second samples
./a2345 cycle c4 3 --allow-idle            # allow IDLE after settle when testing an unplugged port
./a2345 off c3
./a2345 on c3

# Dynamic port naming (switch labels anytime or revert to bare port names)
./a2345 label c3 "iPhone"
./a2345 cycle "iPhone" 7               # works by label or by c3!
./a2345 label c3 --clear               # revert back to bare C3

# Safety lockout (blocks off/cycle unless --force is passed)
./a2345 protect c1 on
./a2345 off c1                         # rejected (HTTP 423 Locked)
./a2345 off c1 --force                 # explicit override
./a2345 protect c1 off

# Hardware countdown timer & daemon audit log
./a2345 timer c3 600                   # auto-off in 600s (0 to cancel)
./a2345 events --limit 30
```

### Port Map (case-insensitive)
| Argument | Physical Port | Max Rating | Switching Behavior |
|---|---|---|---|
| `c1` | USB-C1 | 140W (PD 3.1) | Independent |
| `c2` | USB-C2 | 100W | Independent |
| `c3` | USB-C3 | 100W | Independent |
| `c4` | USB-C4 | 100W | Independent |
| `a1a2` | USB-A1 + USB-A2 | 22.5W each | **Paired single switch** in firmware (telemetry is still separate for `A1` and `A2`) |

### HTTP / SSE / Prometheus API Endpoints
- `GET /` — Embedded live telemetry Web UI
- `GET /api/health` — BLE link health (`200` if fresh telemetry, `503` if disconnected/stale)
- `GET /api/status` — Full unit & per-port JSON snapshot (`OUTPUT` / `IDLE` / `DISABLED` / `CYCLING`)
- `GET /api/history?minutes=1440&max_points=720` — Rolling telemetry history (up to 24 hours @ 1 Hz in RAM, downsampled on demand; `max_points=0` for raw 1 Hz)
- `GET /api/events?limit=50` — Recent audit/event log
- `GET /api/stream` — Server-Sent Events (SSE) stream (`status` and `event` messages)
- `POST /api/ports/{port_or_label}/on` · `POST /api/ports/{port_or_label}/off`
- `POST /api/ports/{port_or_label}/cycle` (`{"off_seconds": 7, "wait": false, "force": false}`)
- `POST /api/ports/{port_or_label}/timer` (`{"seconds": 600}`)
- `PATCH /api/ports/{port_or_label}` (`{"label": "DUT-1", "protected": false}`)
- `POST /api/refresh` · `POST /api/reconnect`
- `GET /metrics` — Prometheus text exposition metrics (`a2345_port_power_watts`, `a2345_port_voltage_volts`, `a2345_port_current_amps`, `a2345_port_enabled`, `a2345_total_power_watts`, `a2345_ble_connected`, `a2345_ble_rssi_dbm`)

*(For multi-unit configs, prefix any endpoint with `/api/units/{unit_id}/...` or pass `?unit={unit_id}`.)*

---

## Automation & Agent Notes

- **Sandbox / D-Bus requirement:** Talking to BlueZ directly (`a2345d` or `./a2345 --direct`) requires host system D-Bus / `AF_BLUETOOTH` access. When `a2345d` is running as a host service, agents only need local HTTP access to `127.0.0.1:8234` (or the Unix socket).
- **Always check `./a2345 status` first** to confirm which port powers your target DUT before cutting power, and use `./a2345 protect <port> on` for any critical infrastructure port.
- **Restore-ON safety during `cycle`:**
  - Direct-BLE `cycle` traps `SIGINT`/`SIGTERM` and wraps the OFF window in `try/finally` with up to 3 automatic BLE reconnect attempts so a link drop or termination signal will not leave a port stuck OFF.
  - `a2345d` additionally persists `pending_cycles` to `state.json`, retries ON up to 20 times on transient BLE drops, restores ON immediately on daemon shutdown, and recovers any overdue cycle on restart.
  - *Hardware timer note:* The `A2345` firmware `0x0209` port timer (`./a2345 timer`) is an **auto-OFF** countdown timer, not a relative auto-ON timer, so software `try/finally` + `a2345d` persistence is the authoritative ON backstop.
- **Strict verification, stale detection & machine-readable logs:**
  - `cycle` defaults to `3.0s` OFF and `3.0s` settle (see `./a2345 cycle --help`). Every 1 Hz sample prints absolute UTC with milliseconds (`YYYY-MM-DDTHH:MM:SS.mmmZ`), all 6 ports (`C1`–`C4`, `A1`, `A2`), frame age (`age=...s`), `[STALE ...]` tags beyond `--stale-after` (default `2.0s`), `[ALERT NEIGHBOR: ...]` if any non-target port switch changes or becomes `DISABLED`/`CYCLING`, and `[NOTE NEIGHBOR: ...]` for natural `OUTPUT` ↔ `IDLE` load transitions.
  - Stdout/stderr are line-buffered and flushed on every print so piped logs stay synchronized with DUT logs.
  - After `--settle`, `cycle` exits **`0`** only if the target port is `OUTPUT` (or `IDLE` with `--allow-idle`), no neighbor port switch/disabled state changed, and final telemetry is fresh; otherwise it exits **`1`** (use `--no-verify` to skip verification, or `--json` for full structured samples including `neighbor_changes` and `neighbor_notes`).
- **Observed hardware timing:**
  - Via `a2345d`: `status` < 10 ms, port switch ~60 ms
  - Direct BLE: scan + connect + ECDH/AES-GCM handshake ~1.5–3.0 s
  - `OFF` → `0.000 V` (`DISABLED`): ~1.0–2.0 s · `ON` → 5 V (~2 s) → 20 V PD contract (~3–4 s)

---

## Protocol & Implementation Notes

- **Discovery UUID:** `0000ff09-0000-1000-8000-00805f9b34fb` (manufacturer ID `0xffff`)
- **GATT Service (`8C85` ZX family):** Service `8c850001-0302-41c5-b46e-cf057c562025`, Write `...0002`, Notify `...0003`
- **Dual `4303` + `ca00` Decoding (`a2345_device.py`):** Upstream `SolixBLE 4.0.0b5` routes both `4303` and `ca00` into the same telemetry slot, which shifts ports by +2 slots on `ca00` (where ports sit at `a4`–`a9` and the 5 switch/timer blocks sit at `aa`–`ae`). `A2345Charger` dispatches them separately, giving accurate frame-1 telemetry plus true switch-enable states, charging mode (`b1`), display brightness (`b3`), and custom caps (`b8`).

---

## Repository Layout

| File | Description |
|---|---|
| `a2345` / `a2345_ctl.py` | CLI thin-client (`status`, `telemetry`/`watch`, `on`, `off`, `cycle`, `label`, `protect`, `timer`, `events`) with direct BLE fallback |
| `a2345d` / `a2345d.py` | Persistent BLE daemon, stall watchdog, HTTP/SSE/Prometheus server, crash-safe cycle manager |
| `web_ui.html` | Zero-dependency, air-gapped live telemetry & port control dashboard |
| `a2345_device.py` | `A2345Charger` dual `4303` + `ca00` decoder |
| `a2345_config.py` | `config.toml` loader & `state.json` runtime metadata/cycle store |
| `a2345_mqtt.py` | Optional local MQTT bridge (`aiomqtt`) |
| `config.example.toml` | Documented example configuration |
| `deploy/` | `systemd` system and user service unit files |
| `anker_a2345_probe.py` / `ff09_proto.py` | Low-level BLE scanner (`--diff`), GATT dumper, and standalone `FF09` TLV/ECDH toolkit |
| `test_ff09_proto.py` / `test_v02_daemon.py` | Unit & HTTP API integration tests |

### Running Tests
```bash
./.venv/bin/python test_ff09_proto.py
./.venv/bin/python test_v02_daemon.py
```

---

## Acknowledgements
Built on the reverse-engineering work of:
- [`flip-dots/SolixBLE`](https://github.com/flip-dots/SolixBLE)
- [`thomluther/anker-solix-api`](https://github.com/thomluther/anker-solix-api)
- [`moag1000/anker-solix-api-exploration`](https://github.com/moag1000/anker-solix-api-exploration)

## License
MIT — see [LICENSE](LICENSE).
