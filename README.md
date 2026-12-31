# anker-a2345-ble

<p align="center">
  <img src="docs/assets/hero.jpg" alt="Anker Prime 250W (A2345) offline Linux BLE controller and live telemetry illustration" width="100%">
</p>

Offline, unattended Linux Bluetooth LE (BlueZ) controller and `FF09`/GATT toolkit for the **Anker Prime Charger (250W, 6 Ports, GaNPrime — Model `A2345`)**.

Provides affordable, deterministic, per-port hardware USB-C power cycling (**`C1`–`C4`**, up to 140W/100W PD) and real-time voltage/current/wattage telemetry on Linux—with **zero cloud, zero Wi-Fi, zero Anker account, and zero hardware modification**.

---

## Key Capabilities
- **Independent USB-C switching (`c1`–`c4`):** Cut VBUS cleanly to `0.000 V` and restore power on demand or on a timed cycle (`./a2345 cycle c3 7`), verified with **zero cross-port disturbance** on the other active ports.
- **Live per-port telemetry:** Real-time status, voltage (`0.001 V`), current (`0.001 A`), and power (`0.01 W`) for all 6 ports (`C1`–`C4`, `A1`, `A2`) in table or `--json` output.
- **100% offline & unattended after one-time dial press:** Uses ECDH P-256 + AES-GCM directly over local BlueZ with a persisted `.client_token`.
- **Includes low-level `FF09`/GATT research tooling:** Differential BLE scanner (`--diff`), full GATT dumper, passive `FF09` notification decoder, and standalone protocol unit tests.

> **Important hardware prerequisite:** The `A2345` stops advertising BLE while bound to Wi-Fi / the Anker mobile app. To use local offline BLE control, the charger must be unbound from the Anker app / Wi-Fi (remove it in the app, or factory-reset via the dial).

---

## Architecture

```mermaid
flowchart LR
    subgraph Linux["Linux / Ubuntu Host (100% Offline)"]
        CLI["./a2345 CLI<br/>(a2345_ctl.py)"]
        LIB["SolixBLE + FixedPrimeCharger250w<br/>(ECDH P-256 / AES-GCM / FF09)"]
        BLUEZ["BlueZ / D-Bus (hci0)"]
        CLI --> LIB --> BLUEZ
    end

    subgraph Charger["Anker Prime 250W (A2345)"]
        ESP["ESP32-C3 BLE<br/>GATT 8c850001-..."]
        MCU["Synwit SWM34SRET6-50<br/>System & Power Controller"]
        PORTS["4x Independent USB-C PD (C1–C4)<br/>+ Paired USB-A (A1/A2)"]
        ESP <--> MCU <--> PORTS
    end

    BLUEZ <-- "Encrypted FF09 TLV<br/>4207 toggle / 420b keep-alive / 4303 telemetry" --> ESP
```

---

## Installation (Ubuntu / Linux)

Requires Python 3.11+ and BlueZ (`bluetoothctl show` should show `Powered: yes`).

```bash
git clone https://github.com/jstockdale/anker-a2345-ble.git
cd anker-a2345-ble

python3 -m venv .venv
./.venv/bin/pip install -r requirements.txt
```

*(Alternatively, install as an editable package inside the venv with `./.venv/bin/pip install -e .` to get `a2345` and `a2345-probe` console entrypoints.)*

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
5. **Press the physical dial on the `A2345` once** to approve the generated `.client_token` (`chmod 600`). Every subsequent command is completely unattended.

*(Back up `.client_token` if migrating to another host, or repeat step 4 to authorize a new token.)*

---

## Usage

```bash
# Inspect live V/A/W on all 6 ports before cycling anything
./a2345 status
./a2345 status --json

# Hardware power-cycle a USB-C port (OFF -> wait N seconds -> ON)
./a2345 cycle c3 7          # turn C3 off for 7s, then back on
./a2345 cycle c1            # turn C1 off for default 3s, then back on

# Direct port switches
./a2345 off c3
./a2345 on c3
./a2345 set c3 off
```

### Global Options (place *before* the subcommand)
| Flag | Default | Description |
|---|---|---|
| `--mac <MAC>` | Contents of `.default_mac` | Target charger BLE MAC address |
| `--token-file <PATH>` | `./.client_token` | Persistent client auth token approved on the dial |
| `--scan-timeout <SEC>` | `10.0` | BLE scan timeout |
| `--telemetry-wait <SEC>` | `8.0` | Wait time for first live `4303` telemetry frame |
| `--adapter <NAME>` | system default (`hci0`) | Specific BlueZ HCI adapter |
| `--debug` | off | Enable `SolixBLE` protocol debug logs |

### Port Map (case-insensitive)
| Argument | Physical Port | Max Rating | Switching Behavior |
|---|---|---|---|
| `c1` | USB-C1 | 140W (PD 3.1) | Independent |
| `c2` | USB-C2 | 100W | Independent |
| `c3` | USB-C3 | 100W | Independent |
| `c4` | USB-C4 | 100W | Independent |
| `a1a2` | USB-A1 + USB-A2 | 22.5W each | **Paired single switch** in firmware (telemetry is still separate for `A1` and `A2`) |

### JSON Output Schema (`./a2345 status --json`)
```json
{
  "address": "AA:BB:CC:DD:EE:FF",
  "available": true,
  "ports": {
    "C1": { "status": "PortStatus.OUTPUT", "voltage_v": 19.656, "current_a": 0.582, "power_w": 9.8 },
    "C2": { "status": "PortStatus.OUTPUT", "voltage_v": 8.984,  "current_a": 0.141, "power_w": 0.89 },
    "C3": { "status": "PortStatus.OUTPUT", "voltage_v": 5.16,   "current_a": 1.533, "power_w": 7.65 },
    "C4": { "status": "PortStatus.NOT_CONNECTED", "voltage_v": 0.0, "current_a": 0.02, "power_w": 0.0 },
    "A1": { "status": "PortStatus.OUTPUT", "voltage_v": 5.0,    "current_a": 0.218, "power_w": 1.0 },
    "A2": { "status": "PortStatus.NOT_CONNECTED", "voltage_v": 0.0, "current_a": 0.0, "power_w": 0.0 }
  }
}
```

### Exit Codes
- `0` — Success
- `1` — Runtime / BLE / negotiation error (printed to `stderr`)
- `2` — Invalid CLI arguments
- `130` — Interrupted (`SIGINT`)

---

## Automation & Agent Notes

- **Sandbox / D-Bus requirement:** Talking to BlueZ requires host system D-Bus / `AF_BLUETOOTH` access (commands must run outside network/D-Bus sandboxes).
- **Always check `./a2345 status` first** to confirm which port powers your target DUT before cutting power.
- **Serialize commands:** The `A2345` accepts one BLE central connection at a time—do not invoke multiple `./a2345` commands concurrently against the same charger.
- **Observed hardware timing:**
  - Scan + BLE connect + ECDH/AES-GCM handshake + first telemetry frame: **~1.5–3.0 s**
  - `OFF` command → VBUS `0.000 V` (`PortStatus.NOT_CONNECTED`): **~1.0 s**
  - `ON` command → VBUS `5 V` → USB-PD load resumes: **~2.0–4.0 s**

---

## Protocol & Implementation Notes

### Wire Architecture
- **Discovery UUID:** `0000ff09-0000-1000-8000-00805f9b34fb` (manufacturer ID `0xffff`)
- **GATT Service (`8C85` ZX family):**
  - Service: `8c850001-0302-41c5-b46e-cf057c562025`
  - Write: `8c850002-0302-41c5-b46e-cf057c562025`
  - Notify: `8c850003-0302-41c5-b46e-cf057c562025`
- **Framing & Crypto (`FF09` + ECDH P-256 + AES-GCM):**
  - Frames follow `FF 09 | len_le(2) | 03 00 <channel> | opcode(2) | payload | xor(1)`.
  - Handshake runs encrypted-outer `4001` → `4003` → `4029` → `4005` → `4021` (ECDH P-256) → `4022` (clock/TZ) → `4027` (client token auth).
  - Live telemetry is driven by keep-alive `420b` (`a1 01 21`) → `4303` frames; port toggles use `4207` (`a1=21`, `a2=port_idx 0..4`, `a3=0|1`).

### Upstream `SolixBLE` Telemetry Workaround (`FixedPrimeCharger250w`)
In `SolixBLE 4.0.0b5`, `PrimeCharger250w._TELEMETRY_COMMANDS` is `("4303", "ca00")`. On the `A2345`, `ca00` (`0a00` config response) stores device metadata in TLV tags `a2`/`a3` and starts port blocks at `a4`, while `4303` live telemetry maps `C1`–`C4`/`A1`–`A2` to `a2`–`a7`. Treating `ca00` as telemetry shifts all reported ports by +2 slots on the first frame (triggering `Unexpected port status '68'`).

`a2345_ctl.py` overrides `_TELEMETRY_COMMANDS = ("4303",)` via `FixedPrimeCharger250w` so telemetry is accurate from frame 1.

---

## Repository Layout

| File | Description |
|---|---|
| `a2345` | Executable CLI wrapper using local `.venv` |
| `a2345_ctl.py` | Offline BLE controller (`status`, `on`, `off`, `set`, `cycle`) |
| `anker_a2345_probe.py` | Low-level BLE scanner (`--diff`), GATT dumper, passive `FF09` sniffer, opcode prober |
| `ff09_proto.py` | Standalone `FF09` binary frame/TLV codec and ECDH P-256 / AES-128-CBC helpers |
| `test_ff09_proto.py` | Unit tests verified byte-for-byte against a real captured `A2345` `0x0207` frame |
| `pyproject.toml` / `requirements.txt` | Python packaging & pinned dependencies |

### Running Tests
```bash
./.venv/bin/python test_ff09_proto.py
```

---

## Troubleshooting

| Symptom | Likely Cause | Fix |
|---|---|---|
| `Device ... not found during BLE scan` | Charger is bound to Wi-Fi/Anker app, powered off, or out of range | Confirm `bluetoothctl show` shows `Powered: yes`; ensure charger is unbound from Wi-Fi/app and visible to `anker_a2345_probe.py scan` |
| D-Bus / `Address family not supported` error | Running in a sandbox without host BlueZ/D-Bus | Run with host Bluetooth/D-Bus access |
| `pairing_required=True` / confirmation timeout | `.client_token` missing/changed or charger factory-reset | Run `./a2345 status` and press the physical dial once within ~35 s |
| Intermittent BLE connect failures | Concurrent BLE client or RF interference | Ensure only one `./a2345` process runs at a time and retry |

---

## Acknowledgements
Built on the reverse-engineering work of:
- [`flip-dots/SolixBLE`](https://github.com/flip-dots/SolixBLE)
- [`thomluther/anker-solix-api`](https://github.com/thomluther/anker-solix-api)
- [`moag1000/anker-solix-api-exploration`](https://github.com/moag1000/anker-solix-api-exploration)

## License
MIT — see [LICENSE](LICENSE).
