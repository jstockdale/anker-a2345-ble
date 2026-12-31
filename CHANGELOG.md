# Changelog

## v0.1.0 (2026-12-30)

Initial open-source release.

### Added
- `./a2345` offline Linux BLE CLI (`a2345_ctl.py`) for the Anker Prime Charger 250W (`A2345`):
  - `status` / `status --json` live per-port voltage, current, power, and port status across `C1`–`C4`, `A1`, `A2`.
  - `on`, `off`, `set`, and `cycle <port> [seconds]` with 1 Hz live telemetry logging during power cycles.
  - Persistent `.client_token` (one-time physical dial approval, unattended thereafter) and `.default_mac` support.
  - `FixedPrimeCharger250w` subclass working around upstream `SolixBLE 4.0.0b5`'s `ca00` vs `4303` tag-offset bug.
- Low-level BLE/protocol research toolkit:
  - `anker_a2345_probe.py` — BLE scanner with `--diff`, full GATT table dumper, passive `FF09` notification sniffer, and raw opcode prober.
  - `ff09_proto.py` + `test_ff09_proto.py` — Standalone `FF09` binary frame/TLV codec and ECDH P-256 / AES-128-CBC primitives verified against real captured `A2345` `0x0207` frames.
