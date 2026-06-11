# meru's project

Private R&D workspace for an authorized diagnostic + observability tool for modern (DoIP/UDS-era) Mercedes-Benz vehicles, written in Rust + C++. Targets the VXDIAG VCX-SE diagnostic interface (J2534 PassThru and direct DoIP over Ethernet) and observes what Xentry does on a workstation.

> **This repository is private and is NOT for redistribution.** It contains research code that reverse-engineers proprietary file formats and protocols for the purpose of independent service, repair, and diagnostic research on vehicles owned by the user. Do not share, mirror, or publish.

**Version:** v0.1.0

## What it does

Three deliverables ship together:

- **`meru.exe`** — the unified host executable. Every host-side tool is a subcommand (listen / replay / etw / ui / odx / dpdu / doip-mitm / objectdb).
- **`j2534_proxy.dll`** — a drop-in J2534 PassThru shim. Xentry loads it as the VXDIAG driver; it forwards every call to the genuine OEM driver and streams a structured trace to `meru listen`.
- **`meru-gui.exe`** — a desktop capture viewer (eframe/egui, Windows). Opens `.cmcap`/`.bin`/`.jsonl` captures, runs a live capture session, and decodes events with a filterable table. English / Russian / German UI (`--lang en|ru|de`).

Together they give **layered "listening" coverage** of a Xentry session, all funnelled into one self-describing capture file (`.cmcap`) that can be analysed offline:

| Layer | Source | What it captures |
|---|---|---|
| **UDS bus** | shim (`PassThruReadMsgs`/`WriteMsgs`/`StartPeriodicMsg`) | every diagnostic request/response on the vehicle bus |
| **J2534 IOCTL** | shim (`PassThruIoctl`/`SetProgrammingVoltage`) | channel config: baud rate (`SET/GET_CONFIG`), init sequences (`FIVE_BAUD/FAST_INIT`), battery voltage (`READ_VBATT`) |
| **Host activity** | shim IAT hooks | file opens/reads, registry reads, DLL loads, child processes |
| **HTTP(S)** | shim IAT hooks (WinHTTP/WinINet) | plaintext request/response at the API boundary (no certificate bypass) |
| **System-wide** | `meru etw` (ETW kernel consumer) | file/registry/image/process events across all processes, incl. activity before the shim loads |
| **UI** | `meru ui` (UI Automation) | Xentry window titles and on-screen text/errors |
| **ODX dictionary** | `meru odx` (PDX/ODX parser) | service/DID/routine/DTC names that give the raw bytes meaning |

See `docs/RUNBOOK.md` for the end-to-end capture-and-analyse workflow.

## Workspace layout

```
meru/   (repo: github.com/meruas/VM)
├── Cargo.toml                 # Rust workspace root
├── rust-toolchain.toml        # Rust toolchain (stable, MSRV 1.85)
│
├── crates/                    # Rust workspace members
│   ├── meru-core/               # Shared domain types (Ecu, Variant, DTC, errors, units)
│   ├── meru-analyzer/           # Trace ingest + session tracking + JSONL/Markdown report
│   ├── meru-etw/                # System-wide ETW kernel consumer (Windows)
│   ├── meru-uia/                # UI Automation observer for Xentry windows/text (Windows)
│   ├── meru-odx/                # PDX/ODX (ISO 22901) diagnostic-pack parser
│   ├── meru-dpdu/               # D-PDU API (ISO 22900-2) engine-log parser (Xentry FuSoKo / pduSim)
│   ├── meru-vedoc/              # VeDoc online-programming parser (.exf hlexchange / SW-request .log / LogBook.xml)
│   ├── meru-support/            # XENTRY Support Tool / XUS self-diagnosis log parser
│   ├── meru-objectdb/           # Softing ObjectDB (SMR-D / SMR-F) parser
│   ├── meru-doip/               # DoIP (ISO 13400) transport
│   ├── meru-doip-mitm/          # Transparent DoIP proxy (Xentry ↔ VCI)
│   ├── meru-secaccess/          # Seed-key framework (no OEM algorithms in-tree)
│   ├── meru-trace/              # SQLite-backed trace storage skeleton
│   ├── meru/                  # Unified host binary (all subcommands)
│   ├── meru-gui/              # Desktop capture viewer (eframe/egui, Windows)
│   ├── analyzer-cli/          # Standalone analyzer binary (lib shared with meru)
│   ├── doip-mitm-cli/         # Standalone DoIP MitM binary
│   └── objectdb-cli/          # Standalone ObjectDB binary
│
├── cpp/                       # C++ modules built via CMake
│   ├── j2534_proxy/           # SAE J2534 PassThru shim DLL (IAT hooks + IOCTL dissection)
│   ├── toolchain-mingw64.cmake# Cross-compile toolchain (Linux → Windows DLL, used in CI)
│   └── CMakeLists.txt
│
└── docs/                      # RUNBOOK + protocol/emulation notes
```

## Quick start

Prerequisites:

- Rust stable, MSRV 1.85 (pinned via `rust-toolchain.toml`)
- For the shim DLL: CMake 3.20+, Ninja, and a Windows toolchain (MSVC) or mingw-w64 (`x86_64-w64-mingw32-g++`, used by CI to cross-compile from Linux)

Build the Rust workspace:

```bash
cargo build --workspace
cargo test --workspace
```

Run the desktop capture viewer (Windows only — the GUI stack is not compiled on other platforms):

```bash
cargo run -p meru-gui --bin meru-gui            # empty window; open a capture from the UI
cargo run -p meru-gui --bin meru-gui -- --lang ru xentry.cmcap   # open a capture, Russian UI
```

Build the J2534 shim DLL (note: the CMake root is `cpp/`, not the repo root):

```bash
# native Windows (MSVC or mingw)
cmake -S cpp -B build-cpp -G Ninja
cmake --build build-cpp

# cross-compile a Windows DLL from Linux (what CI does)
cmake -S cpp -B build-cpp -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="$PWD/cpp/toolchain-mingw64.cmake"
cmake --build build-cpp
```

## Common commands

```bash
# Listen for the shim/ETW and write a single self-contained capture bundle.
meru listen --capture xentry.cmcap --note "W205 SCN coding"

# Re-analyse a capture offline (auto-detects .cmcap bundle vs legacy raw .bin).
meru replay xentry.cmcap --jsonl xentry.jsonl

# System-wide ETW capture (run as Administrator), streamed to a running listener.
meru etw --connect 127.0.0.1:13401 --target Xentry --target ZenZefi

# Inspect a PDX/ODX diagnostic pack.
meru odx services path/to/pack.pdx

# Inspect / extract a Softing SMR-F container.
meru objectdb inspect path/to/file.smr-f
meru objectdb batch ./xus_dump/ --out ./extracted/ --report report.json

# Recover the D-PDU API (ISO 22900-2) activity of a Xentry session — including
# offline pduSim runs — from its engine log, and feed it to the analyzer.
meru dpdu inspect  InDia_debug.log
meru dpdu requests InDia_debug.log --json
meru dpdu events   InDia_debug.log > dpdu.events.jsonl
```

## Roadmap

Implemented (on `main`; v0.1.0, branch `meru-project-v2`): unified `meru.exe`, J2534 shim with IAT host-activity hooks, structured IOCTL dissection, WinHTTP/WinINet observation, system-wide ETW, UI Automation observer, PDX/ODX parser, D-PDU API (ISO 22900-2) engine-log parser, durable `.cmcap` capture, ObjectDB (SMR) parser, DoIP transport + MitM, and the `meru-gui` desktop capture viewer.

Planned:

| Crate | Purpose |
|---|---|
| `meru-coding` | Variant coding engine |
| `meru-flash` | UDS 0x34/0x36/0x37 flash sequencer (XUS bundles) |
| `meru-secaccess-mb` | Mercedes-specific seed-key algorithms (port from public UnlockECU) |
| `meru-cbf` | Legacy CBF parser |
| `meru-vci-sim` | ECU simulator (JSON/pcap replay) |
| `meru-ui` | Tauri-based desktop UI (replay, live view, coding dialogs) |

## Licensing

Private, all rights reserved. This workspace contains clean-room Rust ports inspired by:

- MIT-licensed projects: `jglim/CaesarSuite`, `jglim/ODB`, `jglim/SecurityAccessQuery`, `jglim/UnlockECU`, `mercedes-benz/odxtools`.
- Architecture-only references (no code reuse to avoid GPL-3 contamination): `rnd-ash/OpenVehicleDiag`, `rnd-ash/ecu_diagnostics`, `rnd-ash/openStar`.
