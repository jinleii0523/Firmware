# Project Unit42-FirmwareX

**Automated IoT / Embedded Firmware Attack Surface & Vulnerability Analysis Engine**

Unit42-FirmwareX turns raw embedded/IoT firmware images (`.bin` / `.img`) into reconstructed root filesystems, per-binary exploit-mitigation matrices, interactive Control Flow Graphs (CFGs), bounded symbolic taint-to-sink findings, deterministic protocol-fuzzing crash diagnostics, and redacted secret/cryptography inventories — all inside an egress-denied, quota-enforced sandbox.

> **Safety & Non-Weaponisation Guarantee**: FirmwareX produces diagnostic crash states (`fault_address`, register snapshots, `overflow_offset`, `stack_hash`, `tainted_path`) for human triage only. It never generates functional exploits, weaponised PoCs, or shellcode, and all discovered secrets are automatically redacted and stored as salted SHA-256 fingerprints by default.

---

## Key Capabilities

1. **Multi-Stage Firmware Unpacker (`src/engine/unpacker.js`)**
   - Detects `uImage`, `TRX`, `SquashFS`, `CramFS`, `UBIFS`, `JFFS2`, `ext4`, `gzip`, `zstd`, `cpio`, and `tar` formats.
   - Computes sliding-window Shannon entropy profiles and safely reconstructs `rootfs` with Zip-Slip path traversal protection and decompression bomb quotas.
2. **Cross-Architecture ELF Static Auditor (`src/engine/elf_auditor.js`)**
   - Native ELF32 & ELF64 parser supporting Little-Endian & Big-Endian across `MIPS`, `MIPSEL`, `ARM32`, `ARM64`, and `x86_64`.
   - Emits the hardening matrix (`NX`, `PIE`, `RELRO`, `Stack Canary`, `FORTIFY`, `Stripped`, `RWX` segments, banned imports, and risk score).
3. **Isolated Cross-Architecture Emulation & Containment (`src/engine/sandbox_emulator.js`)**
   - Runs binary emulation in quota-bound Worker threads (`maxWallClockMs`, `maxMemoryMb`) with runtime `EGRESS_DENIED` enforcement, NVRAM/peripheral stubs, virtual service bring-up (`HTTP`, `UPnP`, `MQTT`), and deterministic Snapshot/Restore.
   - Includes Linux container profiles (`docker/docker-compose.yml`, `sandbox/seccomp-worker.json`, `sandbox/egress-deny.sh`) and QEMU/angr Python worker adapter (`python-worker/analyzer.py`).
4. **CFG Extraction & Bounded Symbolic/Taint Analysis (`src/engine/cfg_symbolic.js`)**
   - Generates per-function basic-block CFGs and traces attacker-controlled input sources (`http_param:*`, `upnp_soap:*`, `mqtt_payload:*`, `nvram_get:*`) to dangerous sinks (`strcpy`, `memcpy`, `sprintf`, `system`, `popen`, `printf`) within hard state/depth/time budgets.
5. **Deterministic Protocol-Aware Fuzzer (`src/engine/fuzzer.js`)**
   - Seeded mutator targeting contained `HTTP`, `UPnP`, and `MQTT` services, with binary-search input minimization and `stack_hash` deduplication.
6. **Secret & Weak-Crypto Scanner + Sealed Vault (`src/engine/secret_crypto_scanner.js`, `src/core/redaction.js`)**
   - Flags `CWE-798`, `CWE-259`, `CWE-321`, `CWE-327`, `CWE-328`, `CWE-1277`.
   - Raw secrets are never stored in findings or audit logs; only salted HMAC-SHA256 fingerprints are persisted, while AES-256-GCM sealed values require an authenticated, audited reveal call (`POST /api/v1/secrets/{evidenceRef}/reveal`).
7. **OpenTelemetry Instrumentation & Immutable Hash-Chained Audit Log (`src/core/telemetry.js`, `src/core/audit.js`)**
   - Emits W3C `traceparent` spans across every stage and records every action in a SHA-256 hash-chained `audit_logs` table with integrity verification.
8. **REST API & Security Dashboard UI (`src/server.js`, `public/`)**
   - Interactive dashboard featuring file-tree viewer, sortable mitigation matrix, SVG CFG visualiser, filterable finding/crash log, and containment/audit verifier.

---

## Quick Start

```bash
# 1. Generate realistic open-source-style IoT firmware test fixtures
npm run build:fixtures

# 2. Run the full test & coverage suite (unpack, ELF audit, symbolic/fuzz, redaction, containment, E2E)
npm run test:coverage

# 3. Run CLI batch benchmark across all fixtures and export sample artefacts
npm run analyze:demo

# 4. Start the API Control Plane & Dashboard UI at http://127.0.0.1:8080
npm start
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/RUNBOOK.md](docs/RUNBOOK.md), and [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md) for full details.
