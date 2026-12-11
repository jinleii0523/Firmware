# Unit42-FirmwareX Architecture Document

## 1. Component Overview & Pipeline Flow

Unit42-FirmwareX is structured as an API control plane backed by SQLite (`node:sqlite`), a multi-stage isolated analysis pipeline, an immutable hash-chained audit log, OpenTelemetry span instrumentation, and a web dashboard.

```mermaid
flowchart TD
    Client["Client / Dashboard UI"] -->|"POST /api/v1/firmware/upload"| API["Control Plane API (src/server.js)"]
    API -->|"Persist metadata & job"| DB[("SQLite Store (src/core/db.js)")]
    API -->|"Append FIRMWARE_INGESTED"| Audit["Immutable Hash-Chained Audit Log (src/core/audit.js)"]
    API -->|"Enqueue job"| Pipe["Pipeline Orchestrator (src/engine/pipeline.js)"]

    Pipe --> S1["1. Unpacker & Entropy Profiler (src/engine/unpacker.js)"]
    S1 -->|"Reconstructed rootfs + file inventory"| S2["2. ELF32/64 Hardening Auditor (src/engine/elf_auditor.js)"]
    S2 -->|"Mitigation matrix + CWE-693"| S3["3. Sandbox Emulation Controller (src/engine/sandbox_emulator.js)"]
    S2 -->|"ELFs + sections"| S4["4. CFG & Bounded Symbolic Taint (src/engine/cfg_symbolic.js)"]
    S3 -->|"Contained HTTP/UPnP/MQTT services"| S5["5. Deterministic Protocol Fuzzer (src/engine/fuzzer.js)"]
    S1 -->|"Extracted files + configs"| S6["6. Secret & Weak-Crypto Scanner (src/engine/secret_crypto_scanner.js)"]

    S4 --> Norm["Normaliser (Appendix A Schema)"]
    S5 --> Norm
    S6 -->|"Salted Fingerprints + [REDACTED]"| Norm
    S6 -->|"AES-256-GCM Sealed Blobs"| Vault[("Secret Vault")]

    Norm --> DB
    Pipe -->|"OTel Spans"| DB
```

## 2. Containment & Safety Architecture

| Control ID | Mechanism | Code Location |
|---|---|---|
| `SC-1.1` / `SC-1.2` | Runtime `assertSandboxNetworkAllowed` rejects all non-loopback hosts (`EGRESS_DENIED`); Docker Compose `internal: true` network + `iptables OUTPUT DROP` in Linux container mode | `src/engine/sandbox_emulator.js`, `docker/docker-compose.yml`, `sandbox/egress-deny.sh` |
| `SC-1.3` | Restricted Linux syscall seccomp allowlist denying `ptrace`, `mount`, `setns`, `unshare`, `kexec_load`; `cap_drop: ALL`, `read_only: true` | `sandbox/seccomp-worker.json`, `docker/docker-compose.yml` |
| `SC-2.1` | Worker threads execute with V8 `resourceLimits` (`maxOldGenerationSizeMb`) and wall-clock watchdog calling `worker.terminate()` (`QUOTA_EXCEEDED`) | `src/engine/sandbox_emulator.js` |
| `SC-2.2` | Symbolic exploration enforces `maxStates`, `maxDepth`, `maxTimeMs` and state-merging deduplication, tagging truncated runs `incomplete: true` | `src/engine/cfg_symbolic.js` |
| `SC-2.3` | Pipeline backpressure rejects uploads above `maxQueueDepth` with HTTP `429` | `src/engine/pipeline.js`, `src/server.js` |
| `SC-3.1`..`SC-3.3` | Secrets masked immediately, persisted only as salted HMAC-SHA256 fingerprints; raw secrets sealed with AES-256-GCM and reveal requires valid `X-Auditor-Token` + audit entry | `src/core/redaction.js`, `src/server.js` |

## 3. Data Architecture & API Contract

- **Finding Schema**: Conforms strictly to Appendix A ([schemas/finding.schema.json](../schemas/finding.schema.json)).
- **REST Endpoints**:
  - `POST /api/v1/firmware/upload`
  - `GET /api/v1/firmware`
  - `GET /api/v1/firmware/{id}`
  - `GET /api/v1/firmware/{id}/filesystem`
  - `GET /api/v1/firmware/{id}/binary-audit`
  - `GET /api/v1/firmware/{id}/cfg`
  - `GET /api/v1/firmware/{id}/vulnerabilities` & `PATCH /api/v1/firmware/{id}/vulnerabilities/{vulnId}`
  - `GET /api/v1/firmware/{id}/report`
  - `GET /api/v1/jobs/{jobId}`
  - `POST /api/v1/secrets/{evidenceRef}/reveal`
  - `GET /api/v1/audit-logs` & `GET /api/v1/audit-logs/verify`
