# Unit42-FirmwareX Operational Runbook

## 1. Prerequisites
- **Local / Standalone Mode**: Node.js `>= 22.0.0` (verified on Node `v26.13.1`; zero external npm packages required).
- **Containerised Linux Sandbox Mode**: Docker Engine + Docker Compose with `qemu-user-static` & `seccomp` support.

## 2. Deployment & Startup

### Standalone Local Server
```bash
npm run build:fixtures
npm start
```
The API and Dashboard UI bind to `http://127.0.0.1:8080` by default (configurable via `FIRMWAREX_HOST` and `FIRMWAREX_PORT`).

### Docker Compose (Isolated Sandbox Network)
```bash
cd docker
docker compose up --build -d
```
The `worker-sandbox` service attaches strictly to `isolated_sandbox_net` (`internal: true`), drops all Linux capabilities, enforces `sandbox/seccomp-worker.json`, and mounts `firmwarex_data` read-write only for job persistence.

## 3. Submitting a Firmware Image & Reading Results

### Via Dashboard UI
1. Open `http://127.0.0.1:8080`.
2. Select a pre-built open-source-style fixture from the top bar and click **Run Fixture**, or click **Upload .bin/.img** to upload a local firmware image.
3. Explore the tabs: **Overview & Entropy**, **File-Tree Viewer**, **Mitigation Matrix**, **CFG Visualiser**, **Crash & Finding Log**, and **Containment, OTel & Audit**.

### Via REST API (`curl`)
```bash
# Synchronous upload & analysis of an image
curl -X POST "http://127.0.0.1:8080/api/v1/firmware/upload?wait=true" \
  -H "Content-Type: application/octet-stream" \
  -H "X-Filename: openwrt-ar71xx-mips-router.bin" \
  --data-binary @fixtures/openwrt-ar71xx-mips-router.bin

# Retrieve binary mitigation matrix
curl http://127.0.0.1:8080/api/v1/firmware/<FIRMWARE_ID>/binary-audit

# Retrieve CWE-classified findings
curl http://127.0.0.1:8080/api/v1/firmware/<FIRMWARE_ID>/vulnerabilities

# Verify immutable audit log chain integrity
curl http://127.0.0.1:8080/api/v1/audit-logs/verify
```

### Gated Secret Reveal (Audited)
```bash
curl -X POST "http://127.0.0.1:8080/api/v1/secrets/<EVIDENCE_REF>/reveal" \
  -H "Content-Type: application/json" \
  -H "X-Auditor-Token: unit42-auditor-reveal-token" \
  -d '{"actor":"sec-lead","reason":"Incident triage confirmation"}'
```

## 4. Running Tests & Teardown
```bash
npm run test:coverage
```
To reset local state: stop the server and remove `data/` and `fixtures/` if desired.
