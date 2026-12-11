import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createApp } from '../src/server.js';
import { buildAllFixtures } from '../src/fixtures/build_fixtures.js';
import { CONFIG } from '../src/config.js';

describe('End-to-End API, Dashboard & Pipeline Integration', () => {
  let server;
  let db;
  let baseUrl;
  let tmpDir;
  let fixtureDir;

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fwx-e2e-'));
    fixtureDir = path.join(tmpDir, 'fixtures');
    buildAllFixtures(fixtureDir);

    const app = createApp({
      dbPath: path.join(tmpDir, 'test.db'),
      fixturesDir: fixtureDir,
    });
    server = app.server;
    db = app.db;

    await new Promise((resolve) => {
      server.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
    db.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('runs complete upload -> unpack -> audit -> emulate -> taint/fuzz -> scan -> report -> reveal flow', async () => {
    // 1. Health & Dashboard UI
    const health = await fetch(`${baseUrl}/api/v1/health`).then((r) => r.json());
    assert.equal(health.status, 'healthy');
    assert.equal(health.sandbox.egressPolicy, 'DENY_ALL_OUTBOUND');

    const htmlRes = await fetch(`${baseUrl}/`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.match(html, /Unit42-FirmwareX/);

    // 2. Upload OpenWrt MIPS fixture synchronously via API
    const binBuf = fs.readFileSync(path.join(fixtureDir, 'openwrt-ar71xx-mips-router.bin'));
    const t0 = Date.now();
    const uploadRes = await fetch(`${baseUrl}/api/v1/firmware/upload?wait=true`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-Filename': 'openwrt-ar71xx-mips-router.bin',
        'x-actor': 'e2e-test',
      },
      body: binBuf,
    });
    assert.equal(uploadRes.status, 200);
    const uploadJson = await uploadRes.json();
    const elapsedMs = Date.now() - t0;
    assert.ok(elapsedMs < 30 * 60 * 1000, 'Throughput KPI < 30 min');

    const { firmware_id, job_id } = uploadJson;

    // 3. Filesystem inventory
    const fsJson = await fetch(`${baseUrl}/api/v1/firmware/${firmware_id}/filesystem`).then((r) => r.json());
    assert.ok(fsJson.total_entries >= 10);
    assert.ok(fsJson.tree.children.length > 0);

    // 4. Binary audit matrix
    const auditJson = await fetch(`${baseUrl}/api/v1/firmware/${firmware_id}/binary-audit`).then((r) => r.json());
    const httpd = auditJson.binaries.find((b) => b.path === '/bin/httpd');
    assert.ok(httpd);
    assert.equal(httpd.architecture, 'MIPS');
    assert.equal(httpd.relro, 'partial');
    assert.equal(httpd.stack_canary, false);

    // 5. CFG endpoint
    const cfgJson = await fetch(`${baseUrl}/api/v1/firmware/${firmware_id}/cfg?binary=/bin/httpd`).then((r) => r.json());
    assert.equal(cfgJson.cfgs.length, 1);
    assert.ok(cfgJson.cfgs[0].functions.length >= 1);

    // 6. Vulnerabilities + Appendix A schema check + redaction check
    const vulnJson = await fetch(`${baseUrl}/api/v1/firmware/${firmware_id}/vulnerabilities`).then((r) => r.json());
    assert.ok(vulnJson.total >= 5);
    assert.equal(JSON.stringify(vulnJson).includes('LabRouterTestPass2026!'), false, 'Secret must be redacted');

    const secretFinding = vulnJson.vulnerabilities.find((v) => v.category === 'hardcoded_secret');
    assert.ok(secretFinding);

    // 7. Gated & audited secret reveal
    const denied = await fetch(`${baseUrl}/api/v1/secrets/${secretFinding.evidence_ref}/reveal`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Auditor-Token': 'wrong-token' },
      body: JSON.stringify({ actor: 'attacker', reason: 'probe' }),
    });
    assert.equal(denied.status, 403);

    const granted = await fetch(`${baseUrl}/api/v1/secrets/${secretFinding.evidence_ref}/reveal`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Auditor-Token': CONFIG.auditorToken },
      body: JSON.stringify({ actor: 'sec-auditor', reason: 'verify finding' }),
    }).then((r) => r.json());
    assert.equal(granted.audited, true);
    assert.ok(granted.revealed_value);

    // 8. Job OpenTelemetry spans & full report & audit verification
    const jobJson = await fetch(`${baseUrl}/api/v1/jobs/${job_id}`).then((r) => r.json());
    assert.equal(jobJson.status, 'completed');
    assert.ok(jobJson.spans.length >= 6);

    const reportJson = await fetch(`${baseUrl}/api/v1/firmware/${firmware_id}/report`).then((r) => r.json());
    assert.equal(reportJson.containment.audit_chain.valid, true);

    const verifyJson = await fetch(`${baseUrl}/api/v1/audit-logs/verify`).then((r) => r.json());
    assert.equal(verifyJson.valid, true);
  });
});
