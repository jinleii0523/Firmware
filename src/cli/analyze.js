import fs from 'node:fs';
import path from 'node:path';
import { CONFIG, ROOT_DIR } from '../config.js';
import { openDatabase } from '../core/db.js';
import { ImmutableAuditLog } from '../core/audit.js';
import { FirmwareAnalysisPipeline } from '../engine/pipeline.js';
import { buildAllFixtures } from '../fixtures/build_fixtures.js';

/**
 * CLI batch runner: builds fixtures if missing, runs all open-source firmware fixtures
 * through the full Unit42-FirmwareX pipeline, and writes evidence artefacts under artifacts/.
 */
async function main() {
  const fixturePaths = buildAllFixtures(CONFIG.fixturesDir);
  const dbPath = path.join(ROOT_DIR, 'data', 'cli_demo.db');
  if (fs.existsSync(dbPath)) fs.unlinkSync(dbPath);

  const db = openDatabase(dbPath);
  const auditLog = new ImmutableAuditLog(db);
  const pipeline = new FirmwareAnalysisPipeline({ db, auditLog });

  const artifactsDir = path.join(ROOT_DIR, 'artifacts');
  fs.mkdirSync(artifactsDir, { recursive: true });

  const benchmark = [];
  let unpackedCount = 0;

  for (const fp of fixturePaths) {
    const filename = path.basename(fp);
    const buf = fs.readFileSync(fp);
    const t0 = Date.now();
    const job = pipeline.enqueueFirmware({ filename, buffer: buf, actor: 'cli-benchmark' });
    const res = await job.runPromise;
    const elapsedMs = Date.now() - t0;

    if (res.summary.total_files > 0) unpackedCount++;
    benchmark.push({
      filename,
      firmware_id: res.firmware_id,
      architecture: res.summary.primary_architecture,
      container_format: res.summary.container_format,
      detected_filesystems: res.summary.detected_filesystems,
      total_files: res.summary.total_files,
      elf_count: res.summary.elf_count,
      total_findings: res.summary.total_findings,
      redacted_secrets_count: res.summary.redacted_secrets_count,
      duration_ms: elapsedMs,
    });

    if (filename.includes('openwrt')) {
      const binaries = db
        .prepare('SELECT path, architecture, endianness, bits, nx, pie, relro, stack_canary, fortify, stripped, risk_score FROM binary_audits WHERE firmware_id = ?')
        .all(res.firmware_id)
        .map((b) => ({
          ...b,
          nx: Boolean(b.nx),
          pie: Boolean(b.pie),
          stack_canary: Boolean(b.stack_canary),
          fortify: Boolean(b.fortify),
          stripped: Boolean(b.stripped),
        }));

      const findings = db
        .prepare('SELECT * FROM findings WHERE firmware_id = ?')
        .all(res.firmware_id)
        .map((f) => ({
          vulnerability_id: f.vulnerability_id,
          firmware_id: f.firmware_id,
          binary: f.binary,
          architecture: f.architecture,
          category: f.category,
          cwe: f.cwe,
          address: f.address,
          sink: f.sink,
          source: f.source,
          tainted_path: JSON.parse(f.tainted_path_json),
          crash_state: JSON.parse(f.crash_state_json),
          risk_rating: f.risk_rating,
          confidence: f.confidence,
          evidence_ref: f.evidence_ref,
          redacted: Boolean(f.redacted),
          status: f.status,
          detected_at: f.detected_at,
        }));

      fs.writeFileSync(
        path.join(artifactsDir, 'mitigation_matrix_sample.json'),
        JSON.stringify({ firmware_id: res.firmware_id, filename, binaries }, null, 2)
      );
      fs.writeFileSync(
        path.join(artifactsDir, 'sample_findings.json'),
        JSON.stringify(findings, null, 2)
      );
    }
  }

  const summary = {
    generated_at: new Date().toISOString(),
    fixtures_tested: fixturePaths.length,
    unpack_success_rate: unpackedCount / fixturePaths.length,
    audit_chain: auditLog.verifyChain(),
    runs: benchmark,
  };
  fs.writeFileSync(path.join(artifactsDir, 'throughput_benchmark.json'), JSON.stringify(summary, null, 2));
  console.log(JSON.stringify(summary, null, 2));
  db.close();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
