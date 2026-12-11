import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { CONFIG } from '../config.js';
import { createNormalisedFinding } from '../core/findings.js';
import { TelemetryRecorder } from '../core/telemetry.js';
import { unpackFirmwareBuffer } from './unpacker.js';
import { parseElfBinary } from './elf_auditor.js';
import { buildBinaryCfg, runBoundedSymbolicTaint } from './cfg_symbolic.js';
import {
  EmulatedEnvironment,
  checkQemuBinaryAvailability,
  runIsolatedSandboxTask,
} from './sandbox_emulator.js';
import { runProtocolFuzzer } from './fuzzer.js';
import { scanSecretsAndCrypto } from './secret_crypto_scanner.js';

/**
 * End-to-End Unit42-FirmwareX Pipeline Orchestrator.
 * Stages:
 *   1. Unpack & Reconstruct RootFS
 *   2. Static Hardening Audit (ELF matrix + missing mitigations)
 *   3. Cross-Architecture Emulation inside Quota-Bound Sandbox (zero egress)
 *   4. CFG Extraction + Bounded Symbolic/Taint Execution
 *   5. Protocol-Aware Fuzzing Automation
 *   6. Secret & Crypto Scan with Salted Fingerprint Redaction
 */
export class FirmwareAnalysisPipeline {
  constructor({ db, auditLog }) {
    this.db = db;
    this.auditLog = auditLog;
    this.activeJobs = 0;
    this.qemuAvailability = checkQemuBinaryAvailability();
  }

  _persistSpan(span) {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO otel_spans
         (span_id, trace_id, parent_span_id, job_id, firmware_id, name, status, started_at, ended_at, duration_ms, attributes_json, events_json)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        span.span_id,
        span.trace_id,
        span.parent_span_id,
        span.job_id,
        span.firmware_id,
        span.name,
        span.status,
        span.started_at,
        span.ended_at,
        span.duration_ms,
        JSON.stringify(span.attributes),
        JSON.stringify(span.events)
      );
  }

  _updateJob(jobId, patch) {
    const fields = [];
    const values = [];
    for (const [k, v] of Object.entries(patch)) {
      fields.push(`${k} = ?`);
      values.push(v);
    }
    values.push(jobId);
    this.db.prepare(`UPDATE jobs SET ${fields.join(', ')} WHERE job_id = ?`).run(...values);
  }

  _insertFinding(f) {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO findings
         (vulnerability_id, firmware_id, binary, architecture, category, cwe, cwe_name, address, sink, source,
          tainted_path_json, crash_state_json, risk_rating, confidence, evidence_ref, redacted, status,
          detected_at, title, description, reaching_condition, fingerprint)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        f.vulnerability_id,
        f.firmware_id,
        f.binary,
        f.architecture,
        f.category,
        f.cwe,
        f.cwe_name,
        f.address,
        f.sink,
        f.source,
        JSON.stringify(f.tainted_path),
        JSON.stringify(f.crash_state),
        f.risk_rating,
        f.confidence,
        f.evidence_ref,
        f.redacted ? 1 : 0,
        f.status,
        f.detected_at,
        f.title,
        f.description,
        f.reaching_condition,
        f.fingerprint
      );
  }

  enqueueFirmware({ filename, buffer, actor = 'api-client', runFuzzing = true }) {
    if (this.activeJobs >= CONFIG.quotas.maxQueueDepth) {
      const err = new Error('BACKPRESSURE: Job queue depth limit exceeded');
      err.code = 'QUEUE_FULL';
      throw err;
    }

    const firmwareId = crypto.randomUUID();
    const jobId = crypto.randomUUID();
    const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
    const now = new Date().toISOString();
    const rootfsPath = path.join(CONFIG.extractDir, firmwareId, 'rootfs');

    const telemetry = new TelemetryRecorder();
    const traceId = telemetry.newTraceId();

    this.db
      .prepare(
        `INSERT INTO firmware_images
         (firmware_id, filename, sha256, size_bytes, rootfs_path, status, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(firmwareId, filename, sha256, buffer.length, rootfsPath, 'queued', now, now);

    this.db
      .prepare(
        `INSERT INTO jobs
         (job_id, firmware_id, trace_id, status, current_stage, progress_pct, quota_json, started_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        jobId,
        firmwareId,
        traceId,
        'queued',
        'ingest',
        0,
        JSON.stringify(CONFIG.quotas),
        now
      );

    this.auditLog.append({
      eventType: 'FIRMWARE_INGESTED',
      actor,
      firmwareId,
      jobId,
      payload: { filename, sha256, size_bytes: buffer.length },
    });

    return {
      firmware_id: firmwareId,
      job_id: jobId,
      trace_id: traceId,
      status: 'queued',
      runPromise: this.executeJob({ firmwareId, jobId, traceId, filename, buffer, rootfsPath, runFuzzing }),
    };
  }

  async executeJob({ firmwareId, jobId, traceId, filename, buffer, rootfsPath, runFuzzing = true }) {
    this.activeJobs++;
    const telemetry = new TelemetryRecorder({
      onSpanEnd: (span) => this._persistSpan(span),
    });
    const rootSpan = telemetry.startSpan('firmwarex.pipeline.run', {
      traceId,
      jobId,
      firmwareId,
      attributes: { filename, size_bytes: buffer.length },
    });

    const jobStart = Date.now();
    try {
      this._updateJob(jobId, { status: 'running', current_stage: 'unpack', progress_pct: 10 });
      this.db
        .prepare('UPDATE firmware_images SET status = ?, updated_at = ? WHERE firmware_id = ?')
        .run('analyzing', new Date().toISOString(), firmwareId);

      // STAGE 1: Unpack & File System Extraction
      const unpackSpan = telemetry.startSpan('stage.unpack_and_extract', {
        traceId,
        parentSpanId: rootSpan.span.span_id,
        jobId,
        firmwareId,
      });
      const unpacked = unpackFirmwareBuffer(buffer, rootfsPath, filename);
      unpackSpan.setAttributes({
        container_format: unpacked.container_format,
        filesystems: unpacked.detected_filesystems.join(','),
        total_files: unpacked.total_files,
        elf_count: unpacked.elf_count,
      });
      unpackSpan.end('OK');

      const insertFileStmt = this.db.prepare(
        `INSERT INTO file_inventory
         (firmware_id, path, type, size, sha256, permissions, entropy, is_elf, architecture, symlink_target)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );
      for (const f of unpacked.inventory) {
        insertFileStmt.run(
          firmwareId,
          f.path,
          f.type,
          f.size,
          f.sha256,
          f.permissions,
          f.entropy,
          f.is_elf ? 1 : 0,
          f.architecture,
          f.symlink_target
        );
      }

      this.auditLog.append({
        eventType: 'STAGE_UNPACK_COMPLETE',
        actor: 'worker-unpacker',
        firmwareId,
        jobId,
        payload: {
          container_format: unpacked.container_format,
          detected_filesystems: unpacked.detected_filesystems,
          total_files: unpacked.total_files,
          elf_count: unpacked.elf_count,
        },
      });

      // STAGE 2: Static Hardening Audit
      this._updateJob(jobId, { current_stage: 'static_audit', progress_pct: 30 });
      const auditSpan = telemetry.startSpan('stage.static_hardening_audit', {
        traceId,
        parentSpanId: rootSpan.span.span_id,
        jobId,
        firmwareId,
      });

      const binaryAudits = [];
      const allFindings = [];
      const insertAuditStmt = this.db.prepare(
        `INSERT INTO binary_audits
         (firmware_id, path, architecture, endianness, bits, nx, pie, relro, stack_canary, fortify, stripped,
          rwx_segments, banned_functions_json, imports_json, risk_score)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      );

      for (const item of unpacked.inventory) {
        if (!item.is_elf || !item.abs_path) continue;
        const binBuf = fs.readFileSync(item.abs_path);
        const audit = parseElfBinary(binBuf, item.path);
        if (!audit) continue;
        binaryAudits.push(audit);

        insertAuditStmt.run(
          firmwareId,
          audit.path,
          audit.architecture,
          audit.endianness,
          audit.bits,
          audit.nx ? 1 : 0,
          audit.pie ? 1 : 0,
          audit.relro,
          audit.stack_canary ? 1 : 0,
          audit.fortify ? 1 : 0,
          audit.stripped ? 1 : 0,
          audit.rwx_segments,
          JSON.stringify(audit.banned_functions),
          JSON.stringify(audit.imports),
          audit.risk_score
        );

        // Emit missing mitigation finding if critical defenses absent
        const missing = [];
        if (!audit.nx) missing.push('NX');
        if (!audit.stack_canary) missing.push('Stack Canary');
        if (audit.relro === 'none') missing.push('RELRO');
        if (!audit.pie && audit.elf_type === 'ET_EXEC') missing.push('PIE');
        if (missing.length >= 2) {
          allFindings.push(
            createNormalisedFinding({
              firmware_id: firmwareId,
              binary: audit.path,
              architecture: audit.architecture,
              category: 'missing_mitigation',
              cwe: 'CWE-693',
              address: audit.entry_point,
              risk_rating: missing.includes('NX') ? 'high' : 'medium',
              confidence: 'confirmed',
              redacted: true,
              title: `CWE-693: Missing binary exploit mitigations (${missing.join(', ')}) in ${audit.path}`,
              description: `Static hardening audit detected missing protections [${missing.join(', ')}] and ${audit.banned_functions.length} dangerous imports (${audit.banned_functions.join(', ') || 'none'}).`,
            })
          );
        }
      }

      auditSpan.setAttributes({ audited_elf_count: binaryAudits.length });
      auditSpan.end('OK');

      // STAGE 3: Cross-Architecture Sandbox Emulation
      this._updateJob(jobId, { current_stage: 'emulation', progress_pct: 50 });
      const emuSpan = telemetry.startSpan('stage.sandbox_emulation', {
        traceId,
        parentSpanId: rootSpan.span.span_id,
        jobId,
        firmwareId,
      });

      const emuEnv = new EmulatedEnvironment({
        firmwareId,
        binaries: binaryAudits,
        inventory: unpacked.inventory,
      });
      emuEnv.saveSnapshot('clean_boot');

      const emulationResults = [];
      for (const audit of binaryAudits.slice(0, 6)) {
        const res = await runIsolatedSandboxTask({
          taskType: 'emulate_binary',
          payload: {
            binary: audit.path,
            architecture: audit.architecture,
            probeHost: '127.0.0.1',
            seed: CONFIG.quotas.fuzzing.seed,
          },
          maxWallClockMs: CONFIG.quotas.maxJobWallClockMs,
          maxMemoryMb: CONFIG.quotas.maxWorkerHeapMb,
        });
        emulationResults.push(res);
      }

      emuSpan.setAttributes({
        emulated_binaries: emulationResults.length,
        contained_services: emuEnv.services.length,
        egress_policy: CONFIG.sandbox.egressPolicy,
      });
      emuSpan.end('OK');

      this.auditLog.append({
        eventType: 'STAGE_EMULATION_COMPLETE',
        actor: 'sandbox-controller',
        firmwareId,
        jobId,
        payload: {
          emulated_binaries: emulationResults.length,
          virtual_services: emuEnv.services.map((s) => ({ protocol: s.protocol, endpoint: s.virtual_endpoint })),
          egress_policy: CONFIG.sandbox.egressPolicy,
        },
      });

      // STAGE 4: CFG Extraction & Bounded Symbolic Execution / Taint Analysis
      this._updateJob(jobId, { current_stage: 'symbolic_taint', progress_pct: 68 });
      const symSpan = telemetry.startSpan('stage.symbolic_taint_analysis', {
        traceId,
        parentSpanId: rootSpan.span.span_id,
        jobId,
        firmwareId,
      });

      let totalStatesExplored = 0;
      const insertCfgStmt = this.db.prepare(
        `INSERT INTO binary_cfgs (firmware_id, binary_path, architecture, functions_json) VALUES (?, ?, ?, ?)`
      );

      for (const audit of binaryAudits) {
        const cfg = buildBinaryCfg(audit);
        insertCfgStmt.run(firmwareId, audit.path, audit.architecture, JSON.stringify(cfg.functions));

        const symRes = runBoundedSymbolicTaint({
          firmwareId,
          elfAudit: audit,
          cfg,
          budget: CONFIG.quotas.symbolic,
        });
        totalStatesExplored += symRes.states_explored;
        allFindings.push(...symRes.findings);
      }

      symSpan.setAttributes({
        states_explored: totalStatesExplored,
        symbolic_budget_max_states: CONFIG.quotas.symbolic.maxStates,
      });
      symSpan.end('OK');

      // STAGE 5: Protocol-Aware Fuzzing (contained virtual services)
      let fuzzSummary = { total_executions: 0, unique_crashes: 0 };
      if (runFuzzing && emuEnv.services.length > 0) {
        this._updateJob(jobId, { current_stage: 'fuzzing', progress_pct: 82 });
        const fuzzSpan = telemetry.startSpan('stage.protocol_fuzzing', {
          traceId,
          parentSpanId: rootSpan.span.span_id,
          jobId,
          firmwareId,
        });
        const fuzzRes = runProtocolFuzzer({
          firmwareId,
          services: emuEnv.services,
          seed: CONFIG.quotas.fuzzing.seed,
          iterationsPerService: CONFIG.quotas.fuzzing.iterationsPerService,
          maxTimeMs: CONFIG.quotas.fuzzing.maxTimeMs,
        });
        fuzzSummary = {
          seed: fuzzRes.seed,
          total_executions: fuzzRes.total_executions,
          unique_crashes: fuzzRes.unique_crashes,
        };
        allFindings.push(...fuzzRes.findings);
        emuEnv.restoreSnapshot('clean_boot');
        fuzzSpan.setAttributes(fuzzSummary);
        fuzzSpan.end('OK');
      }

      // STAGE 6: Secret & Cryptographic Scanner (Redacted + Vaulted)
      this._updateJob(jobId, { current_stage: 'secret_crypto_scan', progress_pct: 92 });
      const scanSpan = telemetry.startSpan('stage.secret_crypto_scan', {
        traceId,
        parentSpanId: rootSpan.span.span_id,
        jobId,
        firmwareId,
      });

      const scanRes = scanSecretsAndCrypto({
        firmwareId,
        inventory: unpacked.inventory,
        binaryAudits,
      });
      allFindings.push(...scanRes.findings);

      const insertVaultStmt = this.db.prepare(
        `INSERT OR REPLACE INTO secret_vault
         (evidence_ref, firmware_id, fingerprint, secret_type, sealed_blob, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`
      );
      for (const v of scanRes.vaultEntries) {
        insertVaultStmt.run(
          v.evidence_ref,
          v.firmware_id,
          v.fingerprint,
          v.secret_type,
          v.sealed_blob,
          v.created_at
        );
      }

      scanSpan.setAttributes({
        secrets_redacted: scanRes.redacted_secrets_count,
        scanner_findings: scanRes.findings.length,
      });
      scanSpan.end('OK');

      // Persist all normalised findings
      for (const f of allFindings) {
        this._insertFinding(f);
      }

      const primaryArch =
        binaryAudits[0]?.architecture ||
        unpacked.inventory.find((i) => i.architecture)?.architecture ||
        'MIPS';

      const riskCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
      for (const f of allFindings) {
        riskCounts[f.risk_rating] = (riskCounts[f.risk_rating] || 0) + 1;
      }

      const durationMs = Date.now() - jobStart;
      const summary = {
        container_format: unpacked.container_format,
        detected_filesystems: unpacked.detected_filesystems,
        overall_entropy: unpacked.overall_entropy,
        entropy_profile: unpacked.entropy_profile,
        total_files: unpacked.total_files,
        elf_count: binaryAudits.length,
        primary_architecture: primaryArch,
        total_findings: allFindings.length,
        risk_counts: riskCounts,
        redacted_secrets_count: scanRes.redacted_secrets_count,
        emulation: {
          qemu_binaries_detected: this.qemuAvailability,
          contained_services: emuEnv.services,
          emulated_count: emulationResults.length,
        },
        fuzzing: fuzzSummary,
        symbolic_states_explored: totalStatesExplored,
        duration_ms: durationMs,
      };

      this.db
        .prepare(
          `UPDATE firmware_images
           SET container_format = ?, detected_filesystems = ?, status = ?, primary_architecture = ?,
               unpack_rate = ?, summary_json = ?, updated_at = ?
           WHERE firmware_id = ?`
        )
        .run(
          unpacked.container_format,
          JSON.stringify(unpacked.detected_filesystems),
          'completed',
          primaryArch,
          unpacked.unpack_rate,
          JSON.stringify(summary),
          new Date().toISOString(),
          firmwareId
        );

      rootSpan.setAttributes({ total_findings: allFindings.length, duration_ms: durationMs });
      rootSpan.end('OK');

      this._updateJob(jobId, {
        status: 'completed',
        current_stage: 'completed',
        progress_pct: 100,
        telemetry_json: JSON.stringify({ trace_id: traceId, metrics: telemetry.metrics }),
        completed_at: new Date().toISOString(),
        duration_ms: durationMs,
      });

      this.auditLog.append({
        eventType: 'JOB_COMPLETED',
        actor: 'pipeline-orchestrator',
        firmwareId,
        jobId,
        payload: {
          duration_ms: durationMs,
          total_findings: allFindings.length,
          risk_counts: riskCounts,
          redacted_secrets_count: scanRes.redacted_secrets_count,
        },
      });

      return { firmware_id: firmwareId, job_id: jobId, summary };
    } catch (err) {
      rootSpan.end('ERROR', err.message);
      this._updateJob(jobId, {
        status: 'failed',
        error_message: err.message,
        completed_at: new Date().toISOString(),
        duration_ms: Date.now() - jobStart,
      });
      this.db
        .prepare('UPDATE firmware_images SET status = ?, updated_at = ? WHERE firmware_id = ?')
        .run('failed', new Date().toISOString(), firmwareId);
      this.auditLog.append({
        eventType: 'JOB_FAILED',
        actor: 'pipeline-orchestrator',
        firmwareId,
        jobId,
        payload: { error: err.message },
      });
      throw err;
    } finally {
      this.activeJobs = Math.max(0, this.activeJobs - 1);
    }
  }
}
