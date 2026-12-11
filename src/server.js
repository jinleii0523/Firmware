import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CONFIG, ROOT_DIR } from './config.js';
import { openDatabase } from './core/db.js';
import { ImmutableAuditLog } from './core/audit.js';
import { unsealSecretFromAuditVault } from './core/redaction.js';
import { FirmwareAnalysisPipeline } from './engine/pipeline.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(ROOT_DIR, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function sendJson(res, statusCode, data) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'X-Content-Type-Options': 'nosniff',
  });
  res.end(body);
}

function readBodyBuffer(req, maxBytes = 64 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Payload too large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function parseMultipartUpload(buf, contentType) {
  const boundaryMatch = /boundary=([^;\s]+)/i.exec(contentType || '');
  if (!boundaryMatch) return null;
  const boundary = boundaryMatch[1].replace(/^"|"$/g, '');
  const delim = Buffer.from(`--${boundary}`);
  const idx = buf.indexOf(delim);
  if (idx === -1) return null;

  const partStart = buf.indexOf(Buffer.from('\r\n\r\n'), idx);
  if (partStart === -1) return null;
  const headersText = buf.subarray(idx, partStart).toString('utf8');
  const filenameMatch = /filename="([^"]+)"/i.exec(headersText);
  const filename = filenameMatch ? path.basename(filenameMatch[1]) : 'uploaded_firmware.bin';

  const dataStart = partStart + 4;
  const nextDelim = buf.indexOf(Buffer.from(`\r\n--${boundary}`), dataStart);
  const dataEnd = nextDelim === -1 ? buf.length : nextDelim;

  return { filename, buffer: buf.subarray(dataStart, dataEnd) };
}

function buildNestedFileTree(files) {
  const root = { name: '/', path: '/', type: 'dir', children: [] };
  const dirMap = new Map([['/', root]]);

  const ensureDir = (dirPath) => {
    if (dirMap.has(dirPath)) return dirMap.get(dirPath);
    const parentPath = path.posix.dirname(dirPath) || '/';
    const parent = ensureDir(parentPath);
    const node = {
      name: path.posix.basename(dirPath),
      path: dirPath,
      type: 'dir',
      children: [],
    };
    parent.children.push(node);
    dirMap.set(dirPath, node);
    return node;
  };

  for (const f of files) {
    if (f.type === 'dir') {
      ensureDir(f.path);
    } else {
      const parentPath = path.posix.dirname(f.path) || '/';
      const parent = ensureDir(parentPath);
      parent.children.push({
        name: path.posix.basename(f.path),
        ...f,
      });
    }
  }
  return root;
}

function formatFindingRow(row) {
  return {
    vulnerability_id: row.vulnerability_id,
    firmware_id: row.firmware_id,
    binary: row.binary,
    architecture: row.architecture,
    category: row.category,
    cwe: row.cwe,
    cwe_name: row.cwe_name,
    address: row.address,
    sink: row.sink,
    source: row.source,
    tainted_path: JSON.parse(row.tainted_path_json || '[]'),
    crash_state: JSON.parse(row.crash_state_json || '{}'),
    risk_rating: row.risk_rating,
    confidence: row.confidence,
    evidence_ref: row.evidence_ref,
    redacted: Boolean(row.redacted),
    status: row.status,
    detected_at: row.detected_at,
    title: row.title,
    description: row.description,
    reaching_condition: row.reaching_condition,
    fingerprint: row.fingerprint,
  };
}

export function createApp({ dbPath = CONFIG.dbPath, fixturesDir = CONFIG.fixturesDir } = {}) {
  const db = openDatabase(dbPath);
  const auditLog = new ImmutableAuditLog(db);
  const pipeline = new FirmwareAnalysisPipeline({ db, auditLog });

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = url.pathname;
      const method = req.method;

      // Health & containment posture
      if (method === 'GET' && pathname === '/api/v1/health') {
        return sendJson(res, 200, {
          status: 'healthy',
          service: 'unit42-firmwarex',
          version: '1.0.0',
          sandbox: CONFIG.sandbox,
          quotas: CONFIG.quotas,
          active_jobs: pipeline.activeJobs,
          qemu_availability: pipeline.qemuAvailability,
        });
      }

      // List pre-built open-source test fixtures
      if (method === 'GET' && pathname === '/api/v1/fixtures') {
        const items = fs.existsSync(fixturesDir)
          ? fs
              .readdirSync(fixturesDir)
              .filter((f) => /\.(bin|img)$/i.test(f))
              .map((f) => {
                const st = fs.statSync(path.join(fixturesDir, f));
                return { filename: f, size_bytes: st.size };
              })
          : [];
        return sendJson(res, 200, { fixtures: items });
      }

      // POST /api/v1/firmware/upload
      if (method === 'POST' && pathname === '/api/v1/firmware/upload') {
        const rawBody = await readBodyBuffer(req);
        const contentType = req.headers['content-type'] || '';
        let filename = req.headers['x-filename'] ? path.basename(String(req.headers['x-filename'])) : 'firmware.bin';
        let buffer = rawBody;
        let runFuzzing = url.searchParams.get('fuzz') !== 'false';

        if (contentType.includes('multipart/form-data')) {
          const parsed = parseMultipartUpload(rawBody, contentType);
          if (!parsed || parsed.buffer.length === 0) {
            return sendJson(res, 400, { error: 'Invalid multipart firmware upload' });
          }
          filename = parsed.filename;
          buffer = parsed.buffer;
        } else if (contentType.includes('application/json')) {
          const body = JSON.parse(rawBody.toString('utf8') || '{}');
          if (body.run_fuzzing === false) runFuzzing = false;
          if (body.fixture_name) {
            const safeName = path.basename(String(body.fixture_name));
            const fixturePath = path.join(fixturesDir, safeName);
            if (!fs.existsSync(fixturePath)) {
              return sendJson(res, 404, { error: `Fixture not found: ${safeName}` });
            }
            filename = safeName;
            buffer = fs.readFileSync(fixturePath);
          } else if (body.base64) {
            filename = path.basename(String(body.filename || 'firmware.bin'));
            buffer = Buffer.from(body.base64, 'base64');
          } else {
            return sendJson(res, 400, { error: 'Provide base64 firmware payload or fixture_name' });
          }
        }

        if (!buffer || buffer.length === 0) {
          return sendJson(res, 400, { error: 'Empty firmware image buffer' });
        }

        const jobHandle = pipeline.enqueueFirmware({
          filename,
          buffer,
          actor: String(req.headers['x-actor'] || 'api-client'),
          runFuzzing,
        });

        const waitSync = url.searchParams.get('wait') === 'true';
        if (waitSync) {
          const result = await jobHandle.runPromise;
          return sendJson(res, 200, {
            firmware_id: jobHandle.firmware_id,
            job_id: jobHandle.job_id,
            trace_id: jobHandle.trace_id,
            status: 'completed',
            summary: result.summary,
          });
        }

        jobHandle.runPromise.catch(() => {
          // Recorded in DB & audit log inside pipeline
        });

        return sendJson(res, 202, {
          firmware_id: jobHandle.firmware_id,
          job_id: jobHandle.job_id,
          trace_id: jobHandle.trace_id,
          status: 'queued',
        });
      }

      // GET /api/v1/firmware
      if (method === 'GET' && pathname === '/api/v1/firmware') {
        const rows = db.prepare('SELECT * FROM firmware_images ORDER BY created_at DESC').all();
        const items = rows.map((r) => ({
          firmware_id: r.firmware_id,
          filename: r.filename,
          sha256: r.sha256,
          size_bytes: r.size_bytes,
          container_format: r.container_format,
          detected_filesystems: r.detected_filesystems ? JSON.parse(r.detected_filesystems) : [],
          status: r.status,
          primary_architecture: r.primary_architecture,
          unpack_rate: r.unpack_rate,
          summary: r.summary_json ? JSON.parse(r.summary_json) : null,
          created_at: r.created_at,
          updated_at: r.updated_at,
        }));
        return sendJson(res, 200, { firmware: items });
      }

      // Firmware-scoped routes
      const fwMatch = /^\/api\/v1\/firmware\/([a-zA-Z0-9-]+)(?:\/([a-zA-Z0-9-]+))?(?:\/([a-zA-Z0-9-]+))?$/.exec(pathname);
      if (fwMatch) {
        const firmwareId = fwMatch[1];
        const subRoute = fwMatch[2] || '';
        const subId = fwMatch[3] || '';

        const fw = db.prepare('SELECT * FROM firmware_images WHERE firmware_id = ?').get(firmwareId);
        if (!fw) return sendJson(res, 404, { error: 'Firmware not found' });

        if (method === 'GET' && !subRoute) {
          const latestJob = db
            .prepare('SELECT job_id, trace_id, status, current_stage, progress_pct, duration_ms FROM jobs WHERE firmware_id = ? ORDER BY started_at DESC LIMIT 1')
            .get(firmwareId);
          return sendJson(res, 200, {
            firmware_id: fw.firmware_id,
            filename: fw.filename,
            sha256: fw.sha256,
            size_bytes: fw.size_bytes,
            container_format: fw.container_format,
            detected_filesystems: fw.detected_filesystems ? JSON.parse(fw.detected_filesystems) : [],
            status: fw.status,
            primary_architecture: fw.primary_architecture,
            unpack_rate: fw.unpack_rate,
            summary: fw.summary_json ? JSON.parse(fw.summary_json) : null,
            latest_job: latestJob || null,
            created_at: fw.created_at,
            updated_at: fw.updated_at,
          });
        }

        if (method === 'GET' && subRoute === 'filesystem') {
          const files = db
            .prepare('SELECT path, type, size, sha256, permissions, entropy, is_elf, architecture, symlink_target FROM file_inventory WHERE firmware_id = ? ORDER BY path ASC')
            .all(firmwareId)
            .map((f) => ({ ...f, is_elf: Boolean(f.is_elf) }));
          return sendJson(res, 200, {
            firmware_id: firmwareId,
            total_entries: files.length,
            files,
            tree: buildNestedFileTree(files),
          });
        }

        if (method === 'GET' && subRoute === 'binary-audit') {
          const binaries = db
            .prepare('SELECT * FROM binary_audits WHERE firmware_id = ? ORDER BY risk_score DESC, path ASC')
            .all(firmwareId)
            .map((b) => ({
              path: b.path,
              architecture: b.architecture,
              endianness: b.endianness,
              bits: b.bits,
              nx: Boolean(b.nx),
              pie: Boolean(b.pie),
              relro: b.relro,
              stack_canary: Boolean(b.stack_canary),
              fortify: Boolean(b.fortify),
              stripped: Boolean(b.stripped),
              rwx_segments: b.rwx_segments,
              banned_functions: JSON.parse(b.banned_functions_json || '[]'),
              imports: JSON.parse(b.imports_json || '[]'),
              risk_score: b.risk_score,
            }));
          return sendJson(res, 200, { firmware_id: firmwareId, binaries });
        }

        if (method === 'GET' && subRoute === 'vulnerabilities' && !subId) {
          let rows = db
            .prepare('SELECT * FROM findings WHERE firmware_id = ? ORDER BY detected_at DESC')
            .all(firmwareId)
            .map(formatFindingRow);

          const cat = url.searchParams.get('category');
          const cwe = url.searchParams.get('cwe');
          const risk = url.searchParams.get('risk_rating');
          const status = url.searchParams.get('status');
          if (cat) rows = rows.filter((r) => r.category === cat);
          if (cwe) rows = rows.filter((r) => r.cwe === cwe);
          if (risk) rows = rows.filter((r) => r.risk_rating === risk);
          if (status) rows = rows.filter((r) => r.status === status);

          return sendJson(res, 200, {
            firmware_id: firmwareId,
            total: rows.length,
            vulnerabilities: rows,
          });
        }

        if (method === 'PATCH' && subRoute === 'vulnerabilities' && subId) {
          const raw = await readBodyBuffer(req);
          const body = JSON.parse(raw.toString('utf8') || '{}');
          const allowed = new Set(['new', 'triaged', 'validated', 'false_positive']);
          if (!allowed.has(body.status)) {
            return sendJson(res, 400, { error: 'Invalid status' });
          }
          db.prepare('UPDATE findings SET status = ? WHERE firmware_id = ? AND vulnerability_id = ?')
            .run(body.status, firmwareId, subId);
          auditLog.append({
            eventType: 'FINDING_STATUS_UPDATED',
            actor: String(req.headers['x-actor'] || 'analyst'),
            firmwareId,
            payload: { vulnerability_id: subId, status: body.status },
          });
          return sendJson(res, 200, { ok: true, vulnerability_id: subId, status: body.status });
        }

        if (method === 'GET' && subRoute === 'cfg') {
          const binParam = url.searchParams.get('binary');
          const rows = binParam
            ? db
                .prepare('SELECT * FROM binary_cfgs WHERE firmware_id = ? AND binary_path = ?')
                .all(firmwareId, binParam)
            : db.prepare('SELECT * FROM binary_cfgs WHERE firmware_id = ?').all(firmwareId);
          return sendJson(res, 200, {
            firmware_id: firmwareId,
            cfgs: rows.map((r) => ({
              binary_path: r.binary_path,
              architecture: r.architecture,
              functions: JSON.parse(r.functions_json),
            })),
          });
        }

        if (method === 'GET' && subRoute === 'report') {
          const binaries = db
            .prepare('SELECT * FROM binary_audits WHERE firmware_id = ? ORDER BY risk_score DESC')
            .all(firmwareId)
            .map((b) => ({
              path: b.path,
              architecture: b.architecture,
              endianness: b.endianness,
              bits: b.bits,
              nx: Boolean(b.nx),
              pie: Boolean(b.pie),
              relro: b.relro,
              stack_canary: Boolean(b.stack_canary),
              fortify: Boolean(b.fortify),
              stripped: Boolean(b.stripped),
              risk_score: b.risk_score,
            }));
          const findings = db
            .prepare('SELECT * FROM findings WHERE firmware_id = ?')
            .all(firmwareId)
            .map(formatFindingRow);
          const spans = db
            .prepare('SELECT * FROM otel_spans WHERE firmware_id = ? ORDER BY started_at ASC')
            .all(firmwareId)
            .map((s) => ({
              ...s,
              attributes: JSON.parse(s.attributes_json || '{}'),
              events: JSON.parse(s.events_json || '[]'),
            }));
          const filesCount = db
            .prepare('SELECT COUNT(*) as c FROM file_inventory WHERE firmware_id = ?')
            .get(firmwareId).c;

          return sendJson(res, 200, {
            schema_version: '1.0.0',
            generated_at: new Date().toISOString(),
            firmware: {
              firmware_id: fw.firmware_id,
              filename: fw.filename,
              sha256: fw.sha256,
              size_bytes: fw.size_bytes,
              container_format: fw.container_format,
              detected_filesystems: fw.detected_filesystems ? JSON.parse(fw.detected_filesystems) : [],
              primary_architecture: fw.primary_architecture,
              unpack_rate: fw.unpack_rate,
              total_files: filesCount,
            },
            summary: fw.summary_json ? JSON.parse(fw.summary_json) : null,
            containment: {
              egress_policy: CONFIG.sandbox.egressPolicy,
              non_weaponised_only: CONFIG.sandbox.nonWeaponisedOnly,
              redacted_by_default: true,
              audit_chain: auditLog.verifyChain(),
            },
            binary_audit: binaries,
            findings,
            telemetry_spans: spans,
          });
        }
      }

      // GET /api/v1/jobs/{jobId}
      const jobMatch = /^\/api\/v1\/jobs\/([a-zA-Z0-9-]+)$/.exec(pathname);
      if (method === 'GET' && jobMatch) {
        const jobId = jobMatch[1];
        const job = db.prepare('SELECT * FROM jobs WHERE job_id = ?').get(jobId);
        if (!job) return sendJson(res, 404, { error: 'Job not found' });
        const spans = db
          .prepare('SELECT * FROM otel_spans WHERE job_id = ? ORDER BY started_at ASC')
          .all(jobId)
          .map((s) => ({
            span_id: s.span_id,
            trace_id: s.trace_id,
            parent_span_id: s.parent_span_id,
            name: s.name,
            status: s.status,
            started_at: s.started_at,
            ended_at: s.ended_at,
            duration_ms: s.duration_ms,
            attributes: JSON.parse(s.attributes_json || '{}'),
          }));
        return sendJson(res, 200, {
          job_id: job.job_id,
          firmware_id: job.firmware_id,
          trace_id: job.trace_id,
          status: job.status,
          current_stage: job.current_stage,
          progress_pct: job.progress_pct,
          quotas: job.quota_json ? JSON.parse(job.quota_json) : null,
          telemetry: job.telemetry_json ? JSON.parse(job.telemetry_json) : null,
          error_message: job.error_message,
          started_at: job.started_at,
          completed_at: job.completed_at,
          duration_ms: job.duration_ms,
          spans,
        });
      }

      // POST /api/v1/secrets/{evidenceRef}/reveal (SC-3.3 gated & audited reveal)
      const revealMatch = /^\/api\/v1\/secrets\/([a-zA-Z0-9-]+)\/reveal$/.exec(pathname);
      if (method === 'POST' && revealMatch) {
        const evidenceRef = revealMatch[1];
        const token = req.headers['x-auditor-token'];
        const raw = await readBodyBuffer(req);
        const body = JSON.parse(raw.toString('utf8') || '{}');
        const actor = String(body.actor || req.headers['x-actor'] || 'unknown');
        const reason = String(body.reason || 'unspecified');

        if (token !== CONFIG.auditorToken) {
          auditLog.append({
            eventType: 'SECRET_REVEAL_DENIED',
            actor,
            payload: { evidence_ref: evidenceRef, reason },
          });
          return sendJson(res, 403, { error: 'Forbidden: Valid X-Auditor-Token required for gated secret reveal' });
        }

        const entry = db.prepare('SELECT * FROM secret_vault WHERE evidence_ref = ?').get(evidenceRef);
        if (!entry) return sendJson(res, 404, { error: 'Secret evidence_ref not found in vault' });

        const revealedValue = unsealSecretFromAuditVault(entry.sealed_blob);
        auditLog.append({
          eventType: 'SECRET_REVEALED_AUDITED',
          actor,
          firmwareId: entry.firmware_id,
          payload: { evidence_ref: evidenceRef, fingerprint: entry.fingerprint, reason },
        });

        return sendJson(res, 200, {
          evidence_ref: evidenceRef,
          fingerprint: entry.fingerprint,
          secret_type: entry.secret_type,
          revealed_value: revealedValue,
          audited: true,
        });
      }

      // Audit logs & verification
      if (method === 'GET' && pathname === '/api/v1/audit-logs') {
        const fwId = url.searchParams.get('firmware_id');
        return sendJson(res, 200, {
          entries: auditLog.list({ firmwareId: fwId, limit: 150 }),
          chain_verification: auditLog.verifyChain(),
        });
      }
      if (method === 'GET' && pathname === '/api/v1/audit-logs/verify') {
        return sendJson(res, 200, auditLog.verifyChain());
      }

      // Serve static dashboard UI
      if (method === 'GET' && !pathname.startsWith('/api/')) {
        const reqPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
        const safePath = path.resolve(PUBLIC_DIR, reqPath);
        if (safePath.startsWith(path.resolve(PUBLIC_DIR)) && fs.existsSync(safePath) && fs.statSync(safePath).isFile()) {
          const ext = path.extname(safePath);
          const content = fs.readFileSync(safePath);
          res.writeHead(200, {
            'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
            'Content-Length': content.length,
          });
          return res.end(content);
        }
      }

      return sendJson(res, 404, { error: `Route not found: ${method} ${pathname}` });
    } catch (err) {
      const code = err.code === 'QUEUE_FULL' ? 429 : err.statusCode || 500;
      return sendJson(res, code, { error: err.message });
    }
  });

  return { server, db, auditLog, pipeline };
}

// Start HTTP server if invoked directly
const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const { server } = createApp();
  server.listen(CONFIG.port, CONFIG.host, () => {
    console.log(`[Unit42-FirmwareX] Control Plane & Dashboard running at http://${CONFIG.host}:${CONFIG.port}`);
  });
}
