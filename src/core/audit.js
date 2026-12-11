import crypto from 'node:crypto';
import { redactTextPayload } from './redaction.js';

/**
 * Append-only hash-chained immutable audit log.
 * Each entry commits to the previous entry's SHA-256 hash, timestamp, event_type, actor, and sanitised payload.
 */
export class ImmutableAuditLog {
  constructor(db) {
    this.db = db;
  }

  append({ eventType, actor = 'system', firmwareId = null, jobId = null, payload = {} }) {
    const timestamp = new Date().toISOString();
    const sanitizedPayload = JSON.parse(redactTextPayload(JSON.stringify(payload)));
    const payloadJson = JSON.stringify(sanitizedPayload);

    const lastRow = this.db
      .prepare('SELECT id, entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1')
      .get();

    const prevHash = lastRow ? lastRow.entry_hash : '0'.repeat(64);
    const material = `${prevHash}|${timestamp}|${eventType}|${actor}|${firmwareId || ''}|${jobId || ''}|${payloadJson}`;
    const entryHash = crypto.createHash('sha256').update(material).digest('hex');

    const stmt = this.db.prepare(`
      INSERT INTO audit_logs (timestamp, event_type, actor, firmware_id, job_id, payload_json, prev_hash, entry_hash)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const result = stmt.run(
      timestamp,
      eventType,
      actor,
      firmwareId,
      jobId,
      payloadJson,
      prevHash,
      entryHash
    );

    return {
      id: Number(result.lastInsertRowid),
      timestamp,
      event_type: eventType,
      actor,
      firmware_id: firmwareId,
      job_id: jobId,
      payload: sanitizedPayload,
      prev_hash: prevHash,
      entry_hash: entryHash,
    };
  }

  list({ firmwareId = null, limit = 100 } = {}) {
    const rows = firmwareId
      ? this.db
          .prepare('SELECT * FROM audit_logs WHERE firmware_id = ? ORDER BY id DESC LIMIT ?')
          .all(firmwareId, limit)
      : this.db.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?').all(limit);

    return rows.map((r) => ({
      id: r.id,
      timestamp: r.timestamp,
      event_type: r.event_type,
      actor: r.actor,
      firmware_id: r.firmware_id,
      job_id: r.job_id,
      payload: JSON.parse(r.payload_json),
      prev_hash: r.prev_hash,
      entry_hash: r.entry_hash,
    }));
  }

  verifyChain() {
    const rows = this.db.prepare('SELECT * FROM audit_logs ORDER BY id ASC').all();
    let expectedPrev = '0'.repeat(64);

    for (const r of rows) {
      if (r.prev_hash !== expectedPrev) {
        return { valid: false, broken_at_id: r.id, reason: 'prev_hash mismatch', total_entries: rows.length };
      }
      const material = `${r.prev_hash}|${r.timestamp}|${r.event_type}|${r.actor}|${r.firmware_id || ''}|${r.job_id || ''}|${r.payload_json}`;
      const recomputed = crypto.createHash('sha256').update(material).digest('hex');
      if (r.entry_hash !== recomputed) {
        return { valid: false, broken_at_id: r.id, reason: 'entry_hash tamper detected', total_entries: rows.length };
      }
      expectedPrev = r.entry_hash;
    }

    return {
      valid: true,
      total_entries: rows.length,
      head_hash: expectedPrev,
    };
  }
}
