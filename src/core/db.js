import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export function openDatabase(dbPath) {
  if (dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec('PRAGMA journal_mode = WAL;');
  db.exec('PRAGMA foreign_keys = ON;');

  db.exec(`
    CREATE TABLE IF NOT EXISTS firmware_images (
      firmware_id TEXT PRIMARY KEY,
      filename TEXT NOT NULL,
      sha256 TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      container_format TEXT,
      detected_filesystems TEXT,
      rootfs_path TEXT,
      status TEXT NOT NULL,
      primary_architecture TEXT,
      unpack_rate REAL DEFAULT 0,
      summary_json TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS jobs (
      job_id TEXT PRIMARY KEY,
      firmware_id TEXT NOT NULL,
      trace_id TEXT NOT NULL,
      status TEXT NOT NULL,
      current_stage TEXT,
      progress_pct INTEGER DEFAULT 0,
      quota_json TEXT,
      telemetry_json TEXT,
      error_message TEXT,
      started_at TEXT,
      completed_at TEXT,
      duration_ms REAL,
      FOREIGN KEY (firmware_id) REFERENCES firmware_images(firmware_id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS file_inventory (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      firmware_id TEXT NOT NULL,
      path TEXT NOT NULL,
      type TEXT NOT NULL,
      size INTEGER NOT NULL,
      sha256 TEXT,
      permissions TEXT,
      entropy REAL,
      is_elf INTEGER DEFAULT 0,
      architecture TEXT,
      symlink_target TEXT,
      FOREIGN KEY (firmware_id) REFERENCES firmware_images(firmware_id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS binary_audits (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      firmware_id TEXT NOT NULL,
      path TEXT NOT NULL,
      architecture TEXT NOT NULL,
      endianness TEXT NOT NULL,
      bits INTEGER NOT NULL,
      nx INTEGER NOT NULL,
      pie INTEGER NOT NULL,
      relro TEXT NOT NULL,
      stack_canary INTEGER NOT NULL,
      fortify INTEGER NOT NULL,
      stripped INTEGER NOT NULL,
      rwx_segments INTEGER DEFAULT 0,
      banned_functions_json TEXT,
      imports_json TEXT,
      risk_score INTEGER DEFAULT 0,
      FOREIGN KEY (firmware_id) REFERENCES firmware_images(firmware_id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS binary_cfgs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      firmware_id TEXT NOT NULL,
      binary_path TEXT NOT NULL,
      architecture TEXT NOT NULL,
      functions_json TEXT NOT NULL,
      FOREIGN KEY (firmware_id) REFERENCES firmware_images(firmware_id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS findings (
      vulnerability_id TEXT PRIMARY KEY,
      firmware_id TEXT NOT NULL,
      binary TEXT NOT NULL,
      architecture TEXT NOT NULL,
      category TEXT NOT NULL,
      cwe TEXT NOT NULL,
      cwe_name TEXT,
      address TEXT,
      sink TEXT,
      source TEXT,
      tainted_path_json TEXT NOT NULL,
      crash_state_json TEXT NOT NULL,
      risk_rating TEXT NOT NULL,
      confidence TEXT NOT NULL,
      evidence_ref TEXT NOT NULL,
      redacted INTEGER NOT NULL,
      status TEXT NOT NULL,
      detected_at TEXT NOT NULL,
      title TEXT,
      description TEXT,
      reaching_condition TEXT,
      fingerprint TEXT,
      FOREIGN KEY (firmware_id) REFERENCES firmware_images(firmware_id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS secret_vault (
      evidence_ref TEXT PRIMARY KEY,
      firmware_id TEXT NOT NULL,
      fingerprint TEXT NOT NULL,
      secret_type TEXT NOT NULL,
      sealed_blob TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (firmware_id) REFERENCES firmware_images(firmware_id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS otel_spans (
      span_id TEXT PRIMARY KEY,
      trace_id TEXT NOT NULL,
      parent_span_id TEXT,
      job_id TEXT,
      firmware_id TEXT,
      name TEXT NOT NULL,
      status TEXT NOT NULL,
      started_at TEXT NOT NULL,
      ended_at TEXT,
      duration_ms REAL,
      attributes_json TEXT,
      events_json TEXT
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      timestamp TEXT NOT NULL,
      event_type TEXT NOT NULL,
      actor TEXT NOT NULL,
      firmware_id TEXT,
      job_id TEXT,
      payload_json TEXT NOT NULL,
      prev_hash TEXT NOT NULL,
      entry_hash TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_files_fw ON file_inventory(firmware_id);
    CREATE INDEX IF NOT EXISTS idx_audits_fw ON binary_audits(firmware_id);
    CREATE INDEX IF NOT EXISTS idx_findings_fw ON findings(firmware_id);
    CREATE INDEX IF NOT EXISTS idx_spans_job ON otel_spans(job_id);
  `);

  return db;
}
