import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(__dirname, '..');

export const CONFIG = {
  port: Number(process.env.FIRMWAREX_PORT || 8080),
  host: process.env.FIRMWAREX_HOST || '127.0.0.1',
  dataDir: process.env.FIRMWAREX_DATA_DIR || path.join(ROOT_DIR, 'data'),
  dbPath: process.env.FIRMWAREX_DB_PATH || path.join(ROOT_DIR, 'data', 'firmwarex.db'),
  extractDir: process.env.FIRMWAREX_EXTRACT_DIR || path.join(ROOT_DIR, 'data', 'extracted'),
  fixturesDir: path.join(ROOT_DIR, 'fixtures'),
  // Salted fingerprint key for SC-3.2 (in production injected via KMS / Vault)
  fingerprintSalt: process.env.FIRMWAREX_FINGERPRINT_SALT || 'unit42-firmwarex-salted-fp-v1',
  // AES-256-GCM key for gated reveal vault (SC-3.3)
  vaultMasterKeyHex: process.env.FIRMWAREX_VAULT_KEY || '4f8d2b1c9e7a3056c2d4e8f1a0b3c5d7e9f1a2b4c6d8e0f213579bdf02468ace',
  // Auditor token required for gated unredacted reveal (SC-3.3)
  auditorToken: process.env.FIRMWAREX_AUDITOR_TOKEN || 'unit42-auditor-reveal-token',
  // Hard resource quotas (SC-2.1, SC-2.2, SC-2.3)
  quotas: {
    maxJobWallClockMs: Number(process.env.FIRMWAREX_MAX_WALL_MS || 120_000),
    maxWorkerHeapMb: Number(process.env.FIRMWAREX_MAX_HEAP_MB || 256),
    maxWorkerCpuPercent: 100,
    maxConcurrentJobs: Number(process.env.FIRMWAREX_MAX_CONCURRENCY || 2),
    maxQueueDepth: Number(process.env.FIRMWAREX_MAX_QUEUE_DEPTH || 16),
    symbolic: {
      maxStates: Number(process.env.FIRMWAREX_SYM_MAX_STATES || 512),
      maxDepth: Number(process.env.FIRMWAREX_SYM_MAX_DEPTH || 24),
      maxTimeMs: Number(process.env.FIRMWAREX_SYM_MAX_TIME_MS || 8_000),
      maxMemoryMb: Number(process.env.FIRMWAREX_SYM_MAX_MEM_MB || 128),
    },
    fuzzing: {
      seed: Number(process.env.FIRMWAREX_FUZZ_SEED || 421337),
      iterationsPerService: Number(process.env.FIRMWAREX_FUZZ_ITERS || 48),
      maxTimeMs: Number(process.env.FIRMWAREX_FUZZ_MAX_MS || 5_000),
    },
  },
  // Containment mode (SC-1.1, SC-1.2, SC-1.3)
  sandbox: {
    egressPolicy: 'DENY_ALL_OUTBOUND',
    allowedVirtualLoopbackHosts: ['127.0.0.1', '::1', 'localhost'],
    nonWeaponisedOnly: true,
    qemuMode: process.env.FIRMWAREX_QEMU_MODE || 'sandbox-auto',
  },
};
