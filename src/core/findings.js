import crypto from 'node:crypto';
import { redactTextPayload } from './redaction.js';

export const VALID_ARCHITECTURES = new Set(['ARM32', 'ARM64', 'MIPS', 'MIPSEL', 'x86_64']);
export const VALID_CATEGORIES = new Set([
  'memory_corruption',
  'hardcoded_secret',
  'weak_crypto',
  'missing_mitigation',
  'command_injection',
]);
export const VALID_RISK_RATINGS = new Set(['critical', 'high', 'medium', 'low', 'info']);
export const VALID_CONFIDENCE = new Set(['confirmed', 'probable', 'heuristic']);
export const VALID_STATUSES = new Set(['new', 'triaged', 'validated', 'false_positive']);

export const CWE_CATALOG = {
  'CWE-120': { name: 'Buffer Copy without Checking Size', category: 'memory_corruption' },
  'CWE-121': { name: 'Stack-based Buffer Overflow', category: 'memory_corruption' },
  'CWE-122': { name: 'Heap-based Buffer Overflow', category: 'memory_corruption' },
  'CWE-787': { name: 'Out-of-bounds Write', category: 'memory_corruption' },
  'CWE-134': { name: 'Uncontrolled Format String', category: 'memory_corruption' },
  'CWE-78': { name: 'OS Command Injection', category: 'command_injection' },
  'CWE-798': { name: 'Use of Hardcoded Credentials', category: 'hardcoded_secret' },
  'CWE-259': { name: 'Use of Hardcoded Password', category: 'hardcoded_secret' },
  'CWE-321': { name: 'Use of Hardcoded Cryptographic Key', category: 'hardcoded_secret' },
  'CWE-327': { name: 'Use of a Broken or Risky Cryptographic Algorithm', category: 'weak_crypto' },
  'CWE-328': { name: 'Use of Weak Hash', category: 'weak_crypto' },
  'CWE-1277': { name: 'Firmware Not Updateable', category: 'missing_mitigation' },
  'CWE-693': { name: 'Protection Mechanism Failure', category: 'missing_mitigation' },
};

/**
 * Normalises any static, dynamic, symbolic, fuzzing, or scanner hit into the Appendix A schema.
 * Enforces non-weaponised diagnostic-only output and redaction metadata.
 */
export function createNormalisedFinding({
  vulnerability_id = crypto.randomUUID(),
  firmware_id,
  binary,
  architecture = 'MIPS',
  category,
  cwe,
  address = null,
  sink = null,
  source = null,
  tainted_path = [],
  crash_state = null,
  risk_rating = 'medium',
  confidence = 'probable',
  evidence_ref = `ev-${crypto.randomBytes(6).toString('hex')}`,
  redacted = true,
  status = 'new',
  detected_at = new Date().toISOString(),
  // Optional diagnostic context (automatically sanitised)
  title = null,
  description = null,
  reaching_condition = null,
  fingerprint = null,
}) {
  if (!firmware_id) throw new Error('firmware_id is required');
  if (!VALID_ARCHITECTURES.has(architecture)) {
    architecture = 'MIPS';
  }
  if (!VALID_CATEGORIES.has(category)) {
    throw new Error(`Invalid finding category: ${category}`);
  }
  if (!/^CWE-\d+$/.test(cwe)) {
    throw new Error(`Invalid CWE identifier: ${cwe}`);
  }
  if (!VALID_RISK_RATINGS.has(risk_rating)) risk_rating = 'medium';
  if (!VALID_CONFIDENCE.has(confidence)) confidence = 'heuristic';
  if (!VALID_STATUSES.has(status)) status = 'new';

  const normalizedCrashState = crash_state
    ? {
        fault_address: crash_state.fault_address ?? null,
        registers: crash_state.registers ?? null,
        overflow_offset:
          Number.isInteger(crash_state.overflow_offset) ? crash_state.overflow_offset : null,
        stack_hash: crash_state.stack_hash ?? null,
      }
    : {
        fault_address: null,
        registers: null,
        overflow_offset: null,
        stack_hash: null,
      };

  const cweMeta = CWE_CATALOG[cwe] || { name: cwe };

  return {
    vulnerability_id,
    firmware_id,
    binary: String(binary || '/unknown'),
    architecture,
    category,
    cwe,
    cwe_name: cweMeta.name,
    address: address ? String(address) : null,
    sink: sink ? String(sink) : null,
    source: source ? String(source) : null,
    tainted_path: Array.isArray(tainted_path) ? tainted_path.map(String) : [],
    crash_state: normalizedCrashState,
    risk_rating,
    confidence,
    evidence_ref: String(evidence_ref),
    redacted: Boolean(redacted),
    status,
    detected_at,
    title: title ? redactTextPayload(title) : `${cwe}: ${cweMeta.name}`,
    description: description ? redactTextPayload(description) : '',
    reaching_condition: reaching_condition ? redactTextPayload(reaching_condition) : null,
    fingerprint: fingerprint || null,
  };
}
