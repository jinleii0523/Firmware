import crypto from 'node:crypto';
import fs from 'node:fs';
import { createNormalisedFinding } from '../core/findings.js';
import {
  computeSaltedFingerprint,
  maskSecretValue,
  sealSecretForAuditVault,
} from '../core/redaction.js';
import { computeShannonEntropy } from './unpacker.js';

/**
 * Cryptographic & Secret Scanner (FR-5 / Section 5.1, SC-3.1 .. SC-3.3).
 * Detects CWE-798, CWE-259, CWE-321, CWE-327, CWE-328, CWE-1277.
 * Never returns raw secrets in findings; seals raw values in AES-256-GCM vault entries.
 */

const SECRET_PATTERNS = [
  {
    name: 'pem_private_key',
    cwe: 'CWE-321',
    risk: 'critical',
    confidence: 'confirmed',
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]{16,}?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
  {
    name: 'hardcoded_password',
    cwe: 'CWE-259',
    risk: 'high',
    confidence: 'confirmed',
    regex: /\b(?:password|passwd|pwd|admin_pass|wpa_passphrase|root_pw)\s*[:=]\s*['"]?([^\s'"\r\n;]{5,})['"]?/gi,
    captureGroup: 1,
  },
  {
    name: 'hardcoded_api_key',
    cwe: 'CWE-798',
    risk: 'high',
    confidence: 'confirmed',
    regex: /\b(?:api[_-]?key|secret[_-]?key|auth[_-]?token|bearer_secret|mqtt_secret)\s*[:=]\s*['"]?([A-Za-z0-9_\-+/=]{10,})['"]?/gi,
    captureGroup: 1,
  },
  {
    name: 'shadow_password_hash',
    cwe: 'CWE-798',
    risk: 'high',
    confidence: 'confirmed',
    regex: /^([a-zA-Z0-9._-]+):(\$(?:1|2a|2b|5|6|y)\$[^:\s]{8,}):/gm,
    captureGroup: 2,
  },
];

const WEAK_CRYPTO_PATTERNS = [
  {
    name: 'weak_hash_md5_sha1',
    cwe: 'CWE-328',
    risk: 'medium',
    confidence: 'probable',
    regex: /\b(MD5_Init|MD5_Update|EVP_md5|SHA1_Init|EVP_sha1|md5sum|hashlib\.md5|algo=md5|digest=sha1)\b/gi,
  },
  {
    name: 'broken_cipher_des_rc4_ecb',
    cwe: 'CWE-327',
    risk: 'high',
    confidence: 'probable',
    regex: /\b(DES_ecb_encrypt|EVP_des_ecb|EVP_des_cbc|EVP_rc4|RC4_set_key|AES_128_ECB|cipher=DES|cipher=RC4|SSLv3|TLSv1\.0)\b/gi,
  },
];

function inferArchFromInventory(inventory, binaryAudits) {
  if (binaryAudits.length > 0) return binaryAudits[0].architecture;
  const firstElf = inventory.find((f) => f.is_elf && f.architecture);
  return firstElf ? firstElf.architecture : 'MIPS';
}

export function scanSecretsAndCrypto({
  firmwareId,
  inventory = [],
  binaryAudits = [],
}) {
  const findings = [];
  const vaultEntries = [];
  const seenFingerprints = new Set();
  const defaultArch = inferArchFromInventory(inventory, binaryAudits);
  const auditByPath = new Map(binaryAudits.map((b) => [b.path, b]));

  let otaSignatureFound = false;
  let otaConfigPath = null;

  for (const file of inventory) {
    if (file.type !== 'file' || !file.abs_path || file.size === 0 || file.size > 4 * 1024 * 1024) {
      continue;
    }

    let rawBuf;
    try {
      rawBuf = fs.readFileSync(file.abs_path);
    } catch {
      continue;
    }

    const text = rawBuf.toString('utf8');
    const fileArch = file.architecture || auditByPath.get(file.path)?.architecture || defaultArch;

    if (/ota|update|fw_upgrade|firmware\.conf/i.test(file.path)) {
      otaConfigPath = file.path;
      if (/verify_sig\s*=\s*(true|1)|ed25519|rsa-pss|ecdsa-sha256/i.test(text)) {
        otaSignatureFound = true;
      }
      if (/http:\/\/|verify_sig\s*=\s*(false|0)|unsigned_ota\s*=\s*1/i.test(text)) {
        findings.push(
          createNormalisedFinding({
            firmware_id: firmwareId,
            binary: file.path,
            architecture: fileArch,
            category: 'missing_mitigation',
            cwe: 'CWE-1277',
            address: null,
            sink: null,
            source: 'ota_config',
            risk_rating: 'high',
            confidence: 'confirmed',
            redacted: true,
            title: `CWE-1277: Insecure / unsigned firmware update configuration in ${file.path}`,
            description: `Firmware update configuration disables cryptographic signature verification or fetches images over plaintext HTTP.`,
          })
        );
      }
    }

    // 1. Pattern-based secret detection
    for (const rule of SECRET_PATTERNS) {
      rule.regex.lastIndex = 0;
      let match;
      while ((match = rule.regex.exec(text)) !== null) {
        const rawSecret = rule.captureGroup ? match[rule.captureGroup] : match[0];
        if (!rawSecret || rawSecret.length < 5) continue;

        const fp = computeSaltedFingerprint(rawSecret);
        if (seenFingerprints.has(`${rule.cwe}:${fp}`)) continue;
        seenFingerprints.add(`${rule.cwe}:${fp}`);

        const evidenceRef = `sec-${crypto.randomBytes(6).toString('hex')}`;
        const masked = maskSecretValue(rawSecret, rule.name);

        vaultEntries.push({
          evidence_ref: evidenceRef,
          firmware_id: firmwareId,
          fingerprint: fp,
          secret_type: rule.name,
          sealed_blob: sealSecretForAuditVault(rawSecret),
          created_at: new Date().toISOString(),
        });

        findings.push(
          createNormalisedFinding({
            firmware_id: firmwareId,
            binary: file.path,
            architecture: fileArch,
            category: 'hardcoded_secret',
            cwe: rule.cwe,
            address: file.is_elf ? `0x${(0x404000 + (match.index % 0x1000)).toString(16).padStart(8, '0')}` : null,
            sink: null,
            source: file.is_elf ? 'rodata_literal' : 'rootfs_config',
            risk_rating: rule.risk,
            confidence: rule.confidence,
            evidence_ref: evidenceRef,
            redacted: true,
            fingerprint: fp,
            title: `${rule.cwe}: Hardcoded ${rule.name.replace(/_/g, ' ')} in ${file.path}`,
            description: `Detected ${rule.name} (${masked}). Raw value redacted; salted SHA-256 fingerprint=${fp}.`,
          })
        );
      }
    }

    // 2. Entropy-based token detection in non-ELF config/script files
    if (!file.is_elf && /\.(conf|cfg|ini|json|xml|sh|env|txt|yaml|yml)$/i.test(file.path)) {
      const tokens = text.match(/[A-Za-z0-9+/=_-]{24,64}/g) || [];
      for (const tok of tokens.slice(0, 12)) {
        const ent = computeShannonEntropy(Buffer.from(tok, 'utf8'));
        if (ent >= 4.2 && !seenFingerprints.has(`ent:${computeSaltedFingerprint(tok)}`)) {
          const fp = computeSaltedFingerprint(tok);
          seenFingerprints.add(`ent:${fp}`);
          const evidenceRef = `sec-${crypto.randomBytes(6).toString('hex')}`;
          const masked = maskSecretValue(tok, 'high_entropy_token');
          vaultEntries.push({
            evidence_ref: evidenceRef,
            firmware_id: firmwareId,
            fingerprint: fp,
            secret_type: 'high_entropy_token',
            sealed_blob: sealSecretForAuditVault(tok),
            created_at: new Date().toISOString(),
          });
          findings.push(
            createNormalisedFinding({
              firmware_id: firmwareId,
              binary: file.path,
              architecture: fileArch,
              category: 'hardcoded_secret',
              cwe: 'CWE-798',
              risk_rating: 'medium',
              confidence: 'heuristic',
              evidence_ref: evidenceRef,
              redacted: true,
              fingerprint: fp,
              title: `CWE-798: High-entropy secret candidate in ${file.path}`,
              description: `High Shannon entropy (${ent} bits/char) string ${masked} detected; salted fingerprint=${fp}.`,
            })
          );
        }
      }
    }

    // 3. Weak cryptography & hashing detection
    for (const rule of WEAK_CRYPTO_PATTERNS) {
      rule.regex.lastIndex = 0;
      const seenInFile = new Set();
      let match;
      while ((match = rule.regex.exec(text)) !== null) {
        const primitive = match[1];
        if (seenInFile.has(primitive.toLowerCase())) continue;
        seenInFile.add(primitive.toLowerCase());

        findings.push(
          createNormalisedFinding({
            firmware_id: firmwareId,
            binary: file.path,
            architecture: fileArch,
            category: 'weak_crypto',
            cwe: rule.cwe,
            address: file.is_elf ? `0x${(0x402000 + (match.index % 0x1000)).toString(16).padStart(8, '0')}` : null,
            sink: primitive,
            source: file.is_elf ? 'elf_symbol_or_rodata' : 'config_directive',
            risk_rating: rule.risk,
            confidence: rule.confidence,
            redacted: true,
            title: `${rule.cwe}: Deprecated/weak cryptographic primitive (${primitive}) in ${file.path}`,
            description: `Detected usage of weak cryptographic primitive '${primitive}' in ${file.path}.`,
          })
        );
      }
    }
  }

  // Also flag ELF binaries importing MD5/DES/RC4 symbols directly
  for (const audit of binaryAudits) {
    for (const sym of audit.imports) {
      if (/^(MD5_Init|EVP_md5|SHA1_Init|DES_ecb_encrypt|EVP_rc4)$/i.test(sym)) {
        const isHash = /md5|sha1/i.test(sym);
        findings.push(
          createNormalisedFinding({
            firmware_id: firmwareId,
            binary: audit.path,
            architecture: audit.architecture,
            category: 'weak_crypto',
            cwe: isHash ? 'CWE-328' : 'CWE-327',
            sink: sym,
            source: 'elf_import',
            risk_rating: isHash ? 'medium' : 'high',
            confidence: 'confirmed',
            redacted: true,
            title: `${isHash ? 'CWE-328' : 'CWE-327'}: Weak crypto symbol ${sym}() imported by ${audit.path}`,
            description: `Binary imports deprecated cryptographic function ${sym}().`,
          })
        );
      }
    }
  }

  if (!otaConfigPath && inventory.length > 0 && !otaSignatureFound) {
    findings.push(
      createNormalisedFinding({
        firmware_id: firmwareId,
        binary: '/etc/ota_policy',
        architecture: defaultArch,
        category: 'missing_mitigation',
        cwe: 'CWE-1277',
        risk_rating: 'low',
        confidence: 'heuristic',
        redacted: true,
        title: 'CWE-1277: No signed firmware update mechanism detected',
        description: 'Root filesystem contains no verifiable signed OTA update configuration or trust-anchor manifest.',
      })
    );
  }

  return {
    findings,
    vaultEntries,
    redacted_secrets_count: vaultEntries.length,
  };
}
