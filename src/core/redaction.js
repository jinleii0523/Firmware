import crypto from 'node:crypto';
import { CONFIG } from '../config.js';

/**
 * Output Sanitisation & Redaction Module (SC-3.1, SC-3.2, SC-3.3).
 * - Never persists raw secrets in plaintext in findings or logs.
 * - Produces salted SHA-256 fingerprints so duplicates/reuse remain traceable.
 * - Supports optional AES-256-GCM sealed vault entries only accessible via audited reveal.
 */

export function computeSaltedFingerprint(rawValue, salt = CONFIG.fingerprintSalt) {
  return crypto
    .createHmac('sha256', salt)
    .update(String(rawValue))
    .digest('hex');
}

export function maskSecretValue(rawValue, label = 'secret') {
  const s = String(rawValue || '');
  const prefix = s.length >= 6 ? s.slice(0, 3) : '';
  const suffix = s.length >= 8 ? s.slice(-2) : '';
  const fp = computeSaltedFingerprint(s).slice(0, 12);
  if (prefix && suffix) {
    return `[REDACTED:${label}:len=${s.length}:fp=${fp}:${prefix}***${suffix}]`;
  }
  return `[REDACTED:${label}:len=${s.length}:fp=${fp}]`;
}

export function redactTextPayload(text, knownSecrets = []) {
  if (!text) return text;
  let out = String(text);

  for (const sec of knownSecrets) {
    if (sec && sec.length >= 4) {
      const escaped = sec.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      out = out.replace(new RegExp(escaped, 'g'), maskSecretValue(sec, 'secret'));
    }
  }

  // Redact PEM private keys
  out = out.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    (m) => maskSecretValue(m, 'private_key')
  );

  // Redact common credential assignments (password=..., api_key=..., secret=..., token=...)
  out = out.replace(
    /\b(password|passwd|pwd|api[_-]?key|secret[_-]?key|auth[_-]?token|psk|wpa_passphrase|admin_pass)\s*([:=])\s*(['"]?)([^\s'"\r\n;]{4,})\3/gi,
    (_m, key, sep, quote, val) => `${key}${sep}${quote}${maskSecretValue(val, key.toLowerCase())}${quote}`
  );

  // Redact /etc/shadow hashes ($1$, $5$, $6$, $y$)
  out = out.replace(
    /([a-zA-Z0-9._-]+):(\$(?:1|2a|2b|5|6|y)\$[^:\s]{8,}):/g,
    (_m, user, hash) => `${user}:${maskSecretValue(hash, 'shadow_hash')}:`
  );

  return out;
}

export function sealSecretForAuditVault(rawValue, masterKeyHex = CONFIG.vaultMasterKeyHex) {
  const key = Buffer.from(masterKeyHex, 'hex');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(String(rawValue), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return JSON.stringify({
    alg: 'aes-256-gcm',
    iv: iv.toString('hex'),
    tag: tag.toString('hex'),
    ct: ciphertext.toString('hex'),
  });
}

export function unsealSecretFromAuditVault(sealedJson, masterKeyHex = CONFIG.vaultMasterKeyHex) {
  const parsed = JSON.parse(sealedJson);
  const key = Buffer.from(masterKeyHex, 'hex');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(parsed.iv, 'hex'));
  decipher.setAuthTag(Buffer.from(parsed.tag, 'hex'));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(parsed.ct, 'hex')),
    decipher.final(),
  ]);
  return plain.toString('utf8');
}
