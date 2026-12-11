import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openDatabase } from '../src/core/db.js';
import { ImmutableAuditLog } from '../src/core/audit.js';
import { unsealSecretFromAuditVault } from '../src/core/redaction.js';
import { scanSecretsAndCrypto } from '../src/engine/secret_crypto_scanner.js';

describe('Secret & Crypto Scanner, 100% Redaction & Audit Chain (SC-3.1..SC-3.3)', () => {
  it('never leaks raw secrets in findings and produces consistent salted fingerprints', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fwx-sec-'));
    const cfgPath = path.join(tmpDir, 'config.ini');
    const keyPath = path.join(tmpDir, 'device.key');
    const otaPath = path.join(tmpDir, 'ota.conf');

    const rawPass = 'UltraSecretLabPassword2026!';
    const rawApi = 'FWX_API_KEY_XYZ987654321';
    const rawKey = '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtestOnlyKeyMaterial987654321\n-----END RSA PRIVATE KEY-----';

    fs.writeFileSync(cfgPath, `admin_pass=${rawPass}\napi_key=${rawApi}\ncipher=RC4\n`);
    fs.writeFileSync(keyPath, rawKey);
    fs.writeFileSync(otaPath, 'ota_url=http://insecure.example.invalid/fw.bin\nverify_sig=false\n');

    const fwId = crypto.randomUUID();
    const res = scanSecretsAndCrypto({
      firmwareId: fwId,
      inventory: [
        { path: '/etc/config.ini', type: 'file', size: 120, is_elf: false, abs_path: cfgPath },
        { path: '/etc/device.key', type: 'file', size: 120, is_elf: false, abs_path: keyPath },
        { path: '/etc/ota.conf', type: 'file', size: 80, is_elf: false, abs_path: otaPath },
      ],
      binaryAudits: [],
    });

    const serialized = JSON.stringify(res.findings);
    assert.equal(serialized.includes(rawPass), false, 'Raw password leaked!');
    assert.equal(serialized.includes(rawApi), false, 'Raw API key leaked!');
    assert.equal(serialized.includes('testOnlyKeyMaterial987654321'), false, 'Raw private key leaked!');

    const cwes = new Set(res.findings.map((f) => f.cwe));
    assert.ok(cwes.has('CWE-259'));
    assert.ok(cwes.has('CWE-798'));
    assert.ok(cwes.has('CWE-321'));
    assert.ok(cwes.has('CWE-327'));
    assert.ok(cwes.has('CWE-1277'));

    // Verify AES-256-GCM vault can unseal when authorized
    assert.ok(res.vaultEntries.length >= 3);
    const passVault = res.vaultEntries.find((v) => v.secret_type === 'hardcoded_password');
    assert.equal(unsealSecretFromAuditVault(passVault.sealed_blob), rawPass);

    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('detects tampering in the immutable hash-chained audit log', () => {
    const db = openDatabase(':memory:');
    const audit = new ImmutableAuditLog(db);

    audit.append({ eventType: 'FIRMWARE_INGESTED', actor: 'test', payload: { filename: 'a.bin' } });
    audit.append({ eventType: 'JOB_COMPLETED', actor: 'test', payload: { findings: 4 } });

    assert.equal(audit.verifyChain().valid, true);

    // Tamper with row 1 payload directly in SQLite
    db.prepare('UPDATE audit_logs SET payload_json = ? WHERE id = 1').run('{"filename":"tampered.bin"}');
    const check = audit.verifyChain();
    assert.equal(check.valid, false);
    assert.equal(check.broken_at_id, 1);
    db.close();
  });
});
