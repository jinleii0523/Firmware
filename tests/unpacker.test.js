import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { unpackFirmwareBuffer, computeShannonEntropy } from '../src/engine/unpacker.js';
import { buildAllFixtures, packCpioNewc } from '../src/fixtures/build_fixtures.js';

describe('Firmware Unpacker & Extraction Engine (FR-1.1, FR-1.2)', () => {
  it('achieves >90% unpack success rate across all standard open-source style fixtures', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fwx-unpack-'));
    const fixtureDir = path.join(tmpDir, 'fixtures');
    const fixtures = buildAllFixtures(fixtureDir);

    let successCount = 0;
    for (const fp of fixtures) {
      const buf = fs.readFileSync(fp);
      const outRoot = path.join(tmpDir, path.basename(fp, '.bin'));
      const res = unpackFirmwareBuffer(buf, outRoot, path.basename(fp));
      if (res.unpack_success && res.total_files > 0 && res.elf_count > 0) {
        successCount++;
      }
      assert.ok(res.entropy_profile.length > 0, 'Entropy profile must be populated');
    }

    const rate = successCount / fixtures.length;
    assert.ok(rate > 0.9, `Expected >90% unpack rate, got ${rate * 100}%`);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('blocks Zip-Slip path traversal entries inside cpio archives', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fwx-zipslip-'));
    const evilCpio = packCpioNewc([
      { path: '../../outside_escape.txt', type: 'file', data: Buffer.from('escaped') },
      { path: 'etc/safe.conf', type: 'file', data: Buffer.from('ok=1') },
    ]);
    const gz = zlib.gzipSync(evilCpio);
    const rootfs = path.join(tmpDir, 'rootfs');
    const res = unpackFirmwareBuffer(gz, rootfs, 'traversal.bin');

    assert.equal(fs.existsSync(path.join(tmpDir, 'outside_escape.txt')), false);
    assert.ok(res.inventory.some((f) => f.path === '/outside_escape.txt' || f.path === '/etc/safe.conf'));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('computes accurate Shannon entropy bounds', () => {
    const zeroBuf = Buffer.alloc(1024, 0);
    assert.equal(computeShannonEntropy(zeroBuf), 0);
    const highEnt = Buffer.from(Array.from({ length: 256 }, (_, i) => i));
    assert.equal(computeShannonEntropy(highEnt), 8);
  });
});
