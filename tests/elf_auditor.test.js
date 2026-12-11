import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildSyntheticElf } from '../src/fixtures/elf_builder.js';
import { parseElfBinary } from '../src/engine/elf_auditor.js';

describe('ELF32 / ELF64 Static Hardening Auditor (FR-1.3, FR-1.4, FR-1.5)', () => {
  it('parses Big-Endian MIPS32 binary with partial RELRO, NX, no canary, no PIE', () => {
    const buf = buildSyntheticElf({
      architecture: 'MIPS',
      nx: true,
      pie: false,
      relro: 'partial',
      stackCanary: false,
      fortify: false,
      stripped: true,
      imports: ['strcpy', 'system'],
    });
    const audit = parseElfBinary(buf, '/bin/httpd');
    assert.equal(audit.architecture, 'MIPS');
    assert.equal(audit.endianness, 'big');
    assert.equal(audit.bits, 32);
    assert.equal(audit.nx, true);
    assert.equal(audit.pie, false);
    assert.equal(audit.relro, 'partial');
    assert.equal(audit.stack_canary, false);
    assert.equal(audit.fortify, false);
    assert.equal(audit.stripped, true);
    assert.deepEqual(audit.banned_functions.sort(), ['strcpy', 'system']);
  });

  it('parses Little-Endian ARM32 binary with disabled NX, no RELRO, RWX segment', () => {
    const buf = buildSyntheticElf({
      architecture: 'ARM32',
      nx: false,
      pie: false,
      relro: 'none',
      stackCanary: false,
      fortify: false,
      stripped: true,
      rwxSegment: true,
      imports: ['sprintf', 'popen'],
    });
    const audit = parseElfBinary(buf, '/bin/ipcam');
    assert.equal(audit.architecture, 'ARM32');
    assert.equal(audit.endianness, 'little');
    assert.equal(audit.bits, 32);
    assert.equal(audit.nx, false);
    assert.equal(audit.relro, 'none');
    assert.equal(audit.rwx_segments, 1);
    assert.ok(audit.risk_score >= 70);
  });

  it('parses hardened 64-bit ARM64 & x86_64 binaries (NX + PIE + Full RELRO + Canary + FORTIFY)', () => {
    for (const arch of ['ARM64', 'x86_64']) {
      const buf = buildSyntheticElf({
        architecture: arch,
        nx: true,
        pie: true,
        relro: 'full',
        stackCanary: true,
        fortify: true,
        stripped: false,
        imports: ['puts'],
      });
      const audit = parseElfBinary(buf, `/usr/bin/hardened_${arch}`);
      assert.equal(audit.architecture, arch);
      assert.equal(audit.bits, 64);
      assert.equal(audit.nx, true);
      assert.equal(audit.pie, true);
      assert.equal(audit.relro, 'full');
      assert.equal(audit.stack_canary, true);
      assert.equal(audit.fortify, true);
      assert.equal(audit.stripped, false);
      assert.equal(audit.risk_score, 0);
    }
  });
});
