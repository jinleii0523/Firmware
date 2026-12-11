import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { buildSyntheticElf } from '../src/fixtures/elf_builder.js';
import { parseElfBinary } from '../src/engine/elf_auditor.js';
import { buildBinaryCfg, runBoundedSymbolicTaint } from '../src/engine/cfg_symbolic.js';
import { runProtocolFuzzer } from '../src/engine/fuzzer.js';

describe('CFG, Bounded Symbolic/Taint Analysis & Protocol Fuzzing (FR-3, FR-4)', () => {
  it('traces tainted input to strcpy and system sinks with non-weaponised crash state', () => {
    const fwId = crypto.randomUUID();
    const elf = buildSyntheticElf({
      architecture: 'MIPS',
      imports: ['strcpy', 'system'],
      definedFunctions: ['cgi_diag_handler', 'apply_lan_config'],
      rodataStrings: ['http_param:host', '/cgi-bin/diag'],
    });
    const audit = parseElfBinary(elf, '/bin/httpd');
    const cfg = buildBinaryCfg(audit);
    assert.equal(cfg.functions.length, 2);

    const res = runBoundedSymbolicTaint({ firmwareId: fwId, elfAudit: audit, cfg });
    assert.equal(res.incomplete, false);
    assert.ok(res.findings.length >= 2);

    const strcpyFinding = res.findings.find((f) => f.sink === 'strcpy');
    assert.ok(strcpyFinding);
    assert.equal(strcpyFinding.cwe, 'CWE-120');
    assert.equal(strcpyFinding.category, 'memory_corruption');
    assert.ok(strcpyFinding.tainted_path.length >= 3);
    assert.equal(strcpyFinding.crash_state.fault_address, '0x41414141');
    assert.ok(strcpyFinding.crash_state.overflow_offset > 0);
    assert.ok(strcpyFinding.crash_state.stack_hash);

    const sysFinding = res.findings.find((f) => f.sink === 'system');
    assert.ok(sysFinding);
    assert.equal(sysFinding.cwe, 'CWE-78');
    assert.equal(sysFinding.category, 'command_injection');
  });

  it('enforces symbolic exploration state budget and marks incomplete (SC-2.2)', () => {
    const fwId = crypto.randomUUID();
    const elf = buildSyntheticElf({
      architecture: 'ARM32',
      imports: ['strcpy', 'sprintf'],
      definedFunctions: ['fn_a', 'fn_b', 'fn_c'],
    });
    const audit = parseElfBinary(elf, '/bin/srv');
    const cfg = buildBinaryCfg(audit);

    const res = runBoundedSymbolicTaint({
      firmwareId: fwId,
      elfAudit: audit,
      cfg,
      budget: { maxStates: 2, maxDepth: 24, maxTimeMs: 5000 },
    });
    assert.equal(res.incomplete, true);
    assert.match(res.stop_reason, /maxStates budget reached/);
  });

  it('runs deterministic seeded protocol fuzzer, minimizes inputs, and deduplicates by stack_hash', () => {
    const fwId = crypto.randomUUID();
    const services = [
      {
        protocol: 'HTTP',
        virtual_endpoint: 'http://127.0.0.1:18080/cgi-bin/diag',
        binary: '/bin/httpd',
        architecture: 'MIPS',
        banned_functions: ['strcpy', 'system'],
        stack_canary: false,
      },
      {
        protocol: 'UPnP',
        virtual_endpoint: 'http://127.0.0.1:11900/ctl/IPConn',
        binary: '/usr/sbin/miniupnpd',
        architecture: 'MIPS',
        banned_functions: ['sprintf'],
        stack_canary: false,
      },
    ];

    const r1 = runProtocolFuzzer({ firmwareId: fwId, services, seed: 9911, iterationsPerService: 30 });
    const r2 = runProtocolFuzzer({ firmwareId: fwId, services, seed: 9911, iterationsPerService: 30 });

    assert.ok(r1.unique_crashes >= 2);
    assert.equal(r1.unique_crashes, r2.unique_crashes, 'Seeded fuzzing must be deterministic');
    const overflowCrash = r1.crashes.find((c) => c.finding.cwe === 'CWE-120');
    assert.ok(overflowCrash);
    assert.equal(overflowCrash.minimized_length, 128, 'Binary search minimization must shrink to exact threshold');
  });
});
