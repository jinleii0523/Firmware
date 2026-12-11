const state = {
  firmwareList: [],
  activeFirmwareId: null,
  report: null,
  filesystem: null,
  matrix: [],
  cfgs: [],
  findings: [],
  auditEntries: [],
};

const $ = (id) => document.getElementById(id);

async function api(url, options = {}) {
  const res = await fetch(url, options);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

async function init() {
  bindTabs();
  await loadFixtures();
  await loadFirmwareList();

  $('refreshListBtn').addEventListener('click', loadFirmwareList);
  $('runFixtureBtn').addEventListener('click', handleRunFixture);
  $('fileInput').addEventListener('change', handleFileUpload);
  $('fileSearchInput').addEventListener('input', renderFilesystem);
  $('matrixSearchInput').addEventListener('input', renderMatrix);
  $('matrixSortSelect').addEventListener('change', renderMatrix);
  $('cfgBinarySelect').addEventListener('change', populateCfgFunctions);
  $('cfgFuncSelect').addEventListener('change', renderCfgGraph);
  $('filterRisk').addEventListener('change', renderFindings);
  $('filterCategory').addEventListener('change', renderFindings);
  $('filterCwe').addEventListener('input', renderFindings);
  $('verifyAuditBtn').addEventListener('click', verifyAuditChain);
}

function bindTabs() {
  document.querySelectorAll('.tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      $(`tab-${btn.dataset.tab}`).classList.add('active');
    });
  });
}

async function loadFixtures() {
  const { fixtures } = await api('/api/v1/fixtures');
  const sel = $('fixtureSelect');
  sel.innerHTML = '<option value="">Load open-source fixture...</option>';
  for (const f of fixtures) {
    const opt = document.createElement('option');
    opt.value = f.filename;
    opt.textContent = `${f.filename} (${Math.round(f.size_bytes / 1024)} KB)`;
    sel.appendChild(opt);
  }
}

async function handleRunFixture() {
  const fixtureName = $('fixtureSelect').value;
  if (!fixtureName) return alert('Select a fixture first.');
  $('runFixtureBtn').disabled = true;
  $('runFixtureBtn').textContent = 'Analyzing...';
  try {
    const res = await api('/api/v1/firmware/upload?wait=true', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-actor': 'dashboard-analyst' },
      body: JSON.stringify({ fixture_name: fixtureName }),
    });
    await loadFirmwareList();
    await selectFirmware(res.firmware_id);
  } catch (err) {
    alert(err.message);
  } finally {
    $('runFixtureBtn').disabled = false;
    $('runFixtureBtn').textContent = 'Run Fixture';
  }
}

async function handleFileUpload(e) {
  const file = e.target.files[0];
  if (!file) return;
  const buf = await file.arrayBuffer();
  try {
    const res = await api('/api/v1/firmware/upload?wait=true', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-Filename': file.name,
        'x-actor': 'dashboard-analyst',
      },
      body: buf,
    });
    await loadFirmwareList();
    await selectFirmware(res.firmware_id);
  } catch (err) {
    alert(err.message);
  } finally {
    e.target.value = '';
  }
}

async function loadFirmwareList() {
  const { firmware } = await api('/api/v1/firmware');
  state.firmwareList = firmware;
  const listEl = $('firmwareList');
  listEl.innerHTML = '';
  for (const fw of firmware) {
    const div = document.createElement('div');
    div.className = `fw-item ${fw.firmware_id === state.activeFirmwareId ? 'active' : ''}`;
    div.innerHTML = `
      <div class="fw-item-name">${escapeHtml(fw.filename)}</div>
      <div class="fw-item-sub">
        <span>${escapeHtml(fw.primary_architecture || 'N/A')} · ${escapeHtml(fw.container_format || '')}</span>
        <span>${escapeHtml(fw.status)}</span>
      </div>
    `;
    div.addEventListener('click', () => selectFirmware(fw.firmware_id));
    listEl.appendChild(div);
  }
  if (!state.activeFirmwareId && firmware.length > 0) {
    await selectFirmware(firmware[0].firmware_id);
  }
}

async function selectFirmware(firmwareId) {
  state.activeFirmwareId = firmwareId;
  document.querySelectorAll('.fw-item').forEach((el, i) => {
    el.classList.toggle('active', state.firmwareList[i]?.firmware_id === firmwareId);
  });

  const [report, fsData, auditData, cfgData, vulnData, auditLogs] = await Promise.all([
    api(`/api/v1/firmware/${firmwareId}/report`),
    api(`/api/v1/firmware/${firmwareId}/filesystem`),
    api(`/api/v1/firmware/${firmwareId}/binary-audit`),
    api(`/api/v1/firmware/${firmwareId}/cfg`),
    api(`/api/v1/firmware/${firmwareId}/vulnerabilities`),
    api(`/api/v1/audit-logs?firmware_id=${firmwareId}`),
  ]);

  state.report = report;
  state.filesystem = fsData;
  state.matrix = auditData.binaries;
  state.cfgs = cfgData.cfgs;
  state.findings = vulnData.vulnerabilities;
  state.auditEntries = auditLogs.entries;

  $('emptyState').classList.add('hidden');
  $('firmwareDetail').classList.remove('hidden');
  $('fwTitle').textContent = report.firmware.filename;
  $('fwMeta').textContent = `ID: ${firmwareId} | SHA-256: ${report.firmware.sha256.slice(0, 20)}... | Container: ${report.firmware.container_format} | FS: ${(report.firmware.detected_filesystems || []).join(', ')}`;
  $('downloadReportLink').href = `/api/v1/firmware/${firmwareId}/report`;

  renderOverview();
  renderFilesystem();
  renderMatrix();
  populateCfgBinaries();
  renderFindings();
  renderContainmentAndAudit(auditLogs.chain_verification);
}

function renderOverview() {
  const s = state.report.summary || {};
  const rc = s.risk_counts || {};
  $('kpiGrid').innerHTML = `
    <div class="kpi-card"><div class="kpi-label">Unpack Rate</div><div class="kpi-value">${Math.round((state.report.firmware.unpack_rate || 0) * 100)}%</div></div>
    <div class="kpi-card"><div class="kpi-label">Extracted Files / ELFs</div><div class="kpi-value">${s.total_files || 0} / ${s.elf_count || 0}</div></div>
    <div class="kpi-card"><div class="kpi-label">Critical / High CWEs</div><div class="kpi-value" style="color:#f87171">${(rc.critical || 0)} / ${(rc.high || 0)}</div></div>
    <div class="kpi-card"><div class="kpi-label">Redacted Secrets</div><div class="kpi-value" style="color:#fbbf24">${s.redacted_secrets_count || 0}</div></div>
    <div class="kpi-card"><div class="kpi-label">Symbolic States</div><div class="kpi-value">${s.symbolic_states_explored || 0}</div></div>
    <div class="kpi-card"><div class="kpi-label">Pipeline Runtime</div><div class="kpi-value">${s.duration_ms || 0} ms</div></div>
  `;

  const svcs = s.emulation?.contained_services || [];
  $('emulationSummary').innerHTML = `
    <p><strong>Primary Architecture:</strong> ${escapeHtml(s.primary_architecture || 'N/A')}</p>
    <p><strong>Containment Policy:</strong> <span class="badge badge-ok">${escapeHtml(state.report.containment.egress_policy)}</span></p>
    <p><strong>Protocol Fuzzing:</strong> ${s.fuzzing?.total_executions || 0} executions · ${s.fuzzing?.unique_crashes || 0} unique crashes (seed ${s.fuzzing?.seed || 'N/A'})</p>
    <div class="code-block">${escapeHtml(JSON.stringify(svcs, null, 2))}</div>
  `;

  const prof = s.entropy_profile || [];
  $('entropyChart').innerHTML = prof
    .map((p) => {
      const hPct = Math.max(4, Math.round((p.entropy / 8) * 100));
      const highClass = p.entropy >= 6.8 ? 'high' : '';
      return `<div class="entropy-bar ${highClass}" style="height:${hPct}%" title="${p.hex_offset}: entropy=${p.entropy}"></div>`;
    })
    .join('');
}

function renderFilesystem() {
  const q = $('fileSearchInput').value.trim().toLowerCase();
  const files = (state.filesystem?.files || []).filter(
    (f) => !q || f.path.toLowerCase().includes(q) || (f.architecture || '').toLowerCase().includes(q)
  );
  $('fileCountBadge').textContent = `${files.length} entries`;

  const container = $('fileTreeContainer');
  container.innerHTML = '';
  for (const f of files) {
    const row = document.createElement('div');
    row.className = 'tree-row';
    const icon = f.type === 'dir' ? '📁' : f.is_elf ? '⚙️' : '📄';
    row.innerHTML = `
      <span>${icon} ${escapeHtml(f.path)} ${f.is_elf ? `<span class="badge badge-info">${escapeHtml(f.architecture)}</span>` : ''}</span>
      <span class="muted">${f.type === 'dir' ? 'dir' : `${f.size} B`}</span>
    `;
    row.addEventListener('click', () => {
      $('fileInspector').innerHTML = `
        <p><strong>Path:</strong> <code>${escapeHtml(f.path)}</code></p>
        <p><strong>Type:</strong> ${escapeHtml(f.type)} | <strong>Permissions:</strong> <code>${escapeHtml(f.permissions)}</code></p>
        <p><strong>Size:</strong> ${f.size} bytes | <strong>Entropy:</strong> ${f.entropy ?? 0} bits/byte</p>
        <p><strong>ELF Binary:</strong> ${f.is_elf ? `Yes (${escapeHtml(f.architecture)})` : 'No'}</p>
        <p><strong>SHA-256:</strong></p>
        <div class="code-block">${escapeHtml(f.sha256 || 'N/A')}</div>
      `;
    });
    container.appendChild(row);
  }
}

function renderMatrix() {
  const q = $('matrixSearchInput').value.trim().toLowerCase();
  const sort = $('matrixSortSelect').value;
  let rows = state.matrix.filter(
    (b) => !q || b.path.toLowerCase().includes(q) || b.architecture.toLowerCase().includes(q)
  );
  if (sort === 'path_asc') rows = [...rows].sort((a, b) => a.path.localeCompare(b.path));
  else rows = [...rows].sort((a, b) => b.risk_score - a.risk_score);

  const boolBadge = (v, goodWhenTrue = true) => {
    const ok = goodWhenTrue ? v : !v;
    return `<span class="badge ${ok ? 'badge-ok' : 'badge-bad'}">${v ? 'YES' : 'NO'}</span>`;
  };
  const relroBadge = (r) => {
    const cls = r === 'full' ? 'badge-ok' : r === 'partial' ? 'badge-warn' : 'badge-bad';
    return `<span class="badge ${cls}">${escapeHtml(r.toUpperCase())}</span>`;
  };

  $('matrixBody').innerHTML = rows
    .map(
      (b) => `
      <tr>
        <td><code>${escapeHtml(b.path)}</code></td>
        <td>${escapeHtml(b.architecture)}</td>
        <td>${b.bits}-bit / ${escapeHtml(b.endianness)}</td>
        <td>${boolBadge(b.nx, true)}</td>
        <td>${boolBadge(b.pie, true)}</td>
        <td>${relroBadge(b.relro)}</td>
        <td>${boolBadge(b.stack_canary, true)}</td>
        <td>${boolBadge(b.fortify, true)}</td>
        <td>${boolBadge(b.stripped, false)}</td>
        <td><code>${escapeHtml((b.banned_functions || []).join(', ') || '—')}</code></td>
        <td><strong>${b.risk_score}</strong>/100</td>
      </tr>
    `
    )
    .join('');
}

function populateCfgBinaries() {
  const sel = $('cfgBinarySelect');
  sel.innerHTML = '';
  for (const c of state.cfgs) {
    const opt = document.createElement('option');
    opt.value = c.binary_path;
    opt.textContent = `${c.binary_path} (${c.architecture})`;
    sel.appendChild(opt);
  }
  populateCfgFunctions();
}

function populateCfgFunctions() {
  const binPath = $('cfgBinarySelect').value;
  const cfg = state.cfgs.find((c) => c.binary_path === binPath);
  const fSel = $('cfgFuncSelect');
  fSel.innerHTML = '';
  if (!cfg) return;
  for (const fn of cfg.functions) {
    const opt = document.createElement('option');
    opt.value = fn.name;
    opt.textContent = `${fn.name} @ ${fn.entry_addr}${fn.sink ? ` → ${fn.sink}()` : ''}`;
    fSel.appendChild(opt);
  }
  renderCfgGraph();
}

function renderCfgGraph() {
  const binPath = $('cfgBinarySelect').value;
  const fnName = $('cfgFuncSelect').value;
  const cfg = state.cfgs.find((c) => c.binary_path === binPath);
  const fn = cfg?.functions.find((f) => f.name === fnName);
  const svg = $('cfgSvg');
  if (!fn) {
    svg.innerHTML = '';
    return;
  }

  // Deterministic hierarchical node positions
  const coords = {
    bb_entry: { x: 310, y: 24 },
    bb_source: { x: 310, y: 124 },
    bb_guard: { x: 160, y: 230 },
    bb_error: { x: 520, y: 230 },
    bb_sink: { x: 160, y: 340 },
    bb_ret: { x: 320, y: 448 },
  };

  let out = `
    <defs>
      <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" />
      </marker>
      <marker id="arrow-taint" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#fa582d" />
      </marker>
    </defs>
  `;

  const w = 220;
  const h = 64;

  for (const e of fn.edges) {
    const a = coords[e.from];
    const b = coords[e.to];
    if (!a || !b) continue;
    const x1 = a.x + w / 2;
    const y1 = a.y + h;
    const x2 = b.x + w / 2;
    const y2 = b.y;
    const stroke = e.tainted ? '#fa582d' : '#475569';
    const marker = e.tainted ? 'url(#arrow-taint)' : 'url(#arrow)';
    out += `<path d="M ${x1} ${y1} C ${x1} ${(y1 + y2) / 2}, ${x2} ${(y1 + y2) / 2}, ${x2} ${y2}" fill="none" stroke="${stroke}" stroke-width="${e.tainted ? 2.5 : 1.5}" marker-end="${marker}" />`;
  }

  for (const n of fn.nodes) {
    const pos = coords[n.id] || { x: 40, y: 40 };
    const fill = n.is_sink ? '#3b1518' : n.tainted ? '#2c1b12' : '#162032';
    const stroke = n.is_sink ? '#ef4444' : n.tainted ? '#fa582d' : '#334155';
    out += `
      <g class="cfg-node" data-node-id="${n.id}" style="cursor:pointer">
        <rect x="${pos.x}" y="${pos.y}" width="${w}" height="${h}" rx="7" fill="${fill}" stroke="${stroke}" stroke-width="2" />
        <text x="${pos.x + 10}" y="${pos.y + 22}" fill="#e6edf7" font-size="11" font-weight="700">${escapeHtml(n.label)}</text>
        <text x="${pos.x + 10}" y="${pos.y + 42}" fill="#94a3b8" font-size="10" font-family="monospace">${escapeHtml(n.start_addr)} – ${escapeHtml(n.end_addr)}</text>
      </g>
    `;
  }

  svg.innerHTML = out;
  svg.querySelectorAll('.cfg-node').forEach((g) => {
    g.addEventListener('click', () => {
      const node = fn.nodes.find((x) => x.id === g.dataset.nodeId);
      if (!node) return;
      $('cfgBlockInspector').innerHTML = `
        <p><strong>Block:</strong> ${escapeHtml(node.label)}</p>
        <p><strong>Range:</strong> <code>${escapeHtml(node.start_addr)} - ${escapeHtml(node.end_addr)}</code></p>
        <p><strong>Tainted:</strong> ${node.tainted ? '<span class="badge badge-bad">YES (Attacker-Controlled)</span>' : '<span class="badge badge-ok">Clean</span>'}</p>
        <p><strong>Disassembly:</strong></p>
        <div class="code-block">${escapeHtml((node.instructions || []).join('\n'))}</div>
      `;
    });
  });
}

function renderFindings() {
  const risk = $('filterRisk').value;
  const cat = $('filterCategory').value;
  const cweQ = $('filterCwe').value.trim().toLowerCase();

  const filtered = state.findings.filter(
    (f) =>
      (!risk || f.risk_rating === risk) &&
      (!cat || f.category === cat) &&
      (!cweQ || f.cwe.toLowerCase().includes(cweQ))
  );

  const body = $('findingsBody');
  body.innerHTML = '';
  for (const f of filtered) {
    const tr = document.createElement('tr');
    tr.className = 'clickable';
    tr.innerHTML = `
      <td><span class="risk-${f.risk_rating}">${escapeHtml(f.risk_rating.toUpperCase())}</span></td>
      <td><code>${escapeHtml(f.cwe)}</code></td>
      <td><code>${escapeHtml(f.binary)}</code></td>
      <td>${escapeHtml(f.sink || f.source || '—')}</td>
      <td>${escapeHtml(f.confidence)}</td>
      <td><span class="badge badge-info">${escapeHtml(f.status)}</span></td>
    `;
    tr.addEventListener('click', () => inspectFinding(f));
    body.appendChild(tr);
  }
}

function inspectFinding(f) {
  const canReveal = f.category === 'hardcoded_secret' && f.evidence_ref?.startsWith('sec-');
  $('findingInspector').innerHTML = `
    <p><strong>${escapeHtml(f.title)}</strong></p>
    <p>${escapeHtml(f.description)}</p>
    <p><strong>CWE:</strong> <code>${escapeHtml(f.cwe)}</code> | <strong>Category:</strong> ${escapeHtml(f.category)} | <strong>Redacted:</strong> ${f.redacted}</p>
    <p><strong>Address:</strong> <code>${escapeHtml(f.address || 'N/A')}</code> | <strong>Evidence Ref:</strong> <code>${escapeHtml(f.evidence_ref)}</code></p>
    ${f.reaching_condition ? `<p><strong>Reaching Condition:</strong> <code>${escapeHtml(f.reaching_condition)}</code></p>` : ''}
    ${f.tainted_path?.length ? `<p><strong>Tainted Path:</strong> <code>${escapeHtml(f.tainted_path.join(' → '))}</code></p>` : ''}
    <p><strong>Diagnostic Crash State (Non-Weaponised):</strong></p>
    <div class="code-block">${escapeHtml(JSON.stringify(f.crash_state, null, 2))}</div>
    <div class="toolbar" style="margin-top:10px;">
      <select id="triageSelect" class="select-input">
        <option value="new" ${f.status === 'new' ? 'selected' : ''}>new</option>
        <option value="triaged" ${f.status === 'triaged' ? 'selected' : ''}>triaged</option>
        <option value="validated" ${f.status === 'validated' ? 'selected' : ''}>validated</option>
        <option value="false_positive" ${f.status === 'false_positive' ? 'selected' : ''}>false_positive</option>
      </select>
      <button id="saveTriageBtn" class="btn btn-secondary">Update Status</button>
      ${canReveal ? `<button id="revealSecretBtn" class="btn btn-primary">Audited Reveal</button>` : ''}
    </div>
    <div id="revealOutput"></div>
  `;

  $('saveTriageBtn').addEventListener('click', async () => {
    const newStatus = $('triageSelect').value;
    await api(`/api/v1/firmware/${f.firmware_id}/vulnerabilities/${f.vulnerability_id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', 'x-actor': 'dashboard-analyst' },
      body: JSON.stringify({ status: newStatus }),
    });
    f.status = newStatus;
    renderFindings();
  });

  if (canReveal) {
    $('revealSecretBtn').addEventListener('click', async () => {
      const token = prompt('Enter X-Auditor-Token for audited reveal (default demo: unit42-auditor-reveal-token):');
      if (!token) return;
      const reason = prompt('Audit reason for reveal:', 'Incident triage verification') || 'triage';
      try {
        const res = await api(`/api/v1/secrets/${f.evidence_ref}/reveal`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Auditor-Token': token },
          body: JSON.stringify({ actor: 'dashboard-auditor', reason }),
        });
        $('revealOutput').innerHTML = `<div class="code-block">AUDITED REVEAL: ${escapeHtml(res.revealed_value)}</div>`;
        const auditLogs = await api(`/api/v1/audit-logs?firmware_id=${f.firmware_id}`);
        state.auditEntries = auditLogs.entries;
        renderContainmentAndAudit(auditLogs.chain_verification);
      } catch (err) {
        $('revealOutput').innerHTML = `<p style="color:#f87171">${escapeHtml(err.message)}</p>`;
      }
    });
  }
}

function renderContainmentAndAudit(chain) {
  const spans = state.report?.telemetry_spans || [];
  $('otelSpansContainer').innerHTML = spans
    .map(
      (s) => `
      <div class="span-row">
        <span><strong>${escapeHtml(s.name)}</strong> (${escapeHtml(s.status)})</span>
        <span>${s.duration_ms} ms</span>
      </div>
    `
    )
    .join('');

  $('auditVerifyBanner').textContent = chain?.valid
    ? `✔ Audit Chain Verified (${chain.total_entries} entries · head ${chain.head_hash.slice(0, 16)}...)`
    : `✘ Audit Chain Invalid`;

  $('auditLogContainer').innerHTML = state.auditEntries
    .map(
      (e) => `
      <div class="audit-item">
        <div><strong>#${e.id} ${escapeHtml(e.event_type)}</strong> · actor=${escapeHtml(e.actor)} · ${escapeHtml(e.timestamp)}</div>
        <div class="muted">hash=${escapeHtml(e.entry_hash.slice(0, 24))}...</div>
        <div>${escapeHtml(JSON.stringify(e.payload))}</div>
      </div>
    `
    )
    .join('');
}

async function verifyAuditChain() {
  const res = await api('/api/v1/audit-logs/verify');
  $('auditVerifyBanner').textContent = res.valid
    ? `✔ Audit Chain Verified (${res.total_entries} entries · head ${res.head_hash.slice(0, 16)}...)`
    : `✘ Chain broken at entry #${res.broken_at_id}: ${res.reason}`;
}

init().catch((err) => console.error(err));
