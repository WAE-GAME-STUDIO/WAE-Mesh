# Copyright (c) 2026 WAE Mesh Contributors.
#
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial.

"""Zero-dependency, XSS-safe HTML console for authenticated WAE Mesh moderators and owners.

All API data is rendered strictly via DOM textContent (never innerHTML) and no token is
embedded or persisted to localStorage. Every request carries Authorization: Bearer <token>.
"""

MODERATION_DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WAE Mesh Dual Moderation Console</title>
<style>
  :root { --bg:#0e1525; --panel:#162036; --border:#263452; --fg:#eaf1fb; --muted:#9fb0cf; --accent:#2f8dff; --ok:#22c55e; --warn:#f59e0b; --bad:#ef4444; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--fg); }
  header { padding:14px 20px; border-bottom:1px solid var(--border); display:flex; gap:10px; align-items:center; flex-wrap:wrap; background:var(--panel); }
  header h1 { margin:0; font-size:17px; margin-right:auto; }
  input, select, textarea, button { font:inherit; border-radius:8px; border:1px solid var(--border); background:#0b1120; color:var(--fg); padding:7px 10px; }
  button { background:var(--accent); border-color:var(--accent); cursor:pointer; font-weight:600; }
  button.secondary { background:#1e2b47; border-color:var(--border); }
  button.danger { background:var(--bad); border-color:var(--bad); }
  button.ok { background:var(--ok); border-color:var(--ok); color:#052e16; }
  button.warn { background:var(--warn); border-color:var(--warn); color:#1f1300; }
  main { padding:18px 20px; max-width:1360px; margin:0 auto; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:16px; }
  .card { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:14px; margin-bottom:14px; }
  .card .label { color:var(--muted); font-size:12px; }
  .card .num { font-size:24px; font-weight:700; margin-top:4px; }
  .layout { display:grid; grid-template-columns:360px 1fr; gap:16px; }
  @media(max-width:960px){ .layout { grid-template-columns:1fr; } }
  .case-item { padding:10px; border:1px solid var(--border); border-radius:10px; margin-bottom:8px; cursor:pointer; background:#111a2e; }
  .case-item:hover { border-color:var(--accent); }
  .badge { display:inline-block; padding:2px 8px; border-radius:99px; font-size:11px; background:#233252; color:var(--fg); margin-right:5px; margin-top:4px; }
  .badge.auto { background:#1d4ed8; }
  .badge.mod { background:#b45309; }
  .badge.owner { background:#7e22ce; }
  .ev { border-left:3px solid var(--accent); padding:8px 10px; margin:6px 0; background:#111a2e; border-radius:6px; }
  .ev.mit { border-left-color:var(--ok); }
  .muted { color:var(--muted); font-size:13px; }
  .status-bar { padding:8px 12px; border-radius:8px; margin-bottom:14px; background:#162036; border:1px solid var(--border); font-size:13px; }
  .actions { display:flex; flex-wrap:wrap; gap:8px; margin-top:10px; }
  .row { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:10px; }
  pre { background:#0b1120; padding:10px; border-radius:8px; overflow:auto; font-size:12px; border:1px solid var(--border); }
</style>
</head>
<body>
<header>
  <h1>WAE Mesh Dual Moderation Console</h1>
  <input id="actorId" placeholder="Operator ID (e.g. mod-1)" style="width:170px">
  <input id="token" type="password" placeholder="Role Bearer Token (memory only)" style="width:240px">
  <button id="loadBtn">Connect &amp; Refresh</button>
  <button id="verifyAuditBtn" class="secondary">Verify Audit Chain</button>
</header>
<main>
  <div id="statusBar" class="status-bar">Enter a Reviewer, Moderator, Enforcement Admin, or Owner token to load live data. No credentials are stored in this page.</div>
  <section id="overviewGrid" class="grid"></section>

  <section class="card">
    <h3 style="margin-top:0">Username Search &amp; Direct Investigation</h3>
    <div class="row">
      <input id="searchUser" placeholder="Search any username (even risk score 0)" style="width:280px">
      <button id="searchBtn" class="secondary">Search Accounts</button>
    </div>
    <div id="searchResults" class="muted">Enter a username to investigate independently of automated risk scores.</div>
  </section>

  <section class="layout">
    <div class="card">
      <div class="row">
        <h3 style="margin:0;margin-right:auto">Cases &amp; Complaints</h3>
        <select id="originFilter">
          <option value="">All Origins</option>
          <option value="AUTOMATED">AUTOMATED</option>
          <option value="USER_COMPLAINT">USER_COMPLAINT</option>
          <option value="HUMAN_MODERATOR">HUMAN_MODERATOR</option>
          <option value="OWNER_ADMINISTRATOR">OWNER_ADMINISTRATOR</option>
        </select>
      </div>
      <div id="caseList" class="muted">Not connected.</div>
    </div>
    <div class="card">
      <h3 style="margin-top:0">Case / Account Detail &amp; Enforcement</h3>
      <div id="caseDetail" class="muted">Select a case or search a username.</div>
    </div>
  </section>

  <section class="card">
    <h3 style="margin-top:0">Owner Controls — Policy &amp; Operator Permissions</h3>
    <div class="row">
      <button id="toggleAutoBtn" class="secondary">Toggle Automated Moderation</button>
      <button id="toggleAutoPermBtn" class="secondary">Toggle Auto Permanent Bans</button>
      <button id="loadOwnerBtn" class="secondary">Load Operators &amp; Policy</button>
    </div>
    <div id="ownerPanel" class="muted">Connect as Owner/Admin to view or update operator grants and automated detection policy.</div>
  </section>
</main>
<script>
(function(){
  let selectedCaseId = null;
  let autoEnabled = true;
  let autoPermEnabled = true;

  function el(tag, text, cls){
    const n = document.createElement(tag);
    if (text !== undefined && text !== null) n.textContent = String(text);
    if (cls) n.className = cls;
    return n;
  }
  function originBadgeClass(origin){
    if (origin === 'OWNER_ADMINISTRATOR') return 'badge owner';
    if (origin === 'HUMAN_MODERATOR') return 'badge mod';
    if (origin === 'AUTOMATED') return 'badge auto';
    return 'badge';
  }
  function setStatus(msg, ok){
    const bar = document.getElementById('statusBar');
    bar.textContent = msg;
    bar.style.borderColor = ok === true ? '#22c55e' : (ok === false ? '#ef4444' : '#263452');
  }
  async function api(method, path, body){
    const tok = document.getElementById('token').value.trim();
    if (!tok) throw new Error('Enter your Bearer token first.');
    const headers = { 'Authorization': 'Bearer ' + tok };
    const actor = document.getElementById('actorId').value.trim();
    if (actor) headers['X-WAE-Actor-Id'] = actor;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
    return data;
  }
  function renderOverview(ov){
    autoEnabled = Boolean(ov.automated_moderation_enabled !== false);
    const grid = document.getElementById('overviewGrid');
    grid.replaceChildren();
    const items = [
      ['Automated Engine', autoEnabled ? 'ON' : 'OFF'],
      ['Active Suspensions', ov.active_suspensions],
      ['Temp Restrictions', ov.temporary_restrictions],
      ['Pending Appeals', ov.pending_appeals],
      ['Cases for Review', ov.cases_requiring_review],
      ['Reversed (7d)', ov.recently_reversed_suspensions],
    ];
    for (const [label, num] of items){
      const c = el('div', '', 'card');
      c.appendChild(el('div', label, 'label'));
      c.appendChild(el('div', num ?? 0, 'num'));
      grid.appendChild(c);
    }
  }
  async function loadAll(){
    try {
      const ov = await api('GET', '/v1/mod/overview');
      renderOverview(ov);
      const origin = document.getElementById('originFilter').value;
      const q = origin ? ('?origin=' + encodeURIComponent(origin)) : '';
      const data = await api('GET', '/v1/mod/cases' + q);
      const list = document.getElementById('caseList');
      list.replaceChildren();
      if (!data.cases.length){ list.appendChild(el('div', 'No moderation cases match this filter.', 'muted')); return; }
      for (const cs of data.cases){
        const item = el('div', '', 'case-item');
        item.appendChild(el('div', cs.case_id + ' — @' + cs.username));
        const meta = el('div', '', 'muted');
        meta.appendChild(el('span', cs.origin || 'AUTOMATED', originBadgeClass(cs.origin)));
        meta.appendChild(el('span', 'L' + cs.enforcement_level + ' ' + cs.enforcement_type, 'badge'));
        meta.appendChild(el('span', cs.review_status, 'badge'));
        if (cs.appeal_status !== 'none') meta.appendChild(el('span', 'appeal:' + cs.appeal_status, 'badge'));
        item.appendChild(meta);
        item.addEventListener('click', () => loadCase(cs.case_id));
        list.appendChild(item);
      }
      setStatus('Loaded ' + data.cases.length + ' cases (role: ' + (ov.role || 'authorized') + ').', true);
      if (selectedCaseId) await loadCase(selectedCaseId);
    } catch (err) { setStatus('Error: ' + err.message, false); }
  }
  async function inspectUser(username){
    selectedCaseId = null;
    try {
      const u = await api('GET', '/v1/mod/users/' + encodeURIComponent(username));
      const root = document.getElementById('caseDetail');
      root.replaceChildren();
      root.appendChild(el('h4', 'Direct Account Investigation: @' + u.username));
      const enf = u.enforcement || {};
      root.appendChild(el('p', 'Effective State: L' + enf.level + ' (' + (enf.level_label || 'normal') + ') | Origin: ' + (enf.origin || 'AUTOMATED') + ' | Actor: ' + (enf.actor_id || 'system')));
      root.appendChild(el('p', 'Automated Risk Score: ' + (u.risk ? u.risk.total_score : 0) + ' (human action does not require high risk)', 'muted'));
      if (Array.isArray(u.devices)){
        root.appendChild(el('h4', 'Device History (' + u.devices.length + ')'));
        for (const dv of u.devices){
          root.appendChild(el('div', dv.device_id + ' [' + (dv.revoked ? 'REVOKED' : 'ACTIVE') + '] auth=' + (dv.authorized_by || 'n/a') + (dv.revoked_reason ? ' reason=' + dv.revoked_reason : ''), 'muted'));
        }
      }
      root.appendChild(el('h4', 'Independent Manual Enforcement'));
      const note = el('textarea', '', '');
      note.rows = 2; note.style.width = '100%'; note.placeholder = 'Reason / evidence summary (recorded in audit log)';
      root.appendChild(note);
      const actions = el('div', '', 'actions');
      const addAct = (label, cls, lvl, extra) => {
        const b = el('button', label, cls);
        b.addEventListener('click', async () => {
          try {
            const payload = Object.assign({ username: u.username, level: lvl, reason: note.value.trim() || ('Manual L' + lvl) }, extra || {});
            await api('POST', '/v1/mod/enforcement', payload);
            await inspectUser(u.username);
            setStatus('Applied L' + lvl + ' to @' + u.username, true);
          } catch (e) { setStatus('Action failed: ' + e.message, false); }
        });
        actions.appendChild(b);
      };
      addAct('Warn (L1)', 'secondary', 1);
      addAct('Restrict Messaging (L2)', 'warn', 2);
      addAct('Restrict Contacts (L3)', 'warn', 3);
      addAct('Temp Suspend (L4)', 'warn', 4);
      addAct('Restore / Unlock (Owner)', 'ok', 0);
      addAct('Permanent Suspend (L6)', 'danger', 6, { confirm_permanent: true });
      root.appendChild(actions);
      root.appendChild(el('h4', 'Enforcement History (' + (u.enforcement_history || []).length + ')'));
      root.appendChild(el('pre', JSON.stringify(u.enforcement_history || [], null, 2)));
      root.appendChild(el('h4', 'Reports (' + (u.reports || []).length + ')'));
      root.appendChild(el('pre', JSON.stringify(u.reports || [], null, 2)));
    } catch (err) { setStatus('Inspect failed: ' + err.message, false); }
  }
  async function loadCase(caseId){
    selectedCaseId = caseId;
    try {
      const d = await api('GET', '/v1/mod/cases/' + encodeURIComponent(caseId));
      const root = document.getElementById('caseDetail');
      root.replaceChildren();
      const cs = d.case;
      root.appendChild(el('h4', cs.case_id + ' — @' + cs.username + ' (' + cs.enforcement_type + ', L' + cs.enforcement_level + ')'));
      const badges = el('div', '');
      badges.appendChild(el('span', 'Case Origin: ' + (cs.origin || 'AUTOMATED'), originBadgeClass(cs.origin)));
      if (d.enforcement) badges.appendChild(el('span', 'State Origin: ' + (d.enforcement.origin || 'AUTOMATED'), originBadgeClass(d.enforcement.origin)));
      root.appendChild(badges);
      root.appendChild(el('p', 'Reason: ' + cs.reason));
      root.appendChild(el('p', 'Classification: ' + cs.classification + ' | Trigger: ' + cs.triggering_algorithm + ' | Policy v' + cs.policy_version, 'muted'));
      if (d.enforcement){
        const enf = d.enforcement;
        root.appendChild(el('p', 'Effective State: L' + enf.level + ' | actor=' + (enf.actor_id || enf.actor_type) + ' | version=' + (enf.state_version ?? 0) + ' | cleared_before_ms=' + (enf.cleared_events_before_ms ?? 0) + (enf.restored ? ' | RESTORED' : ''), 'muted'));
      }
      if (Array.isArray(d.devices)){
        root.appendChild(el('h4', 'Account & Device History (' + d.devices.length + ')'));
        for (const dv of d.devices){
          root.appendChild(el('div', dv.device_id + ' [' + (dv.revoked ? 'REVOKED' : 'ACTIVE') + '] auth=' + (dv.authorized_by || 'n/a') + (dv.revoked_reason ? ' reason=' + dv.revoked_reason : ''), 'muted'));
        }
      }
      root.appendChild(el('h4', 'Evidence (' + d.evidence.length + ')'));
      for (const ev of d.evidence){
        const box = el('div', '', 'ev' + (ev.mitigating ? ' mit' : ''));
        box.appendChild(el('div', '[' + ev.source_type + ' / ' + ev.reliability_class + '] ' + ev.description));
        box.appendChild(el('div', 'SHA-256: ' + ev.integrity_sha256, 'muted'));
        if (ev.user_evidence_text) box.appendChild(el('pre', ev.user_evidence_text));
        const vb = el('button', 'Verify Hash', 'secondary');
        vb.addEventListener('click', async () => {
          try {
            const vr = await api('GET', '/v1/mod/evidence/' + encodeURIComponent(ev.evidence_id) + '/verify');
            setStatus('Evidence ' + ev.evidence_id + ' integrity: ' + (vr.valid ? 'VALID' : 'TAMPERED!'), vr.valid);
          } catch (e) { setStatus(e.message, false); }
        });
        box.appendChild(vb);
        root.appendChild(box);
      }
      root.appendChild(el('h4', 'Appeals (' + d.appeals.length + ')'));
      for (const ap of d.appeals){
        const box = el('div', '', 'ev');
        box.appendChild(el('div', ap.appeal_id + ' [' + ap.status + ']: ' + ap.message));
        if (ap.user_evidence_text) box.appendChild(el('pre', ap.user_evidence_text));
        if (ap.decision_note) box.appendChild(el('div', 'Decision note: ' + ap.decision_note, 'muted'));
        root.appendChild(box);
      }
      root.appendChild(el('h4', 'Moderator / Owner Actions'));
      const note = el('textarea', '', '');
      note.rows = 2; note.style.width = '100%'; note.placeholder = 'Reason / decision note (recorded in tamper-evident audit log)';
      root.appendChild(note);
      const actions = el('div', '', 'actions');
      const runAction = (label, cls, fn) => {
        const b = el('button', label, cls);
        b.addEventListener('click', async () => {
          try { await fn(note.value.trim() || 'Reviewed via console'); await loadAll(); }
          catch (e) { setStatus('Action failed: ' + e.message, false); }
        });
        actions.appendChild(b);
      };
      runAction('Warn (L1)', 'secondary', (r) => api('POST', '/v1/mod/cases/' + encodeURIComponent(cs.case_id) + '/action', { action: 'warn', reason: r }));
      runAction('Restrict Msg (L2)', 'warn', (r) => api('POST', '/v1/mod/cases/' + encodeURIComponent(cs.case_id) + '/action', { action: 'restrict_messaging', reason: r }));
      runAction('Restrict Contacts (L3)', 'warn', (r) => api('POST', '/v1/mod/cases/' + encodeURIComponent(cs.case_id) + '/action', { action: 'restrict_contacts', reason: r }));
      runAction('Temp Suspend (L4)', 'warn', (r) => api('POST', '/v1/mod/cases/' + encodeURIComponent(cs.case_id) + '/action', { action: 'temp_suspend', reason: r }));
      runAction('Restore / Unlock', 'ok', (r) => api('POST', '/v1/mod/cases/' + encodeURIComponent(cs.case_id) + '/action', { action: 'restore', reason: r, clear_prior_events: true }));
      runAction('Reduce to L1', 'secondary', (r) => api('POST', '/v1/mod/cases/' + encodeURIComponent(cs.case_id) + '/action', { action: 'reduce', new_level: 1, reason: r }));
      runAction('Uphold', 'secondary', (r) => api('POST', '/v1/mod/cases/' + encodeURIComponent(cs.case_id) + '/action', { action: 'uphold', reason: r }));
      runAction('Request Evidence', 'secondary', (r) => api('POST', '/v1/mod/cases/' + encodeURIComponent(cs.case_id) + '/action', { action: 'request_evidence', reason: r }));
      runAction('Dismiss Complaint', 'secondary', (r) => api('POST', '/v1/mod/cases/' + encodeURIComponent(cs.case_id) + '/action', { action: 'dismiss', reason: r }));
      runAction('Escalate', 'secondary', (r) => api('POST', '/v1/mod/cases/' + encodeURIComponent(cs.case_id) + '/action', { action: 'escalate', reason: r }));
      runAction('Permanent Suspend (L6)', 'danger', (r) => {
        if (!confirm('Permanently suspend @' + cs.username + '? This blocks ALL devices and is recorded permanently.')) return Promise.resolve();
        return api('POST', '/v1/mod/cases/' + encodeURIComponent(cs.case_id) + '/action', { action: 'permanent_suspend', reason: r, confirm_permanent: true });
      });
      root.appendChild(actions);
      root.appendChild(el('h4', 'Decision History'));
      root.appendChild(el('pre', JSON.stringify(cs.decision_history, null, 2)));
      root.appendChild(el('h4', 'Audit History (' + (Array.isArray(d.audit_entries) ? d.audit_entries.length : 0) + ')'));
      root.appendChild(el('pre', JSON.stringify(d.audit_entries || [], null, 2)));
    } catch (err) { setStatus('Error loading case: ' + err.message, false); }
  }
  async function loadOwnerPanel(){
    try {
      const pol = await api('GET', '/v1/mod/policy');
      const ops = await api('GET', '/v1/mod/owner/operators');
      autoEnabled = Boolean(pol.policy.automated_moderation_enabled !== false);
      autoPermEnabled = Boolean(pol.policy.automated_permanent_ban_enabled !== false);
      const root = document.getElementById('ownerPanel');
      root.replaceChildren();
      root.appendChild(el('div', 'Policy rev: ' + pol.policy_revision + ' | Auto Moderation: ' + autoEnabled + ' | Auto Permanent Bans: ' + autoPermEnabled + ' (threshold: ' + pol.policy.threshold_permanent_ban + ')'));
      root.appendChild(el('h4', 'Operators (' + ops.operators.length + ')'));
      root.appendChild(el('pre', JSON.stringify(ops.operators, null, 2)));
      root.appendChild(el('h4', 'Active Policy'));
      root.appendChild(el('pre', JSON.stringify(pol.policy, null, 2)));
    } catch (err) { setStatus('Owner panel failed: ' + err.message, false); }
  }
  document.getElementById('loadBtn').addEventListener('click', loadAll);
  document.getElementById('originFilter').addEventListener('change', loadAll);
  document.getElementById('searchBtn').addEventListener('click', async () => {
    try {
      const q = document.getElementById('searchUser').value.trim();
      const res = await api('GET', '/v1/mod/users/search?q=' + encodeURIComponent(q));
      const box = document.getElementById('searchResults');
      box.replaceChildren();
      if (!res.users.length){ box.appendChild(el('div', 'No matching accounts.', 'muted')); return; }
      for (const u of res.users){
        const row = el('div', '', 'case-item');
        row.appendChild(el('div', '@' + u.username + ' | L' + u.enforcement_level + ' (' + u.enforcement_origin + ') | risk=' + u.risk_score + ' | devices=' + u.active_devices + '/' + u.revoked_devices + ' | open_cases=' + u.open_cases));
        row.addEventListener('click', () => inspectUser(u.username));
        box.appendChild(row);
      }
    } catch (e) { setStatus('Search failed: ' + e.message, false); }
  });
  document.getElementById('toggleAutoBtn').addEventListener('click', async () => {
    try {
      await api('POST', '/v1/mod/owner/policy', { automated_moderation_enabled: !autoEnabled });
      await loadAll();
      await loadOwnerPanel();
    } catch (e) { setStatus('Policy toggle failed: ' + e.message, false); }
  });
  document.getElementById('toggleAutoPermBtn').addEventListener('click', async () => {
    try {
      await api('POST', '/v1/mod/owner/policy', { automated_permanent_ban_enabled: !autoPermEnabled });
      await loadAll();
      await loadOwnerPanel();
    } catch (e) { setStatus('Policy toggle failed: ' + e.message, false); }
  });
  document.getElementById('loadOwnerBtn').addEventListener('click', loadOwnerPanel);
  document.getElementById('verifyAuditBtn').addEventListener('click', async () => {
    try {
      const vr = await api('GET', '/v1/mod/audit/verify');
      setStatus('Audit chain: ' + (vr.valid ? 'VALID (' + vr.checked + ' entries)' : 'BROKEN at seq ' + vr.broken_seq), vr.valid);
    } catch (e) { setStatus('Audit verify failed: ' + e.message, false); }
  });
})();
</script>
</body>
</html>
"""
