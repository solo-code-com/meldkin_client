(() => {
  const tokenMeta = document.querySelector('meta[name="meldkin-token"]');
  const token = tokenMeta ? tokenMeta.getAttribute('content') : '';

  const GUIDES = {
    gemini: '1. Open Gemini Web -> Connectors / MCP -> Add Custom Connector. 2. Paste https://mcp.meldkin.com/mcp. 3. Sign in on the consent screen and select your Device ID.',
    claude: '1. Open Claude Web -> Settings -> Connectors -> Add custom connector. 2. Enter https://mcp.meldkin.com/mcp. 3. Complete OAuth PKCE authorization and pick your workspace roots.',
    chatgpt: '1. Open ChatGPT Web -> Settings -> Connectors (Developer Mode) -> Create. 2. Set URL to https://mcp.meldkin.com/mcp. 3. Authorize your device and start querying local files.',
  };

  let isKilled = false;
  let allSkills = [];
  let selectedInboxItem = null;
  let selectedInboxContent = '';

  async function api(path, options = {}) {
    const headers = Object.assign({}, options.headers || {}, {
      'x-dashboard-token': token,
      'content-type': 'application/json',
    });
    const res = await fetch(path, Object.assign({}, options, { headers }));
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function showToast(msg, isError = false) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.className = isError ? 'toast error' : 'toast';
    setTimeout(() => { el.className = 'toast hidden'; }, 3200);
  }

  function activateTab(tabId) {
    document.querySelectorAll('.nav-item').forEach((b) => {
      b.classList.toggle('active', b.dataset.tab === tabId);
    });
    document.querySelectorAll('.panel').forEach((p) => {
      p.classList.toggle('active', p.id === `tab-${tabId}`);
    });
  }

  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => activateTab(btn.dataset.tab));
  });

  document.getElementById('goto-activity-btn').addEventListener('click', () => {
    activateTab('activity');
  });

  function renderGuide(kind) {
    document.querySelectorAll('.mini-tab').forEach((b) => {
      b.classList.toggle('active', b.dataset.guide === kind);
    });
    document.getElementById('guide-body').textContent = GUIDES[kind] || GUIDES.gemini;
  }

  document.querySelectorAll('.mini-tab').forEach((btn) => {
    btn.addEventListener('click', () => renderGuide(btn.dataset.guide));
  });

  function statusPillClass(status) {
    const lower = String(status || '').toLowerCase();
    if (lower === 'ok' || lower === 'done') return 'pill ok';
    if (lower === 'pending') return 'pill warn';
    return 'pill err';
  }

  function renderAuditRows(tbodyId, entries) {
    const tbody = document.getElementById(tbodyId);
    tbody.replaceChildren();
    entries.forEach((e) => {
      const tr = document.createElement('tr');
      const tdTime = document.createElement('td');
      tdTime.textContent = e.timestamp_ms ? new Date(e.timestamp_ms).toLocaleTimeString() : '-';
      const tdTool = document.createElement('td');
      tdTool.textContent = e.tool || '-';
      const tdRoot = document.createElement('td');
      tdRoot.textContent = e.root || '-';
      const tdStatus = document.createElement('td');
      const pill = document.createElement('span');
      pill.className = statusPillClass(e.status);
      pill.textContent = e.status || '-';
      tdStatus.appendChild(pill);
      const tdMs = document.createElement('td');
      tdMs.textContent = e.ms != null ? `${e.ms} ms` : '-';

      if (tbodyId === 'audit-tbody') {
        const tdBytes = document.createElement('td');
        tdBytes.textContent = e.bytes != null ? `${e.bytes} B` : '-';
        tr.append(tdTime, tdTool, tdRoot, tdStatus, tdMs, tdBytes);
      } else {
        tr.append(tdTime, tdTool, tdRoot, tdStatus, tdMs);
      }
      tbody.appendChild(tr);
    });
  }

  async function loadStatus() {
    const s = await api('/api/status');
    isKilled = Boolean(s.killed);
    const conn = s.connection_state || 'offline';

    const dot = document.getElementById('sidebar-dot');
    dot.className = `dot ${conn}`;
    document.getElementById('sidebar-status-text').textContent = conn;

    const badge = document.getElementById('overview-conn-badge');
    badge.className = `badge ${conn}`;
    badge.textContent = conn;

    const killBtn = document.getElementById('kill-switch-btn');
    killBtn.textContent = isKilled ? 'Resume Relay' : 'Pause Relay';
    killBtn.className = isKilled ? 'btn primary full-width' : 'btn danger full-width';

    document.getElementById('endpoint-url').textContent = s.endpoint_url;
    document.getElementById('kpi-roots').textContent = String(s.roots_count ?? 0);
    document.getElementById('kpi-skills').textContent = String(s.skills_enabled_count ?? 0);
  }

  async function loadConfig() {
    const cfg = await api('/api/config');
    document.getElementById('cfg-device-id').value = cfg.device_id || '';
    document.getElementById('cfg-device-name').value = cfg.device_name || '';
    document.getElementById('cfg-relay-url').value = cfg.relay_url || '';
    document.getElementById('cfg-device-token').value = '';
    document.getElementById('cfg-token-hint').textContent = cfg.has_device_token
      ? `(configured ${cfg.token_hint || ''})`
      : '(not configured)';
    document.getElementById('skill-dirs-input').value = (cfg.skill_catalog_dirs || []).join('\n');
  }

  async function loadRoots() {
    const data = await api('/api/roots');
    const list = document.getElementById('roots-list');
    list.replaceChildren();
    const roots = data.roots || [];
    if (roots.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'muted';
      empty.textContent = 'No workspace roots configured yet.';
      list.appendChild(empty);
      return;
    }
    roots.forEach((r) => {
      const card = document.createElement('div');
      card.className = 'root-card';

      const meta = document.createElement('div');
      meta.className = 'root-meta';
      const pill = document.createElement('span');
      pill.className = 'pill ok';
      pill.textContent = 'READ-ONLY';
      const idEl = document.createElement('strong');
      idEl.textContent = r.id;
      const pathEl = document.createElement('span');
      pathEl.className = 'root-path';
      pathEl.textContent = r.path;
      meta.append(pill, idEl, pathEl);

      const del = document.createElement('button');
      del.className = 'btn danger';
      del.type = 'button';
      del.textContent = 'Remove';
      del.onclick = async () => {
        try {
          await api(`/api/roots/${encodeURIComponent(r.id)}`, { method: 'DELETE' });
          await Promise.all([loadRoots(), loadStatus()]);
          showToast(`Removed root '${r.id}'`);
        } catch (err) {
          showToast(err.message, true);
        }
      };

      card.append(meta, del);
      list.appendChild(card);
    });
  }

  function renderSkillsTable() {
    const query = document.getElementById('skills-search').value.trim().toLowerCase();
    const category = document.getElementById('skills-category').value;
    const filtered = allSkills.filter((s) => {
      if (category && (s.category || 'general') !== category) return false;
      if (!query) return true;
      return (
        s.name.toLowerCase().includes(query) ||
        s.id.toLowerCase().includes(query) ||
        (s.description || '').toLowerCase().includes(query)
      );
    });

    const enabledCount = allSkills.filter((s) => s.enabled).length;
    document.getElementById('skills-counter').textContent = `${enabledCount} enabled / ${allSkills.length} total`;
    document.getElementById('kpi-skills-sub').textContent = `${allSkills.length} total in catalog`;

    const tbody = document.getElementById('skills-tbody');
    tbody.replaceChildren();
    filtered.forEach((s) => {
      const tr = document.createElement('tr');
      const tdName = document.createElement('td');
      const title = document.createElement('strong');
      title.textContent = s.name;
      const idSpan = document.createElement('div');
      idSpan.className = 'muted';
      idSpan.textContent = s.id;
      tdName.append(title, idSpan);

      const tdCat = document.createElement('td');
      tdCat.textContent = s.category || 'general';
      const tdTier = document.createElement('td');
      const tierPill = document.createElement('span');
      tierPill.className = 'pill';
      tierPill.textContent = s.tier || 'free';
      tdTier.appendChild(tierPill);

      const tdRefs = document.createElement('td');
      tdRefs.textContent = String((s.available_resources || []).length);

      const tdTog = document.createElement('td');
      const label = document.createElement('label');
      label.className = 'switch';
      const chk = document.createElement('input');
      chk.type = 'checkbox';
      chk.checked = Boolean(s.enabled);
      chk.onchange = async () => {
        try {
          await api('/api/skills/toggle', {
            method: 'POST',
            body: JSON.stringify({ skill_id: s.id, enabled: chk.checked }),
          });
          await Promise.all([loadSkills(), loadStatus(), loadModules()]);
          showToast(`${chk.checked ? 'Enabled' : 'Disabled'} '${s.id}'`);
        } catch (err) {
          chk.checked = !chk.checked;
          showToast(err.message, true);
        }
      };
      const slider = document.createElement('span');
      slider.className = 'slider';
      label.append(chk, slider);
      tdTog.appendChild(label);

      tr.append(tdName, tdCat, tdTier, tdRefs, tdTog);
      tbody.appendChild(tr);
    });
  }

  async function loadSkills() {
    const data = await api('/api/skills');
    allSkills = data.skills || [];
    const catSelect = document.getElementById('skills-category');
    const prevCat = catSelect.value;
    const cats = Array.from(new Set(allSkills.map((s) => s.category || 'general'))).sort();
    catSelect.replaceChildren();
    const allOpt = document.createElement('option');
    allOpt.value = '';
    allOpt.textContent = 'All categories';
    catSelect.appendChild(allOpt);
    cats.forEach((c) => {
      const opt = document.createElement('option');
      opt.value = c;
      opt.textContent = c;
      catSelect.appendChild(opt);
    });
    catSelect.value = cats.includes(prevCat) ? prevCat : '';
    renderSkillsTable();
  }

  document.getElementById('skills-search').addEventListener('input', renderSkillsTable);
  document.getElementById('skills-category').addEventListener('change', renderSkillsTable);

  async function loadModules() {
    const data = await api('/api/modules');
    const activeWrap = document.getElementById('modules-active');
    const upcomingWrap = document.getElementById('modules-upcoming');
    activeWrap.replaceChildren();
    upcomingWrap.replaceChildren();

    (data.modules || []).forEach((m) => {
      const card = document.createElement('div');
      card.className = 'module-card';

      const head = document.createElement('div');
      head.className = 'module-head';
      const title = document.createElement('strong');
      title.textContent = m.name;
      const badge = document.createElement('span');
      badge.className = m.status === 'active' ? 'pill ok' : 'pill';
      badge.textContent = m.status === 'active' ? 'active' : 'coming soon';
      head.append(title, badge);

      const desc = document.createElement('p');
      desc.className = 'muted';
      desc.textContent = m.description;
      card.append(head, desc);

      if (m.skills_enabled !== undefined) {
        const meta = document.createElement('div');
        meta.className = 'muted';
        meta.textContent = `Enabled skills: ${m.skills_enabled}`;
        card.appendChild(meta);
      }

      if (m.status === 'active') {
        activeWrap.appendChild(card);
      } else {
        upcomingWrap.appendChild(card);
      }
    });
  }

  async function loadAudit() {
    const data = await api('/api/audit');
    const entries = data.entries || [];
    const newest = entries.slice().reverse();
    renderAuditRows('audit-tbody', newest);
    renderAuditRows('overview-audit-tbody', newest.slice(0, 5));

    document.getElementById('kpi-calls').textContent = String(entries.length);
    if (entries.length > 0) {
      const avg = Math.round(entries.reduce((acc, e) => acc + (Number(e.ms) || 0), 0) / entries.length);
      document.getElementById('kpi-avg-ms').textContent = `avg ${avg} ms`;
    } else {
      document.getElementById('kpi-avg-ms').textContent = 'avg 0 ms';
    }
  }

  function updateInboxToolbar() {
    const nameEl = document.getElementById('inbox-selected-name');
    const toggleBtn = document.getElementById('inbox-toggle-status-btn');
    const copyBtn = document.getElementById('inbox-copy-btn');
    const delBtn = document.getElementById('inbox-delete-btn');

    if (!selectedInboxItem) {
      nameEl.textContent = 'Select an item';
      toggleBtn.disabled = true;
      copyBtn.disabled = true;
      delBtn.disabled = true;
      document.getElementById('inbox-preview').textContent = 'Select a task spec from the left pane to inspect.';
      return;
    }

    nameEl.textContent = selectedInboxItem.name;
    toggleBtn.disabled = false;
    toggleBtn.textContent = selectedInboxItem.status === 'done' ? 'Mark Pending' : 'Mark Done';
    copyBtn.disabled = false;
    delBtn.disabled = false;
  }

  async function selectInboxItem(item) {
    selectedInboxItem = item;
    const detail = await api(`/api/inbox/${encodeURIComponent(item.name)}`);
    selectedInboxContent = detail.content || '';
    selectedInboxItem.status = detail.status || item.status || 'pending';
    document.getElementById('inbox-preview').textContent = selectedInboxContent;
    updateInboxToolbar();
    document.querySelectorAll('#inbox-list li').forEach((li) => {
      li.classList.toggle('active', li.dataset.name === item.name);
    });
  }

  async function loadInbox() {
    const data = await api('/api/inbox');
    const list = document.getElementById('inbox-list');
    list.replaceChildren();
    const files = data.files || [];

    if (selectedInboxItem && !files.some((f) => f.name === selectedInboxItem.name)) {
      selectedInboxItem = null;
      selectedInboxContent = '';
      updateInboxToolbar();
    }

    if (files.length === 0) {
      const li = document.createElement('li');
      li.className = 'muted';
      li.textContent = 'Inbox is empty.';
      list.appendChild(li);
      return;
    }

    files.forEach((f) => {
      const li = document.createElement('li');
      li.dataset.name = f.name;
      if (selectedInboxItem && selectedInboxItem.name === f.name) {
        li.classList.add('active');
      }
      const nameSpan = document.createElement('span');
      nameSpan.textContent = f.name;
      const pill = document.createElement('span');
      pill.className = statusPillClass(f.status);
      pill.textContent = f.status || 'pending';
      li.append(nameSpan, pill);
      li.onclick = async () => {
        try {
          await selectInboxItem(f);
        } catch (err) {
          showToast(err.message, true);
        }
      };
      list.appendChild(li);
    });
  }

  document.getElementById('kill-switch-btn').addEventListener('click', async () => {
    try {
      await api('/api/kill-switch', {
        method: 'POST',
        body: JSON.stringify({ killed: !isKilled }),
      });
      await loadStatus();
      showToast(!isKilled ? 'Relay paused (Kill Switch enabled)' : 'Relay resumed');
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('copy-endpoint-btn').addEventListener('click', async () => {
    const url = document.getElementById('endpoint-url').textContent;
    await navigator.clipboard.writeText(url);
    showToast('Copied MCP endpoint URL');
  });

  document.getElementById('copy-device-id-btn').addEventListener('click', async () => {
    const id = document.getElementById('cfg-device-id').value;
    await navigator.clipboard.writeText(id);
    showToast('Copied Device ID');
  });

  document.getElementById('config-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const payload = {
        device_name: document.getElementById('cfg-device-name').value.trim(),
        relay_url: document.getElementById('cfg-relay-url').value.trim(),
      };
      const tok = document.getElementById('cfg-device-token').value.trim();
      if (tok) payload.device_token = tok;
      await api('/api/config', { method: 'POST', body: JSON.stringify(payload) });
      await loadConfig();
      showToast('Configuration saved');
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('clear-token-btn').addEventListener('click', async () => {
    try {
      await api('/api/config', { method: 'POST', body: JSON.stringify({ clear_token: true }) });
      await loadConfig();
      showToast('Device token cleared');
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('skill-dirs-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const dirs = document.getElementById('skill-dirs-input').value
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      await api('/api/config', {
        method: 'POST',
        body: JSON.stringify({ skill_catalog_dirs: dirs }),
      });
      await Promise.all([loadConfig(), loadSkills(), loadStatus(), loadModules()]);
      showToast('Skill catalog directories updated');
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('root-browse-btn').addEventListener('click', async () => {
    const btn = document.getElementById('root-browse-btn');
    btn.disabled = true;
    btn.textContent = 'Opening...';
    try {
      const res = await api('/api/roots/browse', { method: 'POST', body: '{}' });
      if (!res.cancelled && res.path) {
        document.getElementById('root-path').value = res.path;
        const idInput = document.getElementById('root-id');
        if (!idInput.value.trim()) {
          const base = res.path.replace(/[\\/]+$/, '').split(/[\\/]/).pop() || 'workspace';
          const slug = base.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '');
          idInput.value = slug || 'workspace';
        }
      }
    } catch (err) {
      showToast(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = 'Browse...';
    }
  });

  document.getElementById('root-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/roots', {
        method: 'POST',
        body: JSON.stringify({
          id: document.getElementById('root-id').value.trim(),
          path: document.getElementById('root-path').value.trim(),
        }),
      });
      document.getElementById('root-id').value = '';
      document.getElementById('root-path').value = '';
      await Promise.all([loadRoots(), loadStatus()]);
      showToast('Root added');
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('inbox-toggle-status-btn').addEventListener('click', async () => {
    if (!selectedInboxItem) return;
    const nextStatus = selectedInboxItem.status === 'done' ? 'pending' : 'done';
    try {
      await api(`/api/inbox/${encodeURIComponent(selectedInboxItem.name)}/status`, {
        method: 'POST',
        body: JSON.stringify({ status: nextStatus }),
      });
      selectedInboxItem.status = nextStatus;
      updateInboxToolbar();
      await loadInbox();
      showToast(`Marked '${selectedInboxItem.name}' as ${nextStatus}`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('inbox-copy-btn').addEventListener('click', async () => {
    if (!selectedInboxContent) return;
    await navigator.clipboard.writeText(selectedInboxContent);
    showToast('Copied task spec markdown');
  });

  document.getElementById('inbox-delete-btn').addEventListener('click', async () => {
    if (!selectedInboxItem) return;
    const name = selectedInboxItem.name;
    try {
      await api(`/api/inbox/${encodeURIComponent(name)}`, { method: 'DELETE' });
      selectedInboxItem = null;
      selectedInboxContent = '';
      updateInboxToolbar();
      await loadInbox();
      showToast(`Deleted '${name}'`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('inbox-clear-done-btn').addEventListener('click', async () => {
    try {
      const res = await api('/api/inbox/clear-done', { method: 'POST', body: '{}' });
      await loadInbox();
      showToast(`Cleared ${res.deleted ?? 0} completed item(s)`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('refresh-activity-btn').addEventListener('click', async () => {
    try {
      await Promise.all([loadAudit(), loadInbox()]);
      showToast('Refreshed activity & inbox');
    } catch (err) {
      showToast(err.message, true);
    }
  });

  async function init() {
    renderGuide('gemini');
    updateInboxToolbar();
    await Promise.all([loadStatus(), loadConfig(), loadRoots(), loadSkills(), loadModules(), loadAudit(), loadInbox()]);
    setInterval(() => {
      loadStatus().catch(() => {});
    }, 3000);
  }

  init().catch((err) => showToast(err.message, true));
})();
