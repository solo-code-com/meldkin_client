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
  let lastRootsRevision = null;
  let lastConfigRevision = null;
  let sseConnected = false;
  const dirtyConfigFields = new Set();
  const CONFIG_EDITABLE_IDS = ['cfg-device-name', 'cfg-relay-url', 'cfg-device-token', 'skill-dirs-input'];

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

  let currentGuideKind = 'gemini';

  function guideText(kind) {
    return window.MeldkinI18n ? window.MeldkinI18n.t('guide_' + kind) : (GUIDES[kind] || GUIDES.gemini);
  }

  function renderGuide(kind) {
    currentGuideKind = kind;
    document.querySelectorAll('.mini-tab').forEach((b) => {
      b.classList.toggle('active', b.dataset.guide === kind);
    });
    document.getElementById('guide-body').textContent = guideText(kind);
  }

  document.querySelectorAll('.mini-tab').forEach((btn) => {
    btn.addEventListener('click', () => renderGuide(btn.dataset.guide));
  });

  document.addEventListener('meldkin:lang-changed', () => renderGuide(currentGuideKind));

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

  function applyStatus(s) {
    isKilled = Boolean(s.killed);
    const conn = s.connection_state || 'offline';

    const dot = document.getElementById('sidebar-dot');
    dot.className = `dot ${conn}`;
    document.getElementById('sidebar-status-text').textContent = conn;

    const badge = document.getElementById('overview-conn-badge');
    badge.className = `badge ${conn}`;
    badge.textContent = conn;

    const killBtn = document.getElementById('kill-switch-btn');
    const tr = (k, fb) => (window.MeldkinI18n ? window.MeldkinI18n.t(k) : fb);
    killBtn.textContent = isKilled ? tr('resume_relay', 'Resume Relay') : tr('pause_relay', 'Pause Relay');
    killBtn.className = isKilled ? 'btn primary full-width' : 'btn danger full-width';

    document.getElementById('endpoint-url').textContent = s.endpoint_url;
    document.getElementById('kpi-roots').textContent = String(s.roots_count ?? 0);
    document.getElementById('kpi-skills').textContent = String(s.skills_enabled_count ?? 0);

    const nextRootsRev = typeof s.roots_revision === 'number' ? s.roots_revision : null;
    const nextConfigRev = typeof s.config_revision === 'number' ? s.config_revision : null;
    const rootsChanged =
      lastRootsRevision !== null && nextRootsRev !== null && nextRootsRev !== lastRootsRevision;
    const configChanged =
      lastConfigRevision !== null && nextConfigRev !== null && nextConfigRev !== lastConfigRevision;
    if (nextRootsRev !== null) lastRootsRevision = nextRootsRev;
    if (nextConfigRev !== null) lastConfigRevision = nextConfigRev;

    if (rootsChanged) {
      Promise.all([loadRoots(), syncProjectMemoryRoots(true)]).catch(() => {});
    }
    if (configChanged) {
      loadConfig(false).catch(() => {});
    }
  }

  async function loadStatus() {
    applyStatus(await api('/api/status'));
  }

  async function startStatusStream() {
    if (typeof fetch !== 'function' || typeof TextDecoder !== 'function') {
      sseConnected = false;
      return;
    }

    let shouldRetry = true;
    try {
      const response = await fetch('/api/events', {
        headers: {
          'x-dashboard-token': token,
          Accept: 'text/event-stream',
        },
        cache: 'no-store',
      });
      if (!response.body || typeof response.body.getReader !== 'function') {
        shouldRetry = false;
        return;
      }
      if (!response.ok) {
        throw new Error(`SSE HTTP ${response.status}`);
      }

      sseConnected = true;
      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, '\n');

        let sepIndex;
        while ((sepIndex = buffer.indexOf('\n\n')) !== -1) {
          const rawEvent = buffer.slice(0, sepIndex);
          buffer = buffer.slice(sepIndex + 2);

          const lines = rawEvent.split('\n');
          for (const line of lines) {
            if (!line.startsWith('data: ')) continue;
            const jsonText = line.slice(6).trim();
            if (!jsonText) continue;
            try {
              applyStatus(JSON.parse(jsonText));
            } catch (_) {
              // Ignore malformed SSE frame and continue reading stream.
            }
          }
        }
      }
    } catch (_) {
      // Fall back to polling until the next SSE reconnect attempt.
    } finally {
      sseConnected = false;
      if (shouldRetry) {
        setTimeout(() => {
          startStatusStream().catch(() => {});
        }, 2000);
      }
    }
  }

  function isFieldBeingEdited(id) {
    const active = document.activeElement;
    return (active && active.id === id) || dirtyConfigFields.has(id);
  }

  async function loadConfig(force = true) {
    const cfg = await api('/api/config');
    if (force) {
      dirtyConfigFields.clear();
    }
    document.getElementById('cfg-device-id').value = cfg.device_id || '';
    if (force || !isFieldBeingEdited('cfg-device-name')) {
      document.getElementById('cfg-device-name').value = cfg.device_name || '';
    }
    if (force || !isFieldBeingEdited('cfg-relay-url')) {
      document.getElementById('cfg-relay-url').value = cfg.relay_url || '';
    }
    if (force || !isFieldBeingEdited('cfg-device-token')) {
      document.getElementById('cfg-device-token').value = '';
    }
    document.getElementById('cfg-token-hint').textContent = cfg.has_device_token
      ? `(configured ${cfg.token_hint || ''})`
      : '(not configured)';
    if (force || !isFieldBeingEdited('skill-dirs-input')) {
      document.getElementById('skill-dirs-input').value = (cfg.skill_catalog_dirs || []).join('\n');
    }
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
          await Promise.all([loadRoots(), loadStatus(), syncProjectMemoryRoots()]);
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
    filtered.slice(0, 120).forEach((s) => {
      const tr = document.createElement('tr');
      const tdName = document.createElement('td');
      const title = document.createElement('strong');
      title.textContent = s.name;
      const idSpan = document.createElement('div');
      idSpan.className = 'muted';
      idSpan.textContent = s.installed === false ? `${s.id} (remote)` : s.id;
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
          if (chk.checked && s.installed === false) {
            showToast(`Downloading '${s.id}'...`);
          }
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

      if (m.id === 'project-memory') {
        const actions = document.createElement('div');
        actions.className = 'actions';
        actions.style.marginTop = '10px';
        const openBtn = document.createElement('button');
        openBtn.type = 'button';
        openBtn.className = 'btn secondary';
        openBtn.textContent = window.MeldkinI18n ? window.MeldkinI18n.t('open_pm') : 'Open Project Memory';
        openBtn.onclick = async () => {
          activateTab('project-memory');
          await syncProjectMemoryRoots();
        };
        actions.appendChild(openBtn);
        card.appendChild(actions);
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
      await Promise.all([loadRoots(), loadStatus(), syncProjectMemoryRoots()]);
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

  let currentProjectMemoryMarkdown = '';
  let pmRequestSeq = 0;
  let pmDirty = false;
  let pmDraftRemoved = false;
  const PM_FIELD_IDS = ['pm-current-work', 'pm-next-step', 'pm-decisions', 'pm-verification'];
  PM_FIELD_IDS.forEach((id) => {
    const el = document.getElementById(id);
    if (el) {
      el.addEventListener('input', () => {
        pmDirty = true;
      });
    }
  });

  function renderProjectMemoryView(view) {
    const gitBadge = document.getElementById('pm-git-badge');
    const updatedEl = document.getElementById('pm-updated-meta');
    const staleBanner = document.getElementById('pm-stale-banner');
    const corruptBanner = document.getElementById('pm-corrupt-banner');
    const truncBanner = document.getElementById('pm-truncated-banner');

    const git = view.current_git || {};
    const tr = (k, fb) => (window.MeldkinI18n ? window.MeldkinI18n.t(k) : fb);
    if (git.status === 'git') {
      const b = git.branch || 'detached';
      const c = git.commit || 'unborn';
      gitBadge.className = view.stale ? 'pill warn' : 'pill ok';
      gitBadge.textContent = `${b} @ ${c}`;
    } else if (git.status === 'non_git') {
      gitBadge.className = 'pill';
      gitBadge.textContent = tr('non_git', 'Not a Git repository');
    } else {
      gitBadge.className = 'pill warn';
      gitBadge.textContent = tr('git_unavail', 'Git state unavailable');
    }

    const rec = view.record || {};
    updatedEl.textContent = rec.updated_at_ms
      ? `Last saved: ${new Date(rec.updated_at_ms).toLocaleString()}`
      : 'Not saved yet';

    document.getElementById('pm-current-work').value = rec.current_work || '';
    document.getElementById('pm-next-step').value = rec.next_step || '';
    document.getElementById('pm-decisions').value = rec.decisions_constraints || '';
    document.getElementById('pm-verification').value = rec.verification || '';
    pmDirty = false;
    pmDraftRemoved = false;
    const saveBtn = document.getElementById('pm-save-btn');
    if (saveBtn) saveBtn.disabled = false;

    if (view.stale) {
      staleBanner.textContent = `Warning: Workspace Git state changed since this memory was saved (${view.stale_reason || 'branch or commit differs'}). Review and save again to update.`;
      staleBanner.classList.remove('hidden');
    } else {
      staleBanner.classList.add('hidden');
    }

    if (view.corrupt_recovered) {
      corruptBanner.textContent = 'Previous saved Project Memory file was unreadable or mismatched and was reset to a clean state.';
      corruptBanner.classList.remove('hidden');
    } else {
      corruptBanner.classList.add('hidden');
    }

    if (view.truncated) {
      truncBanner.textContent = 'Output was truncated to stay within the 4096-byte handoff budget.';
      truncBanner.classList.remove('hidden');
    } else {
      truncBanner.classList.add('hidden');
    }

    currentProjectMemoryMarkdown = view.markdown || '';
    document.getElementById('pm-preview').textContent = currentProjectMemoryMarkdown;
    document.getElementById('pm-save-btn').disabled = false;
    document.getElementById('pm-copy-btn').disabled = !currentProjectMemoryMarkdown;
  }

  async function loadProjectMemoryForSelectedRoot() {
    const select = document.getElementById('pm-root-select');
    const rootId = select.value;
    const saveBtn = document.getElementById('pm-save-btn');
    const copyBtn = document.getElementById('pm-copy-btn');
    const seq = ++pmRequestSeq;
    saveBtn.disabled = true;
    copyBtn.disabled = true;
    if (!rootId) {
      currentProjectMemoryMarkdown = '';
      document.getElementById('pm-git-badge').className = 'pill';
      document.getElementById('pm-git-badge').textContent = 'No root selected';
      document.getElementById('pm-updated-meta').textContent = '';
      document.getElementById('pm-stale-banner').classList.add('hidden');
      document.getElementById('pm-corrupt-banner').classList.add('hidden');
      document.getElementById('pm-truncated-banner').classList.add('hidden');
      document.getElementById('pm-preview').textContent = 'Add an authorized root in the Roots tab first.';
      return;
    }
    const view = await api(`/api/project-memory/${encodeURIComponent(rootId)}`);
    if (seq !== pmRequestSeq || document.getElementById('pm-root-select').value !== rootId) {
      return;
    }
    renderProjectMemoryView(view);
  }

  async function syncProjectMemoryRoots(preserveOnRefresh = false) {
    const data = await api('/api/roots');
    const roots = data.roots || [];
    const select = document.getElementById('pm-root-select');
    const prev = select.value;
    const prevWasRemovedDraft = prev === '__removed_draft__' || pmDraftRemoved;
    const kept = Boolean(prev && prev !== '__removed_draft__' && roots.some((r) => r.id === prev));

    if (!kept && pmDirty && prev && !prevWasRemovedDraft) {
      pmDraftRemoved = true;
      select.replaceChildren();
      const lockedOpt = document.createElement('option');
      lockedOpt.value = '__removed_draft__';
      lockedOpt.textContent = `${prev} (removed — draft locked)`;
      select.appendChild(lockedOpt);
      roots.forEach((r) => {
        const opt = document.createElement('option');
        opt.value = r.id;
        opt.textContent = `${r.id} (${r.path})`;
        select.appendChild(opt);
      });
      select.value = '__removed_draft__';
      const saveBtn = document.getElementById('pm-save-btn');
      if (saveBtn) saveBtn.disabled = true;
      const staleBanner = document.getElementById('pm-stale-banner');
      if (staleBanner) {
        staleBanner.textContent = `Root '${prev}' was removed. Saving is locked to protect other roots; select another root to discard this draft and load it.`;
        staleBanner.classList.remove('hidden');
      }
      showToast('Selected root was removed — Save locked until you switch roots', true);
      return;
    }

    if (prevWasRemovedDraft && pmDirty) {
      const currentLockedLabel = select.options[0]
        ? select.options[0].textContent
        : 'Removed root (draft locked)';
      select.replaceChildren();
      const lockedOpt = document.createElement('option');
      lockedOpt.value = '__removed_draft__';
      lockedOpt.textContent = currentLockedLabel;
      select.appendChild(lockedOpt);
      roots.forEach((r) => {
        const opt = document.createElement('option');
        opt.value = r.id;
        opt.textContent = `${r.id} (${r.path})`;
        select.appendChild(opt);
      });
      select.value = '__removed_draft__';
      const saveBtn = document.getElementById('pm-save-btn');
      if (saveBtn) saveBtn.disabled = true;
      return;
    }

    pmDraftRemoved = false;
    select.replaceChildren();
    if (roots.length === 0) {
      const opt = document.createElement('option');
      opt.value = '';
      opt.textContent = 'No authorized roots';
      select.appendChild(opt);
    } else {
      roots.forEach((r) => {
        const opt = document.createElement('option');
        opt.value = r.id;
        opt.textContent = `${r.id} (${r.path})`;
        select.appendChild(opt);
      });
      select.value = kept ? prev : roots[0].id;
    }

    if (preserveOnRefresh && kept) {
      return;
    }
    await loadProjectMemoryForSelectedRoot();
  }

  document.getElementById('pm-root-select').addEventListener('change', () => {
    const val = document.getElementById('pm-root-select').value;
    if (val === '__removed_draft__') {
      const saveBtn = document.getElementById('pm-save-btn');
      if (saveBtn) saveBtn.disabled = true;
      return;
    }
    pmDirty = false;
    pmDraftRemoved = false;
    loadProjectMemoryForSelectedRoot().catch((err) => showToast(err.message, true));
  });

  document.getElementById('pm-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const rootId = document.getElementById('pm-root-select').value;
    if (!rootId || rootId === '__removed_draft__' || pmDraftRemoved) {
      showToast('Cannot save: selected root was removed', true);
      return;
    }
    const seq = ++pmRequestSeq;
    try {
      const view = await api(`/api/project-memory/${encodeURIComponent(rootId)}`, {
        method: 'POST',
        body: JSON.stringify({
          current_work: document.getElementById('pm-current-work').value,
          next_step: document.getElementById('pm-next-step').value,
          decisions_constraints: document.getElementById('pm-decisions').value,
          verification: document.getElementById('pm-verification').value,
        }),
      });
      if (seq !== pmRequestSeq || document.getElementById('pm-root-select').value !== rootId) {
        return;
      }
      renderProjectMemoryView(view);
      showToast(`Saved Project Memory for '${rootId}'`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  function selectPreviewForManualCopy() {
    const previewEl = document.getElementById('pm-preview');
    if (window.getSelection && document.createRange) {
      const range = document.createRange();
      range.selectNodeContents(previewEl);
      const sel = window.getSelection();
      if (sel) {
        sel.removeAllRanges();
        sel.addRange(range);
      }
    }
    previewEl.scrollIntoView({ block: 'nearest' });
  }

  async function startAccountPairing() {
    try {
      const res = await api('/api/pair/start', {
        method: 'POST',
        body: JSON.stringify({ open_browser: true }),
      });
      if (res && res.url) {
        if (res.opened) {
          showToast('Opened Meldkin pairing page in your browser');
        } else {
          const win = window.open(res.url, '_blank', 'noopener');
          if (win) {
            showToast('Opened Meldkin pairing page in your browser');
          } else {
            showToast('Open this link in your browser to pair: ' + res.url, true);
          }
        }
      }
    } catch (err) {
      showToast(err.message, true);
    }
  }

  document.getElementById('pair-account-btn').addEventListener('click', startAccountPairing);
  document.getElementById('pair-account-settings-btn').addEventListener('click', startAccountPairing);

  async function checkForUpdates(manual) {
    try {
      const info = await api('/api/update/status');
      const banner = document.getElementById('update-banner');
      const text = document.getElementById('update-banner-text');
      if (info && info.update_available) {
        text.textContent = `Update available: ${info.latest_version} (current: v${info.current_version})`;
        banner.classList.remove('hidden');
      } else {
        banner.classList.add('hidden');
        if (manual && info) {
          showToast(`You are on the latest version (v${info.current_version})`);
        }
      }
    } catch (err) {
      if (manual) {
        showToast(err.message, true);
      }
    }
  }

  const CURATED_SKILL_PACKS = [
    {
      owner: 'sickn33',
      repo: 'agentic-awesome-skills',
      name: 'Agentic Awesome Skills',
      description: 'Community collection of specialized agentic engineering skills.',
      url: 'https://github.com/sickn33/agentic-awesome-skills',
    },
    {
      owner: 'anthropics',
      repo: 'skills',
      name: 'Anthropic Official Skills',
      description: 'Official reference repository for Agent Skills.',
      url: 'https://github.com/anthropics/skills',
    },
    {
      owner: 'solo-code-com',
      repo: 'Solo-Code-Harness',
      name: 'Solo-Code / Antigravity Core Skills',
      description: 'Core orchestration, code review, git workflow, and safety protocols.',
      url: 'https://github.com/solo-code-com/Solo-Code-Harness',
    },
  ];

  async function importSkillPackUrl(repoUrl, triggerBtn, onSuccess) {
    if (!repoUrl) return;
    if (triggerBtn) triggerBtn.disabled = true;
    showToast('Importing & deduplicating GitHub skill pack...');
    try {
      const res = await api('/api/skills/packs', {
        method: 'POST',
        body: JSON.stringify({ repo_url: repoUrl }),
      });
      if (onSuccess) onSuccess();
      await Promise.all([loadSkillPacks(), loadSkills()]);
      const p = res.pack || {};
      showToast(`Imported ${p.skill_count || 0} skills (${p.deduped_count || 0} duplicates skipped)`);
    } catch (err) {
      showToast(err.message, true);
    } finally {
      if (triggerBtn) triggerBtn.disabled = false;
    }
  }

  async function removeSkillPack(pack) {
    try {
      await api(`/api/skills/packs/${encodeURIComponent(pack.id)}`, { method: 'DELETE' });
      await Promise.all([loadSkillPacks(), loadSkills()]);
      showToast(`Removed pack ${pack.owner}/${pack.repo}`);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderCuratedSkillPacks(importedPacks) {
    const container = document.getElementById('curated-skill-packs');
    if (!container) return;
    container.replaceChildren();

    for (const item of CURATED_SKILL_PACKS) {
      const existing = importedPacks.find(
        (p) =>
          (p.owner || '').toLowerCase() === item.owner.toLowerCase() &&
          (p.repo || '').toLowerCase() === item.repo.toLowerCase(),
      );

      const row = document.createElement('div');
      row.className = 'root-item';

      const info = document.createElement('div');
      const title = document.createElement('strong');
      title.textContent = item.name;
      const meta = document.createElement('div');
      meta.className = 'muted';
      meta.textContent = `${item.url} — ${item.description}`;
      info.append(title, meta);

      const actions = document.createElement('div');
      actions.className = 'actions';
      if (existing) {
        const badge = document.createElement('span');
        badge.className = 'pill ok';
        badge.textContent = 'Imported';
        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'btn danger';
        delBtn.textContent = 'Remove';
        delBtn.addEventListener('click', () => removeSkillPack(existing));
        actions.append(badge, delBtn);
      } else {
        const impBtn = document.createElement('button');
        impBtn.type = 'button';
        impBtn.className = 'btn secondary';
        impBtn.textContent = 'Import';
        impBtn.addEventListener('click', () => importSkillPackUrl(item.url, impBtn));
        actions.append(impBtn);
      }

      row.append(info, actions);
      container.appendChild(row);
    }
  }

  async function loadSkillPacks() {
    const data = await api('/api/skills/packs');
    const toggle = document.getElementById('smart-skill-toggle');
    if (toggle) toggle.checked = Boolean(data.smart_skill_enabled);

    const packs = data.packs || [];
    renderCuratedSkillPacks(packs);

    const list = document.getElementById('skill-packs-list');
    if (!list) return;
    list.replaceChildren();
    if (packs.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'muted';
      empty.textContent = 'No GitHub skill packs imported yet. Click Import on a suggested pack above or paste a GitHub repo URL.';
      list.appendChild(empty);
      return;
    }

    for (const p of packs) {
      const row = document.createElement('div');
      row.className = 'root-item';

      const info = document.createElement('div');
      const title = document.createElement('strong');
      title.textContent = `${p.owner}/${p.repo}`;
      const meta = document.createElement('div');
      meta.className = 'muted';
      meta.textContent = `${p.skill_count} indexed • ${p.deduped_count} deduplicated • branch ${p.branch}`;
      info.append(title, meta);

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn danger';
      delBtn.textContent = 'Remove';
      delBtn.addEventListener('click', () => removeSkillPack(p));

      row.append(info, delBtn);
      list.appendChild(row);
    }
  }

  document.getElementById('smart-skill-toggle').addEventListener('change', async (ev) => {
    try {
      const res = await api('/api/skills/smart', {
        method: 'POST',
        body: JSON.stringify({ enabled: Boolean(ev.target.checked) }),
      });
      showToast(res.smart_skill_enabled ? 'Smart Skill mode enabled' : 'Smart Skill mode disabled');
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('skill-pack-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const input = document.getElementById('skill-pack-url');
    const btn = document.getElementById('import-pack-btn');
    await importSkillPackUrl(input.value.trim(), btn, () => {
      input.value = '';
    });
  });

  document.getElementById('check-update-btn').addEventListener('click', () => {
    checkForUpdates(true);
  });

  document.getElementById('update-now-btn').addEventListener('click', async () => {
    const btn = document.getElementById('update-now-btn');
    btn.disabled = true;
    showToast('Downloading and verifying update...');
    try {
      const res = await api('/api/update/apply', { method: 'POST', body: '{}' });
      if (res.status === 'installer_launched') {
        showToast(`Launching installer for ${res.latest_version || 'latest'}...`);
      } else {
        btn.disabled = false;
        showToast(`Verified update saved to ${res.launched_path || 'temp folder'} — install manually.`);
      }
    } catch (err) {
      btn.disabled = false;
      showToast(err.message, true);
    }
  });

  document.getElementById('pm-copy-btn').addEventListener('click', async () => {
    if (!currentProjectMemoryMarkdown) return;
    try {
      if (!navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
        throw new Error('Clipboard API unavailable');
      }
      await navigator.clipboard.writeText(currentProjectMemoryMarkdown);
      showToast('Copied Project Memory Markdown');
    } catch (_) {
      selectPreviewForManualCopy();
      showToast('Clipboard copy failed — Markdown is selected below, press Ctrl+C to copy manually.', true);
    }
  });

  const feedbackForm = document.getElementById('feedback-form');
  if (feedbackForm) {
    feedbackForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const btn = document.getElementById('fb-submit-btn');
      const statusEl = document.getElementById('fb-status-msg');
      btn.disabled = true;
      statusEl.textContent = 'Sending...';
      try {
        await api('/api/feedback', {
          method: 'POST',
          body: JSON.stringify({
            category: document.getElementById('fb-category').value,
            title: document.getElementById('fb-title').value,
            message: document.getElementById('fb-message').value,
          }),
        });
        feedbackForm.reset();
        statusEl.textContent = 'Thank you! Feedback received.';
        showToast('Feedback sent to Meldkin team');
      } catch (err) {
        statusEl.textContent = err.message;
        showToast(err.message, true);
      } finally {
        btn.disabled = false;
      }
    });
  }

  async function init() {
    CONFIG_EDITABLE_IDS.forEach((id) => {
      const el = document.getElementById(id);
      if (el) {
        el.addEventListener('input', () => dirtyConfigFields.add(id));
      }
    });
    renderGuide('gemini');
    updateInboxToolbar();
    await Promise.all([loadStatus(), loadConfig(), loadRoots(), loadSkills(), loadSkillPacks(), loadModules(), loadAudit(), loadInbox()]);
    await syncProjectMemoryRoots();
    if (new URLSearchParams(window.location.search).get('paired') === '1') {
      showToast('Meldkin account paired and connecting...');
      window.history.replaceState({}, '', '/');
    }
    checkForUpdates(false).catch(() => {});
    startStatusStream();
    setInterval(() => {
      if (!sseConnected) loadStatus().catch(() => {});
    }, 3000);
  }

  init().catch((err) => showToast(err.message, true));
})();
