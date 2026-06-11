const API = '/api';

const els = {
  adminBanner: document.getElementById('admin-banner'),
  searchInput: document.getElementById('search-input'),
  searchBtn: document.getElementById('search-btn'),
  clearSearchBtn: document.getElementById('clear-search-btn'),
  refreshBtn: document.getElementById('refresh-btn'),
  rulesBody: document.getElementById('rules-body'),
  ruleCount: document.getElementById('rule-count'),
  loading: document.getElementById('loading'),
  tableError: document.getElementById('table-error'),
  addForm: document.getElementById('add-rule-form'),
  formMessage: document.getElementById('form-message'),
  deleteModal: document.getElementById('delete-modal'),
  deleteModalText: document.getElementById('delete-modal-text'),
  deleteConfirm: document.getElementById('delete-confirm'),
  deleteCancel: document.getElementById('delete-cancel'),
  logoutBtn: document.getElementById('logout-btn'),
};

let pendingDeleteName = null;
let searchDebounce = null;

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function showBanner(message, type = 'warning') {
  els.adminBanner.textContent = message;
  els.adminBanner.className = `banner banner-${type}`;
  els.adminBanner.classList.remove('hidden');
}

async function api(path, options = {}) {
  const res = await fetch(`${API}${path}`, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

function setLoading(on) {
  els.loading.classList.toggle('hidden', !on);
}

function setTableError(message) {
  if (!message) {
    els.tableError.classList.add('hidden');
    els.tableError.textContent = '';
    return;
  }
  els.tableError.textContent = message;
  els.tableError.classList.remove('hidden');
}

function setFormMessage(message, type = 'error') {
  if (!message) {
    els.formMessage.classList.add('hidden');
    els.formMessage.textContent = '';
    return;
  }
  els.formMessage.textContent = message;
  els.formMessage.className = `alert alert-${type}`;
  els.formMessage.classList.remove('hidden');
}

function renderRules(rules) {
  els.ruleCount.textContent = `${rules.length} rule${rules.length === 1 ? '' : 's'}`;

  if (!rules.length) {
    els.rulesBody.innerHTML =
      '<tr class="empty-row"><td colspan="8">No matching firewall rules found.</td></tr>';
    return;
  }

  els.rulesBody.innerHTML = rules
    .map((rule) => {
      const name = escapeHtml(rule.Name || '');
      const status = rule.Status || (rule.Enabled ? 'Enabled' : 'Disabled');
      const statusClass =
        status === 'Enabled' ? 'status-enabled' : 'status-disabled';
      const actionClass =
        rule.Action === 'Allow' ? 'action-allow' : 'action-block';
      const encodedName = encodeURIComponent(rule.Name || '');

      return `
        <tr data-name="${name}">
          <td title="${name}"><strong>${name}</strong></td>
          <td>${escapeHtml(rule.Direction || '')}</td>
          <td class="${actionClass}">${escapeHtml(rule.Action || '')}</td>
          <td>${escapeHtml(rule.Protocol || 'Any')}</td>
          <td>${escapeHtml(String(rule.LocalPort || 'Any'))}</td>
          <td>${escapeHtml(String(rule.RemotePort || 'Any'))}</td>
          <td><span class="status-pill ${statusClass}">${escapeHtml(status)}</span></td>
          <td>
            <div class="row-actions">
              <button type="button" class="btn btn-sm btn-secondary" data-action="enable" data-name="${encodedName}" ${status === 'Enabled' ? 'disabled' : ''}>Enable</button>
              <button type="button" class="btn btn-sm btn-secondary" data-action="disable" data-name="${encodedName}" ${status === 'Disabled' ? 'disabled' : ''}>Disable</button>
              <button type="button" class="btn btn-sm btn-danger" data-action="delete" data-name="${encodedName}">Delete</button>
            </div>
          </td>
        </tr>
      `;
    })
    .join('');
}

async function loadRules(query = '') {
  setLoading(true);
  setTableError('');

  try {
    const path = query
      ? `/rules/search?q=${encodeURIComponent(query)}`
      : '/rules';
    const data = await api(path);
    renderRules(data.rules || []);
  } catch (err) {
    setTableError(err.message);
    renderRules([]);
  } finally {
    setLoading(false);
  }
}

async function checkHealth() {
  try {
    const health = await api('/health');
    if (!health.isAdmin) {
      showBanner(
        '⚠ Administrator rights required. Restart the server from an elevated PowerShell or Command Prompt window.',
        'warning'
      );
    } else {
      showBanner(
        'Running with Administrator privileges. This app is bound to localhost only.',
        'warning'
      );
    }
  } catch {
    showBanner(
      '⚠ Could not verify Administrator status. Firewall commands may fail without elevation.',
      'warning'
    );
  }
}

async function toggleRule(encodedName) {
  setTableError('');

  try {
    await api(`/rules/${encodedName}/toggle`, { method: 'PATCH' });
    await loadRules(els.searchInput.value.trim());
  } catch (err) {
    setTableError(err.message);
  }
}

function openDeleteModal(name) {
  pendingDeleteName = name;
  els.deleteModalText.textContent = `Are you sure you want to permanently delete the rule "${name}"? This cannot be undone.`;
  els.deleteModal.classList.remove('hidden');
}

function closeDeleteModal() {
  pendingDeleteName = null;
  els.deleteModal.classList.add('hidden');
}

async function confirmDelete() {
  if (!pendingDeleteName) return;

  const encoded = encodeURIComponent(pendingDeleteName);
  closeDeleteModal();
  setTableError('');

  try {
    await api(`/rules/${encoded}`, { method: 'DELETE' });
    await loadRules(els.searchInput.value.trim());
  } catch (err) {
    setTableError(err.message);
  }
}

els.rulesBody.addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-action]');
  if (!btn) return;

  const action = btn.dataset.action;
  const encodedName = btn.dataset.name;

  if (action === 'delete') {
    openDeleteModal(decodeURIComponent(encodedName));
    return;
  }

  if (action === 'enable' || action === 'disable') {
    toggleRule(encodedName);
  }
});

els.searchBtn.addEventListener('click', () => {
  loadRules(els.searchInput.value.trim());
});

els.clearSearchBtn.addEventListener('click', () => {
  els.searchInput.value = '';
  loadRules('');
});

els.searchInput.addEventListener('input', () => {
  clearTimeout(searchDebounce);
  searchDebounce = setTimeout(() => {
    loadRules(els.searchInput.value.trim());
  }, 350);
});

els.searchInput.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') {
    e.preventDefault();
    loadRules(els.searchInput.value.trim());
  }
});

els.refreshBtn.addEventListener('click', () => {
  loadRules(els.searchInput.value.trim());
});

els.addForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  setFormMessage('');

  const fd = new FormData(els.addForm);
  const body = {
    name: fd.get('name'),
    description: fd.get('description'),
    direction: fd.get('direction'),
    action: fd.get('action'),
    protocol: fd.get('protocol'),
    localPort: fd.get('localPort') || 'Any',
    remotePort: fd.get('remotePort') || 'Any',
    profile: fd.get('profile'),
  };

  try {
    const result = await api('/rules', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    setFormMessage(result.message || 'Rule created successfully.', 'success');
    els.addForm.reset();
    await loadRules(els.searchInput.value.trim());
  } catch (err) {
    setFormMessage(err.message, 'error');
  }
});

els.deleteConfirm.addEventListener('click', confirmDelete);
els.deleteCancel.addEventListener('click', closeDeleteModal);
els.deleteModal.querySelector('[data-close-modal]').addEventListener('click', closeDeleteModal);

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !els.deleteModal.classList.contains('hidden')) {
    closeDeleteModal();
  }
});

function toggleRulesSection() {
  const collapsible = document.getElementById('rules-collapsible');
  const icon = document.getElementById('rules-toggle-icon');
  const isHidden = collapsible.style.display === 'none';
  collapsible.style.display = isHidden ? '' : 'none';
  icon.style.transform = isHidden ? '' : 'rotate(180deg)';
}

checkHealth();
loadRules();

els.logoutBtn.addEventListener('click', async () => {
  try {
    await fetch('/auth/logout', { method: 'POST' });
  } finally {
    window.location.replace('/login');
  }
});
