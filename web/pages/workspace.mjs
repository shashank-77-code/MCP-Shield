/**
 * MCP Shield — Workspace Selection Page
 */
import { navigate } from '../app.js';
import { requestJson } from '../client.mjs';

const request = (url, opts) => requestJson(fetch, url, opts);
const escapeHtml = v => String(v).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

async function loadWorkspaceState() {
  const ghBadge = document.getElementById('ws-gh-badge');
  const ghDetail = document.getElementById('ws-gh-detail');
  const listEl = document.getElementById('ws-active-list');
  const countEl = document.getElementById('ws-active-count');

  try {
    const [github, workspaceData] = await Promise.all([
      request('/api/integrations/github'),
      request('/api/workspaces'),
    ]);

    if (ghBadge) {
      ghBadge.textContent = github.connected ? 'CONNECTED' : 'NOT CONNECTED';
      ghBadge.className = `badge ${github.connected ? 'badge--allow' : 'badge--block'}`;
    }
    if (ghDetail) {
      ghDetail.textContent = github.connected
        ? `GitHub MCP active · ${github.exposed_tools?.join(', ') || 'configured'}`
        : (github.error || 'GitHub downstream MCP is not connected in the active manifest.');
    }

    const workspaces = Array.isArray(workspaceData.workspaces) ? workspaceData.workspaces : [];
    if (countEl) countEl.textContent = `${workspaces.length} ACTIVE`;
    if (listEl) {
      listEl.innerHTML = workspaces.length
        ? workspaces.map(ws => `
            <div class="workspace-item">
              <div>
                <div class="workspace-item__repo">${escapeHtml(ws.repository)}</div>
                <div class="workspace-item__details">
                  ${escapeHtml(ws.paths?.length ? ws.paths.join(', ') : 'Entire repository')} ·
                  read ${escapeHtml(ws.permissions?.read || 'allow')} ·
                  create ${escapeHtml(ws.permissions?.create || 'deny')} ·
                  edit ${escapeHtml(ws.permissions?.edit || 'deny')}
                </div>
              </div>
              <span class="badge badge--allow">ACTIVE</span>
            </div>
          `).join('')
        : '<div class="empty-state">No active GitHub workspaces configured yet.</div>';
    }
  } catch (err) {
    if (ghBadge) {
      ghBadge.textContent = 'ERROR';
      ghBadge.className = 'badge badge--block';
    }
    if (ghDetail) {
      ghDetail.textContent = `Could not inspect integrations: ${err.message}`;
    }
  }
}

export function render(container) {
  container.innerHTML = `
    <div class="workspace-page">
      <p class="eyebrow">Onboarding · Step 2 of 3</p>
      <h1 class="text-h1">Choose your <em>workspace.</em></h1>
      <p class="text-body" style="max-width:560px;margin-top:12px;">
        Select the resources your AI agent is allowed to access through MCP Shield.
      </p>

      <div class="workspace-cards">
        <article class="panel">
          <div class="panel__header">
            <span>LOCAL FILESYSTEM</span>
            <span class="badge badge--status">MANIFEST BOUND</span>
          </div>
          <div class="panel__body">
            <div class="workspace-card__icon" aria-hidden="true">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
                <path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/>
              </svg>
            </div>
            <h3 class="text-h3" style="margin-bottom:8px;">Local Workspace</h3>
            <p class="text-small" style="margin:0 0 16px;">Specify the local directory governed by Shield's <code>allowed_roots</code> policy.</p>
            <label class="field-label" for="local-folder-input">Folder path</label>
            <input id="local-folder-input" class="input input--mono" type="text" placeholder="C:/work/repo" autocomplete="off" />
            <p class="text-small" style="margin:12px 0 0;">Local root boundaries are enforced by the operator manifest on startup.</p>
          </div>
        </article>

        <article class="panel">
          <div class="panel__header">
            <span>GITHUB REPOSITORY</span>
            <span id="ws-gh-badge" class="badge badge--status">CHECKING</span>
          </div>
          <div class="panel__body">
            <div class="workspace-card__icon" aria-hidden="true">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
                <path d="M9 19c-5 1.5-5-2.5-7-3m14 6v-3.87a3.37 3.37 0 0 0-.94-2.61c3.14-.35 6.44-1.54 6.44-7A5.44 5.44 0 0 0 20 4.77 5.07 5.07 0 0 0 19.91 1S18.73.65 16 2.48a13.38 13.38 0 0 0-7 0C6.27.65 5.09 1 5.09 1A5.07 5.07 0 0 0 5 4.77a5.44 5.44 0 0 0-1.5 3.78c0 5.42 3.3 6.61 6.44 7A3.37 3.37 0 0 0 9 18.13V22"/>
              </svg>
            </div>
            <h3 class="text-h3" style="margin-bottom:8px;">GitHub Repository</h3>
            <p class="text-small" id="ws-gh-detail" style="margin:0 0 16px;">Checking existing GitHub MCP downstream connection…</p>
            <label class="field-label" for="gh-repo-input">Authorized repository</label>
            <input id="gh-repo-input" class="input input--mono" type="text" placeholder="owner/repository" autocomplete="off" />
            <p class="text-small" style="margin:12px 0 0;">Credentials never enter the browser. Activation requires approver auth in the Control Room.</p>
          </div>
        </article>
      </div>

      <article class="panel">
        <div class="panel__header">
          <span>ACTIVE GITHUB WORKSPACES</span>
          <span id="ws-active-count">0 ACTIVE</span>
        </div>
        <div id="ws-active-list">
          <div class="empty-state">Loading active workspaces…</div>
        </div>
      </article>

      <div style="display:flex;justify-content:space-between;align-items:center;margin-top:32px;flex-wrap:wrap;gap:12px;">
        <button class="btn btn--secondary" type="button" id="btn-ws-back">← Back</button>
        <button class="btn btn--primary btn--lg" type="button" id="btn-ws-next">Continue to permissions</button>
      </div>
    </div>
  `;
}

export function mount() {
  loadWorkspaceState();
  document.getElementById('btn-ws-back')?.addEventListener('click', () => navigate('/connect'));
  document.getElementById('btn-ws-next')?.addEventListener('click', () => navigate('/permissions'));
}

export function unmount() {}
