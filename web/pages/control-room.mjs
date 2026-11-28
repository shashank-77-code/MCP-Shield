/**
 * MCP Shield — Security Control Room
 * Preserves all existing backend APIs and security boundaries.
 */
import { navigate } from '../app.js';
import { gatewayDashboardPayload, requestJson } from '../client.mjs';
import { gatewayEventSummary, gatewayMetricsView, latestGatewayTrace } from '../gateway_view.mjs';
import { renderSidebar, updateSidebarBadge } from '../components/sidebar.mjs';

const request = (url, opts) => requestJson(fetch, url, opts);
const escapeHtml = v => String(v).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const time = iso => new Date(iso).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
const shortId = v => String(v || '').slice(0, 8);
const riskDescription = ids => (ids || []).includes('P-004')
  ? 'Risk: this is a destructive operation in an UNTRUSTED session. The override is scoped to the exact redacted request context.'
  : 'Risk: the request requires authenticated human review before Shield can forward it.';

const MOBILE_SECTIONS = [
  { id: 'overview', label: 'Overview' },
  { id: 'activity', label: 'Live Activity' },
  { id: 'workspaces', label: 'Workspaces' },
  { id: 'permissions', label: 'Permissions' },
  { id: 'approvals', label: 'Approvals' },
  { id: 'attack-paths', label: 'Attack Paths' },
  { id: 'audit', label: 'Audit History' },
  { id: 'settings', label: 'Settings' },
];

let allEvents = [];
let latestMetrics = {};
let latestHealth = null;
let pendingApprovals = [];
let approverToken = '';
let approvalsEnabled = false;
let activeWorkspaces = [];
let githubStatus = null;
let activeSection = 'overview';
let auditFilter = '';
let refreshing = false;
let pollInterval = null;
let bannerState = null; // { message, kind }

function showBanner(message, kind = 'allow') {
  bannerState = { message, kind };
  const el = document.getElementById('cr-result-banner');
  if (!el) return;
  el.hidden = false;
  el.className = `result-banner ${kind}`;
  el.textContent = message;
}

function renderEventRows(events, limit = 30) {
  if (!events.length) {
    return '<div class="empty-state">Waiting for a gateway request.</div>';
  }
  return events.slice(0, limit).map(event => {
    const verdict = String(event.decision || '').toLowerCase();
    const badge = (verdict === 'allow' || verdict === 'review' || verdict === 'block')
      ? verdict
      : (event.downstream_status === 'ERROR' || event.forwarding_status === 'REJECTED') ? 'block' : 'status';
    const tool = event.tool_name ? `${event.server_id || 'server'}__${event.tool_name}` : 'Shield request';
    const label = event.downstream_status || event.forwarding_status || event.decision || event.event_type;
    return `
      <div class="event-row">
        <time class="event-row__time">${escapeHtml(time(event.timestamp))}</time>
        <div style="min-width:0;">
          <div class="event-row__tool">${escapeHtml(tool)}</div>
          <div class="event-row__detail">${escapeHtml(gatewayEventSummary(event))} · req ${escapeHtml(shortId(event.request_id))}</div>
        </div>
        <span class="badge badge--${badge}">${escapeHtml(label)}</span>
      </div>
    `;
  }).join('');
}

function renderApprovalsHtml() {
  if (!approverToken) {
    return '<div class="empty-state">Approvals are locked. Enter an approver token above to view pending requests.</div>';
  }
  if (!pendingApprovals.length) {
    return '<div class="empty-state">No decision needs your attention.</div>';
  }
  return pendingApprovals.map(item => {
    const isOverride = item.approval_kind === 'OVERRIDE';
    const options = isOverride
      ? `<button class="btn btn--primary btn--sm" data-id="${escapeHtml(item.request_id)}" data-action="approve" type="button">Approve once</button>
         <button class="btn btn--secondary btn--sm" data-id="${escapeHtml(item.request_id)}" data-action="approve_session" type="button">Approve this session</button>
         <button class="btn btn--ghost btn--sm" data-id="${escapeHtml(item.request_id)}" data-action="update_policy" type="button">Update policy</button>
         <button class="btn btn--outline-danger btn--sm" data-id="${escapeHtml(item.request_id)}" data-action="reject" type="button">Keep blocked</button>`
      : `<button class="btn btn--primary btn--sm" data-id="${escapeHtml(item.request_id)}" data-action="approve" type="button">Approve once</button>
         <button class="btn btn--outline-danger btn--sm" data-id="${escapeHtml(item.request_id)}" data-action="reject" type="button">Reject</button>`;

    return `
      <div class="approval-card">
        <div class="approval-card__header">
          <span class="approval-card__tool">${escapeHtml(item.server_id)}__${escapeHtml(item.tool_name)}</span>
          <span class="badge ${isOverride ? 'badge--block' : 'badge--review'}">${isOverride ? 'BLOCKED RISK' : 'REVIEW'}</span>
        </div>
        <p class="approval-card__meta">
          Request ${escapeHtml(shortId(item.request_id))} · ${escapeHtml(item.argument_count)} redacted argument(s) · ${escapeHtml((item.matched_policy_ids || []).join(', '))}<br />
          Evidence: ${escapeHtml((item.redacted_evidence || []).join(', ') || 'none listed')} · Expires ${escapeHtml(time(item.expires_at))}
        </p>
        ${isOverride ? `<p class="approval-card__meta">${escapeHtml(riskDescription(item.matched_policy_ids))} A policy update makes future matching requests require review; it never auto-allows them.</p>` : ''}
        <label class="reason-label" for="reason-${escapeHtml(item.request_id)}">Decision reason</label>
        <textarea id="reason-${escapeHtml(item.request_id)}" class="input" maxlength="500" rows="2" placeholder="Required for every decision"></textarea>
        <div class="approval-card__actions">${options}</div>
      </div>
    `;
  }).join('');
}

function renderApprovalPanelHtml() {
  const countLabel = !approverToken ? 'LOCKED' : `${pendingApprovals.length} PENDING`;
  const authMsg = !approvalsEnabled && !approverToken
    ? 'Approvals are disabled because no approver credentials are configured.'
    : approverToken
      ? 'Approver authenticated · token stays in this page memory only.'
      : 'Enter an approver token to load pending requests. The token is kept in page memory only.';

  return `
    <article class="panel">
      <div class="panel__header">
        <span>HUMAN APPROVAL GATE</span>
        <span id="cr-approval-count">${escapeHtml(countLabel)}</span>
      </div>
      <div class="approval-auth">
        <label class="field-label" for="cr-approver-token">Approver token</label>
        <div class="approval-auth__row">
          <input id="cr-approver-token" class="input input--mono" type="password" autocomplete="off" spellcheck="false"
                 placeholder="Enter local operator token" ${!approvalsEnabled ? 'disabled' : ''} />
          <button id="cr-unlock-approvals" class="btn btn--secondary btn--sm" type="button" ${(!approvalsEnabled || approverToken) ? 'disabled' : ''}>Unlock</button>
          <button id="cr-lock-approvals" class="btn btn--ghost btn--sm" type="button" ${!approverToken ? 'disabled' : ''}>Lock</button>
        </div>
        <p id="cr-approval-auth-status" class="approval-auth__status" role="status" aria-live="polite">${escapeHtml(authMsg)}</p>
      </div>
      <div id="cr-approval-feed">${renderApprovalsHtml()}</div>
    </article>
  `;
}

function renderAttackGraphHtml() {
  const trace = latestGatewayTrace(allEvents);
  const scopeText = trace.requestId ? `LATEST REQUEST · ${shortId(trace.requestId)}` : 'LATEST REQUEST';
  const detailText = trace.requestId
    ? `${trace.toolName || 'Shield request'} · ${trace.nodes.length} recorded transition${trace.nodes.length === 1 ? '' : 's'}.`
    : 'The trace will reflect actual gateway audit events.';

  const positions = new Map(trace.nodes.map(node => [node.id, node]));
  const pathsSvg = trace.edges.map(([from, to]) => {
    const a = positions.get(from);
    const b = positions.get(to);
    if (!a || !b) return '';
    return `<path d="M ${a.x * 9} ${a.y * 3.6} L ${b.x * 9} ${b.y * 3.6}"></path>`;
  }).join('');

  const nodesHtml = trace.nodes.map(node => `
    <div class="node ${escapeHtml(node.kind)}" style="left:${node.x}%;top:${node.y}%;" title="${trace.requestId ? `Request ${escapeHtml(trace.requestId)}` : ''}">
      ${escapeHtml(node.label)}
    </div>
  `).join('');

  return `
    <article class="attack-graph">
      <div class="attack-graph__legend">
        <span><i class="l-client"></i>Request</span>
        <span><i class="l-tool"></i>Forwarded</span>
        <span><i class="l-review"></i>Review</span>
        <span><i class="l-danger"></i>Blocked / error</span>
      </div>
      <div class="attack-graph__area">
        <svg viewBox="0 0 900 360" preserveAspectRatio="none">${pathsSvg}</svg>
        <div>${nodesHtml}</div>
        <div class="graph-empty" ${trace.nodes.length ? 'hidden' : ''}>No real gateway requests yet. Connect an MCP client and call a Shield tool.</div>
      </div>
      <div class="graph-note">
        <span>${escapeHtml(scopeText)}</span>
        <b>${escapeHtml(trace.status)}</b>
        <p>${escapeHtml(detailText)}</p>
      </div>
    </article>
  `;
}

function renderWorkspacesSectionHtml() {
  const ghConnected = Boolean(githubStatus?.connected);
  const ghBadgeClass = githubStatus == null ? 'badge--status' : ghConnected ? 'badge--allow' : 'badge--block';
  const ghBadgeText = githubStatus == null ? 'CHECKING' : ghConnected ? 'CONNECTED' : 'NOT CONNECTED';
  const ghDetail = githubStatus == null
    ? 'Checking the existing GitHub MCP connection.'
    : ghConnected
      ? `Existing GitHub MCP connection active · ${(githubStatus.exposed_tools || []).join(', ') || 'no configured tools'}. ${githubStatus.repository_discovery_available ? 'Repository discovery is available.' : 'Repository discovery is not exposed by this MCP server.'}`
      : (githubStatus.error || 'GitHub connection is unavailable.');

  const wsItems = activeWorkspaces.length
    ? activeWorkspaces.map(ws => `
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
    : '<div class="empty-state">No active GitHub workspaces.</div>';

  return `
    <div style="display:grid;gap:20px;">
      <div class="cr-grid" style="grid-template-columns:1fr 1fr;">
        <article class="panel">
          <div class="panel__header"><span>GITHUB INTEGRATION</span><span class="badge ${ghBadgeClass}">${ghBadgeText}</span></div>
          <div class="panel__body">
            <h3 class="text-h3" style="margin-bottom:8px;">${escapeHtml(githubStatus?.account || 'No account identity available')}</h3>
            <p class="text-small" style="margin:0 0 16px;">${escapeHtml(ghDetail)}</p>
            <button id="cr-refresh-github" class="btn btn--secondary btn--sm" type="button">Refresh connection</button>
          </div>
        </article>

        <article class="panel">
          <div class="panel__header"><span>ACTIVE WORKSPACES</span><span>${activeWorkspaces.length} ACTIVE</span></div>
          <div>${wsItems}</div>
        </article>
      </div>

      <article class="panel">
        <div class="panel__header"><span>WORKSPACE PERMISSION BUILDER</span><span>APPROVER AUTH REQUIRED</span></div>
        <div class="panel__body">
          <div class="workspace-form">
            <label><span class="field-label">Repository</span><input id="cr-ws-repo" class="input input--mono" autocomplete="off" placeholder="owner/repository" /></label>
            <label><span class="field-label">Folder or file paths</span><input id="cr-ws-paths" class="input input--mono" autocomplete="off" placeholder="app/, tests/, docs/" /></label>
            <label><span class="field-label">Read</span><select id="cr-ws-read" class="select"><option value="allow">Allow</option><option value="deny">Deny</option></select></label>
            <label><span class="field-label">Create</span><select id="cr-ws-create" class="select"><option value="deny">Deny</option><option value="approval">Approval required</option></select></label>
            <label><span class="field-label">Edit</span><select id="cr-ws-edit" class="select"><option value="deny">Deny</option><option value="approval">Approval required</option></select></label>
          </div>
          <p class="text-small" style="margin:0 0 14px;">Delete, repository settings, and permission changes remain denied by Shield and cannot be enabled here.</p>
          <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;">
            <button id="cr-activate-ws" class="btn btn--primary" type="button">Activate protected workspace</button>
            <button id="cr-rollback-ws" class="btn btn--secondary" type="button">Rollback previous policy</button>
          </div>
          <p id="cr-ws-status" class="text-small" role="status" style="margin:12px 0 0;"></p>
        </div>
      </article>
    </div>
  `;
}

function renderSectionContent() {
  const view = gatewayMetricsView(latestMetrics);

  if (activeSection === 'overview') {
    return `
      <div class="kpi-grid">
        <article class="kpi-card kpi-card--emerald">
          <div class="kpi-card__label">TOOL CALLS</div>
          <div class="kpi-card__value">${view.toolCalls}</div>
          <div class="kpi-card__sub">Distinct requests in retained audit</div>
        </article>
        <article class="kpi-card">
          <div class="kpi-card__label">POLICY VERDICTS</div>
          <div class="kpi-card__value verdicts"><span>${view.allow}</span><span>${view.review}</span><span>${view.block}</span></div>
          <div class="kpi-card__sub">ALLOW / REVIEW / BLOCK</div>
        </article>
        <article class="kpi-card">
          <div class="kpi-card__label">EXECUTED</div>
          <div class="kpi-card__value">${view.executed}</div>
          <div class="kpi-card__sub">Requests sent downstream</div>
        </article>
        <article class="kpi-card">
          <div class="kpi-card__label">AUDIT EVENTS</div>
          <div class="kpi-card__value">${view.auditEvents}</div>
          <div class="kpi-card__sub">Retained gateway events</div>
        </article>
      </div>
      <div class="metric-strip">
        <span>REJECTED <b>${view.rejected}</b></span>
        <span>TIMED OUT <b>${view.timedOut}</b></span>
        <span>CANCELLED <b>${view.cancelled}</b></span>
        <span>DOWNSTREAM ERRORS <b>${view.downstreamErrors}</b></span>
      </div>
      <div class="cr-grid">
        <article class="panel">
          <div class="panel__header"><span>GATEWAY EVENT FEED</span><span class="badge badge--allow">LIVE · 2S POLL</span></div>
          <div class="feed">${renderEventRows(allEvents, 20)}</div>
        </article>
        ${renderApprovalPanelHtml()}
      </div>
    `;
  }

  if (activeSection === 'activity') {
    return `
      <article class="panel">
        <div class="panel__header"><span>LIVE GATEWAY ACTIVITY</span><span class="badge badge--allow">${allEvents.length} EVENTS</span></div>
        <div class="feed" style="max-height:600px;">${renderEventRows(allEvents, 50)}</div>
      </article>
    `;
  }

  if (activeSection === 'workspaces') {
    return renderWorkspacesSectionHtml();
  }

  if (activeSection === 'permissions') {
    return `
      <article class="panel">
        <div class="panel__header"><span>POLICY BOUNDARIES</span><span class="badge badge--allow">GATEWAY ENFORCED</span></div>
        <div class="panel__body">
          <p class="text-body" style="margin-bottom:18px;">
            Path boundaries, authorization rules, and sensitivity classifications are enforced inside the MCP Shield gateway. Use the onboarding permission configurator or the Workspaces tab to manage repository-level rules.
          </p>
          <button class="btn btn--secondary" id="cr-open-perm-page" type="button">Open Permissions Configurator</button>
        </div>
      </article>
    `;
  }

  if (activeSection === 'approvals') {
    return renderApprovalPanelHtml();
  }

  if (activeSection === 'attack-paths') {
    return renderAttackGraphHtml();
  }

  if (activeSection === 'audit') {
    const q = auditFilter.trim().toLowerCase();
    const filtered = q
      ? allEvents.filter(e =>
          (e.tool_name || '').toLowerCase().includes(q) ||
          (e.server_id || '').toLowerCase().includes(q) ||
          (e.decision || '').toLowerCase().includes(q) ||
          (e.event_type || '').toLowerCase().includes(q) ||
          (e.request_id || '').toLowerCase().includes(q)
        )
      : allEvents;
    return `
      <article class="panel">
        <div class="panel__header">
          <span>AUDIT HISTORY</span>
          <input id="cr-audit-search" class="input input--mono" style="max-width:260px;padding:6px 10px;font-size:12px;"
                 type="search" placeholder="Filter by tool, decision, id…" value="${escapeHtml(auditFilter)}" />
        </div>
        <div class="feed" style="max-height:600px;">${renderEventRows(filtered, 100)}</div>
      </article>
    `;
  }

  if (activeSection === 'settings') {
    return `
      <div style="display:grid;gap:20px;max-width:720px;">
        <article class="panel">
          <div class="panel__header"><span>GATEWAY RUNTIME</span><span class="badge badge--status">${escapeHtml(latestHealth?.status || 'UNKNOWN')}</span></div>
          <div class="panel__body">
            <div class="detail-list" style="margin:0;">
              <div class="detail-list__row"><span>Engine</span><strong>${escapeHtml(latestHealth?.engine || 'MCP Shield Gateway')}</strong></div>
              <div class="detail-list__row"><span>Version</span><strong>${escapeHtml(latestHealth?.version || '—')}</strong></div>
              <div class="detail-list__row"><span>Downstream Servers</span><strong>${escapeHtml(latestHealth?.downstream_server_count ?? 0)}</strong></div>
              <div class="detail-list__row"><span>Approvals Configured</span><strong>${approvalsEnabled ? 'Yes' : 'No'}</strong></div>
              <div class="detail-list__row"><span>Audit Retention Limit</span><strong>${escapeHtml(latestHealth?.audit_event_limit ?? 0)}</strong></div>
            </div>
          </div>
        </article>

        <article class="panel">
          <div class="panel__header"><span>LEGACY DEMO SIMULATION</span><span class="badge badge--review">DEMO DATA ONLY</span></div>
          <div class="panel__body">
            <p class="text-small" style="margin:0 0 16px;">
              Runs a synthetic legacy simulation via <code>/api/demo/run</code>. This is separate from live gateway metrics and does not represent real Codex traffic.
            </p>
            <div style="display:flex;gap:12px;flex-wrap:wrap;">
              <button class="btn btn--secondary" id="cr-run-demo" type="button">Run DEMO DATA simulation</button>
              <button class="btn btn--ghost" id="cr-reset-demo" type="button">Reset demo data</button>
            </div>
          </div>
        </article>
      </div>
    `;
  }

  return '';
}

function updateContentArea() {
  const content = document.getElementById('cr-section-content');
  const titleEl = document.getElementById('cr-section-title');
  if (!content) return;

  // Preserve textarea / input focus if user is typing inside approvals or search
  const activeId = document.activeElement?.id;
  if (activeId && (activeId.startsWith('reason-') || activeId === 'cr-approver-token' || activeId === 'cr-ws-repo' || activeId === 'cr-ws-paths' || activeId === 'cr-audit-search')) {
    return;
  }

  const label = MOBILE_SECTIONS.find(s => s.id === activeSection)?.label || 'Overview';
  if (titleEl) titleEl.textContent = label;

  content.innerHTML = renderSectionContent();
  bindSectionHandlers();
}

function bindSectionHandlers() {
  document.getElementById('cr-unlock-approvals')?.addEventListener('click', unlockApprovals);
  document.getElementById('cr-lock-approvals')?.addEventListener('click', () => clearApproverToken());
  document.getElementById('cr-approver-token')?.addEventListener('keydown', e => {
    if (e.key === 'Enter') unlockApprovals();
  });

  document.getElementById('cr-approval-feed')?.addEventListener('click', e => {
    const btn = e.target.closest('button[data-id][data-action]');
    if (btn) resolveApproval(btn.dataset.id, btn.dataset.action);
  });

  document.getElementById('cr-refresh-github')?.addEventListener('click', refreshWorkspaceOnboarding);
  document.getElementById('cr-activate-ws')?.addEventListener('click', activateWorkspace);
  document.getElementById('cr-rollback-ws')?.addEventListener('click', rollbackWorkspace);
  document.getElementById('cr-open-perm-page')?.addEventListener('click', () => navigate('/permissions'));
  document.getElementById('cr-run-demo')?.addEventListener('click', runDemo);
  document.getElementById('cr-reset-demo')?.addEventListener('click', resetDemoData);

  const search = document.getElementById('cr-audit-search');
  if (search) {
    search.addEventListener('input', e => {
      auditFilter = e.target.value;
      const feed = search.closest('.panel')?.querySelector('.feed');
      if (feed) {
        const q = auditFilter.trim().toLowerCase();
        const filtered = q
          ? allEvents.filter(ev =>
              (ev.tool_name || '').toLowerCase().includes(q) ||
              (ev.server_id || '').toLowerCase().includes(q) ||
              (ev.decision || '').toLowerCase().includes(q) ||
              (ev.event_type || '').toLowerCase().includes(q) ||
              (ev.request_id || '').toLowerCase().includes(q)
            )
          : allEvents;
        feed.innerHTML = renderEventRows(filtered, 100);
      }
    });
  }
}

function clearApproverToken(message) {
  approverToken = '';
  pendingApprovals = [];
  updateSidebarBadge(0);
  if (message) showBanner(message, 'review');
  updateContentArea();
}

async function unlockApprovals() {
  if (!approvalsEnabled) return;
  const input = document.getElementById('cr-approver-token');
  const candidate = input?.value.trim() || '';
  if (!candidate) {
    showBanner('Enter an approver token first.', 'error');
    return;
  }
  try {
    const data = await request('/api/gateway/approvals', { headers: { Authorization: `Bearer ${candidate}` } });
    approverToken = candidate;
    pendingApprovals = data.approvals || [];
    updateSidebarBadge(pendingApprovals.length);
    updateContentArea();
  } catch (err) {
    approverToken = '';
    pendingApprovals = [];
    updateSidebarBadge(0);
    showBanner(`Could not unlock approvals: ${err.message}`, 'error');
  }
}

async function resolveApproval(id, action) {
  if (!approverToken) return;
  const reason = document.getElementById(`reason-${id}`)?.value.trim() || '';
  if (!reason) {
    showBanner('Enter a reason before approving or rejecting this request.', 'error');
    return;
  }
  if (['approve', 'approve_session', 'update_policy'].includes(action)) {
    const confirmation = action === 'approve_session'
      ? 'Accept this risk for matching requests in the current Shield session until the temporary grant expires?'
      : action === 'update_policy'
        ? 'Update policy so future matching requests require authenticated review instead of a hard P-004 block? This never enables automatic forwarding.'
        : 'Accept this risk once for the exact request currently held by Shield?';
    if (!window.confirm(confirmation)) return;
  }
  try {
    await request(`/api/gateway/approvals/${encodeURIComponent(id)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${approverToken}` },
      body: JSON.stringify({ action, reason }),
    });
    const messages = {
      approve: 'Approval recorded',
      approve_session: 'Session-scoped override recorded',
      update_policy: 'Policy updated; retry the request for authenticated review',
      reject: 'Request kept blocked',
    };
    showBanner(`${messages[action] || 'Decision recorded'} for request ${shortId(id)}.`, action === 'approve' || action === 'approve_session' ? 'review' : 'block');
    await refreshGateway(true);
  } catch (err) {
    if (/401|403|authentication|credentials/i.test(err.message)) {
      clearApproverToken('Approver authentication failed. The token was cleared.');
    } else {
      showBanner(`Could not update approval: ${err.message}`, 'error');
    }
  }
}

async function refreshWorkspaceOnboarding() {
  try {
    const [github, workspaceData] = await Promise.all([
      request('/api/integrations/github'),
      request('/api/workspaces'),
    ]);
    githubStatus = github;
    activeWorkspaces = Array.isArray(workspaceData.workspaces) ? workspaceData.workspaces : [];
    if (activeSection === 'workspaces') updateContentArea();
  } catch (err) {
    githubStatus = { connected: false, error: err.message };
    if (activeSection === 'workspaces') updateContentArea();
  }
}

async function activateWorkspace() {
  const statusEl = document.getElementById('cr-ws-status');
  if (!approverToken) {
    if (statusEl) statusEl.textContent = 'Unlock approvals with an approver token before activating a workspace.';
    return;
  }
  const repository = document.getElementById('cr-ws-repo')?.value.trim() || '';
  const paths = (document.getElementById('cr-ws-paths')?.value || '').split(',').map(v => v.trim()).filter(Boolean);
  if (!repository) {
    if (statusEl) statusEl.textContent = 'Enter an owner/repository value.';
    return;
  }
  const permissions = {
    read: document.getElementById('cr-ws-read')?.value || 'allow',
    create: document.getElementById('cr-ws-create')?.value || 'deny',
    edit: document.getElementById('cr-ws-edit')?.value || 'deny',
    delete: 'deny',
    settings: 'deny',
  };
  try {
    const replacement = { repository, paths, permissions };
    const workspaces = [...activeWorkspaces.filter(item => item.repository.toLowerCase() !== repository.toLowerCase()), replacement];
    const data = await request('/api/workspaces/activate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${approverToken}` },
      body: JSON.stringify({ workspaces }),
    });
    activeWorkspaces = data.workspaces || [];
    updateContentArea();
    const afterStatus = document.getElementById('cr-ws-status');
    if (afterStatus) afterStatus.textContent = 'Workspace activated. Shield now enforces this repository and path boundary.';
  } catch (err) {
    if (statusEl) statusEl.textContent = `Could not activate workspace: ${err.message}`;
  }
}

async function rollbackWorkspace() {
  const statusEl = document.getElementById('cr-ws-status');
  if (!approverToken) {
    if (statusEl) statusEl.textContent = 'Unlock approvals with an approver token before rolling back.';
    return;
  }
  try {
    const data = await request('/api/workspaces/rollback', {
      method: 'POST',
      headers: { Authorization: `Bearer ${approverToken}` },
    });
    activeWorkspaces = data.workspaces || [];
    updateContentArea();
    const afterStatus = document.getElementById('cr-ws-status');
    if (afterStatus) afterStatus.textContent = 'Rolled back to previous workspace policy.';
  } catch (err) {
    if (statusEl) statusEl.textContent = `Rollback unavailable: ${err.message}`;
  }
}

async function runDemo() {
  try {
    const result = await request('/api/demo/run', { method: 'POST' });
    const d = result.decision;
    showBanner(`DEMO DATA ONLY · ${d.verdict.toUpperCase()} · ${d.rule}: ${d.explanation} Mock destination called: ${d.destination_called ? 'yes' : 'no'}.`, d.verdict);
  } catch (err) {
    showBanner(`DEMO DATA simulation failed: ${err.message}`, 'error');
  }
}

async function resetDemoData() {
  try {
    await request('/api/session/reset', { method: 'POST' });
    showBanner('DEMO DATA was reset. Live gateway audit and request history were not changed.', 'allow');
  } catch (err) {
    showBanner(`Could not reset DEMO DATA: ${err.message}`, 'error');
  }
}

async function refreshApprovals() {
  if (!approverToken) return;
  try {
    const data = await request('/api/gateway/approvals', { headers: { Authorization: `Bearer ${approverToken}` } });
    pendingApprovals = data.approvals || [];
    updateSidebarBadge(pendingApprovals.length);
  } catch (err) {
    if (/401|403|authentication|credentials/i.test(err.message)) {
      clearApproverToken('Approver authentication failed. The token was cleared.');
    }
  }
}

async function refreshGateway(force = false) {
  if (refreshing && !force) return;
  refreshing = true;
  try {
    const [eventsRes, healthRes] = await Promise.all([
      request('/api/gateway/events'),
      request('/api/health'),
    ]);
    const gatewayData = gatewayDashboardPayload(eventsRes);
    allEvents = gatewayData.events;
    latestMetrics = gatewayData.metrics;
    latestHealth = healthRes;
    approvalsEnabled = healthRes.approvals_enabled === true;

    await refreshApprovals();
    updateContentArea();
  } catch (err) {
    showBanner(`Could not load live gateway data: ${err.message}`, 'error');
  } finally {
    refreshing = false;
  }
}

export function render(container) {
  container.innerHTML = `
    <div class="control-room">
      <div id="cr-sidebar-container"></div>
      <div class="cr-main">
        <div class="cr-mobile-nav" id="cr-mobile-nav">
          ${MOBILE_SECTIONS.map(s => `
            <button type="button" class="btn btn--sm ${s.id === activeSection ? 'btn--primary' : 'btn--secondary'}" data-mobile-section="${s.id}">
              ${s.label}
            </button>
          `).join('')}
        </div>
        <div class="cr-header">
          <div>
            <p class="eyebrow" style="margin-bottom:6px;">Security Control Room</p>
            <h1 class="text-h2" id="cr-section-title">Overview</h1>
          </div>
          <div class="cr-header__meta">Local gateway · Polling every 2s</div>
        </div>
        <div id="cr-result-banner" class="result-banner" role="status" aria-live="polite" hidden></div>
        <div id="cr-section-content"></div>
      </div>
    </div>
  `;
}

export function mount() {
  const sidebarContainer = document.getElementById('cr-sidebar-container');
  if (sidebarContainer) {
    renderSidebar(sidebarContainer, activeSection, (section) => {
      activeSection = section;
      updateContentArea();
    });
  }

  document.querySelectorAll('[data-mobile-section]').forEach(btn => {
    btn.addEventListener('click', () => {
      activeSection = btn.dataset.mobileSection;
      document.querySelectorAll('[data-mobile-section]').forEach(b => {
        b.className = `btn btn--sm ${b.dataset.mobileSection === activeSection ? 'btn--primary' : 'btn--secondary'}`;
      });
      updateContentArea();
    });
  });

  if (bannerState) showBanner(bannerState.message, bannerState.kind);
  updateContentArea();
  refreshGateway(true);
  refreshWorkspaceOnboarding();
  pollInterval = setInterval(() => refreshGateway(false), 2000);
}

export function unmount() {
  if (pollInterval) {
    clearInterval(pollInterval);
    pollInterval = null;
  }
}
