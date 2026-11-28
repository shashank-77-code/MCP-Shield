/**
 * MCP Shield — Permissions Configuration Page
 */
import { navigate } from '../app.js';

const permissionState = {
  read: 'allow',
  create: 'deny',
  edit: 'deny',
  delete: 'deny',
  humanApproval: 'required',
  defaultPolicy: 'block',
  restrictedPaths: 'secrets/**, .env, **/*.pem',
};

function renderSegmented(key, current, options) {
  return `
    <div class="segmented" role="group" aria-label="${key} policy">
      ${options.map(opt => {
        const active = current === opt.value ? `segmented__btn--active segmented__btn--${opt.tone}` : '';
        return `<button type="button" class="segmented__btn ${active}" data-perm="${key}" data-val="${opt.value}">${opt.label}</button>`;
      }).join('')}
    </div>
  `;
}

function updateSummary() {
  const el = document.getElementById('perm-summary-text');
  if (!el) return;
  el.textContent = `READ: ${permissionState.read.toUpperCase()} · CREATE: ${permissionState.create.toUpperCase()} · EDIT: ${permissionState.edit.toUpperCase()} · DELETE: DENIED (LOCKED) · DEFAULT: ${permissionState.defaultPolicy.toUpperCase()}`;
}

export function render(container) {
  container.innerHTML = `
    <div class="permissions-page">
      <p class="eyebrow">Onboarding · Step 3 of 3</p>
      <h1 class="text-h1">Define what your agent <em>can do.</em></h1>
      <p class="text-body" style="max-width:520px;margin-top:12px;">
        Choose the permissions MCP Shield should enforce. Every selection maps directly to gateway policy boundaries.
      </p>

      <div class="permission-list">
        <div class="permission-row">
          <div class="permission-row__info">
            <h4>READ</h4>
            <p>Allow reading files and repository resources within approved boundaries.</p>
          </div>
          ${renderSegmented('read', permissionState.read, [
            { value: 'allow', label: 'Allowed', tone: 'allow' },
            { value: 'deny', label: 'Denied', tone: 'deny' },
          ])}
        </div>

        <div class="permission-row">
          <div class="permission-row__info">
            <h4>CREATE</h4>
            <p>Allow creating new files inside authorized paths.</p>
          </div>
          ${renderSegmented('create', permissionState.create, [
            { value: 'approval', label: 'Requires Approval', tone: 'review' },
            { value: 'deny', label: 'Denied', tone: 'deny' },
          ])}
        </div>

        <div class="permission-row">
          <div class="permission-row__info">
            <h4>EDIT</h4>
            <p>Allow modifying existing files inside authorized paths.</p>
          </div>
          ${renderSegmented('edit', permissionState.edit, [
            { value: 'approval', label: 'Requires Approval', tone: 'review' },
            { value: 'deny', label: 'Denied', tone: 'deny' },
          ])}
        </div>

        <div class="permission-row permission-row--locked">
          <div class="permission-row__info">
            <h4>DELETE <span class="badge badge--block">LOCKED BY POLICY</span></h4>
            <p>Delete and repository settings changes remain denied by Shield and cannot be enabled.</p>
          </div>
          <span class="badge badge--block">DENIED</span>
        </div>

        <div class="permission-row" style="grid-template-columns:1fr;">
          <div class="permission-row__info">
            <h4>RESTRICTED PATHS</h4>
            <p style="margin-bottom:10px;">Protect sensitive files and directories from agent access via sensitivity rules.</p>
            <input id="perm-restricted-paths" class="input input--mono" type="text" value="${permissionState.restrictedPaths}" />
          </div>
        </div>

        <div class="permission-row">
          <div class="permission-row__info">
            <h4>HUMAN APPROVAL</h4>
            <p>Require authenticated operator approval before selected operations execute.</p>
          </div>
          ${renderSegmented('humanApproval', permissionState.humanApproval, [
            { value: 'required', label: 'Required', tone: 'review' },
            { value: 'strict', label: 'Strict (All Writes)', tone: 'deny' },
          ])}
        </div>

        <div class="permission-row">
          <div class="permission-row__info">
            <h4>DEFAULT POLICY</h4>
            <p>Define how unspecified operations are handled (fail-closed by default).</p>
          </div>
          ${renderSegmented('defaultPolicy', permissionState.defaultPolicy, [
            { value: 'block', label: 'Block', tone: 'deny' },
            { value: 'review', label: 'Review', tone: 'review' },
          ])}
        </div>
      </div>

      <div class="panel" style="margin-bottom:28px;">
        <div class="panel__header">
          <span>POLICY SUMMARY</span>
          <span class="badge badge--allow">FAIL-CLOSED</span>
        </div>
        <div class="panel__body">
          <p id="perm-summary-text" class="text-mono" style="font-size:12px;margin:0 0 8px;"></p>
          <p class="text-small" style="margin:0;">
            Workspace-level permissions are activated in the Control Room using approver authentication (<code>POST /api/workspaces/activate</code>).
          </p>
        </div>
      </div>

      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;">
        <button class="btn btn--secondary" type="button" id="btn-perm-back">← Back</button>
        <button class="btn btn--primary btn--lg" type="button" id="btn-perm-next">Continue to Control Room</button>
      </div>
    </div>
  `;
}

export function mount() {
  updateSummary();
  document.querySelectorAll('[data-perm]').forEach(btn => {
    btn.addEventListener('click', () => {
      const key = btn.dataset.perm;
      const val = btn.dataset.val;
      permissionState[key] = val;
      document.querySelectorAll(`[data-perm="${key}"]`).forEach(sibling => {
        sibling.classList.remove('segmented__btn--active', 'segmented__btn--allow', 'segmented__btn--review', 'segmented__btn--deny');
      });
      const tone = val === 'allow' ? 'allow' : (val === 'approval' || val === 'required' || val === 'review') ? 'review' : 'deny';
      btn.classList.add('segmented__btn--active', `segmented__btn--${tone}`);
      updateSummary();
    });
  });

  document.getElementById('btn-perm-back')?.addEventListener('click', () => navigate('/workspace'));
  document.getElementById('btn-perm-next')?.addEventListener('click', () => navigate('/control-room'));
}

export function unmount() {}
