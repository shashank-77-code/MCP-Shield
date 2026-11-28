/**
 * MCP Shield — Connection Success Page
 */
import { navigate } from '../app.js';

export function render(container) {
  container.innerHTML = `
    <div class="onboarding-page">
      <div class="onboarding-box">
        <div class="status-icon status-icon--success" aria-hidden="true">
          <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3z"/>
            <polyline points="9 12 11 14 15 10"/>
          </svg>
        </div>

        <p class="eyebrow">Verification</p>
        <h1 class="text-h1" style="margin-bottom:12px;">Codex connected <em>successfully.</em></h1>
        <p class="text-body">Your Codex agent is configured to route MCP tool calls through MCP Shield.</p>

        <div class="detail-list">
          <div class="detail-list__row"><span>Agent</span><strong>Codex</strong></div>
          <div class="detail-list__row"><span>MCP Server</span><strong>MCP Shield</strong></div>
          <div class="detail-list__row"><span>Connection Status</span><span class="badge badge--allow">Pending Local Verification</span></div>
          <div class="detail-list__row"><span>Gateway Endpoint</span><strong>http://127.0.0.1:8765/mcp</strong></div>
        </div>

        <div class="notice-box">
          <strong>Note:</strong> Live Codex handshake confirmation requires the future local setup helper. Until then, verify connection status in the Control Room after issuing a tool call from Codex.
        </div>

        <div style="display:flex;justify-content:center;gap:12px;margin-top:28px;flex-wrap:wrap;">
          <button class="btn btn--primary btn--lg" type="button" id="btn-to-workspace">Continue to workspace setup</button>
          <button class="btn btn--secondary btn--lg" type="button" id="btn-to-cr">Go to Control Room</button>
        </div>
      </div>
    </div>
  `;
}

export function mount() {
  document.getElementById('btn-to-workspace')?.addEventListener('click', () => navigate('/workspace'));
  document.getElementById('btn-to-cr')?.addEventListener('click', () => navigate('/control-room'));
}

export function unmount() {}
