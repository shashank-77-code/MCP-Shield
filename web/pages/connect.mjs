/**
 * MCP Shield — Connect Codex Onboarding Page
 */
import { navigate } from '../app.js';
import { requestJson } from '../client.mjs';

const request = (url, opts) => requestJson(fetch, url, opts);

let state = 'initial'; // initial | checking | helper-required | not-installed | detected | connecting
let gatewayReachable = false;
let gatewayInfo = null;

function renderInitial() {
  return `
    <div class="status-icon status-icon--neutral" aria-hidden="true">
      <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">
        <path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3z"/>
      </svg>
    </div>
    <h2 class="text-h2" style="margin-bottom:10px;">Ready to verify your setup</h2>
    <p class="text-body" style="max-width:440px;margin:0 auto 28px;">
      MCP Shield will check gateway reachability and whether the local Codex setup helper is available to inspect your Codex installation.
    </p>
    <button class="btn btn--primary btn--lg" type="button" id="btn-start-connect">Connect Codex</button>
    <div class="notice-box">
      <strong>Security boundary:</strong> This browser interface never runs arbitrary shell commands or accesses local filesystems directly.
    </div>
  `;
}

function renderChecking() {
  return `
    <div class="status-icon status-icon--neutral" aria-hidden="true">
      <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
        <circle cx="12" cy="12" r="9" stroke-dasharray="42" stroke-dashoffset="14"/>
      </svg>
    </div>
    <h2 class="text-h2" style="margin-bottom:10px;">Checking gateway &amp; local helper…</h2>
    <p class="text-body">Verifying MCP Shield readiness at <code>/api/health</code>.</p>
  `;
}

function renderHelperRequired() {
  const steps = [
    { label: 'Checking MCP Shield gateway', status: gatewayReachable ? 'complete' : 'error', note: gatewayReachable ? 'Reachable' : 'Offline' },
    { label: 'Detecting Codex installation', status: 'blocked', note: 'Requires local helper' },
    { label: 'Backing up &amp; preparing Codex config', status: 'pending', note: 'Pending' },
    { label: 'Configuring authentication securely', status: 'pending', note: 'Pending' },
    { label: 'Performing MCP handshake', status: 'pending', note: 'Pending' },
    { label: 'Discovering available tools', status: 'pending', note: 'Pending' },
  ];

  return `
    <div class="status-icon ${gatewayReachable ? 'status-icon--warning' : 'status-icon--error'}" aria-hidden="true">
      <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
        <circle cx="12" cy="12" r="9"/>
        <line x1="12" y1="8" x2="12" y2="12"/>
        <circle cx="12" cy="16" r="0.6" fill="currentColor"/>
      </svg>
    </div>
    <h2 class="text-h2" style="margin-bottom:8px;">
      ${gatewayReachable ? 'Local setup helper required' : 'Gateway unreachable'}
    </h2>
    <p class="text-body" style="max-width:480px;margin:0 auto;">
      ${gatewayReachable
        ? 'The MCP Shield gateway is running and ready, but automated Codex detection and configuration require the local setup helper (not yet implemented).'
        : 'Could not reach the MCP Shield gateway at /api/health. Ensure the local server is running.'}
    </p>

    <div class="progress-steps">
      ${steps.map(s => `
        <div class="progress-step progress-step--${s.status}">
          <span class="progress-step__indicator">
            ${s.status === 'complete' ? '✓' : s.status === 'blocked' ? '!' : s.status === 'error' ? '×' : '·'}
          </span>
          <span class="progress-step__label">${s.label}</span>
          <span class="progress-step__note">${s.note}</span>
        </div>
      `).join('')}
    </div>

    <div class="notice-box notice-box--warning">
      <strong>Manual CLI connection supported today:</strong> Run <code>codex mcp add mcp_shield --url http://127.0.0.1:8765/mcp --bearer-token-env-var SHIELD_CLIENT_TOKEN</code> in your terminal with your active client token. MCP Shield does not install or manage Codex.
    </div>

    <div style="display:flex;justify-content:center;gap:12px;margin-top:28px;flex-wrap:wrap;">
      <button class="btn btn--secondary" type="button" id="btn-check-again">Check again</button>
      <a class="btn btn--ghost" href="https://github.com/openai/codex" target="_blank" rel="noopener noreferrer">Official Codex CLI →</a>
      <button class="btn btn--primary" type="button" id="btn-skip-workspace">Continue to Workspace Setup</button>
    </div>
  `;
}

function updateBox() {
  const box = document.getElementById('connect-box');
  if (!box) return;
  if (state === 'checking') {
    box.innerHTML = renderChecking();
  } else if (state === 'helper-required') {
    box.innerHTML = renderHelperRequired();
    document.getElementById('btn-check-again')?.addEventListener('click', runCheck);
    document.getElementById('btn-skip-workspace')?.addEventListener('click', () => navigate('/workspace'));
  } else {
    box.innerHTML = renderInitial();
    document.getElementById('btn-start-connect')?.addEventListener('click', runCheck);
  }
}

async function runCheck() {
  state = 'checking';
  updateBox();
  try {
    gatewayInfo = await request('/api/health');
    gatewayReachable = gatewayInfo.status === 'ready' || Number.isFinite(gatewayInfo.downstream_server_count);
  } catch {
    gatewayReachable = false;
    gatewayInfo = null;
  }
  state = 'helper-required';
  updateBox();
}

export function render(container) {
  state = 'initial';
  container.innerHTML = `
    <div class="onboarding-page">
      <div class="onboarding-header">
        <p class="eyebrow">Onboarding · Step 1 of 3</p>
        <h1 class="text-h1">Connect your <em>AI agent.</em></h1>
        <p class="text-body">Connect Codex to MCP Shield and put a security layer between your agent and its tools.</p>
      </div>
      <div class="onboarding-box" id="connect-box"></div>
    </div>
  `;
}

export function mount() {
  updateBox();
}

export function unmount() {
  state = 'initial';
}
