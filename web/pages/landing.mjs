/**
 * MCP Shield — Landing Page
 */
import { navigate } from '../app.js';
import { requestJson } from '../client.mjs';

const request = (url, opts) => requestJson(fetch, url, opts);

let observer = null;

function heroSection() {
  return `
    <section class="container hero">
      <div class="hero__content">
        <p class="eyebrow">AI Agent Security Gateway</p>
        <h1 class="text-hero">Your AI agents.<br /><em>Your rules.</em></h1>
        <p class="hero__sub">Give AI agents the tools they need without surrendering control. MCP Shield inspects, evaluates and enforces every request before it reaches your resources.</p>
        <div class="hero__actions">
          <button class="btn btn--primary btn--lg" type="button" data-action="connect">Connect Codex</button>
          <a href="#architecture" class="btn btn--secondary btn--lg">Explore how it works ↓</a>
        </div>
        <div class="hero__metrics">
          <div class="hero__metric"><strong id="hero-downstream">—</strong>Downstream servers</div>
          <div class="hero__metric"><strong id="hero-approval">—</strong>Approval controls</div>
          <div class="hero__metric"><strong id="hero-retention">—</strong>Audit retention</div>
        </div>
      </div>

      <div class="hero__visual" aria-label="MCP Shield security gateway flow">
        <div class="arch-card">
          <div class="arch-card__top">
            <span>GATEWAY ARCHITECTURE</span>
            <span class="badge badge--allow">FAIL-CLOSED</span>
          </div>
          <div class="arch-card__diagram">
            <div class="flow-tier">
              <span>CODEX / MCP CLIENT</span>
              <span class="flow-tier__meta">Tool call request</span>
            </div>
            <div class="flow-connector" aria-hidden="true"></div>
            <div class="flow-tier flow-tier--gateway">
              <span>MCP SHIELD GATEWAY</span>
              <span class="flow-tier__meta">Inspect · Taint · Policy</span>
            </div>
            <div class="flow-connector" aria-hidden="true"></div>
            <div class="flow-decisions">
              <div class="flow-decision flow-decision--allow">ALLOW</div>
              <div class="flow-decision flow-decision--review">REVIEW</div>
              <div class="flow-decision flow-decision--block">BLOCK</div>
            </div>
            <div class="flow-connector" aria-hidden="true"></div>
            <div class="flow-tier">
              <span>DOWNSTREAM RESOURCES</span>
              <span class="flow-tier__meta">Filesystem · GitHub · Tools</span>
            </div>
          </div>
        </div>
      </div>
    </section>
  `;
}

function architectureSection() {
  const steps = [
    {
      num: '01',
      stage: 'codex',
      title: 'Codex generates a tool request',
      desc: 'Your AI agent decides to read a file, modify code, or query a repository and issues a structured MCP tool call.',
    },
    {
      num: '02',
      stage: 'shield',
      title: 'The request reaches MCP Shield',
      desc: 'Instead of reaching downstream servers directly, every call enters the authenticated local gateway endpoint.',
    },
    {
      num: '03',
      stage: 'shield',
      title: 'Shield inspects arguments & session taint',
      desc: 'Payloads are normalized, scanned for secrets, and checked against accumulated session confidentiality and integrity labels.',
    },
    {
      num: '04',
      stage: 'decision',
      title: 'The policy engine evaluates it',
      desc: 'Deterministic rules check canonical path boundaries, repository permissions, operation types, and destination trust.',
    },
    {
      num: '05',
      stage: 'decision',
      title: 'The gateway decides ALLOW, REVIEW, or BLOCK',
      desc: 'Compliant calls proceed, sensitive operations pause for authenticated human approval, and unsafe calls terminate fail-closed.',
      outcomes: true,
    },
    {
      num: '06',
      stage: 'resource',
      title: 'Only permitted requests reach downstream resources',
      desc: 'Authorized calls execute against real downstream MCP servers while redacted audit receipts are recorded in the Control Room.',
    },
  ];

  return `
    <section id="architecture" class="arch-section">
      <div class="container">
        <div class="arch-section__header">
          <div>
            <p class="eyebrow">How it works</p>
            <h2 class="text-h1">Every request.<br /><em>Accounted for.</em></h2>
          </div>
          <p class="text-body">Give AI agents capabilities, never unlimited authority. Scroll through how MCP Shield governs every tool invocation.</p>
        </div>

        <div class="arch-pipeline" aria-label="Security pipeline stages">
          <div class="arch-pipeline__stage" data-stage="codex"><small>01 · Source</small><strong>CODEX</strong></div>
          <div class="arch-pipeline__stage" data-stage="shield"><small>02 · Gateway</small><strong>MCP SHIELD</strong></div>
          <div class="arch-pipeline__stage" data-stage="decision"><small>03 · Enforcement</small><strong>SECURITY DECISION</strong></div>
          <div class="arch-pipeline__stage" data-stage="resource"><small>04 · Target</small><strong>RESOURCE</strong></div>
        </div>

        <div class="arch-steps">
          ${steps.map(step => `
            <article class="arch-step" data-animate data-stage-target="${step.stage}">
              <div class="arch-step__number">${step.num}</div>
              <div class="arch-step__content">
                <h3>${step.title}</h3>
                <p>${step.desc}</p>
                ${step.outcomes ? `
                  <div class="arch-step__outcomes">
                    <span class="badge badge--allow">ALLOW · Forwarded</span>
                    <span class="badge badge--review">REVIEW · Held for operator</span>
                    <span class="badge badge--block">BLOCK · Terminated</span>
                  </div>
                ` : ''}
              </div>
            </article>
          `).join('')}
        </div>
      </div>
    </section>
  `;
}

function capabilitiesSection() {
  const capabilities = [
    {
      title: 'Runtime Request Inspection',
      desc: 'Every tool call is intercepted, schema-validated, and normalized before it can touch a downstream server.',
      icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.35-4.35"/></svg>',
    },
    {
      title: 'Taint Detection',
      desc: 'Track the flow of untrusted inputs, sensitive files, and outbound destinations across an active agent session.',
      icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M12 2.69l5.66 5.66a8 8 0 1 1-11.31 0z"/></svg>',
    },
    {
      title: 'Policy Enforcement',
      desc: 'Fail-closed deterministic policies evaluate path boundaries, repository rules, and payload detectors.',
      icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3z"/></svg>',
    },
    {
      title: 'Human Approval',
      desc: 'Hold reviewable requests or eligible risk overrides for authenticated operator decisions with single-use grants.',
      icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M9 12l2 2 4-4"/><circle cx="12" cy="12" r="9"/></svg>',
    },
    {
      title: 'Audit History',
      desc: 'Structured, redacted audit receipts record every policy decision, forwarding outcome, and downstream status.',
      icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>',
    },
    {
      title: 'Attack-Path Visibility',
      desc: 'Trace each gateway request from initial client invocation through policy revalidation and downstream execution.',
      icon: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="5" cy="12" r="2"/><circle cx="12" cy="5" r="2"/><circle cx="19" cy="12" r="2"/><circle cx="12" cy="19" r="2"/><path d="M6.5 10.5l4-4M13.5 6.5l4 4M13.5 17.5l4-4"/></svg>',
    },
  ];

  return `
    <section id="capabilities" class="capabilities-section">
      <div class="container">
        <div class="capabilities-section__header">
          <p class="eyebrow">Capabilities</p>
          <h2 class="text-h1">Security without<br /><em>compromise.</em></h2>
        </div>
        <div class="capabilities-grid">
          ${capabilities.map(cap => `
            <article class="capability">
              <div class="capability__icon" aria-hidden="true">${cap.icon}</div>
              <h3 class="capability__title">${cap.title}</h3>
              <p class="capability__desc">${cap.desc}</p>
            </article>
          `).join('')}
        </div>
      </div>
    </section>
  `;
}

function ctaSection() {
  return `
    <section class="section--dark">
      <div class="container">
        <div class="cta-block">
          <p class="eyebrow">Get Started</p>
          <h2 class="text-h1">Put a security layer<br />between your agent<br /><em>and its tools.</em></h2>
          <p class="text-body">Runs locally on loopback. Fail-closed by default. Every tool call inspected before execution.</p>
          <div style="display:flex;justify-content:center;gap:14px;flex-wrap:wrap;">
            <button class="btn btn--primary btn--lg" type="button" data-action="connect">Connect Codex</button>
            <button class="btn btn--secondary btn--lg" type="button" data-action="control-room">Open Control Room</button>
          </div>
        </div>
      </div>
    </section>
  `;
}

function footerSection() {
  return `
    <footer class="footer">
      <div class="container footer__inner">
        <span>MCP SHIELD · LOCAL SECURITY GATEWAY</span>
        <span>Built for deliberate agents.</span>
      </div>
    </footer>
  `;
}

async function fetchHealthData() {
  try {
    const data = await request('/api/health');
    const ds = document.getElementById('hero-downstream');
    const ap = document.getElementById('hero-approval');
    const ret = document.getElementById('hero-retention');
    if (ds) ds.textContent = String(data.downstream_server_count ?? 0);
    if (ap) ap.textContent = data.approvals_enabled ? 'Enabled' : 'Disabled';
    if (ret) ret.textContent = String(data.audit_event_limit ?? 0);
  } catch {
    // Leave fallback dashes if gateway is unreachable
  }
}

function setupScrollAnimations() {
  const steps = document.querySelectorAll('[data-animate]');
  const stages = document.querySelectorAll('.arch-pipeline__stage');
  if (!steps.length) return;

  observer = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
      if (entry.isIntersecting) {
        entry.target.classList.add('arch-step--visible');
        const activeStage = entry.target.getAttribute('data-stage-target');
        if (activeStage) {
          stages.forEach(s => {
            s.classList.toggle('arch-pipeline__stage--active', s.getAttribute('data-stage') === activeStage);
          });
        }
      }
    });
  }, { threshold: 0.3 });

  steps.forEach(step => observer.observe(step));
}

export function render(container) {
  container.innerHTML = `
    <div class="landing">
      ${heroSection()}
      ${architectureSection()}
      ${capabilitiesSection()}
      ${ctaSection()}
      ${footerSection()}
    </div>
  `;
}

export function mount() {
  fetchHealthData();
  setupScrollAnimations();
  document.querySelectorAll('[data-action="connect"]').forEach(btn => {
    btn.addEventListener('click', () => navigate('/connect'));
  });
  document.querySelectorAll('[data-action="control-room"]').forEach(btn => {
    btn.addEventListener('click', () => navigate('/control-room'));
  });
}

export function unmount() {
  if (observer) {
    observer.disconnect();
    observer = null;
  }
}
