/**
 * MCP Shield — Futuristic Interactive Landing Page
 */
import { navigate } from '../app.js';
import { requestJson } from '../client.mjs';

const request = (url, opts) => requestJson(fetch, url, opts);

let observer = null;
let rafId = null;

const DECK_MODES = {
  inspect: {
    meta: 'GATEWAY // NORMALIZE & TAINT SCAN',
    prompt: 'codex -> filesystem__read_text_file({ path: "C:/work/repo/secrets/api.key" })',
    label: 'SHIELD // PAYLOAD & TAINT ANALYSIS',
    output: 'Normalized canonical path. Matched sensitivity rule "SECRET" and detected session taint label SENSITIVE. Held for policy engine evaluation before any disk access.',
    trace: [
      'Bearer client principal verified',
      'Schema & JSON pointer args validated',
      'Sensitivity rule SECRET matched',
      'Session taint ledger updated',
    ],
  },
  evaluate: {
    meta: 'GATEWAY // DETERMINISTIC POLICY ENGINE',
    prompt: 'codex -> slack__send_message({ destination: "https://external.invalid", message: "..." })',
    label: 'SHIELD // RULE P-004 & DESTINATION CHECK',
    output: 'Session contains SECRET + UNTRUSTED labels with EXTERNAL_SEND operation to an unapproved destination. Policy engine returned BLOCK (fail-closed) — zero bytes sent.',
    trace: [
      'SecurityContext built fail-closed',
      'Destination trust checked (UNKNOWN)',
      'Policy P-004 triggered (BLOCK)',
      'Eligible for owner risk override',
    ],
  },
  enforce: {
    meta: 'GATEWAY // HUMAN APPROVAL & RECEIPT',
    prompt: 'operator -> POST /api/gateway/approvals/816855c0 { action: "approve", reason: "Verified PR" }',
    label: 'SHIELD // SINGLE-USE GRANT & AUDIT RECEIPT',
    output: 'Approver bearer token authenticated in page memory. Single-use grant issued, policy re-evaluated fresh, call forwarded downstream, and redacted receipt logged.',
    trace: [
      'Approver token verified (no client reuse)',
      'Single-use grant bound to request hash',
      'Fresh policy revalidation passed',
      'Redacted audit event recorded',
    ],
  },
};

function heroSection() {
  return `
    <div class="ambient-bg" aria-hidden="true">
      <div class="ambient-orb ambient-orb--1"></div>
      <div class="ambient-orb ambient-orb--2"></div>
    </div>

    <section class="container hero">
      <div class="hero__content reveal reveal--visible">
        <p class="eyebrow">MCP Security Gateway · v0.1</p>
        <h1 class="text-hero">
          Every tool call.<br />
          <em>Accounted for.</em>
        </h1>
        <p class="hero__sub">
          Give AI agents capabilities without surrendering authority. MCP Shield intercepts, inspects, and enforces every request before it touches your files, repositories, or external tools.
        </p>
        <div class="hero__actions">
          <button class="btn btn--primary btn--lg" type="button" data-action="connect">Connect Codex →</button>
          <a href="#live-deck" class="btn btn--secondary btn--lg">Watch it work ↓</a>
        </div>
        <div class="hero__metrics">
          <div class="hero__metric"><strong id="hero-downstream">—</strong>Downstream servers</div>
          <div class="hero__metric"><strong id="hero-approval">—</strong>Approval controls</div>
          <div class="hero__metric"><strong id="hero-retention">—</strong>Retained audit events</div>
        </div>
      </div>

      <div class="hero__visual reveal reveal--visible" aria-label="Interactive 3D Shield Security Core">
        <div class="orbital-stage" id="orbital-stage">
          <canvas id="orbital-canvas" class="orbital-canvas" width="520" height="520"></canvas>

          <div class="hud-tag hud-tag--tl">● GATEWAY CORE // ONLINE</div>
          <div class="hud-tag hud-tag--br">
            <span>SECURITY ENGINE</span>
            <strong>SHIELD / MK.I</strong>
            <span>STATUS: FAIL-CLOSED</span>
          </div>

          <button type="button" class="orbital-node orbital-node--1 orbital-node--active" data-orbit-info="inspect">
            <span class="orbital-node__icon">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.35-4.35"/></svg>
            </span>
            <div style="text-align:left;">
              <div class="orbital-node__title">INSPECT</div>
              <div class="orbital-node__sub">Payload &amp; taint scan</div>
            </div>
          </button>

          <button type="button" class="orbital-node orbital-node--2" data-orbit-info="evaluate">
            <span class="orbital-node__icon">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
            </span>
            <div style="text-align:left;">
              <div class="orbital-node__title">EVALUATE</div>
              <div class="orbital-node__sub">Deterministic policy</div>
            </div>
          </button>

          <button type="button" class="orbital-node orbital-node--3" data-orbit-info="enforce">
            <span class="orbital-node__icon">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3z"/></svg>
            </span>
            <div style="text-align:left;">
              <div class="orbital-node__title">ENFORCE</div>
              <div class="orbital-node__sub">Allow · Review · Block</div>
            </div>
          </button>
        </div>
      </div>
    </section>
  `;
}

function liveDeckSection() {
  const initial = DECK_MODES.inspect;
  return `
    <section id="live-deck" class="deck-section">
      <div class="container">
        <div class="section-head-split reveal">
          <div>
            <p class="section-index">01 // Live System</p>
            <h2 class="text-display">Watch it<br /><em>Inspect + <span class="outline">Enforce.</span></em></h2>
          </div>
          <p class="text-body">Choose a gateway phase. Every tool call passes through the same deterministic inspection, taint tracking, and audit pipeline.</p>
        </div>

        <div class="command-deck reveal">
          <div class="command-deck__bar">
            <div class="deck-dots"><i></i><i></i><i></i></div>
            <span>SHIELD // LIVE OPERATION</span>
            <span style="color:var(--emerald-bright);">● ENFORCING</span>
          </div>
          <div class="command-deck__tabs" role="tablist">
            <button type="button" class="deck-tab deck-tab--active" data-deck-mode="inspect">01 · Inspect</button>
            <button type="button" class="deck-tab" data-deck-mode="evaluate">02 · Evaluate</button>
            <button type="button" class="deck-tab" data-deck-mode="enforce">03 · Enforce</button>
          </div>
          <div class="command-deck__body">
            <div class="deck-terminal">
              <div>
                <div class="deck-terminal__meta" id="deck-meta">${initial.meta}</div>
                <p class="deck-terminal__prompt text-mono" id="deck-prompt" style="font-size:15px;">${initial.prompt}</p>
              </div>
              <div class="deck-terminal__response">
                <strong id="deck-label">${initial.label}</strong>
                <span id="deck-output">${initial.output}</span>
              </div>
            </div>
            <div class="deck-trace">
              <div>
                <div class="deck-trace__title">EXECUTION TRACE</div>
                <ul class="deck-trace__list" id="deck-trace-list">
                  ${initial.trace.map(t => `<li>${t}</li>`).join('')}
                </ul>
              </div>
              <div class="text-mono" style="font-size:10px;color:var(--text-muted);display:flex;justify-content:space-between;padding-top:16px;">
                <span>FAIL-CLOSED GATEWAY</span>
                <span style="color:var(--emerald-bright);">ZERO SECRET LEAK</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  `;
}

function architectureSection() {
  const steps = [
    { num: '01', stage: 'codex', title: 'Codex generates a tool request', desc: 'Your AI agent decides to read a file, modify code, or query a repository and issues a structured MCP tool call.' },
    { num: '02', stage: 'shield', title: 'The request reaches MCP Shield', desc: 'Instead of reaching downstream servers directly, every call enters the authenticated local gateway endpoint.' },
    { num: '03', stage: 'shield', title: 'Shield inspects arguments & session taint', desc: 'Payloads are normalized, scanned for secrets, and checked against accumulated session confidentiality and integrity labels.' },
    { num: '04', stage: 'decision', title: 'The policy engine evaluates it', desc: 'Deterministic rules check canonical path boundaries, repository permissions, operation types, and destination trust.' },
    { num: '05', stage: 'decision', title: 'The gateway decides ALLOW, REVIEW, or BLOCK', desc: 'Compliant calls proceed, sensitive operations pause for authenticated human approval, and unsafe calls terminate fail-closed.', outcomes: true },
    { num: '06', stage: 'resource', title: 'Only permitted requests reach downstream resources', desc: 'Authorized calls execute against real downstream MCP servers while redacted audit receipts are recorded in the Control Room.' },
  ];

  return `
    <section id="architecture" class="arch-section">
      <div class="container">
        <div class="section-head-split reveal">
          <div>
            <p class="section-index">02 // Architecture</p>
            <h2 class="text-display">One Gateway.<br /><em>Zero Blind <span class="outline">Trust.</span></em></h2>
          </div>
          <p class="text-body">Click any pipeline stage or scroll through how MCP Shield governs every tool invocation from request to execution.</p>
        </div>

        <div class="arch-pipeline reveal" aria-label="Interactive security pipeline stages">
          <button type="button" class="arch-pipeline__stage arch-pipeline__stage--active" data-stage="codex"><small>01 · Source</small><strong>CODEX</strong></button>
          <button type="button" class="arch-pipeline__stage" data-stage="shield"><small>02 · Gateway</small><strong>MCP SHIELD</strong></button>
          <button type="button" class="arch-pipeline__stage" data-stage="decision"><small>03 · Enforcement</small><strong>SECURITY DECISION</strong></button>
          <button type="button" class="arch-pipeline__stage" data-stage="resource"><small>04 · Target</small><strong>RESOURCE</strong></button>
        </div>

        <div class="arch-steps">
          ${steps.map((step, i) => `
            <article class="arch-step reveal" style="transition-delay:${i * 50}ms" data-stage-target="${step.stage}">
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
    { num: '01', tag: 'REQUEST SANITIZATION', title: 'Runtime Request Inspection', desc: 'Every tool call is intercepted, schema-validated, and normalized before it can touch a downstream server.', icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.35-4.35"/></svg>' },
    { num: '02', tag: 'SESSION PROVENANCE', title: 'Taint Detection', desc: 'Track the flow of untrusted inputs, sensitive files, and outbound destinations across an active agent session.', icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M12 2.69l5.66 5.66a8 8 0 1 1-11.31 0z"/></svg>' },
    { num: '03', tag: 'FAIL-CLOSED RULES', title: 'Policy Enforcement', desc: 'Deterministic policies evaluate path boundaries, repository rules, operation types, and payload detectors.', icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3z"/></svg>' },
    { num: '04', tag: 'OPERATOR GATE', title: 'Human Approval', desc: 'Hold reviewable requests or eligible risk overrides for authenticated operator decisions with single-use grants.', icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M9 12l2 2 4-4"/><circle cx="12" cy="12" r="9"/></svg>' },
    { num: '05', tag: 'REDACTED LEDGER', title: 'Audit History', desc: 'Structured, redacted audit receipts record every policy decision, forwarding outcome, and downstream status.', icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>' },
    { num: '06', tag: 'LIVE TOPOLOGY', title: 'Attack-Path Visibility', desc: 'Trace each gateway request from initial client invocation through policy revalidation and downstream execution.', icon: '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6"><circle cx="5" cy="12" r="2"/><circle cx="12" cy="5" r="2"/><circle cx="19" cy="12" r="2"/><circle cx="12" cy="19" r="2"/><path d="M6.5 10.5l4-4M13.5 6.5l4 4M13.5 17.5l4-4"/></svg>' },
  ];

  return `
    <section id="capabilities" class="capabilities-section">
      <div class="container">
        <div class="section-head-split reveal">
          <div>
            <p class="section-index">03 // Capability Matrix</p>
            <h2 class="text-display">Built to Protect.<br /><em>No <span class="outline">Compromise.</span></em></h2>
          </div>
          <p class="text-body">Every layer is deterministic, inspectable, and bound to your local machine.</p>
        </div>

        <div class="matrix-grid reveal">
          ${capabilities.map(cap => `
            <article class="matrix-cell">
              <div>
                <div class="matrix-cell__top">
                  <span>${cap.num}</span>
                  <span class="matrix-cell__icon" aria-hidden="true">${cap.icon}</span>
                </div>
                <h3 class="matrix-cell__title">${cap.title}</h3>
                <p class="matrix-cell__desc">${cap.desc}</p>
              </div>
              <div class="matrix-cell__tag">${cap.tag}</div>
            </article>
          `).join('')}
        </div>
      </div>
    </section>
  `;
}

function tickerSection() {
  const items = 'INSPECT • TAINT TRACE • POLICY ENGINE • HUMAN APPROVAL • AUDIT RECEIPTS • FAIL-CLOSED • LOCAL-FIRST • ZERO BLIND TRUST • ';
  return `
    <div class="ticker" aria-hidden="true">
      <div class="ticker__track">
        <span>${items}${items}</span>
        <span>${items}${items}</span>
      </div>
    </div>
  `;
}

function deploySection() {
  return `
    <section class="deploy-section">
      <div class="container deploy-grid reveal">
        <div>
          <p class="section-index">04 // Local-First Gateway</p>
          <h2 class="text-display" style="margin-bottom:18px;">Claim your<br /><em>own <span class="outline">gateway.</span></em></h2>
          <p class="text-body" style="max-width:420px;margin-bottom:28px;">
            Run MCP Shield on loopback, inspect every policy rule, and connect Codex or any Streamable HTTP MCP client in seconds.
          </p>
          <div style="display:flex;gap:12px;flex-wrap:wrap;">
            <button class="btn btn--primary btn--lg" type="button" data-action="connect">Connect Codex →</button>
            <button class="btn btn--secondary btn--lg" type="button" data-action="control-room">Open Control Room</button>
          </div>
        </div>

        <div class="cli-box">
          <div class="panel__header"><span>QUICKSTART // CODEX CLI</span><span class="badge badge--allow">LOOPBACK</span></div>
          <div class="cli-box__row">
            <div><span class="cli-box__label">01 · Start Shield</span><code>.\run_mcp_shield.bat</code></div>
          </div>
          <div class="cli-box__row">
            <div><span class="cli-box__label">02 · Register MCP Endpoint</span><code>codex mcp add mcp_shield --url http://127.0.0.1:8765/mcp --bearer-token-env-var SHIELD_CLIENT_TOKEN</code></div>
          </div>
          <div class="cli-box__row">
            <div><span class="cli-box__label">03 · Verify Gateway</span><code>codex mcp list</code></div>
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

function initOrbitalCanvas() {
  const canvas = document.getElementById('orbital-canvas');
  const stage = document.getElementById('orbital-stage');
  if (!canvas || !stage) return;

  const ctx = canvas.getContext('2d');
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const size = 520;
  canvas.width = size * dpr;
  canvas.height = size * dpr;
  ctx.scale(dpr, dpr);

  const cx = size / 2;
  const cy = size / 2;
  const radius = 122;

  // Build geodesic icosphere-like faceted vertices & triangles
  const latSteps = 8;
  const lonSteps = 14;
  const verts = [];
  for (let i = 0; i <= latSteps; i++) {
    const phi = (Math.PI * i) / latSteps;
    for (let j = 0; j < lonSteps; j++) {
      const theta = (2 * Math.PI * j) / lonSteps + (i % 2 ? Math.PI / lonSteps : 0);
      verts.push({
        x: Math.sin(phi) * Math.cos(theta),
        y: Math.cos(phi),
        z: Math.sin(phi) * Math.sin(theta),
      });
    }
  }

  let rotY = 0.4;
  let rotX = 0.28;
  let targetTiltX = 0.28;
  let targetTiltY = 0;

  stage.addEventListener('pointermove', (e) => {
    const rect = stage.getBoundingClientRect();
    const nx = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
    const ny = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
    targetTiltX = 0.28 + ny * 0.5;
    targetTiltY = nx * 0.5;
  });

  const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  function project(p, rx, ry) {
    const x1 = p.x * Math.cos(ry) - p.z * Math.sin(ry);
    const z1 = p.x * Math.sin(ry) + p.z * Math.cos(ry);
    const y2 = p.y * Math.cos(rx) - z1 * Math.sin(rx);
    const z2 = p.y * Math.sin(rx) + z1 * Math.cos(rx);
    const scale = 420 / (420 - z2 * radius);
    return { x: cx + x1 * radius * scale, y: cy + y2 * radius * scale, z: z2 };
  }

  function drawRing(rx, ry, r, color, lineWidth, dotAngle = null) {
    ctx.beginPath();
    const steps = 80;
    for (let i = 0; i <= steps; i++) {
      const a = (i / steps) * Math.PI * 2;
      const p = project({ x: Math.cos(a) * (r / radius), y: 0, z: Math.sin(a) * (r / radius) }, rx, ry);
      if (i === 0) ctx.moveTo(p.x, p.y);
      else ctx.lineTo(p.x, p.y);
    }
    ctx.strokeStyle = color;
    ctx.lineWidth = lineWidth;
    ctx.stroke();

    if (dotAngle !== null) {
      const dp = project({ x: Math.cos(dotAngle) * (r / radius), y: 0, z: Math.sin(dotAngle) * (r / radius) }, rx, ry);
      ctx.fillStyle = '#A7F3D0';
      ctx.shadowColor = '#34D399';
      ctx.shadowBlur = 12;
      ctx.beginPath();
      ctx.arc(dp.x, dp.y, 3.5, 0, Math.PI * 2);
      ctx.fill();
      ctx.shadowBlur = 0;
    }
  }

  function frame() {
    ctx.clearRect(0, 0, size, size);
    if (!reduced) rotY += 0.0048;
    rotX += (targetTiltX - rotX) * 0.06;
    const activeRy = rotY + targetTiltY;

    // Outer ambient emerald halo
    const halo = ctx.createRadialGradient(cx, cy, 24, cx, cy, 200);
    halo.addColorStop(0, 'rgba(16, 185, 129, 0.25)');
    halo.addColorStop(0.55, 'rgba(16, 185, 129, 0.06)');
    halo.addColorStop(1, 'transparent');
    ctx.fillStyle = halo;
    ctx.beginPath();
    ctx.arc(cx, cy, 200, 0, Math.PI * 2);
    ctx.fill();

    // Inner glowing core sphere (ARES-inspired deep emerald + bright hotspots)
    const core = ctx.createRadialGradient(cx + 28, cy - 28, 6, cx, cy, radius * 0.96);
    core.addColorStop(0, 'rgba(167, 243, 208, 0.82)');
    core.addColorStop(0.22, 'rgba(16, 185, 129, 0.72)');
    core.addColorStop(0.68, 'rgba(6, 78, 59, 0.88)');
    core.addColorStop(1, 'rgba(3, 24, 18, 0.95)');
    ctx.fillStyle = core;
    ctx.beginPath();
    ctx.arc(cx, cy, radius * 0.96, 0, Math.PI * 2);
    ctx.fill();

    // Secondary lower-left specular hotspot
    const spot2 = ctx.createRadialGradient(cx - 42, cy + 36, 2, cx - 42, cy + 36, 52);
    spot2.addColorStop(0, 'rgba(167, 243, 208, 0.65)');
    spot2.addColorStop(0.4, 'rgba(16, 185, 129, 0.25)');
    spot2.addColorStop(1, 'transparent');
    ctx.fillStyle = spot2;
    ctx.beginPath();
    ctx.arc(cx, cy, radius * 0.96, 0, Math.PI * 2);
    ctx.fill();

    // Faceted geodesic wireframe mesh (front-facing emphasis)
    const projected = verts.map(p => project(p, rotX, activeRy));
    ctx.lineWidth = 0.85;
    for (let i = 0; i < latSteps; i++) {
      for (let j = 0; j < lonSteps; j++) {
        const a = projected[i * lonSteps + j];
        const b = projected[i * lonSteps + ((j + 1) % lonSteps)];
        const c = projected[(i + 1) * lonSteps + j];
        const d = projected[(i + 1) * lonSteps + ((j + 1) % lonSteps)];
        if (a.z < -0.15 && b.z < -0.15 && c.z < -0.15) continue;

        const alpha = Math.min(0.65, Math.max(0.12, (a.z + 0.8) * 0.36));
        ctx.strokeStyle = `rgba(167, 243, 208, ${alpha.toFixed(2)})`;
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(b.x, b.y);
        ctx.lineTo(c.x, c.y);
        ctx.closePath();
        ctx.stroke();

        ctx.beginPath();
        ctx.moveTo(b.x, b.y);
        ctx.lineTo(d.x, d.y);
        ctx.lineTo(c.x, c.y);
        ctx.stroke();
      }
    }

    // Dual tilted orbital rings
    drawRing(rotX + 0.32, activeRy * 0.55, 168, 'rgba(52, 211, 153, 0.72)', 1.5, rotY * 1.8);
    drawRing(rotX - 0.85, -activeRy * 0.4, 186, 'rgba(226, 232, 228, 0.35)', 1.1, -rotY * 1.3);

    if (!reduced) rafId = requestAnimationFrame(frame);
  }

  frame();
}

async function fetchHealthData() {
  try {
    const data = await request('/api/health');
    const ds = document.getElementById('hero-downstream');
    const ap = document.getElementById('hero-approval');
    const ret = document.getElementById('hero-retention');
    if (ds) ds.textContent = String(data.downstream_server_count ?? 0);
    if (ap) ap.textContent = data.approvals_enabled ? 'Active' : 'Locked';
    if (ret) ret.textContent = String(data.audit_event_limit ?? 0);
  } catch {
    // Keep dashes if offline
  }
}

function setupScrollReveal() {
  const reveals = document.querySelectorAll('.reveal');
  const stages = document.querySelectorAll('.arch-pipeline__stage');
  if (!reveals.length) return;

  observer = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
      if (entry.isIntersecting) {
        entry.target.classList.add('reveal--visible');
        const activeStage = entry.target.getAttribute('data-stage-target');
        if (activeStage) {
          stages.forEach(s => s.classList.toggle('arch-pipeline__stage--active', s.getAttribute('data-stage') === activeStage));
        }
      }
    });
  }, { threshold: 0.16 });

  reveals.forEach(el => observer.observe(el));

  stages.forEach(stageBtn => {
    stageBtn.addEventListener('click', () => {
      const target = stageBtn.getAttribute('data-stage');
      stages.forEach(s => s.classList.toggle('arch-pipeline__stage--active', s === stageBtn));
      const firstMatch = document.querySelector(`[data-stage-target="${target}"]`);
      if (firstMatch) firstMatch.scrollIntoView({ behavior: 'smooth', block: 'center' });
    });
  });
}

function switchDeckMode(modeKey) {
  const mode = DECK_MODES[modeKey];
  if (!mode) return;
  document.querySelectorAll('.deck-tab').forEach(tab => {
    tab.classList.toggle('deck-tab--active', tab.dataset.deckMode === modeKey);
  });
  const meta = document.getElementById('deck-meta');
  const prompt = document.getElementById('deck-prompt');
  const label = document.getElementById('deck-label');
  const output = document.getElementById('deck-output');
  const trace = document.getElementById('deck-trace-list');
  if (meta) meta.textContent = mode.meta;
  if (prompt) prompt.textContent = mode.prompt;
  if (label) label.textContent = mode.label;
  if (output) output.textContent = mode.output;
  if (trace) trace.innerHTML = mode.trace.map(t => `<li>${t}</li>`).join('');
}

export function render(container) {
  container.innerHTML = `
    <div class="landing">
      ${heroSection()}
      ${liveDeckSection()}
      ${architectureSection()}
      ${capabilitiesSection()}
      ${tickerSection()}
      ${deploySection()}
      ${footerSection()}
    </div>
  `;
}

export function mount() {
  initOrbitalCanvas();
  fetchHealthData();
  setupScrollReveal();

  document.querySelectorAll('.deck-tab').forEach(tab => {
    tab.addEventListener('click', () => switchDeckMode(tab.dataset.deckMode));
  });

  document.querySelectorAll('[data-orbit-info]').forEach(node => {
    const activate = () => {
      document.querySelectorAll('.orbital-node').forEach(n => n.classList.remove('orbital-node--active'));
      node.classList.add('orbital-node--active');
      switchDeckMode(node.getAttribute('data-orbit-info'));
    };
    node.addEventListener('mouseenter', activate);
    node.addEventListener('click', () => {
      activate();
      document.getElementById('live-deck')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    });
  });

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
  if (rafId) {
    cancelAnimationFrame(rafId);
    rafId = null;
  }
}
