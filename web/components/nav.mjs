/**
 * MCP Shield — Global Navigation Bar
 */
import { navigate, currentRoute } from '../app.js';

export function renderNav(container) {
  const route = currentRoute();
  const isControlRoom = route === '/control-room';
  const isLanding = route === '/' || route === '';

  container.innerHTML = `
    <nav class="nav" role="navigation" aria-label="Primary">
      <div class="nav__inner">
        <a href="#/" class="nav__brand" aria-label="MCP Shield Home">
          <svg class="nav__logo" width="28" height="28" viewBox="0 0 28 28" fill="none">
            <path d="M14 2L2 8v12l12 6 12-6V8L14 2z" stroke="currentColor" stroke-width="1.5" fill="none"/>
            <path d="M14 8L8 11v6l6 3 6-3v-6l-6-3z" fill="currentColor" opacity="0.15"/>
            <path d="M14 8L8 11v6l6 3 6-3v-6l-6-3z" stroke="currentColor" stroke-width="1.2" fill="none"/>
            <circle cx="14" cy="14" r="2" fill="currentColor"/>
          </svg>
          <span class="nav__wordmark">MCP <strong>Shield</strong></span>
        </a>

        <div class="nav__links">
          ${isLanding ? `
            <a href="#architecture" class="nav__link">Architecture</a>
            <a href="#capabilities" class="nav__link">Capabilities</a>
          ` : ''}
          ${!isControlRoom ? `
            <a href="#/control-room" class="nav__link">Control Room</a>
          ` : ''}
        </div>

        <div class="nav__actions">
          <div class="nav__status" id="nav-gateway-status">
            <span class="nav__status-dot"></span>
            <span class="nav__status-text">Checking…</span>
          </div>
          ${isLanding ? `
            <a href="#/connect" class="nav__cta">Connect Codex</a>
          ` : ''}
        </div>
      </div>
    </nav>
  `;

  // Bind link clicks for SPA navigation
  container.querySelectorAll('a[href^="#/"]').forEach(link => {
    link.addEventListener('click', (e) => {
      e.preventDefault();
      const path = link.getAttribute('href').slice(1);
      navigate(path);
    });
  });
}

export function updateNavStatus(status) {
  const dot = document.querySelector('.nav__status-dot');
  const text = document.querySelector('.nav__status-text');
  if (!dot || !text) return;

  dot.classList.toggle('nav__status-dot--online', status.ready);
  dot.classList.toggle('nav__status-dot--offline', !status.ready);
  text.textContent = status.ready
    ? `Gateway Ready · ${status.downstreamCount} downstream`
    : 'Gateway Unavailable';
}
