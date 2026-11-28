/**
 * MCP Shield — Floating Translucent Glass Navbar
 */
import { navigate, currentRoute } from '../app.js';

export function renderNav(container) {
  const route = currentRoute();
  const isControlRoom = route === '/control-room';
  const isLanding = route === '/' || route === '';

  container.innerHTML = `
    <header class="nav" role="banner">
      <div class="nav__capsule">
        <a href="#/" class="nav__brand" aria-label="MCP Shield Home">
          <span class="nav__logo-wrap">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none">
              <path d="M12 2L3 6.5v5.5c0 5.25 3.84 10.15 9 11.5 5.16-1.35 9-6.25 9-11.5V6.5L12 2z" stroke="currentColor" stroke-width="1.8"/>
              <circle cx="12" cy="12" r="2.2" fill="currentColor"/>
            </svg>
          </span>
          <span class="nav__wordmark">MCP <strong>SHIELD</strong></span>
        </a>

        <nav class="nav__links" aria-label="Primary">
          <a href="#/" class="nav__link ${isLanding ? 'nav__link--active' : ''}">Overview</a>
          ${isLanding ? `
            <a href="#live-deck" class="nav__link">Live System</a>
            <a href="#architecture" class="nav__link">Architecture</a>
            <a href="#capabilities" class="nav__link">Capabilities</a>
          ` : `
            <a href="#/connect" class="nav__link ${route === '/connect' ? 'nav__link--active' : ''}">Connect Codex</a>
            <a href="#/workspace" class="nav__link ${route === '/workspace' ? 'nav__link--active' : ''}">Workspaces</a>
            <a href="#/permissions" class="nav__link ${route === '/permissions' ? 'nav__link--active' : ''}">Permissions</a>
          `}
          <a href="#/control-room" class="nav__link ${isControlRoom ? 'nav__link--active' : ''}">Control Room</a>
        </nav>

        <div class="nav__actions">
          <div class="nav__status" id="nav-gateway-status">
            <span class="nav__status-dot"></span>
            <span class="nav__status-text">Checking…</span>
          </div>
          <a href="#/${isControlRoom ? 'connect' : 'control-room'}" class="nav__cta">
            ${isControlRoom ? 'Connect Agent' : 'Launch Control Room'} →
          </a>
        </div>
      </div>
    </header>
  `;

  container.querySelectorAll('a[href^="#/"]').forEach(link => {
    link.addEventListener('click', (e) => {
      e.preventDefault();
      navigate(link.getAttribute('href').slice(1));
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
    ? `READY · ${status.downstreamCount} SERVER${status.downstreamCount === 1 ? '' : 'S'}`
    : 'OFFLINE';
}
