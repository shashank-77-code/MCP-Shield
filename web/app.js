/**
 * MCP Shield — SPA Router & Application Shell
 */
import { renderNav, updateNavStatus } from './components/nav.mjs';
import { requestJson } from './client.mjs';

const pages = {
  '/': () => import('./pages/landing.mjs'),
  '/connect': () => import('./pages/connect.mjs'),
  '/success': () => import('./pages/success.mjs'),
  '/workspace': () => import('./pages/workspace.mjs'),
  '/permissions': () => import('./pages/permissions.mjs'),
  '/control-room': () => import('./pages/control-room.mjs'),
};

let currentPage = null;
const request = (url, options) => requestJson(fetch, url, options);

export function currentRoute() {
  const hash = location.hash.slice(1) || '/';
  // Support section anchors on landing page (e.g. #architecture, #capabilities)
  if (hash === 'architecture' || hash === 'capabilities') {
    return '/';
  }
  return hash.startsWith('/') ? hash : '/';
}

export function navigate(path) {
  const normalized = path.startsWith('/') ? path : `/${path}`;
  if (location.hash === `#${normalized}`) {
    window.scrollTo({ top: 0, behavior: 'smooth' });
    return;
  }
  location.hash = `#${normalized}`;
}

async function renderPage() {
  const hash = location.hash.slice(1);
  if (hash === 'architecture' || hash === 'capabilities') {
    const target = document.getElementById(hash);
    if (target) {
      target.scrollIntoView({ behavior: 'smooth' });
      return;
    }
  }

  const route = currentRoute();
  const appEl = document.getElementById('app');
  if (!appEl) return;

  if (currentPage && typeof currentPage.unmount === 'function') {
    currentPage.unmount();
  }

  const pageLoader = pages[route] || pages['/'];

  const navContainer = document.createElement('div');
  navContainer.id = 'nav-container';
  renderNav(navContainer);

  const pageModule = await pageLoader();
  const pageContainer = document.createElement('main');
  pageContainer.id = 'page-container';
  pageContainer.className = 'page-transition';
  pageModule.render(pageContainer);

  appEl.innerHTML = '';
  appEl.appendChild(navContainer);
  appEl.appendChild(pageContainer);

  requestAnimationFrame(() => {
    pageContainer.classList.add('page-transition--entered');
    window.scrollTo(0, 0);
  });

  currentPage = pageModule;
  if (typeof currentPage.mount === 'function') {
    currentPage.mount();
  }
  pollHealth();
}

async function pollHealth() {
  try {
    const data = await request('/api/health');
    updateNavStatus({
      ready: data.status === 'ready' || Number.isFinite(data.downstream_server_count),
      downstreamCount: data.downstream_server_count || 0,
      approvalsEnabled: data.approvals_enabled === true,
    });
  } catch {
    updateNavStatus({ ready: false, downstreamCount: 0 });
  }
}

window.addEventListener('hashchange', renderPage);
document.addEventListener('DOMContentLoaded', () => {
  if (!location.hash) {
    location.hash = '#/';
  } else {
    renderPage();
  }
  setInterval(pollHealth, 3000);
});
